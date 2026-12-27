package controller

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"moto/config"
	xhttp2 "moto/internal/browserhttp2"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
)

const (
	http2ConnectIdleTimeout         = 90 * time.Second
	http2ConnectReadIdleTimeout     = 15 * time.Second
	http2ConnectPingTimeout         = 10 * time.Second
	http2ConnectTLSHandshakeTimeout = 3 * time.Second
	http2ConnectMaxResponseHeaders  = 16 << 10
	http2UploadCloseGracePeriod     = time.Second
)

type http2ConnectTransportKey struct {
	address    string
	serverName string
}

type http2ConnectManager struct {
	mu           sync.Mutex
	transports   map[http2ConnectTransportKey]*xhttp2.Transport
	active       map[http2ConnectTransportKey]int
	retired      bool
	newTransport func(http2ConnectTransportKey) *xhttp2.Transport
}

func newHTTP2ConnectManager(factory func(http2ConnectTransportKey) *xhttp2.Transport) *http2ConnectManager {
	if factory == nil {
		factory = newHTTP2ConnectTransport
	}
	return &http2ConnectManager{
		transports:   make(map[http2ConnectTransportKey]*xhttp2.Transport),
		active:       make(map[http2ConnectTransportKey]int),
		newTransport: factory,
	}
}

func newHTTP2ConnectTransport(key http2ConnectTransportKey) *xhttp2.Transport {
	transport := &xhttp2.Transport{
		ChromeProfile: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: key.serverName,
		},
		DialTLSContext: func(ctx context.Context, network, address string, tlsConfig *tls.Config) (net.Conn, error) {
			rule, _ := connectProxyRuleNameFromContext(ctx)
			recordHandshake := metricConnectProxyHandshakeRecorder(rule, key.address, config.ConnectProxyH2)
			connection, err := dialHTTP2TLS(ctx, network, address, tlsConfig)
			recordHandshake(connectProxyAttemptOutcome(http2PhysicalSetupError(ctx, err)))
			return connection, err
		},
		CountError:         metricConnectProxyH2ErrorCounter(key.address),
		DisableCompression: true,
		IdleConnTimeout:    http2ConnectIdleTimeout,
		// Probe the physical H2 connection only after inbound frames stop.
		// A lost PING closes its streams; later CONNECTs use a fresh connection.
		ReadIdleTimeout:   http2ConnectReadIdleTimeout,
		PingTimeout:       http2ConnectPingTimeout,
		MaxHeaderListSize: http2ConnectMaxResponseHeaders,
	}
	// Per-connection transports keep CountError attribution separate while the
	// outer transport retains HTTP/2 request handling and retry behavior.
	transport.ConnPool = newHTTP2ConnectConnPool(transport)
	return transport
}

// dialHTTP2TLS always uses the pinned Chrome ClientHello. HTTP/2 framing,
// CONNECT headers, pooling, and stream behavior remain owned by the
// browser-compatible HTTP/2 transport.
// Certificate-chain and hostname verification stay enabled through uTLS.
func dialHTTP2TLS(
	ctx context.Context,
	network string,
	address string,
	config *tls.Config,
) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	utlsConfig, err := newHTTP2UTLSConfig(config)
	if err != nil {
		return nil, err
	}

	var dialer net.Dialer
	rawConnection, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}

	handshakeCtx, cancelHandshake := context.WithTimeout(ctx, http2ConnectTLSHandshakeTimeout)
	defer cancelHandshake()

	connection := utls.UClient(rawConnection, utlsConfig, utls.HelloChrome_133)
	if err := connection.HandshakeContext(handshakeCtx); err != nil {
		_ = rawConnection.Close()
		return nil, err
	}
	return &http2UTLSConn{UConn: connection, rawConnection: rawConnection}, nil
}

func newHTTP2UTLSConfig(config *tls.Config) (*utls.Config, error) {
	if config == nil {
		config = &tls.Config{}
	}
	if config.InsecureSkipVerify {
		return nil, errors.New("HTTP/2 TLS certificate verification cannot be disabled")
	}
	if config.VerifyConnection != nil {
		return nil, errors.New("HTTP/2 TLS crypto/tls VerifyConnection callback is unsupported")
	}
	return &utls.Config{
		Time:                        config.Time,
		RootCAs:                     config.RootCAs,
		ServerName:                  config.ServerName,
		VerifyPeerCertificate:       config.VerifyPeerCertificate,
		VerifyConnection:            verifyHTTP2UTLSConnection,
		SessionTicketsDisabled:      config.SessionTicketsDisabled,
		MinVersion:                  config.MinVersion,
		MaxVersion:                  config.MaxVersion,
		DynamicRecordSizingDisabled: config.DynamicRecordSizingDisabled,
		KeyLogWriter:                config.KeyLogWriter,
	}, nil
}

func verifyHTTP2UTLSConnection(state utls.ConnectionState) error {
	if state.NegotiatedProtocol != xhttp2.NextProtoTLS {
		return fmt.Errorf("HTTP/2 TLS handshake negotiated ALPN %q; want %q", state.NegotiatedProtocol, xhttp2.NextProtoTLS)
	}
	return nil
}

// http2UTLSConn closes the socket directly. uTLS otherwise waits up to five
// seconds while sending close_notify, which can stall H2 pool retirement when
// a peer is no longer responsive.
type http2UTLSConn struct {
	*utls.UConn
	rawConnection net.Conn
	closeOnce     sync.Once
	closeErr      error
}

func (connection *http2UTLSConn) Close() error {
	connection.closeOnce.Do(func() {
		connection.closeErr = connection.rawConnection.Close()
	})
	return connection.closeErr
}

func (manager *http2ConnectManager) acquireTransport(key http2ConnectTransportKey) (*xhttp2.Transport, func()) {
	manager.mu.Lock()
	transport := manager.transports[key]
	if transport == nil {
		transport = manager.newTransport(key)
		manager.transports[key] = transport
	}
	manager.active[key]++
	manager.mu.Unlock()

	var releaseOnce sync.Once
	return transport, func() {
		releaseOnce.Do(func() {
			manager.releaseTransport(key)
		})
	}

}

func (manager *http2ConnectManager) releaseTransport(key http2ConnectTransportKey) {
	if manager == nil {
		return
	}
	var closeTransport *xhttp2.Transport
	manager.mu.Lock()
	if active := manager.active[key]; active > 1 {
		manager.active[key] = active - 1
	} else {
		delete(manager.active, key)
		if manager.retired {
			closeTransport = manager.transports[key]
			delete(manager.transports, key)
		}
	}
	manager.mu.Unlock()
	if closeTransport != nil {
		closeHTTP2ConnectIdleConnections(closeTransport)
	}
}

func (manager *http2ConnectManager) dial(ctx context.Context, target *config.Target, destination string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if target == nil || target.ConnectProxy == nil {
		return nil, errors.New("HTTP/2 CONNECT target is not configured")
	}
	connection, err := manager.dialOnce(ctx, target, destination)
	if !errors.Is(err, xhttp2.ErrUnprocessedConnect) || connectResetProbe(ctx) != nil {
		return connection, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// The peer excluded this stream from a graceful GOAWAY. The caller has
	// not received a tunnel or written payload. Retry with a fresh pipe once.
	return manager.dialOnce(ctx, target, destination)
}

func (manager *http2ConnectManager) dialOnce(ctx context.Context, target *config.Target, destination string) (net.Conn, error) {
	key := http2ConnectTransportKey{
		address:    target.Address,
		serverName: target.ConnectProxy.ServerName,
	}
	transport, releaseTransport := manager.acquireTransport(key)

	requestReader, requestWriter := io.Pipe()
	upload := &http2UploadBody{PipeReader: requestReader, done: make(chan struct{})}
	streamCtx, cancelRequest := context.WithCancelCause(context.Background())
	cancelStream := func() { cancelRequest(context.Canceled) }
	deadline, _ := ctx.Deadline()
	setupWaiter := &http2SetupWaiter{deadline: deadline, resetProgress: connectResetProbe(ctx)}
	streamCtx = withHTTP2SetupWaiter(streamCtx, setupWaiter)
	// Retain only the bounded rule identity on the detached stream context.
	// x/net passes it to a physical dial when needed; pooled reuse emits no
	// handshake. Setup cancellation still leaves an established tunnel alive.
	if rule, ok := connectProxyRuleNameFromContext(ctx); ok {
		streamCtx = withConnectProxyRuleName(streamCtx, rule)
	}
	request := &http.Request{
		Method:        http.MethodConnect,
		URL:           &url.URL{Scheme: "https", Host: target.Address},
		Host:          destination,
		Header:        make(http.Header),
		Body:          upload,
		ContentLength: -1,
	}
	request = request.WithContext(streamCtx)
	if auth := target.ConnectProxy.BasicAuth; auth != nil {
		token := base64.StdEncoding.EncodeToString([]byte(auth.Username + ":" + auth.Password))
		request.Header.Set("Proxy-Authorization", "Basic "+token)
	}
	request.Header.Set("User-Agent", connectProxyChromeUserAgent)

	type roundTripResult struct {
		response *http.Response
		err      error
	}
	resultReady := make(chan roundTripResult, 1)
	go func() {
		response, err := transport.RoundTrip(request)
		resultReady <- roundTripResult{response: response, err: err}
	}()

	var response *http.Response
	var err error
	select {
	case result := <-resultReady:
		response, err = result.response, result.err
	case <-ctx.Done():
		// x/net/http2 coalesces dials per authority. A request that joins an
		// existing dial must still honor its own shorter setup deadline.
		select {
		case result := <-resultReady:
			response, err = result.response, result.err
		default:
			setupErr := http2SetupCallerError(setupWaiter, nil, ctx.Err())
			dialErr := setupErr
			if setupErr == context.DeadlineExceeded && protocolAppearsAfter(target.ConnectProxy.Protocols, 0, config.ConnectProxyH3) {
				// Create the token only on timeout. Cleanup may run after the
				// fallback finishes, so measure from the original deadline.
				dialErr = &xhttp2.ConnectTimeout{HeaderCutoff: deadline.Add(-connectSilenceWindow)}
				cancelRequest(dialErr)
			} else {
				cancelStream()
			}
			_ = requestWriter.CloseWithError(setupErr)
			_ = requestReader.CloseWithError(setupErr)
			go func() {
				result := <-resultReady
				if result.response != nil {
					_ = result.response.Body.Close()
				}
				releaseTransport()
			}()
			return nil, dialErr
		}
	}
	if err != nil {
		setupErr := http2SetupCallerError(setupWaiter, err, ctx.Err())
		cancelStream()
		_ = requestWriter.CloseWithError(setupErr)
		_ = requestReader.CloseWithError(setupErr)
		releaseTransport()
		return nil, setupErr
	}
	if ctx.Err() != nil {
		cancelStream()
		_ = response.Body.Close()
		setupErr := ctx.Err()
		if setupErr == nil {
			setupErr = context.Canceled
		}
		_ = requestWriter.CloseWithError(setupErr)
		releaseTransport()
		return nil, setupErr
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		statusErr := newConnectProxyStatusError(config.ConnectProxyH2, target.Address, response)
		cancelStream()
		_ = response.Body.Close()
		_ = requestWriter.CloseWithError(errors.New("CONNECT proxy rejected stream"))
		releaseTransport()
		return nil, statusErr
	}
	return &http2TunnelConn{
		reader:     response.Body,
		writer:     requestWriter,
		uploadDone: upload.done,
		cancel:     cancelStream,
		release:    releaseTransport,
		remoteAddr: tunnelAddr{network: config.ConnectProxyH2, value: target.Address},
	}, nil
}

// retire closes every currently idle TLS connection without interrupting an
// established CONNECT stream. A transport that becomes idle later is removed
// by releaseTransport, so an unrelated old-generation TCP connection cannot
// retain this rule's H2 pool until the whole generation drains.
func (manager *http2ConnectManager) retire() {
	if manager == nil {
		return
	}
	manager.mu.Lock()
	manager.retired = true
	transports := make([]*xhttp2.Transport, 0, len(manager.transports))
	for key, transport := range manager.transports {
		if manager.active[key] != 0 {
			continue
		}
		delete(manager.transports, key)
		transports = append(transports, transport)
	}
	manager.mu.Unlock()
	for _, transport := range transports {
		closeHTTP2ConnectIdleConnections(transport)
	}
}

func (manager *http2ConnectManager) closeIdle() {
	manager.mu.Lock()
	transports := make([]*xhttp2.Transport, 0, len(manager.transports))
	for _, transport := range manager.transports {
		transports = append(transports, transport)
	}
	manager.mu.Unlock()
	for _, transport := range transports {
		closeHTTP2ConnectIdleConnections(transport)
	}
}

func closeHTTP2ConnectIdleConnections(transport *xhttp2.Transport) {
	if pool, ok := transport.ConnPool.(*http2ConnectConnPool); ok {
		// x/net's optional idle-closer interface uses a package-private method,
		// so a pool implemented here must be closed explicitly by its manager.
		pool.closeIdleConnections()
		return
	}
	transport.CloseIdleConnections()
}

type tunnelAddr struct {
	network string
	value   string
}

func (addr tunnelAddr) Network() string { return addr.network }
func (addr tunnelAddr) String() string  { return addr.value }

// The transport closes its request body after flushing END_STREAM or
// abandoning the stream. Closing the writer alone only signals pipe EOF.
type http2UploadBody struct {
	*io.PipeReader
	done chan struct{}
	once sync.Once
}

func (body *http2UploadBody) Close() error {
	err := body.PipeReader.Close()
	body.once.Do(func() { close(body.done) })
	return err
}

type http2TunnelConn struct {
	reader               io.ReadCloser
	writer               *io.PipeWriter
	uploadDone           <-chan struct{}
	readEOF, writeClosed atomic.Bool
	cancel               context.CancelFunc
	release              func()
	remoteAddr           net.Addr
	closeOnce            sync.Once
}

func (conn *http2TunnelConn) Read(buffer []byte) (int, error) {
	n, err := conn.reader.Read(buffer)
	if err == io.EOF {
		conn.readEOF.Store(true)
	}
	return n, err
}

func (conn *http2TunnelConn) Write(buffer []byte) (int, error) { return conn.writer.Write(buffer) }

func (conn *http2TunnelConn) CloseWrite() error {
	if conn.writer == nil {
		return nil
	}
	if err := conn.writer.Close(); err != nil {
		return err
	}
	conn.writeClosed.Store(true)
	return nil
}

// Canceling the stream or closing the response body can interrupt a final
// DATA frame waiting for flow control. Keep the transport lease while that
// write finishes, but never let a stalled peer hold it indefinitely.
func (conn *http2TunnelConn) waitForUpload() {
	if conn.uploadDone == nil || !conn.readEOF.Load() || !conn.writeClosed.Load() {
		return
	}
	select {
	case <-conn.uploadDone:
		return
	default:
	}
	select {
	case <-conn.uploadDone:
	case <-time.After(http2UploadCloseGracePeriod):
	}
}

func (conn *http2TunnelConn) Close() error {
	var closeErr error
	conn.closeOnce.Do(func() {
		conn.waitForUpload()
		if conn.cancel != nil {
			conn.cancel()
		}
		if conn.writer != nil {
			closeErr = conn.writer.Close()
		}
		if conn.reader != nil {
			if err := conn.reader.Close(); closeErr == nil {
				closeErr = err
			}
		}
		if conn.release != nil {
			conn.release()
		}
	})
	return closeErr
}

func (conn *http2TunnelConn) LocalAddr() net.Addr {
	return tunnelAddr{network: config.ConnectProxyH2, value: "local"}
}

func (conn *http2TunnelConn) RemoteAddr() net.Addr { return conn.remoteAddr }

func (conn *http2TunnelConn) SetDeadline(time.Time) error      { return errors.ErrUnsupported }
func (conn *http2TunnelConn) SetReadDeadline(time.Time) error  { return errors.ErrUnsupported }
func (conn *http2TunnelConn) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }
