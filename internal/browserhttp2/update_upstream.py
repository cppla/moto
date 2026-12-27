#!/usr/bin/env python3
"""Reproduce the pinned x/net HTTP/2 source import and its narrow Moto hooks.

Run with --check to verify without writing. --zip may name an existing module
cache ZIP so verification does not require network access.
"""

import argparse
import hashlib
import io
from pathlib import Path
import subprocess
import urllib.request
import zipfile

VERSION = "v0.64.0"
ZIP_SHA256 = "d6118fb0b4e314f520d73c7e3eed71f5442cdeeb49e6ef141b8826f95d5080d7"
PREFIX = f"golang.org/x/net@{VERSION}/"
ROOT = Path(__file__).resolve().parents[2]
PACKAGES = {
    "http2/": "internal/browserhttp2/",
    "internal/httpcommon/": "internal/browserhttpcommon/",
    "internal/httpsfv/": "internal/browserhttpsfv/",
}
EXCLUDED = {"server_wrap.go", "transport_wrap.go"}

# These diagnostics concern individual unchanged upstream declarations or
# compatibility expressions. Never apply file/package-wide lint exclusions:
# Moto's profile code and every other line remain checked normally.
UPSTREAM_LINT = {
    "http2/ascii.go": [
        ("func isASCIIPrint(", "U1000"),
        ("func asciiToLower(", "U1000"),
    ],
    "http2/ciphers.go": [
        ("cipher_TLS_FALLBACK_SCSV ", "U1000"),
        ("cipher_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 ", "U1000"),
        ("cipher_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 ", "U1000"),
        ("cipher_TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 ", "U1000"),
        ("cipher_TLS_PSK_WITH_CHACHA20_POLY1305_SHA256 ", "U1000"),
        ("cipher_TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256 ", "U1000"),
        ("cipher_TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256 ", "U1000"),
        ("cipher_TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256 ", "U1000"),
    ],
    "http2/frame.go": [
        ("maxWriteSize uint32", "U1000"),
        ("type streamEnder interface", "U1000"),
    ],
    "http2/http2.go": [("if v < 0 || v > 2147483647 {", "SA4003")],
    "http2/server.go": [
        ("s.TLSConfig.PreferServerCipherSuites = true", "SA1019"),
        ("_ http.CloseNotifier =", "SA1019"),
        ("st.readDeadline = time.AfterFunc(deadline.Sub(time.Now())", "S1024"),
        ("st.readDeadline.Reset(deadline.Sub(time.Now()))", "S1024"),
        ("st.writeDeadline = time.AfterFunc(deadline.Sub(time.Now())", "S1024"),
        ("st.writeDeadline.Reset(deadline.Sub(time.Now()))", "S1024"),
    ],
    "http2/transport.go": [
        ("func (cc *ClientConn) idleState()", "U1000"),
        ("func (cc *ClientConn) isDoNotReuseAndIdle()", "U1000"),
        ("reqCancel:            req.Cancel,", "SA1019"),
        ("errStopReqBodyWriteAndCancel =", "U1000"),
        ("type resAndError struct", "U1000"),
        ("idleTime := time.Now().Sub(cc.lastActive)", "S1012"),
    ],
    "http2/transport_common.go": [
        ("if !state.NegotiatedProtocolIsMutual {", "SA1019"),
    ],
}


def annotate_upstream_lint(path, source):
    reasons = {
        "U1000": "Keep pinned upstream helpers/constants for reproducible security updates; see UPSTREAM.md.",
        "SA4003": "Preserve the pinned upstream range guard verbatim; see UPSTREAM.md.",
        "SA1019": "Retain the pinned upstream compatibility path; see UPSTREAM.md.",
        "S1024": "Preserve the pinned upstream timing expression; see UPSTREAM.md.",
        "S1012": "Preserve the pinned upstream timing expression; see UPSTREAM.md.",
    }
    for prefix, code in UPSTREAM_LINT.get(path, []):
        lines = source.splitlines(keepends=True)
        matches = [i for i, line in enumerate(lines) if line.lstrip().startswith(prefix)]
        if len(matches) != 1:
            raise ValueError(f"upstream lint anchor changed: {path}: {prefix!r}")
        index = matches[0]
        indent = lines[index][:len(lines[index]) - len(lines[index].lstrip())]
        lines.insert(index, f"{indent}//lint:ignore {code} {reasons[code]}\n")
        source = "".join(lines)
    return source


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f"upstream hook changed: {old[:90]!r}")
    return source.replace(old, new, 1)


def transform(path, source):
    source = source.replace("//go:build !(go1.27 && !http2legacy)\n\n", "")
    source = source.replace('"golang.org/x/net/internal/httpcommon"',
                            'httpcommon "moto/internal/browserhttpcommon"')
    source = source.replace('"golang.org/x/net/internal/httpsfv"',
                            'httpsfv "moto/internal/browserhttpsfv"')
    if path == "http2/frame.go":
        source = replace_once(source,
            'fr.debugReadLoggerf("http2: decoded hpack field %+v", hf)',
            'logged := hf\n\t\t\tlogged.Value = debugHeaderValue(hf.Name, hf.Value)\n'
            '\t\t\tfr.debugReadLoggerf("http2: decoded hpack field %+v", logged)')
    if path == "http2/write.go":
        source = replace_once(source,
            'log.Printf("http2: server encoding header %q = %q", k, v)',
            'log.Printf("http2: server encoding header %q = %q", k, debugHeaderValue(k, v))')
    if path == "http2/transport_common.go":
        source = replace_once(source, "\terrClientConnGotGoAway ",
            "\t// ErrUnprocessedConnect identifies a streaming CONNECT excluded by a NO_ERROR\n"
            "\t// GOAWAY before response headers. Its caller owns any setup retry.\n"
            '\tErrUnprocessedConnect = errors.New("http2: CONNECT unprocessed during graceful GOAWAY")\n'
            "\terrClientConnGotGoAway ")
        source = replace_once(source, "type Transport struct {\n", "type Transport struct {\n"
            "\t// ChromeProfile enables Moto's explicit HTTP/2 connection profile.\n"
            "\t// It changes advertised receive limits and matching local state together.\n"
            "\tChromeProfile bool\n\n")
    if path == "http2/flow.go":
        source = replace_once(source,
            "func (f *inflow) add(n int) (connAdd int32) {\n",
            "func (f *inflow) add(n int) int32 {\n"
            "\treturn f.addForRead(n, false)\n"
            "}\n\n"
            "// addForRead can combine WINDOW_UPDATEs on streaming CONNECT. Only hold\n"
            "// extra credit while the advertised receive window has at least 1 MiB left.\n"
            "// A DATA frame that takes the window below this guard rechecks pending\n"
            "// credit even if the frame has no padding and the reader is idle.\n"
            "func (f *inflow) addForRead(n int, streamingConnect bool) (connAdd int32) {\n")
        source = replace_once(source,
            "\tif f.unsent < inflowMinRefresh && f.unsent < f.avail {\n"
            "\t\t// If there aren't at least inflowMinRefresh bytes of window to send,\n",
            "\trefresh := int32(inflowMinRefresh)\n"
            "\tif streamingConnect && f.avail >= 1<<20 {\n"
            "\t\trefresh = 256 << 10\n"
            "\t}\n"
            "\tif f.unsent < refresh && f.unsent < f.avail {\n"
            "\t\t// If there aren't at least refresh bytes of window to send,\n")
    if path == "http2/transport.go":
        for receiver in ("cc", "cs"):
            source = replace_once(source, f"{receiver}.inflow.add(n)",
                f"{receiver}.inflow.addForRead(n, cs.streamingConnect)")
            source = replace_once(source, f"{receiver}.inflow.add(refund)",
                f"{receiver}.inflow.addForRead(refund, batchCredit)")
        source = replace_once(source, "\t\tsendConn := cc.inflow.addForRead(refund, batchCredit)",
            "\t\t// A zero refund still checks pending credit after taking the\n"
            "\t\t// DATA frame. Padding and resets use the ordinary refund policy.\n"
            "\t\tbatchCredit := cs.streamingConnect && refund == 0\n"
            "\t\tsendConn := cc.inflow.addForRead(refund, batchCredit)\n"
            "\t\t// Return normal credit first. If stalled streaming CONNECTs still\n"
            "\t\t// occupy the entire Chrome window, allow one bounded increase.\n"
            "\t\tif cc.inflow.avail == 0 && batchCredit && cc.t.ChromeProfile &&\n"
            "\t\t\t!cc.connectReserveDisabled && cc.pendingRefund == 0 && !cc.closed {\n"
            "\t\t\tconst initial = initialWindowSize + chromeConnectionWindowIncrement\n"
            "\t\t\tsendConn = cc.inflow.add((27 << 20) - initial)\n"
            "\t\t\tcc.connectReserveDisabled = true\n"
            "\t\t}")
        source = replace_once(source, "func (cc *ClientConn) addStreamLocked(cs *clientStream) {\n",
            "func (cc *ClientConn) addStreamLocked(cs *clientStream) {\n"
            "\tif !cs.streamingConnect {\n"
            "\t\tcc.connectReserveDisabled = true\n"
            "\t}\n")
        source = replace_once(source, "\tisHead        bool\n",
            "\tisHead        bool\n\tisConnect bool\n\tstreamingConnect bool\n")
        source = replace_once(source, '\t\tisHead:               req.Method == "HEAD",\n',
            '\t\tisHead:               req.Method == "HEAD",\n'
            '\t\tisConnect: req.Method == http.MethodConnect,\n'
            '\t\tstreamingConnect: req.Method == http.MethodConnect && req.Body != nil && req.Body != http.NoBody && req.GetBody == nil,\n')
        source = replace_once(source, "// Request.ContentLength+1, 512KB)).\n",
            "// Request.ContentLength+1, 32 KiB for streaming CONNECT or 512 KiB otherwise)).\n")
        source = replace_once(source, "\tconst max = 512 << 10\n\tn := int64(maxFrameSize)\n",
            "\t// Each live streaming CONNECT holds this buffer even when idle.\n"
            "\t// Moto writes at most 32 KiB per relay operation into the pipe.\n"
            "\tmax := int64(512 << 10)\n\tif cs.streamingConnect {\n\t\tmax = 32 << 10\n\t}\n"
            "\tn := int64(maxFrameSize)\n")
        source = replace_once(source, '\tif clens, ok := res.Header["Content-Length"]; ok {\n',
            '\t// RFC 9110 section 9.3.6: DATA after a successful CONNECT carries tunnel bytes.\n'
            '\tif cs.isConnect && statusCode >= 200 && statusCode < 300 {\n'
            '\t\tdelete(res.Header, "Content-Length")\n'
            '\t} else if clens, ok := res.Header["Content-Length"]; ok {\n')
        source = replace_once(source, "\t\tif streamID == 1 && cc.goAway.ErrCode != ErrCodeNo {\n",
            "\t\tif cs.streamingConnect && !cs.firstByte && cc.goAway.ErrCode == ErrCodeNo {\n"
            "\t\t\tcs.abortStreamLocked(ErrUnprocessedConnect)\n\t\t\tcontinue\n\t\t}\n"
            "\t\tif streamID == 1 && cc.goAway.ErrCode != ErrCodeNo {\n")
        source = replace_once(source,
            'log.Printf("http2: Transport encoding header %q = %q", name, value)',
            'log.Printf("http2: Transport encoding header %q = %q", name, debugHeaderValue(name, value))')
        source = replace_once(source, "\tconf := configFromTransport(t)\n", "\tconf := configFromTransport(t)\n"
            "\tif t.ChromeProfile {\n\t\tapplyChromeReceiveConfig(&conf)\n\t}\n")
        source = replace_once(source, "\tcc.fr.MaxHeaderListSize = t.maxHeaderListSize()\n",
            "\tcc.fr.MaxHeaderListSize = t.maxHeaderListSize()\n"
            "\tif t.ChromeProfile {\n\t\tcc.fr.MaxHeaderListSize = chromeMaxHeaderListSize\n\t}\n")
        source = replace_once(source, "\tcc.bw.Write(clientPreface)\n", "\tif t.ChromeProfile {\n"
            "\t\tinitialSettings = chromeInitialSettings()\n\t}\n\n\tcc.bw.Write(clientPreface)\n")
        source = replace_once(source,
            "\tres, err := encodeRequestHeaders(req, cs.requestedGzip, cc.peerMaxHeaderListSize, func(name, value string) {\n",
            "\tencode := encodeRequestHeaders\n\tif cc.t.ChromeProfile {\n\t\tencode = encodeChromeRequestHeaders\n\t}\n"
            "\tres, err := encode(req, cs.requestedGzip, cc.peerMaxHeaderListSize, func(name, value string) {\n")
        source = replace_once(source, "\tif !cs.firstByte {\n",
            "\tif cc := rl.cc; cc.t.ChromeProfile && chromeResponseHeadersTooLarge(f, cc.t.maxHeaderListSize()) {\n"
            "\t\trl.endStreamError(cs, StreamError{StreamID: f.StreamID, Code: ErrCodeProtocol, Cause: errChromeResponseHeaderListSize})\n"
            "\t\treturn nil\n\t}\n\tif !cs.firstByte {\n")
        source = replace_once(source,
            "\t\tif bodyClosed != nil {\n"
            "\t\t\t<-bodyClosed\n"
            "\t\t}\n"
            "\t\treturn err\n",
            "\t\tif bodyClosed != nil {\n"
            "\t\t\t<-bodyClosed\n"
            "\t\t}\n"
            "\t\tcs.discardUnclaimedResponse()\n"
            "\t\treturn err\n")
        source = replace_once(source,
            "\t\t\t\twaitDone()\n"
            "\t\t\t\treturn nil, cs.abortErr\n",
            "\t\t\t\twaitDone()\n"
            "\t\t\t\tcs.discardUnclaimedResponse()\n"
            "\t\t\t\treturn nil, cs.abortErr\n")
        source = replace_once(source, "\tpendingResets int\n",
            "\tpendingResets int\n"
            "\tconnectReset *connectReset // shared by CONNECT resets until the next sign of life\n"
            "\tlastConnectProgress <-chan struct{} // most recent recovered CONNECT reset\n"
            "\tpendingRefund int // response bytes awaiting a connection credit refund\n"
            "\tconnectReserveDisabled bool // ordinary request seen or CONNECT reserve already used\n")
        source = replace_once(source, "\tsentHeaders   bool\n",
            "\tsentHeaders   bool\n\tconnectHeadersAt time.Time\n")
        source = replace_once(source, "\ttraceWroteHeaders(cs.trace)\n",
            "\tif err == nil && cs.streamingConnect && cs.ID > 1 {\n"
            "\t\tcs.connectHeadersAt = time.Now()\n\t}\n"
            "\ttraceWroteHeaders(cs.trace)\n")
        source = replace_once(source, "\t\t\t\t\t\tcc.pendingResets++\n",
            "\t\t\t\t\t\tcc.pendingResets++\n\t\t\t\t\t\tcc.noteConnectResetLocked(cs)\n")
        source = replace_once(source, "\t\t\tcc.pendingResets = 0\n",
            "\t\t\tcc.pendingResets = 0\n\t\t\tcc.finishConnectResetLocked()\n")
        source = replace_once(source, "\t\trl.cc.rstStreamPingsBlocked = false\n",
            "\t\trl.cc.rstStreamPingsBlocked = false\n\t\trl.cc.finishConnectResetLocked()\n")
        source = replace_once(source, "\treturn cc.canTakeNewRequestLocked()\n",
            "\treturn cc.canReserveRequestLocked()\n")
        source = replace_once(source, "\tif st := cc.idleStateLocked(); !st.canTakeNewRequest {\n",
            "\tif !cc.canReserveRequestLocked() {\n")
        source = replace_once(source, "\t\t\tn = int(cs.bytesRemain)\n", "")
        source = replace_once(source, "\t\t\treturn int(cs.bytesRemain), err\n",
            "\t\t\t// The pipe consumed the whole read, including the truncated bytes.\n"
            "\t\t\tcc.queueResponseRefund(n)\n"
            "\t\t\treturn int(cs.bytesRemain), err\n")
        source = replace_once(source, "\tunread := cs.bufPipe.Len()\n",
            "\tunread := cs.bufPipe.takeUnread()\n")
    return annotate_upstream_lint(path, source)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--zip", type=Path)
    args = parser.parse_args()
    if args.zip:
        data = args.zip.read_bytes()
    else:
        with urllib.request.urlopen(f"https://proxy.golang.org/golang.org/x/net/@v/{VERSION}.zip", timeout=30) as response:
            data = response.read()
    if hashlib.sha256(data).hexdigest() != ZIP_SHA256:
        raise SystemExit("upstream ZIP SHA-256 mismatch")
    outputs = {}
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for source_dir, destination in PACKAGES.items():
            for entry in archive.namelist():
                if not entry.startswith(PREFIX + source_dir):
                    continue
                name = entry[len(PREFIX + source_dir):]
                if "/" in name or not name.endswith(".go") or name.endswith("_test.go") or name in EXCLUDED:
                    continue
                transformed = transform(source_dir + name, archive.read(entry).decode()).encode()
                outputs[destination + name] = subprocess.run(
                    ["gofmt"], input=transformed, stdout=subprocess.PIPE, check=True
                ).stdout
        for destination in PACKAGES.values():
            outputs[destination + "LICENSE"] = archive.read(PREFIX + "LICENSE")
    errors = []
    for name, content in outputs.items():
        target = ROOT / name
        if args.check:
            if not target.exists() or target.read_bytes() != content:
                errors.append(name)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
    if errors:
        raise SystemExit("generated source differs: " + ", ".join(errors))
    print(f"{'Verified' if args.check else 'Imported'} {len(outputs)} pinned upstream files ({VERSION})")


if __name__ == "__main__":
    main()
