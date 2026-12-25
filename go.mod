module moto

go 1.27.5

// QUIC ClientHello lifecycle compatibility and the Go 1.27.2 TLS security backport.
replace github.com/refraction-networking/utls => github.com/cppla/utls v0.0.0-20261221081319-0214c99182d1

// Keep shared HTTP/3 dialing and receive credit on the v0.67.0 transport port.
// Session resumption remains disabled in Moto's production transports.
replace github.com/apernet/quic-go => github.com/cppla/quic-go v0.63.1-0.20261225124234-1b1d75089061

require (
	github.com/apernet/quic-go v0.63.1-0.20261004180939-a10df75c260c
	github.com/refraction-networking/utls v1.8.3-0.20261006222701-ff1b50fbbe9a
	go.uber.org/zap v1.28.0
	golang.org/x/net v0.64.0
	gopkg.in/natefinch/lumberjack.v2 v2.2.1
)

require (
	github.com/klauspost/compress v1.20.2 // indirect
	github.com/molecule-man/go-brrr v1.2.0 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	go.uber.org/multierr v1.10.0 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)
