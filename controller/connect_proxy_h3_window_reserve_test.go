package controller

import (
	"context"
	"testing"
	"time"
)

func TestHTTP3ConnectWindowReserveCompatibility(t *testing.T) {
	tr := newHTTP3ConnectTransportWithOwner(http3ConnectTransportKey{}, context.Background())
	defer tr.Close()
	qc := cloneHTTP3QUICConfigForSetup(tr.QUICConfig, time.Second)
	var want uint64
	if _, ok := any(qc).(interface{ ReserveConnectionWindowIncrease() }); ok {
		want = 27 << 20
	}
	if qc.MaxConnectionReceiveWindow != want {
		t.Fatalf("MaxConnectionReceiveWindow = %d, want %d", qc.MaxConnectionReceiveWindow, want)
	}
	if !qc.ChromeParrot || qc.InitialConnectionReceiveWindow != 0 || qc.InitialStreamReceiveWindow != 0 || qc.MaxStreamReceiveWindow != 0 {
		t.Fatal("expected the fork to supply the unmodified Chrome initial windows and stream limit")
	}
}
