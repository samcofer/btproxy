package main

import (
	"net"
	"testing"
)

// A port in use is most likely another btproxy on the same adapter: the proxy stops, as it did before #134,
// rather than wait beside it. Linux has no single instance check, and the Windows one goes by the address as
// written, so :6053 and 0.0.0.0:6053 pass it.
func TestListenBusyPortStops(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	_, err = net.Listen("tcp", busy.Addr().String())
	if listenRetryable(err) {
		t.Errorf("%v is tried again", err)
	}
	p := startProxy(t, nil, "-backend", "fake", "-mdns=false", "-name", "proxy", "-mac", "02:00:00:00:00:01",
		"-listen", busy.Addr().String())
	p.waitLog(t, "exiting")
}
