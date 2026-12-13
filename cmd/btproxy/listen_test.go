package main

import (
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

// An API port that another program holds does not stop the proxy: it keeps trying, and serves once the port
// is free. A Windows service used to exit and be restarted thousands of times (#134).
func TestListenRetriesBlockedPort(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := busy.Addr().String()
	p := startProxy(t, nil, "-backend", "fake", "-mdns=false", "-name", "proxy", "-mac", "02:00:00:00:00:01",
		"-listen", listen)
	p.waitLog(t, "API port blocked")
	busy.Close()
	p.waitLog(t, "btproxy started")
	if _, err := queryDeviceInfo(listen); err != nil {
		t.Errorf("API not served: %v", err)
	}
	if p.cmd.ProcessState != nil {
		t.Errorf("proxy exited: %v", p.cmd.ProcessState)
	}
}

// The settings page, and the status file built from it, name the API addresses that are not served yet.
func TestStatusShowsBlockedPort(t *testing.T) {
	a, err := newTestApp(t, "-name", "proxy")
	if err != nil {
		t.Fatal(err)
	}
	a.blocked = []string{":6053"}
	for _, kv := range (settingsPage{a}).Status() {
		if kv.Key == "API port blocked" {
			if !strings.Contains(kv.Value, ":6053") {
				t.Errorf("value %q", kv.Value)
			}
			return
		}
	}
	t.Error("no API port blocked line")
}

// listenBlocked lists the address as blocked while it waits, logs why, and clears it once the port is bound.
func TestListenBlocked(t *testing.T) {
	a, err := newTestApp(t, "-name", "proxy")
	if err != nil {
		t.Fatal(err)
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := busy.Addr().String()
	_, err = net.Listen("tcp", addr)
	got := make(chan net.Listener, 1)
	go func() { got <- a.listenBlocked("proxy", addr, err) }()
	waitFor(t, "blocked address", func() bool { return slices.Equal(a.blockedAddrs(), []string{addr}) })
	if line, _ := a.problems.lastProblem(); !strings.Contains(line, "API port blocked") || !strings.Contains(line, addr) {
		t.Errorf("last problem %q", line)
	}
	busy.Close()
	select {
	case l := <-got:
		defer l.Close()
		if l.Addr().String() != addr {
			t.Errorf("listener on %s", l.Addr())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("port not taken once free")
	}
	if b := a.blockedAddrs(); len(b) != 0 {
		t.Errorf("still blocked: %v", b)
	}
}
