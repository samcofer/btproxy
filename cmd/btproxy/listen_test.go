package main

import (
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yuzi-co/btproxy/internal/ble/fake"
)

// The settings page, and the status file built from it, name the API addresses that are not served yet.
func TestStatusShowsBlockedPort(t *testing.T) {
	a, err := newTestApp(t, "-name", "proxy")
	if err != nil {
		t.Fatal(err)
	}
	status := func() map[string]string {
		m := map[string]string{}
		for _, kv := range (settingsPage{a}).Status() {
			m[kv.Key] = kv.Value
		}
		return m
	}
	// The page updates the rows it has every few seconds, and adds none: the rows are there from the start.
	// Only Windows waits for a blocked port; elsewhere the row would always read none.
	if m := status(); m["Serving"] != "none" || listenRetries && m["API port blocked"] != "none" {
		t.Errorf("nothing blocked or served: %v", m)
	}
	if _, ok := status()["API port blocked"]; ok != listenRetries {
		t.Errorf("API port blocked row: %v", ok)
	}
	a.blocked = []string{":6053"}
	if m := status(); listenRetries && m["API port blocked"] != ":6053" {
		t.Errorf("blocked: %v", m)
	}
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

// A node whose port was blocked joins the list late, but in its place: the settings page reads the first
// adapter's address from the first node, and copying another adapter's into -bt-mac would give two proxies
// one identity.
func TestNodesInPlannedOrder(t *testing.T) {
	a, err := newTestApp(t, "-name", "proxy")
	if err != nil {
		t.Fatal(err)
	}
	listen := func() net.Listener {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	btMAC, _ := pageSetting(a.table, "bt-mac")
	a.addNode(1, "second", &fake.Adapter{Addr: 2}, listen(), nil)
	if p := a.field(btMAC).Placeholder; strings.Contains(p, "adapter") {
		t.Errorf("first node not served yet: placeholder %q", p)
	}
	a.addNode(0, "first", &fake.Adapter{Addr: 1}, listen(), nil)
	if p := a.field(btMAC).Placeholder; p != "adapter: 00:00:00:00:00:01" {
		t.Errorf("placeholder %q", p)
	}
	var names []string
	for _, n := range a.nodes {
		names = append(names, n.name)
	}
	if !slices.Equal(names, []string{"first", "second"}) {
		t.Errorf("nodes %v", names)
	}
}
