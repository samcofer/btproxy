//go:build !nonoise

package api

// Live verification against a running proxy. Opt in with BTPROXY_LIVE=host:port and BTPROXY_LIVE_KEY=<path to
// the base64 key file>; without both, every test here is skipped, so the suite never touches a real device
// by accident.

import (
	"encoding/base64"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// liveProxy returns the address and key of the proxy to test against, or skips.
func liveProxy(t *testing.T) (string, []byte) {
	t.Helper()
	addr := os.Getenv("BTPROXY_LIVE")
	keyFile := os.Getenv("BTPROXY_LIVE_KEY")
	if addr == "" || keyFile == "" {
		t.Skip("set BTPROXY_LIVE and BTPROXY_LIVE_KEY to test against a running proxy")
	}
	raw, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatalf("key file: %v", err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != 32 {
		t.Fatalf("key file holds %d bytes (%v), want base64 of 32", len(key), err)
	}
	return addr, key
}

// dialLive connects to the proxy, runs the encrypted handshake as Home Assistant does, and says Hello.
func dialLive(t *testing.T, addr string, key []byte) *noiseClient {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(20 * time.Second))
	nc, _, msg2 := noiseHandshakeAsClient(t, c, key)
	if len(msg2) == 1+32+noiseTagSize && msg2[0] != 0x00 {
		t.Fatalf("proxy refused the handshake: %q", msg2[1:])
	}
	nc.write(msgHelloRequest, nil)
	typ, _ := nc.read()
	if typ != msgHelloResponse {
		t.Fatalf("got message %d, want HelloResponse", typ)
	}
	return nc
}

// TestLiveAdvBurst sends one adv_svc_v1 call to the running proxy, exactly as Home Assistant does for a
// lamp command with interval 10 ms and 60 repeats, and checks the proxy keeps the session: the service
// answers nothing, so the proof of the burst is the HCI monitor running beside this test.
func TestLiveAdvBurst(t *testing.T) {
	addr, key := liveProxy(t)
	nc := dialLive(t, addr, key)

	v1 := advServices[2]
	if v1.name != svcAdvV1 {
		t.Fatalf("service %s, want %s", v1.name, svcAdvV1)
	}
	raw := "0201061AFF6165" + strings.Repeat("B6", 31-7)
	t0 := time.Now()
	nc.write(msgExecuteServiceRequest, serviceCall(v1.key(), raw, 10, 60, raw, 0))
	t.Logf("adv_svc_v1 sent at %s (interval 10 ms, repeat 60, 31-byte payload)", t0.Format("15:04:05.000"))

	// The scheduler stops a 600 ms burst on its own; a second, identical call must be accepted meanwhile.
	time.Sleep(700 * time.Millisecond)
	t1 := time.Now()
	nc.write(msgExecuteServiceRequest, serviceCall(v1.key(), raw, 10, 60, raw, 0))
	t.Logf("second call sent at %s", t1.Format("15:04:05.000"))

	// A Hello still answered proves the client was not dropped over the calls.
	time.Sleep(700 * time.Millisecond)
	nc.write(msgHelloRequest, nil)
	nc.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	typ, _ := nc.read()
	if typ != msgHelloResponse {
		t.Fatalf("after the calls: got message %d, want HelloResponse; the proxy dropped the client", typ)
	}
}
