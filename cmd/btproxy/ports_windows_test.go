package main

import (
	"net"
	"net/url"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func bindErr(errno windows.Errno) error {
	return &net.OpError{Op: "listen", Net: "tcp", Err: os.NewSyscallError("bind", errno)}
}

// A bind refused with WSAEACCES names the excluded range that holds the port and the way out (#134).
func TestListenHintFor(t *testing.T) {
	excl := []portRange{{6035, 6134, false}}
	hint := listenHintFor(bindErr(windows.WSAEACCES), 6053, excl)
	for _, want := range []string{"6035-6134", "net stop winnat"} {
		if !strings.Contains(hint, want) {
			t.Errorf("WSAEACCES in a range: %q lacks %q", hint, want)
		}
	}
	if hint := listenHintFor(bindErr(windows.WSAEACCES), 7000, excl); hint == "" || strings.Contains(hint, "winnat") {
		t.Errorf("WSAEACCES outside the ranges: %q", hint)
	}
	if hint := listenHintFor(bindErr(windows.WSAEADDRINUSE), 6053, excl); !strings.Contains(hint, "netstat") {
		t.Errorf("WSAEADDRINUSE: %q", hint)
	}
	if hint := listenHintFor(bindErr(windows.WSAEINVAL), 6053, excl); hint != "" {
		t.Errorf("other error: %q", hint)
	}
}

// The settings page refuses a new API or metrics port that Windows uses, but saves other settings while the
// running port is the blocked one.
func TestSettingsPageRefusesWindowsPort(t *testing.T) {
	cfg := writeSettings(t, `{}`)
	a, err := newTestApp(t, "-name", "proxy", "-mac", "02:00:00:00:00:01", "-config", cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.exit = func(string, bool) {}
	base := serveSettingsPage(t, a, "pw")
	_, page := fetch(t, base, "GET", "/", nil)
	csrf := csrfRE.FindStringSubmatch(page)[1]
	for _, c := range []struct {
		field, value string
		ok           bool
	}{
		{"listen", ":445", false},
		{"listen", "127.0.0.1:6053,127.0.0.1:3389", false},
		{"metrics", ":5985", false},
		{"listen", a.flagValue("listen"), true},
		{"metrics", ":9101", true},
	} {
		code, body := fetch(t, base, "POST", "/save", url.Values{"csrf": {csrf}, c.field: {c.value}})
		if refused := code == 400 && strings.Contains(body, "used by Windows"); refused == c.ok {
			t.Errorf("%s=%s: %d\n%s", c.field, c.value, code, body)
		}
	}
}

// A port that a Windows service uses is warned of at the start, and the proxy starts anyway.
func TestWarnPorts(t *testing.T) {
	a, err := newTestApp(t, "-name", "proxy")
	if err != nil {
		t.Fatal(err)
	}
	warnPorts(a.log, ":9101,127.0.0.1:445")
	if line, _ := a.problems.lastProblem(); !strings.Contains(line, "445 is used by Windows (SMB)") {
		t.Errorf("last problem %q", line)
	}
}
