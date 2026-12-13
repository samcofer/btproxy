package main

import (
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func TestServiceArgs(t *testing.T) {
	cfg := serviceConfig()
	other := filepath.Join(t.TempDir(), "b.json")
	for _, c := range []struct{ in, want []string }{
		{[]string{"-service", "install", "-config", other}, []string{"-config", cfg}},
		{[]string{"-config", other, "-name", "pc", "-service=install", "-debug", "-tray", "-log-file="},
			[]string{"-config", cfg, "-name=pc", "-debug=true"}},
		{[]string{"-service", "install", "-service-user", "S-1-5-18", "-debug"}, []string{"-config", cfg, "-debug=true"}},
	} {
		a, err := newApp(flag.NewFlagSet("btproxy", flag.ContinueOnError), c.in)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := serviceArgs(a); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("serviceArgs(%q) = %q, %v, want %q", c.in, got, err, c.want)
		}
	}
}

// Secrets would be readable on the service's command line, and files outside %ProgramData%\btproxy could be
// links that point SYSTEM at any file.
func TestServiceArgsRefused(t *testing.T) {
	data := serviceDataDir()
	user := t.TempDir()
	for _, c := range []struct {
		in []string
		ok bool
	}{
		{[]string{"-encryption-key", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="}, false},
		{[]string{"-ui-password", "x"}, false},
		{[]string{"-status-file", filepath.Join(user, "status.json")}, false},
		{[]string{"-encryption-key-file", filepath.Join(user, "key")}, false},
		{[]string{"-ui-password-file", filepath.Join(user, "pw")}, false},
		{[]string{"-status-file", filepath.Join(data, "..", "x", "status.json")}, false},
		{[]string{"-status-file", data + `-evil\status.json`}, false},
		{[]string{"-status-file", "status.json"}, false},
		{[]string{"-status-file", filepath.Join(data, "status.json")}, true},
		{[]string{"-encryption-key-file", strings.ToUpper(filepath.Join(data, "key"))}, true},
		{[]string{"-status-file="}, true},
	} {
		a, err := newApp(flag.NewFlagSet("btproxy", flag.ContinueOnError), append([]string{"-service", "install"}, c.in...))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := serviceArgs(a); (err == nil) != c.ok {
			t.Errorf("serviceArgs(%q): err %v, want ok %v", c.in, err, c.ok)
		}
	}
}

func TestJoinArgs(t *testing.T) {
	got := joinArgs([]string{"-service", "install", `-config=C:\Users\a b\c.json`, `-name=x"y`, ""})
	want := `-service install "-config=C:\Users\a b\c.json" -name=x\"y ""`
	if got != want {
		t.Errorf("joinArgs = %s, want %s", got, want)
	}
}

func TestServicePath(t *testing.T) {
	for in, want := range map[string]string{
		`"C:\Program Files\btproxy\btproxy.exe" -config "C:\ProgramData\btproxy\config.json"`: `C:\Program Files\btproxy\btproxy.exe`,
		`C:\btproxy\btproxy.exe -debug`: `C:\btproxy\btproxy.exe`,
		`C:\btproxy\btproxy.exe`:        `C:\btproxy\btproxy.exe`,
	} {
		if got := servicePath(in); got != want {
			t.Errorf("servicePath(%q) = %q, want %q", in, got, want)
		}
	}
}

// The service has no tray or token login, and keeps its files in %ProgramData%.
func TestNotInService(t *testing.T) {
	if inService {
		t.Skip("running as a service")
	}
	if defaultUI != "127.0.0.1:0" || !tokenLogin {
		t.Errorf("defaultUI %q, tokenLogin %v outside the service", defaultUI, tokenLogin)
	}
}

// The tray offers to update the service when its copy holds other bytes than the tray's executable.
func TestSameContent(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	a, same, other, longer := write("a", "btproxy 1"), write("b", "btproxy 1"), write("c", "btproxy 2"), write("d", "btproxy 10")
	for _, c := range []struct {
		x, y string
		want bool
	}{{a, same, true}, {a, other, false}, {a, longer, false}} {
		if got, err := sameContent(c.x, c.y); err != nil || got != c.want {
			t.Errorf("sameContent(%s, %s) = %v, %v, want %v", filepath.Base(c.x), filepath.Base(c.y), got, err, c.want)
		}
	}
	if _, err := sameContent(a, filepath.Join(dir, "missing")); err == nil {
		t.Error("sameContent with a missing file: want an error")
	}
}

func TestServiceCommandUnknown(t *testing.T) {
	a, err := newApp(flag.NewFlagSet("btproxy", flag.ContinueOnError), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := serviceCommand("upgrade", a); err == nil || !strings.Contains(err.Error(), "install, update or uninstall") {
		t.Errorf("serviceCommand(upgrade) = %v, want the commands listed", err)
	}
}

// The elevated btproxy may run as another user, an administrator who answered the prompt: the tray's settings
// file and user go on its command line, whatever the tray was started with.
func TestSwitchArgs(t *testing.T) {
	const sid = "S-1-5-21-1-2-3-1001"
	p := filepath.Join(t.TempDir(), "a.json")
	for _, c := range []struct {
		cmd  string
		in   []string
		want []string
	}{
		{"install", []string{"-config", p}, []string{"-service", "install", "-service-user", sid, "-config", p}},
		{"uninstall", []string{"-config=" + p, "-name", "pc", "-service-user", "S-1-5-18"},
			[]string{"-service", "uninstall", "-service-user", sid, "-config", p, "-name=pc"}},
		{"uninstall", []string{"-config", ""}, []string{"-service", "uninstall", "-service-user", sid, "-config", ""}},
	} {
		a, err := newApp(flag.NewFlagSet("btproxy", flag.ContinueOnError), c.in)
		if err != nil {
			t.Fatal(err)
		}
		if got := switchArgs(a, c.cmd, sid); !slices.Equal(got, c.want) {
			t.Errorf("switchArgs(%s, %q) = %q, want %q", c.cmd, c.in, got, c.want)
		}
	}
}

// Install copies only a settings file: read as administrator, the path could lead to a file the user may not
// read.
func TestCopySettings(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "from.json"), filepath.Join(dir, "to.json")
	write := func(path, s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(to, `{"name": "old"}`)
	write(from, "secret, not settings")
	if err := copySettings(from, to); err == nil {
		t.Error("copySettings of a file that is not settings: want an error")
	}
	if m, err := loadConfig(to); err != nil || m["name"] != "old" {
		t.Errorf("after a refused copy: %v %v, want the old settings", m, err)
	}
	write(from, `{"name": "new"}`)
	if err := copySettings(from, to); err != nil {
		t.Fatal(err)
	}
	if m, err := loadConfig(to); err != nil || m["name"] != "new" {
		t.Errorf("after the copy: %v %v, want the new settings", m, err)
	}
	if err := copySettings(filepath.Join(dir, "missing.json"), to); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(to); !os.IsNotExist(err) {
		t.Errorf("with no settings file the service's stays: %v", err)
	}
}

// Uninstall gives the settings file it copies back to the -service-user, not to the elevated process's user.
func TestSaveFileForUser(t *testing.T) {
	const sid = "S-1-5-21-1-2-3-1001"
	path := filepath.Join(t.TempDir(), "btproxy", "config.json")
	user, err := windows.StringToSid(sid)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveFile(path, []byte("{}\n"), user); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := sd.String(), "(A;;FA;;;"+sid+")(A;;FA;;;SY)"; !strings.HasPrefix(got, "D:P") || !strings.HasSuffix(got, want) {
		t.Errorf("DACL %s, want it protected and ending in %s", got, want)
	}
}

// A Stop while a restart is under way must leave the service stopped: exit code 1 would have the recovery
// actions start it again.
func TestServiceStopDuringRestart(t *testing.T) {
	for _, stop := range []bool{false, true} {
		a, err := newApp(flag.NewFlagSet("btproxy", flag.ContinueOnError), nil)
		if err != nil {
			t.Fatal(err)
		}
		a.exit = func(string, bool) {}
		a.stop("settings changed", true) // the restart, which serviceExit has not handed over yet
		req, status := make(chan svc.ChangeRequest), make(chan svc.Status, 4)
		type result struct {
			specific bool
			code     uint32
		}
		done := make(chan result)
		go func() {
			specific, code := (&service{a: a}).Execute(nil, req, status)
			done <- result{specific, code}
		}()
		if stop {
			req <- svc.ChangeRequest{Cmd: svc.Stop}
		}
		serviceStop <- true
		want := result{true, 1}
		if stop {
			want = result{false, 0}
		}
		if got := <-done; got != want {
			t.Errorf("restart, stop requested %v: Execute = %v, want %v", stop, got, want)
		}
	}
}

// The control tray turns the running service's status into its menu line; a blocked API port comes first,
// since Home Assistant cannot reach the proxy at all.
func TestServiceStatusLine(t *testing.T) {
	for _, c := range []struct {
		m    map[string]string
		want string
	}{
		{map[string]string{"Home Assistant": "1 client connected", "Connections": "2", "Advertisements": "12.4/s",
			"API port blocked": "none"},
			"Service: 1 client, 2 connections, 12.4 adverts/s"},
		{map[string]string{"Scanner": "failed (Bluetooth off or unavailable?)"}, "Service: Bluetooth error, scanning stopped"},
		{map[string]string{"Scanner": "failed", "API port blocked": ":6053"},
			"Service: API port blocked: :6053"},
	} {
		if got := serviceStatusLine(c.m); got != c.want {
			t.Errorf("%v: %q, want %q", c.m, got, c.want)
		}
	}
}

// The proxy starts only once the service reports running. A start error that exited before that would leave
// the service manager without a crash to recover from: the service stayed stopped for a day (#134).
func TestServiceRunsAfterRunning(t *testing.T) {
	a, err := newApp(flag.NewFlagSet("btproxy", flag.ContinueOnError), nil)
	if err != nil {
		t.Fatal(err)
	}
	req, status := make(chan svc.ChangeRequest), make(chan svc.Status, 4)
	reported := make(chan int, 1)
	done := make(chan struct{})
	go func() {
		(&service{a: a, run: func() { reported <- len(status) }}).Execute(nil, req, status)
		close(done)
	}()
	select {
	case n := <-reported:
		if n == 0 {
			t.Error("the proxy started before the service reported running")
		} else if st := <-status; st.State != svc.Running {
			t.Errorf("first status %v", st.State)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the proxy did not start")
	}
	serviceStop <- false
	<-done
}
