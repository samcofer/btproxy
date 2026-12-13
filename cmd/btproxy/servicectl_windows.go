package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The tray in the user's session controls the service: it starts and stops it with the rights install
// granted, reads its status from the settings page, and switches between the two ways of running, asking
// Windows for administrator rights to install or uninstall.

// uiStateFile is where the service leaves its settings page's address and token, readable by the user who may
// control it.
func uiStateFile() string { return filepath.Join(serviceDataDir(), "ui") }

// saveUIState writes the settings page's address and token for the tray.
func saveUIState(a *app) {
	a.mu.Lock()
	addr, state := a.uiAddr, a.uiAddr+" "+a.uiToken
	a.mu.Unlock()
	if addr == "" {
		os.Remove(uiStateFile())
		return
	}
	if err := os.WriteFile(uiStateFile(), []byte(state), 0o600); err != nil {
		a.log.Warn("settings page address for the tray", "err", err)
	}
}

// restoreUIState lets the service's settings page come back on the address it had, so a page open in the
// browser finds it again after a restart, as the tray's does. Only for a free port (-ui ending in :0): an
// address set in the settings wins. A port taken meanwhile gets a new one.
func restoreUIState(a *app) {
	if !strings.HasSuffix(a.str("ui"), ":0") {
		return
	}
	b, err := os.ReadFile(uiStateFile())
	if err != nil {
		return
	}
	addr, _, ok := strings.Cut(strings.TrimSpace(string(b)), " ")
	if !ok {
		return
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return
	}
	l.Close()
	os.Setenv(envUI, strings.TrimSpace(string(b)))
}

// serviceOutdated tells whether the service runs another build than this executable, so the tray can offer to
// update it. The service's copy is readable by users. The answer is kept until the copy changes, as the tray asks
// each time its menu opens.
func serviceOutdated() bool {
	fi, err := os.Stat(serviceExe())
	if err != nil {
		return false
	}
	c := &outdatedCache
	if c.size == fi.Size() && c.mod.Equal(fi.ModTime()) {
		return c.differ
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	same, err := sameContent(exe, serviceExe())
	if err != nil {
		return false
	}
	c.size, c.mod, c.differ = fi.Size(), fi.ModTime(), !same
	return c.differ
}

// outdatedCache is serviceOutdated's answer for the service's copy as it was then; only the tray's menu uses it.
var outdatedCache struct {
	size   int64
	mod    time.Time
	differ bool
}

// sameContent tells whether two files hold the same bytes.
func sameContent(a, b string) (bool, error) {
	fa, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	fb, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	if fa.Size() != fb.Size() {
		return false, nil
	}
	ba, err := os.ReadFile(a)
	if err != nil {
		return false, err
	}
	bb, err := os.ReadFile(b)
	if err != nil {
		return false, err
	}
	return bytes.Equal(ba, bb), nil
}

// serviceState is the service's state, and false if it is not installed or cannot be queried.
func serviceState() (uint32, bool) {
	h, err := openService(windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, false
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(h, &st); err != nil {
		return 0, false
	}
	return st.CurrentState, true
}

// serviceInstalled tells whether the btproxy service exists.
func serviceInstalled() bool {
	_, ok := serviceState()
	return ok
}

// startService and stopService need only the rights install gave the user.
func startService() error {
	h, err := openService(windows.SERVICE_START)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(h)
	return windows.StartService(h, 0, nil)
}

func stopService() error {
	h, err := openService(windows.SERVICE_STOP)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS
	return windows.ControlService(h, windows.SERVICE_CONTROL_STOP, &st)
}

func openService(access uint32) (windows.Handle, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(m)
	return windows.OpenService(m, windows.StringToUTF16Ptr(serviceName), access)
}

// serviceUI is the service's settings page address and token, "" when the service does not serve one.
func serviceUI() (addr, token string) {
	if st, _ := serviceState(); st != windows.SERVICE_RUNNING {
		return "", ""
	}
	b, err := os.ReadFile(uiStateFile())
	if err != nil {
		return "", ""
	}
	addr, token, _ = strings.Cut(strings.TrimSpace(string(b)), " ")
	return addr, token
}

// serviceSettingsURL opens the service's settings page with its token, as settingsURL does for the tray's.
func serviceSettingsURL() string {
	addr, token := serviceUI()
	if addr == "" {
		return ""
	}
	u := "http://" + addr + "/"
	if token != "" {
		u += "login?t=" + token
	}
	return u
}

// serviceStatusText is the tray's status line for the service.
func serviceStatusText() string {
	st, ok := serviceState()
	switch {
	case !ok:
		return "Service not installed"
	case st == windows.SERVICE_START_PENDING:
		return "Service starting"
	case st == windows.SERVICE_STOP_PENDING:
		return "Service stopping"
	case st != windows.SERVICE_RUNNING:
		return "Service stopped"
	}
	return serviceStatusLine(serviceStatus())
}

// serviceStatusLine is the menu line for the running service, from its status; m is nil if there is none.
func serviceStatusLine(m map[string]string) string {
	if m == nil {
		return "Service running"
	}
	if b := m["API port blocked"]; b != "" && b != "none" {
		return "Service: API port blocked: " + b
	}
	if strings.HasPrefix(m["Scanner"], "failed") {
		return "Service: Bluetooth error, scanning stopped"
	}
	return fmt.Sprintf("Service: %s, %s connections, %s adverts/s", strings.TrimSuffix(m["Home Assistant"], " connected"),
		m["Connections"], strings.TrimSuffix(m["Advertisements"], "/s"))
}

// serviceStatus is the service's settings page status, nil if it cannot be had quickly.
func serviceStatus() map[string]string {
	addr, token := serviceUI()
	if addr == "" {
		return nil
	}
	req, err := http.NewRequest("GET", "http://"+addr+"/status.json", nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Cookie", "btproxy_session="+token)
	resp, err := (&http.Client{Timeout: 500 * time.Millisecond}).Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var m map[string]string
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&m) != nil {
		return nil
	}
	return m
}

// serviceLogPath is the service's log file.
func serviceLogPath() string { return filepath.Join(serviceDataDir(), "btproxy.log") }

// shellExecuteInfo is SHELLEXECUTEINFOW.
type shellExecuteInfo struct {
	size       uint32
	mask       uint32
	wnd        uintptr
	verb       *uint16
	file       *uint16
	parameters *uint16
	directory  *uint16
	show       int32
	instApp    uintptr
	idList     uintptr
	class      *uint16
	keyClass   uintptr
	hotKey     uint32
	icon       uintptr
	process    windows.Handle
}

var pShellExecuteEx = shell32.NewProc("ShellExecuteExW")

// errCancelled is a declined administrator prompt.
var errCancelled = errors.New("cancelled")

// runElevated runs this executable with args as administrator, Windows asking first, and waits for it. Its
// own message box reports the outcome.
func runElevated(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	const seeMaskNoCloseProcess, seeMaskNoAsync = 0x40, 0x100
	info := shellExecuteInfo{mask: seeMaskNoCloseProcess | seeMaskNoAsync, verb: windows.StringToUTF16Ptr("runas"),
		file: windows.StringToUTF16Ptr(exe), parameters: windows.StringToUTF16Ptr(joinArgs(args)), show: windows.SW_SHOWNORMAL}
	info.size = uint32(unsafe.Sizeof(info))
	if r, _, err := pShellExecuteEx.Call(uintptr(unsafe.Pointer(&info))); r == 0 {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return errCancelled
		}
		return err
	}
	defer windows.CloseHandle(info.process)
	windows.WaitForSingleObject(info.process, windows.INFINITE)
	var code uint32
	if err := windows.GetExitCodeProcess(info.process, &code); err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("exit code %d", code)
	}
	return nil
}

// elevatedServiceArgs is the command line for an elevated btproxy -service cmd on behalf of this process's user,
// sid, whose settings file is config. Both go explicitly: an administrator other than the user may answer the
// prompt, and the elevated btproxy then has that administrator's profile, settings file and token.
func elevatedServiceArgs(cmd, sid, config string) []string {
	return []string{"-service", cmd, "-service-user", sid, "-config", config}
}

// joinArgs quotes args into a Windows command line.
func joinArgs(args []string) string {
	quoted := make([]string, len(args))
	for i, s := range args {
		quoted[i] = syscall.EscapeArg(s)
	}
	return strings.Join(quoted, " ")
}

// currentUserSID is the SID of the user running this process, for -service-user and protectFile.
func currentUserSID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}
