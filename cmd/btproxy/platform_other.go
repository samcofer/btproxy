//go:build !windows

package main

import (
	"io"
	"os"
	"syscall"

	"github.com/yuzi-co/btproxy/internal/logx"
	"github.com/yuzi-co/btproxy/internal/ui"
)

// The hooks main and the settings page call for the Windows tray, log file, single instance check and
// autostart (platform_windows.go). Elsewhere they do nothing and compile away.

var (
	defaultConfig = ""    // -config default
	defaultUI     = ""    // -ui default: off
	tokenLogin    = false // the settings page takes a token in place of a password (Windows: from the tray)
)

// defaultTray is the -tray default, a Windows flag; here it only fills README's flag table.
func defaultTray() bool { return false }

func setPlatformOptions(*app)          {}
func logOutput() (io.Writer, string)   { return os.Stderr, "" }
func oneInstance(*logx.Logger, string) {}
func startTray(*app)                   {}
func platformFatal(string, []any)      {}
func beforeExit()                      {}
func autostartField() (ui.Field, bool) { return ui.Field{}, false }
func setAutostartFromUI(bool) error    { return nil }
func setupMain(*app)                   {}
func serviceMain(*app) bool            { return false }
func serviceExit(bool)                 {}

// makeConfigDir does nothing: the settings file's directory (/etc) exists.
func makeConfigDir(string) error { return nil }

// protectFile does nothing: the file was created with mode 0600.
func protectFile(string) error { return nil }

// restartSelf replaces the process image with a fresh start of the same executable and arguments. The
// process ID stays, so procd or systemd do not notice; every descriptor is close-on-exec, so the API port,
// D-Bus and HCI sockets close with the old image.
func restartSelf(env []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(exe, os.Args, env)
}

// listenHint explains a failure to bind the API port; nothing to add here.
func listenHint(error, string) string { return "" }

// checkPorts refuses listen addresses whose port the system keeps for itself; nothing to check here.
func checkPorts(string) error { return nil }

// warnPorts warns of API and metrics ports the system may take; nothing to check here.
func warnPorts(*logx.Logger, string) {}

// listenRetries tells that a failure to bind the API port may be waited out: not here (listenRetryable).
const listenRetries = false

// listenRetryable tells whether a failure to bind the API port can clear by itself. Not here: without a single
// instance check, a port in use is most likely another btproxy, and a supervisor reports the failure.
func listenRetryable(error) bool { return false }
