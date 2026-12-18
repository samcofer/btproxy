package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// btproxy runs as a Windows service when the service control manager starts it: `btproxy -service install`
// registers it. The service runs as LocalSystem in session 0, from a copy in %ProgramFiles%\btproxy, with no
// tray, its settings and log in %ProgramData%\btproxy, and its settings page opened from the user's tray.

const serviceName = "btproxy"

// Power events (WM_POWERBROADCAST), which x/sys/windows does not name.
const (
	pbtSuspend         = 0x4
	pbtResumeAutomatic = 0x12
)

// inService tells whether the service control manager started this process. It is set before the other
// package variables, whose defaults depend on it.
var inService = func() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}()

// serviceStop carries a.stop's restart flag to the service handler, which reports the service stopped.
var serviceStop = make(chan bool, 1)

// serviceMain handles -service, or runs the proxy as a service when the service control manager started it.
// It returns false when neither applies and main should run the proxy itself.
func serviceMain(a *app) bool {
	switch cmd := a.str("service"); {
	case cmd != "":
		msg, err := serviceCommand(cmd, a)
		if err != nil {
			msg = "btproxy -service " + cmd + ": " + err.Error()
		}
		// The release build has no console: started from a prompt, its output goes nowhere.
		if stdHandleOK(windows.STD_OUTPUT_HANDLE) {
			fmt.Println(msg)
		} else {
			messageBox(msg, err != nil)
		}
		if err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	case !inService && a.boolean("tray") && serviceInstalled():
		runControlTray(a)
		return true
	case !inService:
		return false
	}
	restoreUIState(a)
	err := svc.Run(serviceName, &service{a: a, run: a.run})
	if err != nil {
		a.log.Error("service", "err", err)
		os.Exit(1)
	}
	return true
}

// service is the handler the service control manager talks to. run serves the proxy; nil in tests.
type service struct {
	a   *app
	run func()
}

// Execute reports the service running and turns Stop and Shutdown into a.stop. a.stop ends with serviceExit,
// which sends here whether to restart: the service then stops with exit code 1, which the recovery actions
// that install sets take as a failure, so the service control manager starts it again. A Stop or Shutdown
// while a restart is under way finds a.stop done already, and turns the restart into a plain stop.
func (s *service) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepts = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPowerEvent
	status <- svc.Status{State: svc.Running, Accepts: accepts}
	// The proxy starts only once the service control manager has the report: an error at the start (fatal,
	// os.Exit) before it would end the service while it starts, which the recovery actions do not count as a
	// failure, so nothing would restart it (#134). svc takes a status from the channel and then reports it, so
	// the second send returns once the first is reported.
	status <- svc.Status{State: svc.Running, Accepts: accepts}
	if s.run != nil {
		go s.run()
	}
	stopped := false
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				stopped = true
				status <- svc.Status{State: svc.StopPending, WaitHint: 10000}
				reason := "service stop"
				if c.Cmd == svc.Shutdown {
					reason = "system shutdown"
				}
				go s.a.stop(reason, false)
			case svc.PowerEvent:
				switch c.EventType {
				case pbtSuspend:
					s.a.log.Info("system suspending")
				case pbtResumeAutomatic:
					s.a.log.Info("system resumed")
				}
			}
		case restart := <-serviceStop:
			if restart && !stopped {
				return true, 1
			}
			return false, 0
		}
	}
}

// serviceExit hands the end of a.stop to the service handler and waits for the process to exit, when running
// as a service; otherwise it returns at once.
func serviceExit(restart bool) {
	if !inService {
		return
	}
	serviceStop <- restart
	select {} // svc.Run returns once the stop is reported, and serviceMain's caller exits
}

// serviceConfig is the service's settings file, unless -config is given at install.
func serviceConfig() string { return filepath.Join(serviceDataDir(), "config.json") }

// serviceCommand installs, updates or uninstalls the service. install passes the other command-line flags on
// to the service and copies the settings file (-config, or the user's) to %ProgramData%\btproxy, where only
// administrators may change it: the service runs as SYSTEM. The user (-service-user, or whoever runs install)
// may start and stop the service and read its settings and log, which is what the tray needs. update replaces
// the service's copy of btproxy with this executable and keeps everything else. uninstall copies the service's
// settings back, to -config, for the user.
func serviceCommand(cmd string, a *app) (string, error) {
	switch cmd {
	case "install":
		user, err := serviceUser(a.str("service-user"))
		if err != nil {
			return "", err
		}
		args, err := serviceArgs(a)
		if err != nil {
			return "", err
		}
		return installService(args, user, a.configPath)
	case "update":
		return updateService()
	case "uninstall":
		user, err := serviceUser(a.str("service-user"))
		if err != nil {
			return "", err
		}
		return uninstallService(a.configPath, user)
	}
	return "", fmt.Errorf("unknown command %q: install, update or uninstall", cmd)
}

// serviceUser is the SID the service grants control to, and uninstall gives the settings file to: the one given,
// or this process's user.
func serviceUser(given string) (*windows.SID, error) {
	if given != "" {
		sid, err := windows.StringToSid(given)
		if err != nil {
			return nil, fmt.Errorf("-service-user %s: %w", given, err)
		}
		return sid, nil
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return u.User.Sid.Copy()
}

// serviceArgs is the service's command line: -config in %ProgramData%\btproxy, then the flags given on this
// command line, in the settings table's order, except those that only make sense for the installing process or
// would point SYSTEM at the user's files: -service, -service-user, -config (copied instead), -tray and
// -log-file. Values from a settings file stay in that file.
//
// Some flags are refused rather than dropped, as the service would not do what was asked without them. A
// secret on the service's command line can be read by any local user, who may query the service's
// configuration. A file the service reads or writes must be in %ProgramData%\btproxy, which only
// administrators may change: elsewhere the user could make it a link, and SYSTEM would write or delete the
// file it points to.
func serviceArgs(a *app) ([]string, error) {
	for _, name := range []string{"encryption-key", "ui-password"} {
		if a.cmdline[name] {
			return nil, fmt.Errorf("-%s would be readable by any user on the service's command line: "+
				"put it in a file in %s and give -%s-file", name, serviceDataDir(), name)
		}
	}
	for _, name := range []string{"encryption-key-file", "ui-password-file", "status-file"} {
		if p := a.str(name); a.cmdline[name] && p != "" && !inDir(p, serviceDataDir()) {
			return nil, fmt.Errorf("-%s must be in %s, which only administrators may change: the service runs as "+
				"SYSTEM", name, serviceDataDir())
		}
	}
	return append([]string{"-config", serviceConfig()}, cmdlineFlags(a, "service", "service-user", "config", "tray", "log-file")...), nil
}

// inDir tells whether path is inside dir, comparing as Windows does, without case.
func inDir(path, dir string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	rel, err := filepath.Rel(strings.ToLower(filepath.Clean(dir)), strings.ToLower(filepath.Clean(path)))
	return err == nil && rel != "." && !strings.HasPrefix(rel, "..")
}

// cmdlineFlags is the flags given on this command line, as -name=value in the settings table's order, except
// those named.
func cmdlineFlags(a *app, except ...string) []string {
	var out []string
	for _, st := range a.table {
		if st.here() && a.cmdline[st.name] && !slices.Contains(except, st.name) {
			out = append(out, "-"+st.name+"="+a.flagValue(st.name))
		}
	}
	return out
}

// installService registers the service: started automatically, delayed, after the Bluetooth service, as
// LocalSystem, restarted when it fails or asks for a restart. A firewall rule lets the API and mDNS in. from
// is the settings file the service starts with; none gives it the defaults.
func installService(args []string, user *windows.SID, from string) (string, error) {
	m, err := mgr.Connect()
	if err != nil {
		return "", elevated(err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		s.Close()
		return "", errors.New("the service exists already: -service uninstall first")
	}
	exe, err := installExe()
	if err != nil {
		return "", fmt.Errorf("copy btproxy.exe to %s: %w", programDir(), err)
	}
	if err := prepareDataDir(user); err != nil {
		return "", err
	}
	if err := copySettings(from, serviceConfig()); err != nil {
		return "", fmt.Errorf("copy the settings: %w", err)
	}
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName:      "btproxy Bluetooth proxy",
		Description:      "ESPHome-compatible Bluetooth proxy for Home Assistant.",
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		Dependencies:     []string{"bthserv"},
	}, args...)
	if err != nil {
		return "", elevated(err)
	}
	defer s.Close()
	msg, err := setUpService(s, exe, user)
	if err != nil {
		// Half installed, the tray would take it for the service and install would find it there.
		firewallRule(exe, false)
		if derr := s.Delete(); derr != nil {
			err = fmt.Errorf("%w (and removing it again: %v)", err, derr)
		}
		return "", err
	}
	return msg, nil
}

// setUpService finishes installing s and starts it.
func setUpService(s *mgr.Service, exe string, user *windows.SID) (string, error) {
	if err := grantControl(s.Handle, user); err != nil {
		return "", fmt.Errorf("let %s control the service: %w", user, err)
	}
	// A restart from the settings page or Home Assistant counts as a failure too, so the delays stay short; the
	// count goes back to the first after an hour without one.
	recovery := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second}, // and for every failure after
	}
	if err := s.SetRecoveryActions(recovery, uint32(time.Hour.Seconds())); err != nil {
		return "", err
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return "", err
	}
	msg := "Installed and started the btproxy service. Settings: " + filepath.Join(serviceDataDir(), "config.json")
	if err := firewallRule(exe, true); err != nil {
		msg += "\nNo firewall rule (" + err.Error() + "): allow TCP 6053 and UDP 5353 in by hand."
	}
	if err := s.Start(); err != nil {
		return "", fmt.Errorf("start the service: %w", err)
	}
	return msg, nil
}

// uninstallService stops and removes the service and the firewall rule, and copies the service's settings file
// to back, the settings file of user's btproxy started at logon. The service's files stay.
func uninstallService(back string, user *windows.SID) (string, error) {
	m, err := mgr.Connect()
	if err != nil {
		return "", elevated(err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return "", elevated(err)
	}
	defer s.Close()
	stopAndWait(s)
	cfg, cfgErr := s.Config()
	if err := s.Delete(); err != nil {
		return "", err
	}
	if cfgErr == nil {
		exe := servicePath(cfg.BinaryPathName)
		firewallRule(exe, false)
		if strings.EqualFold(filepath.Clean(exe), serviceExe()) {
			os.Remove(exe) // fails while the stopped service's process is still exiting; install replaces it
			os.Remove(programDir())
		}
	}
	msg := "Removed the btproxy service. Its settings and log stay in " + serviceDataDir()
	if b, err := os.ReadFile(serviceConfig()); err == nil {
		if err := saveFile(back, b, user); err != nil {
			msg += "\nCould not copy its settings to " + back + ": " + err.Error()
		}
	}
	return msg, nil
}

// updateService replaces the service's copy of btproxy with this executable: it stops the service, copies,
// and starts it again if it was running. The command line, settings and rights stay as install set them.
func updateService() (string, error) {
	m, err := mgr.Connect()
	if err != nil {
		return "", elevated(err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return "", fmt.Errorf("the service is not installed: %w", elevated(err))
	}
	defer s.Close()
	cfg, err := s.Config()
	if err != nil {
		return "", err
	}
	if exe := servicePath(cfg.BinaryPathName); !strings.EqualFold(filepath.Clean(exe), serviceExe()) {
		return "", fmt.Errorf("the service runs %s, not the copy install makes: uninstall and install it instead", exe)
	}
	st, err := s.Query()
	if err != nil {
		return "", err
	}
	running := st.State != svc.Stopped
	stopAndWait(s)
	// The stopped service's process may still be exiting and holding its executable.
	var copyErr error
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		if _, copyErr = installExe(); copyErr == nil || time.Now().After(deadline) {
			break
		}
	}
	if copyErr != nil {
		if running {
			s.Start() // the old copy, if it is still whole
		}
		return "", fmt.Errorf("copy btproxy.exe to %s: %w", programDir(), copyErr)
	}
	msg := "Updated the btproxy service to " + version + "."
	if running {
		if err := s.Start(); err != nil {
			return "", fmt.Errorf("updated to %s, but starting the service: %w", version, err)
		}
		msg = "Updated the btproxy service to " + version + " and started it."
	}
	return msg, nil
}

// stopAndWait stops s and waits up to 20 s for it to stop.
func stopAndWait(s *mgr.Service) {
	st, err := s.Control(svc.Stop)
	if err != nil {
		return
	}
	for deadline := time.Now().Add(20 * time.Second); st.State != svc.Stopped && time.Now().Before(deadline); {
		time.Sleep(300 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return
		}
	}
}

// servicePath is the executable in a service's command line: quoted, as CreateService writes it, or up to the
// first space.
func servicePath(cmdline string) string {
	if rest, ok := strings.CutPrefix(cmdline, `"`); ok {
		path, _, _ := strings.Cut(rest, `"`)
		return path
	}
	path, _, _ := strings.Cut(cmdline, " ")
	return path
}

// elevated explains an access denied error: managing services takes an elevated prompt.
func elevated(err error) error {
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return fmt.Errorf("%w: run it from an elevated (administrator) prompt", err)
	}
	return err
}

// firewallRule adds or deletes the inbound rule for exe, named btproxy.
func firewallRule(exe string, add bool) error {
	args := []string{"advfirewall", "firewall", "delete", "rule", "name=btproxy", "program=" + exe}
	if add {
		firewallRule(exe, false) // no duplicates from an earlier install
		args = []string{"advfirewall", "firewall", "add", "rule", "name=btproxy", "dir=in", "action=allow",
			"program=" + exe, "enable=yes"}
	}
	out, err := exec.Command(netsh(), args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// serviceDataDir is %ProgramData%\btproxy, where the service keeps its settings and log.
func serviceDataDir() string {
	return filepath.Join(knownFolder(windows.FOLDERID_ProgramData, `C:\ProgramData`), "btproxy")
}

// programDir is %ProgramFiles%\btproxy, where the service's executable is.
func programDir() string {
	return filepath.Join(knownFolder(windows.FOLDERID_ProgramFiles, `C:\Program Files`), "btproxy")
}

// knownFolder asks Windows for a folder, not the environment: an elevated btproxy gets the user's environment,
// which the user, and whatever runs as the user, may change.
func knownFolder(id *windows.KNOWNFOLDERID, fallback string) string {
	if d, err := windows.KnownFolderPath(id, 0); err == nil && d != "" {
		return d
	}
	return fallback
}

// netsh is netsh.exe in the system directory, not wherever PATH finds one first.
func netsh() string {
	if d, err := windows.GetSystemDirectory(); err == nil {
		return filepath.Join(d, "netsh.exe")
	}
	return "netsh"
}

// serviceExe is the service's copy of btproxy.exe, named so that uninstall removes only what install made.
func serviceExe() string { return filepath.Join(programDir(), "btproxy-service.exe") }

// installExe copies this executable to programDir, which only administrators may change, and returns the copy:
// the service runs as SYSTEM, and the downloaded one is usually where the user, and whatever runs as the user,
// may replace it. It replaces an earlier copy, which is how -service update works.
func installExe() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	to := serviceExe()
	if strings.EqualFold(filepath.Clean(exe), to) {
		return to, nil
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(programDir(), 0o755); err != nil {
		return "", err
	}
	return to, os.WriteFile(to, b, 0o755)
}

// prepareDataDir creates %ProgramData%\btproxy, or takes the one there if administrators own it and what is in
// it, and protects it. Any user may create a directory in %ProgramData%: one a user made first, or a link,
// would let that user change the files SYSTEM reads and writes.
func prepareDataDir(user *windows.SID) error {
	dir := serviceDataDir()
	if err := checkAdminOwned(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := protectDir(dir, user); err != nil {
		return fmt.Errorf("protect %s: %w", dir, err)
	}
	// Protected, nothing new can appear in it; what a user put there before is refused.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := checkAdminOwned(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// checkAdminOwned fails unless path is missing, or is no link and belongs to administrators or SYSTEM.
func checkAdminOwned(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return fmt.Errorf("%s is a link: remove it and install again", path)
	}
	// A hard link to a system file has that file's owner.
	if !fi.IsDir() {
		if n, err := linkCount(path); err != nil {
			return err
		} else if n > 1 {
			return fmt.Errorf("%s has %d hard links: remove it and install again", path, n)
		}
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) && !owner.IsWellKnown(windows.WinLocalSystemSid) {
		return fmt.Errorf("%s belongs to %s, not to administrators: remove it and install again", path, owner)
	}
	return nil
}

// linkCount is the number of hard links to a file.
func linkCount(path string) (uint32, error) {
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(path), 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return 0, err
	}
	return info.NumberOfLinks, nil
}

// protectDir gives a directory to administrators and limits it, and what is created in it, to SYSTEM and
// administrators, and reading to user: the settings file can hold the API key, and the settings page's token
// is there.
func protectDir(path string, user *windows.SID) error {
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;" + user.String() + ")")
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, dacl, nil)
}

// grantControl lets user query, start and stop the service, on top of the default rights: SYSTEM and
// administrators control it, interactive and service users query it.
func grantControl(h windows.Handle, user *windows.SID) error {
	sd, err := windows.SecurityDescriptorFromString("D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)" +
		"(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;CCLCSWRPWPDTLOCRRC;;;" + user.String() + ")")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(h, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// copySettings makes to a copy of from, replacing what the service had: the settings go with the switch from
// the tray. With no from, to goes too, and the service starts with the defaults. from must be a settings file:
// read as administrator, from where the user names it, it could be a link to a file the user may not read,
// which the copy would then let them read.
func copySettings(from, to string) error {
	b, err := os.ReadFile(from)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Remove(to); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	} else if err != nil {
		return err
	}
	if _, err := parseConfig(b); err != nil {
		return fmt.Errorf("%s is not a settings file: %w", from, err)
	}
	return os.WriteFile(to, b, 0o600)
}

// saveFile writes a settings file for user and SYSTEM only.
func saveFile(path string, b []byte, user *windows.SID) error {
	if err := makeConfigDir(path); err != nil {
		return err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return err
	}
	return protectFileFor(path, user.String())
}
