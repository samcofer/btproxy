package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/yuzi-co/btproxy/internal/logx"

	"golang.org/x/sys/windows"
)

// Windows reserves blocks of TCP ports inside the dynamic port range at each boot, for Hyper-V's WinNAT, WSL
// and Docker; a server cannot bind a port in one (WSAEACCES). Where the range starts low (1024 on some PCs,
// rather than 49152), a block can land on the API port, which then fails at one boot in many (#134).

// netshShow runs netsh with args and returns what it prints. Without a console window: the service and the
// tray build have no console, and netsh would open one.
func netshShow(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, netsh(), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.Output()
	return string(out), err
}

// excludedRanges returns the excluded TCP port ranges, IPv4 and IPv6; nil if netsh fails.
func excludedRanges() []portRange {
	var rs []portRange
	for _, ip := range []string{"ipv4", "ipv6"} {
		if out, err := netshShow("int", ip, "show", "excludedportrange", "protocol=tcp"); err == nil {
			rs = append(rs, parseExcludedRanges(out)...)
		}
	}
	return rs
}

// addrPort returns the port of a listen address such as :6053; 0 if there is none.
func addrPort(addr string) int {
	_, p, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}

// listenHint explains a failure to bind the API port.
func listenHint(err error, addr string) string {
	port := addrPort(addr)
	var excl []portRange
	if errors.Is(err, windows.WSAEACCES) {
		excl = excludedRanges() // netsh only when it can tell
	}
	return listenHintFor(err, port, excl)
}

// listenHintFor is listenHint with the excluded ranges given.
func listenHintFor(err error, port int, excluded []portRange) string {
	switch {
	case errors.Is(err, windows.WSAEACCES):
		for _, r := range excluded {
			if r.has(port) && !r.admin {
				return fmt.Sprintf("port %d is in the Windows excluded port range %s, reserved at boot for Hyper-V, "+
					"WSL or Docker. To free it now, from an elevated prompt: net stop winnat, start btproxy, net start winnat. "+
					"To keep it from coming back, move the dynamic port range back to its default: "+
					"netsh int ipv4 set dynamicport tcp start=49152 num=16384, and the same with ipv6; "+
					"or set another -listen port", port, r)
			}
		}
		return fmt.Sprintf("Windows denies port %d: another program holds it exclusively, or it was reserved "+
			"since (netsh int ipv4 show excludedportrange protocol=tcp)", port)
	case errors.Is(err, windows.WSAEADDRINUSE):
		return fmt.Sprintf("another program listens on port %d: netstat -ano -p tcp | findstr :%d shows its process id",
			port, port)
	}
	return ""
}

// checkPorts refuses listen addresses whose port Windows uses or keeps for itself now. It is for a value the
// settings page is to save: the running one may be blocked, and other settings must still save.
func checkPorts(addrs string) error {
	var excl []portRange
	fetched := false
	for _, a := range strings.Split(addrs, ",") {
		port := addrPort(a)
		if port == 0 {
			continue
		}
		if _, ok := windowsPorts[port]; !ok && !fetched {
			excl, fetched = excludedRanges(), true
		}
		if p := portProblem(port, excl); p != "" {
			return errors.New("port " + p)
		}
	}
	return nil
}

// warnPorts warns, without stopping anything, of API and metrics ports that Windows may take: one a Windows
// service uses, or one in the dynamic port range, where a block reserved at a later boot can land on it.
func warnPorts(log *logx.Logger, addrs string) {
	var dyn portRange
	haveDyn := false
	if out, err := netshShow("int", "ipv4", "show", "dynamicport", "tcp"); err == nil {
		dyn, haveDyn = parseDynamicRange(out)
	}
	var excl []portRange
	if haveDyn {
		excl = excludedRanges()
	}
	for _, a := range strings.Split(addrs, ",") {
		port := addrPort(a)
		switch {
		case port == 0:
		case windowsPorts[port] != "":
			log.Warn("port "+portProblem(port, nil)+": the proxy cannot serve while that service runs; set another port",
				"addr", strings.TrimSpace(a))
		case haveDyn:
			if w := dynamicRangeWarning(port, dyn, excl); w != "" {
				log.Warn(w, "addr", strings.TrimSpace(a))
			}
		}
	}
}

// listenRetries tells that a failure to bind the API port may be waited out (listenRetryable).
const listenRetries = true

// listenRetryable tells whether a failure to bind the API port can clear by itself: the port is in a block
// Windows reserved (WSAEACCES), or another program listens on it. Another btproxy on the same address cannot
// be that program: oneInstance stops a second one before it gets here.
func listenRetryable(err error) bool {
	return errors.Is(err, windows.WSAEACCES) || errors.Is(err, windows.WSAEADDRINUSE)
}
