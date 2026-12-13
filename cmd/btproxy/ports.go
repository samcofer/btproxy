package main

import (
	"fmt"
	"strconv"
	"strings"
)

// The Windows port checks (ports_windows.go) read netsh's tables; the parsing is here, so it is tested on
// every platform.

// portRange is a range of TCP ports, both ends included. admin marks an administered exclusion, one added with
// netsh add excludedportrange rather than reserved by WinNAT: a program can still bind its ports.
type portRange struct {
	first, last int
	admin       bool
}

func (r portRange) has(port int) bool { return r.first <= port && port <= r.last }

func (r portRange) String() string { return fmt.Sprintf("%d-%d", r.first, r.last) }

// windowsPorts are TCP ports that Windows services listen on, on many PCs or by default. A proxy given one
// fails to start whenever that service runs.
var windowsPorts = map[int]string{
	135:   "RPC endpoint mapper",
	139:   "NetBIOS",
	445:   "SMB",
	2179:  "Hyper-V virtual machine connection",
	2869:  "UPnP device host",
	3389:  "Remote Desktop",
	5040:  "Connected Devices Platform",
	5357:  "Web Services on Devices",
	5358:  "Web Services on Devices",
	5985:  "WinRM",
	5986:  "WinRM",
	7680:  "Delivery Optimization",
	47001: "WinRM",
}

// portProblem says why port cannot be counted on for a server on Windows: it is in one of the excluded
// ranges, or a Windows service uses it. "" if neither.
func portProblem(port int, excluded []portRange) string {
	for _, r := range excluded {
		if r.has(port) && !r.admin {
			return fmt.Sprintf("%d is in the Windows excluded port range %s", port, r)
		}
	}
	if s, ok := windowsPorts[port]; ok {
		return fmt.Sprintf("%d is used by Windows (%s)", port, s)
	}
	return ""
}

// parseExcludedRanges reads `netsh int ipv4 show excludedportrange protocol=tcp`: the rows of two numbers,
// the start and end port, with a * after the administered ones. The words around them are translated.
func parseExcludedRanges(out string) []portRange {
	var rs []portRange
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		admin := len(f) == 3 && f[2] == "*"
		if admin {
			f = f[:2]
		}
		if len(f) != 2 {
			continue
		}
		first, err1 := strconv.Atoi(f[0])
		last, err2 := strconv.Atoi(f[1])
		if err1 == nil && err2 == nil && first <= last {
			rs = append(rs, portRange{first, last, admin})
		}
	}
	return rs
}

// parseDynamicRange reads `netsh int ipv4 show dynamicport tcp`: two lines that end in ": number", the first
// port and how many there are.
func parseDynamicRange(out string) (portRange, bool) {
	var n []int
	for _, line := range strings.Split(out, "\n") {
		_, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		i, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return portRange{}, false
		}
		n = append(n, i)
	}
	if len(n) != 2 || n[1] < 1 {
		return portRange{}, false
	}
	return portRange{first: n[0], last: n[0] + n[1] - 1}, true
}

// defaultDynamic is Windows' TCP dynamic port range out of the box.
var defaultDynamic = portRange{first: 49152, last: 65535}

// dynamicRangeWarning warns of a server port inside the TCP dynamic port range dyn, where Windows can reserve
// it at a later boot. "" if it is outside, or in one of the excluded ranges: an administered exclusion keeps
// WinNAT off it, and in a reserved block the bind fails with an error that says so.
func dynamicRangeWarning(port int, dyn portRange, excluded []portRange) string {
	if !dyn.has(port) {
		return ""
	}
	for _, r := range excluded {
		if r.has(port) {
			return ""
		}
	}
	fix := fmt.Sprintf("set a port below %d", dyn.first)
	if dyn != defaultDynamic {
		fix = "move the range back to its default from an elevated prompt: netsh int ipv4 set dynamicport tcp " +
			"start=49152 num=16384, and the same with ipv6; or set a port outside it"
	}
	return fmt.Sprintf("port %d is in the TCP dynamic port range %s: Windows can reserve it at a boot (Hyper-V, "+
		"WSL, Docker), and the proxy then cannot serve until it is freed. To avoid it, %s", port, dyn, fix)
}
