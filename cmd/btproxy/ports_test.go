package main

import (
	"slices"
	"strings"
	"testing"
)

// As netsh prints them on Windows 11 (the issue's PC, #134); other languages translate the words only.
const (
	netshExcluded = `
Protocol tcp Port Exclusion Ranges

Start Port    End Port
----------    --------
      5357        5357
      6035        6134
     50000       50059     *

* - Administered port exclusions.

`
	netshDynamic = `
Protocol tcp Dynamic Port Range
---------------------------------
Start Port      : 1024
Number of Ports : 13977

`
)

func TestParseExcludedRanges(t *testing.T) {
	got := parseExcludedRanges(netshExcluded)
	want := []portRange{{5357, 5357, false}, {6035, 6134, false}, {50000, 50059, true}}
	if !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
	if got := parseExcludedRanges("Protocol tcp Port Exclusion Ranges\n\nStart Port    End Port\n"); got != nil {
		t.Errorf("no ranges: %v", got)
	}
}

func TestParseDynamicRange(t *testing.T) {
	if got, ok := parseDynamicRange(netshDynamic); !ok || got != (portRange{1024, 15000, false}) {
		t.Errorf("%v %v, want 1024-15000", got, ok)
	}
	if _, ok := parseDynamicRange("The requested operation requires elevation."); ok {
		t.Error("parsed an error message")
	}
}

func TestPortProblem(t *testing.T) {
	// An administered exclusion (netsh add excludedportrange) keeps WinNAT off the port, and a program can
	// still bind it: tried on Windows 11.
	excl := []portRange{{6035, 6134, false}, {50000, 50059, true}}
	for port, want := range map[int]string{
		6053:  "6053 is in the Windows excluded port range 6035-6134",
		6134:  "6134 is in the Windows excluded port range 6035-6134",
		6135:  "",
		9101:  "",
		445:   "445 is used by Windows (SMB)",
		3389:  "3389 is used by Windows (Remote Desktop)",
		50000: "",
	} {
		if got := portProblem(port, excl); got != want {
			t.Errorf("%d: %q, want %q", port, got, want)
		}
	}
}

func TestDynamicRangeWarning(t *testing.T) {
	low, def := portRange{1024, 15000, false}, portRange{49152, 65535, false}
	admin := []portRange{{6053, 6053, true}}
	winnat := []portRange{{6035, 6134, false}} // the bind fails, and its error says why
	if w := dynamicRangeWarning(6053, low, nil); !strings.Contains(w, "1024-15000") || !strings.Contains(w, "start=49152") {
		t.Errorf("low range: %q", w)
	}
	if w := dynamicRangeWarning(50001, def, nil); !strings.Contains(w, "49152-65535") || strings.Contains(w, "start=49152") {
		t.Errorf("default range: %q", w)
	}
	for _, c := range []struct {
		port int
		dyn  portRange
		excl []portRange
	}{{6053, def, nil}, {6053, low, admin}, {6053, low, winnat}, {16000, low, nil}} {
		if w := dynamicRangeWarning(c.port, c.dyn, c.excl); w != "" {
			t.Errorf("%d in %v, excluded %v: %q", c.port, c.dyn, c.excl, w)
		}
	}
}
