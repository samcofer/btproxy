//go:build linux

package hci

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// TestAdvParams checks the LE Set Advertising Parameters packet: 15 bytes of legacy parameters, the interval in
// both and non-connectable advertising from the adapter's own address.
func TestAdvParams(t *testing.T) {
	got := hciCommand(opLESetAdvParams, advParams(0x80))
	want := []byte{0x01, 0x06, 0x20, 15,
		0x80, 0x00, 0x80, 0x00, // min, max
		0x03,             // ADV_NONCONN_IND
		0x00,             // public address
		0x00,             // peer address type
		0, 0, 0, 0, 0, 0, // peer address
		0x07, // the three channels
		0x00, // no filter
	}
	if !bytes.Equal(got, want) {
		t.Errorf("parameters % x, want % x", got, want)
	}
}

// TestAdvData checks the LE Set Advertising Data packet, including the truncation at the 31 bytes the legacy
// command carries and the zeroes that pad it.
func TestAdvData(t *testing.T) {
	cmd := hciCommand(opLESetAdvData, advData([]byte{0xde, 0xad, 0xbe}))
	if len(cmd) != 4+advDataLen+1 {
		t.Fatalf("packet of %d bytes, want %d", len(cmd), 4+advDataLen+1)
	}
	if cmd[3] != advDataLen+1 {
		t.Errorf("parameter length %d, want %d", cmd[3], advDataLen+1)
	}
	if cmd[4] != 3 || !bytes.Equal(cmd[5:8], []byte{0xde, 0xad, 0xbe}) {
		t.Errorf("payload % x", cmd[4:])
	}
	for i, b := range cmd[8:] {
		if b != 0 {
			t.Errorf("byte %d of the padding is %#02x", i, b)
		}
	}
	long := make([]byte, 40)
	for i := range long {
		long[i] = byte(i)
	}
	p := advData(long)
	if p[0] != advDataLen || !bytes.Equal(p[1:], long[:advDataLen]) {
		t.Errorf("payload of 40 bytes advertised as % x", p)
	}
}

// TestAdvEnable checks the one parameter of LE Set Advertising Enable.
func TestAdvEnable(t *testing.T) {
	if got := hciCommand(opLESetAdvEnable, []byte{1}); !bytes.Equal(got, []byte{0x01, 0x0a, 0x20, 1, 1}) {
		t.Errorf("enable % x", got)
	}
}

// TestAdvFilter checks the socket filter: HCI events only, Command Complete and Command Status, no opcode.
func TestAdvFilter(t *testing.T) {
	f := advFilter()
	if len(f) != 16 {
		t.Fatalf("filter of %d bytes", len(f))
	}
	if mask := binary.NativeEndian.Uint32(f[0:]); mask != 1<<hciEventPkt {
		t.Errorf("packet types %#02x", mask)
	}
	if ev := binary.NativeEndian.Uint32(f[4:]); ev != 1<<evCmdComplete|1<<evCmdStatus {
		t.Errorf("events %#02x", ev)
	}
	if op := binary.LittleEndian.Uint16(f[12:]); op != 0 {
		t.Errorf("opcode filter %#04x", op)
	}
}

// TestExtAdvParams checks the LE Set Extended Advertising Parameters packet: 25 bytes, the legacy bit set so
// the advertisement on air stays a legacy one, non-connectable, and the interval in both bounds as three bytes.
func TestExtAdvParams(t *testing.T) {
	got := hciCommand(opLESetExtAdvParams, extAdvParams(0x80))
	want := []byte{0x01, 0x36, 0x20, 25,
		0x00,       // advertising set handle
		0x10, 0x00, // event properties: legacy, non-connectable, non-scannable
		0x80, 0x00, 0x00, // primary interval minimum
		0x80, 0x00, 0x00, // primary interval maximum
		0x07,             // the three channels
		0x00,             // public address
		0x00,             // peer address type
		0, 0, 0, 0, 0, 0, // peer address
		0x00, // no filter
		0x7f, // transmit power: no preference
		0x01, // primary PHY 1M
		0x00, // secondary skip
		0x01, // secondary PHY 1M
		0x00, // advertising set id
		0x00, // scan request notification off
	}
	if !bytes.Equal(got, want) {
		t.Errorf("parameters % x, want % x", got, want)
	}
}

// TestExtAdvData checks the LE Set Extended Advertising Data packet: the handle, the operation that makes the
// payload the whole advertisement, and the payload at its own length with no padding.
func TestExtAdvData(t *testing.T) {
	payload := []byte{0x03, 0xff, 0x47, 0x01, 0x02}
	got := hciCommand(opLESetExtAdvData, extAdvData(payload))
	want := append([]byte{0x01, 0x37, 0x20, 4 + byte(len(payload)), 0x00, 0x03, 0x01, byte(len(payload))}, payload...)
	if !bytes.Equal(got, want) {
		t.Errorf("data % x, want % x", got, want)
	}
	long := make([]byte, 40)
	for i := range long {
		long[i] = byte(i)
	}
	p := extAdvData(long)
	if p[3] != advDataLen || len(p) != 4+advDataLen || !bytes.Equal(p[4:], long[:advDataLen]) {
		t.Errorf("payload of 40 bytes sent as % x", p)
	}
}

// TestExtAdvEnable checks the parameters of LE Set Extended Advertising Enable: one set, on or off, with no
// duration and no limit on the number of events.
func TestExtAdvEnable(t *testing.T) {
	if got := hciCommand(opLESetExtAdvEnable, extAdvEnable(true)); !bytes.Equal(got, []byte{0x01, 0x39, 0x20, 6, 1, 1, 0, 0, 0, 0}) {
		t.Errorf("enable % x", got)
	}
	if got := hciCommand(opLESetExtAdvEnable, extAdvEnable(false)); !bytes.Equal(got, []byte{0x01, 0x39, 0x20, 6, 0, 1, 0, 0, 0, 0}) {
		t.Errorf("disable % x", got)
	}
}

// TestExtAdvSupported checks the feature bit the extended commands are chosen by: bit 12 of the eight bytes of
// features, and nothing else.
func TestExtAdvSupported(t *testing.T) {
	if !extAdvSupported([]byte{0xbd, 0x5f, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00}) {
		t.Error("the RTL8761B's features read as legacy only")
	}
	if extAdvSupported([]byte{0xbd, 0x4f, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00}) {
		t.Error("features without bit 12 read as extended")
	}
	for _, short := range [][]byte{nil, {0xff}, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}} {
		if extAdvSupported(short) {
			t.Errorf("%d bytes of features read as extended", len(short))
		}
	}
}

// TestCmdReturn checks the return parameters of a Command Complete are taken from behind the status byte, and
// that an answer of the status alone, or of another command, gives none.
func TestCmdReturn(t *testing.T) {
	features := []byte{0xbd, 0x5f, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00}
	ev := []byte{0x04, evCmdComplete, byte(4 + len(features)), 0x01, 0x03, 0x20, 0x00}
	ev = append(ev, features...)
	if got := cmdReturn(ev, opLEReadLocalFeatures); !bytes.Equal(got, features) {
		t.Errorf("return parameters % x, want % x", got, features)
	}
	if got := cmdReturn(ev, opLESetAdvParams); got != nil {
		t.Errorf("parameters of another command % x", got)
	}
	alone := []byte{0x04, evCmdComplete, 4, 0x01, 0x08, 0x20, 0x00}
	if got := cmdReturn(alone, opLESetAdvData); got != nil {
		t.Errorf("parameters of a status-only answer % x", got)
	}
	if got := cmdReturn(append([]byte{0x04, evCmdComplete, 4, 0x01, 0x08, 0x20}, 0x00), opLESetAdvData); got != nil {
		t.Errorf("parameters of a short packet % x", got)
	}
}

// TestStatusError checks that the two statuses a controller turns down a command set with are told apart from
// a controller failing at a command it has.
func TestStatusError(t *testing.T) {
	for _, st := range []byte{0x01, 0x0c} {
		if !(statusError{op: opLESetAdvParams, status: st}).wrongSet() {
			t.Errorf("status %#02x read as a failure rather than a refusal", st)
		}
	}
	for _, st := range []byte{0x00, 0x02, 0x12} {
		if (statusError{op: opLESetAdvParams, status: st}).wrongSet() {
			t.Errorf("status %#02x read as a refusal of the command set", st)
		}
	}
	if got := (statusError{op: opLESetAdvParams, status: 0x0c}).Error(); got != "controller refused HCI command 0x2006: status 0x0c" {
		t.Errorf("error %q", got)
	}
}
