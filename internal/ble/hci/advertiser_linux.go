//go:build linux

package hci

// Advertising. Home Assistant's ha-ble-adv integration drives lamps and fans by having a proxy put a copied
// remote-control packet on air, and ESPHome's ble_adv_proxy component does that with esp_ble_gap_* calls. On
// Linux there is no such API to reach for from a Go program: BlueZ's D-Bus interface only registers an LE
// advertisement for a local GATT service, which is not what a replayed packet is, and the management
// interface has no advertising commands either. So the proxy sends the HCI LE commands itself on a raw HCI
// socket, as `hcitool` and BlueZ's own advertising code do. The controller advertises what it is given
// verbatim, which is all the integration needs. Sending them needs CAP_NET_RAW.
//
// The specification has two sets of commands for this, and controllers differ in which they take. The legacy
// set is three commands of fixed shape, and every controller of the last decade answers them. The extended set
// replaces them with commands that name the advertising set by a handle; given the legacy bit in its
// parameters, such a set advertises a legacy advertisement too, so what leaves the radio is byte for byte the
// same as before and a lamp's receiver cannot tell the two apart. Some controllers take only the extended
// commands: the RTL8761B in the Raspberry Pi 5's radio answers "command disallowed" to the legacy ones while
// its feature list advertises extended advertising. So which set to use is read from the controller's own
// feature list when the socket opens, and a controller that turns the chosen set down switches it over.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// opLEReadLocalFeatures is LE Read Local Supported Features: the 8-byte feature set the commands below
	// are chosen by.
	opLEReadLocalFeatures = 0x2003 // OGF 0x08 (LE), OCF 0x0003

	// The legacy advertising commands: one advertisement, parameters of fixed shape.
	opLESetAdvParams = 0x2006 // OCF 0x0006
	opLESetAdvData   = 0x2008 // OCF 0x0008
	opLESetAdvEnable = 0x200a // OCF 0x000a

	// The extended advertising commands: the same advertisement, on the advertising set named by its handle.
	opLESetExtAdvParams = 0x2036 // OCF 0x0036
	opLESetExtAdvData   = 0x2037 // OCF 0x0037
	opLESetExtAdvEnable = 0x2039 // OCF 0x0039

	// extAdvFeature is bit 12 of the LE feature set: the controller supports the extended advertising commands.
	extAdvFeature = 1 << 12

	// The legacy advertising payload is 31 bytes, the same limit the scheduler keeps to. The extended data
	// command carries up to 251 bytes, but the advertisement here is a legacy one, which is 31 whatever the
	// command would allow.
	advDataLen = 31

	// advTypeNonconn is ADV_NONCONN_IND: a replayed packet is not something to connect to, and a connectable
	// advertisement would have every scanner in range offering a connection the proxy will never accept.
	advTypeNonconn = 0x03
	// advOwnAddrPublic advertises from the adapter's own address, the one Home Assistant knows it by. The
	// integration drops advertisements from the proxy's own address when they come back, so they must carry
	// that address rather than a random one.
	advOwnAddrPublic = 0x00
	advChannelAll    = 0x07 // the three advertising channels
	advFilterNone    = 0x00 // no whitelist: these packets are for whoever listens

	// The one advertising set this advertiser uses. extAdvLegacy is the event properties of a legacy,
	// non-connectable advertisement: bit 4 is the legacy bit, which keeps the packet on air a legacy
	// advertisement, and the connectable and scannable bits are clear, so it is an ADV_NONCONN_IND.
	extAdvHandle = 0x00
	extAdvLegacy = 0x0010
	// extAdvTxPowerNoPreference leaves the transmit power to the controller, as the legacy command does, which
	// has no field for it.
	extAdvTxPowerNoPreference = 0x7f
	extAdvPHY1M               = 0x01
	extAdvDataFull            = 0x03 // write the payload as the whole advertisement, discarding what was there
	extAdvFragPref            = 0x01 // prefer one fragment, so the payload goes out in a single event
	extAdvNoSecondarySkip     = 0x00

	// advCmdTimeout bounds one command. The controller answers in milliseconds; a controller that does not
	// is wedged, and the burst is dropped rather than the scheduler held up.
	advCmdTimeout = 250 * time.Millisecond
)

// Advertiser sends advertising commands to one controller over a raw HCI socket. It implements the radio the
// ble_adv scheduler drives: parameters, payload, on and off, one call at a time.
//
// A socket that fails, as it does when the adapter is reset or unplugged, is closed, and the next command opens
// a new one on the same controller index: the supervisor's USB reset brings the adapter back, and advertising
// must come back with it.
type Advertiser struct {
	index uint16
	fd    int // -1 while closed
	mu    sync.Mutex
	on    bool // advertising as far as this socket has told the controller

	ext bool // the extended commands, rather than the legacy ones
	// switched records that the controller turned the first set of commands down and the other is being
	// tried, so that a controller refusing both does not have every burst flip between them.
	switched bool
}

// OpenAdvertiser opens a raw HCI socket on the controller with the given index (hci0 is 0). An error here, such
// as a missing CAP_NET_RAW, is returned; later failures close the socket and the next command reopens it.
func OpenAdvertiser(index uint16) (*Advertiser, error) {
	a := &Advertiser{index: index, fd: -1}
	if err := a.open(); err != nil {
		return nil, err
	}
	return a, nil
}

// open opens the socket, reads which command set the controller takes, and stops whatever the set was
// advertising, which a proxy that was killed mid-burst, or a socket that died, can have left on air. Called
// with mu held, or before the Advertiser is shared.
func (a *Advertiser) open() error {
	fd, err := unix.Socket(unix.AF_BLUETOOTH, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.BTPROTO_HCI)
	if err != nil {
		return fmt.Errorf("HCI socket: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrHCI{Dev: a.index, Channel: unix.HCI_CHANNEL_RAW}); err != nil {
		unix.Close(fd)
		return fmt.Errorf("bind HCI socket: %w", err)
	}
	if err := unix.SetsockoptString(fd, unix.SOL_HCI, hciFilterOpt, string(advFilter())); err != nil {
		unix.Close(fd)
		return fmt.Errorf("HCI filter: %w", err)
	}
	a.fd = fd
	if !a.switched {
		// A controller whose feature list cannot be read keeps the legacy commands, which is what every
		// controller answers; the switch in SetParams covers the one that cannot be read but still wants the
		// other set. Once it has switched, the set that worked is kept.
		a.ext = a.supportsExtAdv()
	}
	// Best effort, and its answer does not matter: a set that is not advertising, or does not exist yet, may be
	// refused, and a socket that fails here fails again at the next command, which reports it.
	a.on = true
	if a.setEnabled(false) != nil {
		a.on = false
	}
	return nil
}

// ready opens the socket if a failure closed it. Called with mu held.
func (a *Advertiser) ready() error {
	if a.fd >= 0 {
		return nil
	}
	return a.open()
}

// broken closes the socket after err, unless err is the controller refusing a command, which leaves the socket
// fine. Called with mu held.
func (a *Advertiser) broken(err error) {
	var se statusError
	if err == nil || errors.As(err, &se) || a.fd < 0 {
		return
	}
	unix.Close(a.fd)
	a.fd, a.on = -1, false
}

// Advertising names the set of commands the advertiser uses, for the log line that says advertisements can be
// sent.
func (a *Advertiser) Advertising() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ext {
		return "extended"
	}
	return "legacy"
}

// supportsExtAdv reads the controller's feature list and reports whether it advertises through the extended
// commands. A controller that does not answer, or answers something other than eight bytes of features, is
// taken as legacy only: guessing the other way would cost a refused command at the first burst.
func (a *Advertiser) supportsExtAdv() bool {
	st, ret, err := a.request(opLEReadLocalFeatures, nil)
	if err != nil || st != 0 {
		return false
	}
	return extAdvSupported(ret)
}

// extAdvSupported tells whether a feature list carries the extended advertising feature. Split out so the
// check can be read and tested without a controller.
func extAdvSupported(features []byte) bool {
	if len(features) < 8 {
		return false
	}
	return binary.LittleEndian.Uint64(features[:8])&extAdvFeature != 0
}

// Close closes the socket, and with it stops advertising: the controller drops the advertisement when the
// socket's owner goes away only on some controllers, so a caller that wants it stopped asks first.
func (a *Advertiser) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fd < 0 {
		return nil
	}
	if a.on {
		_ = a.setEnabled(false)
	}
	err := unix.Close(a.fd)
	a.fd = -1
	return err
}

// SetParams sets the advertising parameters, with interval as both the minimum and the maximum, so the
// controller does not stretch the schedule on its own. A controller refuses new parameters while its set is
// advertising, so the set is stopped around them and started again; the scheduler sets parameters before
// every burst, when nothing of its own is on air.
func (a *Advertiser) SetParams(interval uint16) (err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	defer func() { a.broken(err) }()
	if err := a.ready(); err != nil {
		return err
	}
	restart := a.on
	if restart {
		if err := a.setEnabled(false); err != nil {
			return err
		}
	}
	err = a.setParams(interval)
	if err != nil && !a.switched {
		// The controller does not take this set of commands, whatever its feature list said. The other one is
		// tried once, and kept if it works.
		var se statusError
		if errors.As(err, &se) && se.wrongSet() {
			a.switched = true
			a.ext = !a.ext
			err = a.setParams(interval)
		}
	}
	if err != nil {
		return err
	}
	if restart {
		return a.setEnabled(true)
	}
	return nil
}

// setParams sends the parameters of whichever command set is in use. Called with mu held.
func (a *Advertiser) setParams(interval uint16) error {
	if a.ext {
		return a.command(opLESetExtAdvParams, extAdvParams(interval))
	}
	return a.command(opLESetAdvParams, advParams(interval))
}

// SetData sets the payload advertised from now on. A controller may refuse new data while advertising, so the
// advertisement is stopped around the change; the scheduler always sets the payload before starting a burst, so
// this only matters for a controller that kept the old one up.
func (a *Advertiser) SetData(payload []byte) (err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	defer func() { a.broken(err) }()
	if err := a.ready(); err != nil {
		return err
	}
	restart := a.on
	if restart {
		if err := a.setEnabled(false); err != nil {
			return err
		}
	}
	if a.ext {
		err = a.command(opLESetExtAdvData, extAdvData(payload))
	} else {
		err = a.command(opLESetAdvData, advData(payload))
	}
	if err != nil {
		return err
	}
	if restart {
		return a.setEnabled(true)
	}
	return nil
}

// SetEnabled starts or stops advertising. Setting it to what the controller already does is a no-op: some
// controllers answer "command disallowed" to a redundant enable, which would drop a burst that is fine.
func (a *Advertiser) SetEnabled(on bool) (err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	defer func() { a.broken(err) }()
	if !on && a.fd < 0 {
		return nil // a closed socket has nothing on air of its own: open stops the set when it reopens
	}
	if err := a.ready(); err != nil {
		return err
	}
	return a.setEnabled(on)
}

// setEnabled is SetEnabled with mu held.
func (a *Advertiser) setEnabled(on bool) error {
	if a.on == on {
		return nil
	}
	var err error
	if a.ext {
		err = a.command(opLESetExtAdvEnable, extAdvEnable(on))
	} else {
		v := byte(0)
		if on {
			v = 1
		}
		err = a.command(opLESetAdvEnable, []byte{v})
	}
	if err != nil {
		return err
	}
	a.on = on
	return nil
}

// hciCommand builds one HCI command packet: the packet type, the opcode, the length of the parameters, and the
// parameters. Short of the HCI command header, which the kernel adds.
func hciCommand(op uint16, params []byte) []byte {
	pkt := make([]byte, 0, 4+len(params))
	pkt = append(pkt, hciCommandPkt, byte(op), byte(op>>8), byte(len(params)))
	return append(pkt, params...)
}

// statusError is a command the controller answered without carrying it out. It is a distinct type so that a
// caller can tell a refusal of this kind, which another command set may not get, from a socket that failed.
type statusError struct {
	op     uint16
	status byte
}

func (e statusError) Error() string {
	return fmt.Sprintf("controller refused HCI command %#04x: status %#02x", e.op, e.status)
}

// wrongSet tells whether the status is the controller turning down the command itself rather than failing to
// carry it out: "unknown command" (0x01) for a command it does not have, and "command disallowed" (0x0c) for
// one it will not take in this state, which is how a controller that advertises only through the extended
// commands answers the legacy ones.
func (e statusError) wrongSet() bool { return e.status == 0x01 || e.status == 0x0c }

// command sends one HCI command and waits for the controller's Command Complete, which carries the status.
func (a *Advertiser) command(op uint16, params []byte) error {
	st, _, err := a.request(op, params)
	if err != nil {
		return err
	}
	if st != 0 {
		return statusError{op: op, status: st}
	}
	return nil
}

// request sends one HCI command and returns the status the controller answered with and the return parameters
// that follow it, for the commands whose answer carries something besides the status.
func (a *Advertiser) request(op uint16, params []byte) (status byte, ret []byte, err error) {
	if _, err := unix.Write(a.fd, hciCommand(op, params)); err != nil {
		if errors.Is(err, unix.EPERM) {
			err = fmt.Errorf("%w (needs CAP_NET_RAW)", err)
		}
		return 0, nil, fmt.Errorf("send HCI command %#04x: %w", op, err)
	}
	buf := make([]byte, 260)
	deadline := time.Now().Add(advCmdTimeout)
	for {
		n, err := readUntil(a.fd, buf, deadline)
		if err != nil {
			return 0, nil, fmt.Errorf("waiting for HCI command %#04x: %w", op, err)
		}
		st, ok := cmdComplete(buf[:n], op)
		if !ok {
			continue // another event, such as a status for a command sent earlier
		}
		return st, cmdReturn(buf[:n], op), nil
	}
}

// cmdReturn returns the return parameters of the Command Complete event for op, which follow the status byte.
// A Command Status event carries none, and neither does a command whose answer is the status alone.
func cmdReturn(b []byte, op uint16) []byte {
	if len(b) < 7 || b[0] != hciEventPkt || b[1] != evCmdComplete {
		return nil
	}
	if binary.LittleEndian.Uint16(b[4:]) != op {
		return nil
	}
	// The event's parameter length covers the packet count, the opcode, the status and these parameters.
	end := 3 + int(b[2])
	if end <= 7 || end > len(b) {
		return nil
	}
	return b[7:end]
}

// advFilter is struct hci_filter for this socket: HCI events only, of the two kinds a command is answered with,
// whichever opcode they carry. Every other event, and all ACL data on the controller, stays out of the socket.
func advFilter() []byte {
	b := make([]byte, hciFilterLen)
	binary.NativeEndian.PutUint32(b[0:], 1<<hciEventPkt)
	binary.NativeEndian.PutUint32(b[4:], 1<<evCmdComplete|1<<evCmdStatus)
	binary.LittleEndian.PutUint16(b[12:], 0) // no opcode filter: the opcode is matched in cmdComplete
	return b
}

// advParams builds the parameters of LE Set Advertising Parameters: 15 bytes, the legacy layout. The peer
// address is sent as zeroes, which the command ignores for the non-connectable types.
func advParams(interval uint16) []byte {
	p := make([]byte, 0, 15)
	p = binary.LittleEndian.AppendUint16(p, interval) // adv_int_min
	p = binary.LittleEndian.AppendUint16(p, interval) // adv_int_max
	p = append(p, advTypeNonconn, advOwnAddrPublic, 0x00)
	p = append(p, 0, 0, 0, 0, 0, 0) // peer address, unused
	p = append(p, advChannelAll, advFilterNone)
	return p
}

// advData builds the parameters of LE Set Advertising Data: the length, the payload, and zeroes up to the 31
// bytes the command carries. The controller advertises exactly the length it is given.
func advData(payload []byte) []byte {
	n := min(len(payload), advDataLen)
	p := make([]byte, advDataLen+1)
	p[0] = byte(n)
	copy(p[1:], payload[:n])
	return p
}

// extAdvParams builds the parameters of LE Set Extended Advertising Parameters: the same advertisement as
// advParams, on the advertising set at extAdvHandle, with the legacy bit set so the controller advertises it
// as a legacy advertisement rather than an extended one. The intervals are three bytes here, in the same
// 0.625 ms units.
func extAdvParams(interval uint16) []byte {
	p := make([]byte, 0, 25)
	p = append(p, extAdvHandle)
	p = binary.LittleEndian.AppendUint16(p, extAdvLegacy) // advertising event properties
	p = appendInterval(p, interval)                       // primary advertising interval minimum
	p = appendInterval(p, interval)                       // primary advertising interval maximum
	p = append(p, advChannelAll, advOwnAddrPublic, 0x00)
	p = append(p, 0, 0, 0, 0, 0, 0) // peer address, unused
	p = append(p, advFilterNone, extAdvTxPowerNoPreference, extAdvPHY1M, extAdvNoSecondarySkip, extAdvPHY1M, 0x00, 0x00)
	return p
}

// appendInterval appends an interval in the three bytes the extended commands carry it in.
func appendInterval(p []byte, interval uint16) []byte {
	return append(p, byte(interval), byte(interval>>8), 0)
}

// extAdvData builds the parameters of LE Set Extended Advertising Data: the set's handle, the operation that
// makes the payload the whole advertisement, and the payload at its own length, which the controller pads
// itself. Nothing is padded here, unlike the legacy command, whose parameters are of a fixed size.
func extAdvData(payload []byte) []byte {
	n := min(len(payload), advDataLen)
	p := make([]byte, 0, 4+n)
	p = append(p, extAdvHandle, extAdvDataFull, extAdvFragPref, byte(n))
	return append(p, payload[:n]...)
}

// extAdvEnable builds the parameters of LE Set Extended Advertising Enable for the one set: the set and
// whether it is on, with no duration and no limit on the number of events, so it stays on until it is turned
// off, the way the legacy enable behaves.
func extAdvEnable(on bool) []byte {
	v := byte(0)
	if on {
		v = 1
	}
	return []byte{v, 1, extAdvHandle, 0, 0, 0}
}
