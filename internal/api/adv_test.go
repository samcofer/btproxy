package api

import (
	"bytes"
	"math"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuzi-co/btproxy/internal/ble"
	"github.com/yuzi-co/btproxy/internal/bleadv"
	"github.com/yuzi-co/btproxy/internal/logx"
)

// TestAdvServices checks the service descriptions against api.proto. Home Assistant builds its calls from what
// is listed here: the name it looks up, the key it then calls, and the arguments in the order it fills them.
func TestAdvServices(t *testing.T) {
	sc := loadSchema(t)
	if len(advServices) != 3 {
		t.Fatalf("%d services, want the component's three", len(advServices))
	}
	for _, s := range advServices {
		typ, payload := s.info()
		if typ != msgListEntitiesServicesResponse {
			t.Errorf("%s: message %d, want %d", s.name, typ, msgListEntitiesServicesResponse)
		}
		args := make([]protoMsg, len(s.args))
		for i, a := range s.args {
			args[i] = protoMsg{name: "ListEntitiesServicesArgument", want: map[string]any{
				"name": a.name, "type": uint64(a.typ),
			}}
		}
		sc.check(t, protoMsg{name: "ListEntitiesServicesResponse", want: map[string]any{
			"name": s.name, "key": uint64(s.key()), "args": args,
		}}, payload)
	}
}

// TestAdvServiceKeys checks that every service is found by its own key, and only by it.
func TestAdvServiceKeys(t *testing.T) {
	seen := map[uint32]string{}
	for _, s := range advServices {
		k := s.key()
		if k != entityKey(s.name) {
			t.Errorf("%s: key %#08x, want the entity key %#08x", s.name, k, entityKey(s.name))
		}
		if other, dup := seen[k]; dup {
			t.Errorf("%s and %s share key %#08x", other, s.name, k)
		}
		seen[k] = s.name
		if got, ok := findAdvService(k); !ok || got.name != s.name {
			t.Errorf("findAdvService(%#08x) = %q, %v, want %q", k, got.name, ok, s.name)
		}
	}
	if _, ok := findAdvService(entityKey("adv_svc_v2")); ok {
		t.Error("a service the proxy does not offer was found")
	}
}

// TestEncAdvEvent checks the event Home Assistant fires for a heard advertisement: the name it subscribes to,
// the payload as upper case hex, the address in the form the integration compares against its ignore list.
func TestEncAdvEvent(t *testing.T) {
	sc := loadSchema(t)
	a := ble.Advert{Addr: 0x8C688BE089B5, Data: []byte{0x02, 0x01, 0x06, 0x1a, 0x02, 0xaa, 0xbb}}
	sc.check(t, protoMsg{name: "HomeassistantActionRequest", want: map[string]any{
		"service": advEventService,
		"data": []protoMsg{
			{name: "HomeassistantServiceMap", want: map[string]any{"key": "raw", "value": "0201061A02AABB"}},
			{name: "HomeassistantServiceMap", want: map[string]any{"key": "orig", "value": "8C:68:8B:E0:89:B5"}},
		},
		"is_event": uint64(1),
	}}, encAdvEvent(a))
}

// TestDecExecuteService checks a call of adv_svc_v1 as Home Assistant sends it: the key, then one argument per
// declared argument, in order, each typed as the service declares it.
func TestDecExecuteService(t *testing.T) {
	svc := advServices[2]
	if svc.name != svcAdvV1 {
		t.Fatalf("service %s, want %s", svc.name, svcAdvV1)
	}
	var arg enc
	arg.str(4, "0201061AFF4C000215") // raw
	raw := arg.b
	var dur enc
	dur.fixed32(3, math.Float32bits(10)) // duration, in milliseconds
	var rep enc
	rep.fixed32(3, math.Float32bits(3)) // repeat
	var ign enc
	ign.str(9, "0201061AFF4C000215") // one argument holds the whole array, as the schema declares it
	ign.str(9, "0201061AFF4C000216")

	var m enc
	m.fixed32(1, svc.key())
	// ignored_duration is 0, so its argument is an empty message: a repeated field entry still takes its place.
	var none enc
	for _, sub := range [][]byte{raw, dur.b, rep.b, ign.b, none.b} {
		m.msg(2, sub)
	}
	key, args, err := decExecuteService(m.b)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if key != svc.key() {
		t.Errorf("key %#08x, want %#08x", key, svc.key())
	}
	if len(args) != 5 {
		t.Fatalf("%d arguments, want 5", len(args))
	}
	if got := text(args, 0); got != "0201061AFF4C000215" {
		t.Errorf("raw = %q", got)
	}
	if got := num(args, 1); got != 10 {
		t.Errorf("duration = %v, want 10", got)
	}
	if got := num(args, 2); got != 3 {
		t.Errorf("repeat = %v, want 3", got)
	}
	if got := strs(args, 3); len(got) != 2 || got[0] != "0201061AFF4C000215" || got[1] != "0201061AFF4C000216" {
		t.Errorf("ignored_advs = %q", got)
	}
	if got := num(args, 4); got != 0 {
		t.Errorf("ignored_duration = %v, want 0", got)
	}
}

// TestDecCallArgArrays checks the two array shapes the services take, unpacked as api.proto declares them and
// packed, which is what a client library that ignores packed=false sends. A partial float is an error: it
// would otherwise become a company id nobody asked for.
func TestDecCallArgArrays(t *testing.T) {
	var unpacked enc
	unpacked.fixed32(8, math.Float32bits(1))
	unpacked.fixed32(8, math.Float32bits(0x1234))
	a, err := decCallArg(unpacked.b)
	if err != nil {
		t.Fatalf("unpacked: %v", err)
	}
	if len(a.fs) != 2 || a.fs[0] != 1 || a.fs[1] != 0x1234 {
		t.Errorf("unpacked floats = %v", a.fs)
	}

	packed := []byte{0, 0, 0x80, 0x3f, 0, 0, 0, 0x40} // 1.0 and 2.0, little endian
	var p enc
	p.bytes(8, packed)
	a, err = decCallArg(p.b)
	if err != nil {
		t.Fatalf("packed: %v", err)
	}
	if len(a.fs) != 2 || a.fs[0] != 1 || a.fs[1] != 2 {
		t.Errorf("packed floats = %v", a.fs)
	}

	var odd enc
	odd.bytes(8, []byte{0, 0, 0})
	if _, err := decCallArg(odd.b); err == nil {
		t.Error("a float_array of three bytes was accepted")
	}
}

// TestDecAdvPayload checks how a payload is read from a call: hex in either case, with the separators a copied
// packet or an address comes with, and an error for anything that is not a whole payload.
func TestDecAdvPayload(t *testing.T) {
	want := []byte{0x02, 0x01, 0x06}
	for _, s := range []string{"020106", "02:01:06", "02-01-06", "02 01 06", "02_01_06"} {
		got, err := decAdvPayload(s)
		if err != nil {
			t.Errorf("%q: %v", s, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%q = %x, want %x", s, got, want)
		}
	}
	for _, s := range []string{"", "02010", "zz", "0201 0g"} {
		if _, err := decAdvPayload(s); err == nil {
			t.Errorf("%q was accepted", s)
		}
	}
}

// advRadio records what the scheduler asks of the controller, standing in for the HCI advertiser.
type advRadio struct {
	mu       sync.Mutex
	params   []uint16      // the advertising interval of each burst, in the controller's 0.625 ms units
	payloads [][]byte      // the payload of each burst
	enabled  []bool        // every on/off the controller was asked for
	wake     chan struct{} // signalled, once per burst, when the radio has the payload
}

func (r *advRadio) SetParams(interval uint16) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.params = append(r.params, interval)
	return nil
}

func (r *advRadio) SetData(payload []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.payloads = append(r.payloads, bytes.Clone(payload))
	select {
	case r.wake <- struct{}{}:
	default:
	}
	return nil
}

func (r *advRadio) SetEnabled(on bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.enabled = append(r.enabled, on)
	return nil
}

func (r *advRadio) snapshot() (params []uint16, payloads [][]byte, enabled []bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]uint16(nil), r.params...), append([][]byte(nil), r.payloads...), append([]bool(nil), r.enabled...)
}

// serviceCall encodes an ExecuteServiceRequest for the ble_adv service with the given key, with one argument
// per value: a float32 or a string, in the shape the service declares for that position.
func serviceCall(key uint32, args ...any) []byte {
	var m enc
	m.fixed32(1, key)
	for _, a := range args {
		var arg enc
		switch v := a.(type) {
		case float32:
			arg.fixed32(3, math.Float32bits(v))
		case int:
			arg.fixed32(3, math.Float32bits(float32(v)))
		case string:
			arg.str(4, v)
		default:
			panic("serviceCall: unsupported argument type " + reflect.TypeOf(a).String())
		}
		m.msg(2, arg.b)
	}
	return m.b
}

// TestAdvServiceCallUnits drives a real adv_svc_v1 call from Home Assistant through the server to the radio,
// and checks the units the scheduler works in. Every duration these services carry is in milliseconds, as the
// component reads them: an interval of 10 means 10 ms, which is the interval an entry is configured with
// (measured on a Lamp Smart Pro lamp, the lampsmart_pro_v1/r2 codec of the fanlamp module, driven through
// the proxy). The component raises that to its 20 ms floor and multiplies by 1.6, so the controller is given 0x0020 in its 0.625 ms units; the proxy must arrive
// at the same figure. Read as seconds instead, the interval became 10 s and the burst ten minutes long, so a
// lamp asking for a burst of dozens of packets got one. The burst is duration*repeat = 600 ms either way in
// the request; only the unit makes it a burst.
func TestAdvServiceCallUnits(t *testing.T) {
	v1 := advServices[2]
	if v1.name != svcAdvV1 {
		t.Fatalf("service %s, want %s", v1.name, svcAdvV1)
	}
	radio := &advRadio{wake: make(chan struct{}, 4)}
	adv := bleadv.New(bleadv.Config{Log: logx.Discard()}, radio)
	go adv.Run(nil) // until the process ends; the burst under test ends on its own well before

	s := NewServer(Config{Name: "test", Adv: adv}, testAdapter{}, logx.Discard())
	// newClient starts the writer on the connection, as the server does for a client it has accepted, so the
	// connection has to be real; the other end is never read, the call below is handled in this goroutine.
	local, remote := net.Pipe()
	t.Cleanup(func() { local.Close(); remote.Close() })
	c := newClient(s, local, logx.Discard())
	c.hello = true // as after the HelloRequest: other messages before it close the connection

	// A 31-byte advertisement, the longest a legacy one carries and the length the codecs send. It is built
	// to that length rather than counted by hand, so the test cannot drift.
	raw := "0201061AFF6165" + strings.Repeat("B6", 31-7)
	if got := len(mustPayload(t, raw)); got != 31 {
		t.Fatalf("test payload is %d bytes, want 31", got)
	}
	if !c.handle(Frame{Type: msgExecuteServiceRequest, Payload: serviceCall(v1.key(), raw, 10, 60, raw, 0)}) {
		t.Fatal("the call was rejected")
	}

	// The scheduler starts the burst on its next tick; wait for the radio to have the payload.
	select {
	case <-radio.wake:
	case <-time.After(5 * time.Second):
		t.Fatal("the radio never received the payload")
	}
	params, payloads, _ := radio.snapshot()
	if len(params) != 1 {
		t.Fatalf("%d bursts started, want 1", len(params))
	}
	if got, payload := params[0], payloads[0]; got != 0x0020 || len(payload) != 31 {
		t.Errorf("interval %#06x, payload %d bytes; want 0x0020 (10 ms raised to the 20 ms floor, * 1.6), 31 bytes",
			got, len(payload))
	}

	// What the unit error changed is the length of the burst: duration*repeat. In milliseconds it is 600 ms,
	// and the controller is asked to stop within a second. Read as seconds it was 600 s, and nothing stopped
	// it in that time, which is the one packet on air where the lamp expected dozens.
	select {
	case <-stopped(radio):
	case <-time.After(2 * time.Second):
		_, _, enabled := radio.snapshot()
		t.Fatalf("burst still on air after 2 s; enabled = %v, want it stopped after 600 ms", enabled)
	}
}

// mustPayload decodes a hex payload the way a service call does, failing the test if it is not one.
func mustPayload(t *testing.T, s string) []byte {
	t.Helper()
	b, err := decAdvPayload(s)
	if err != nil {
		t.Fatalf("bad payload %q: %v", s, err)
	}
	return b
}

// stopped returns a channel that is closed once the radio has been told to advertise and then to stop.
func stopped(r *advRadio) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			_, _, enabled := r.snapshot()
			if len(enabled) >= 2 && !enabled[len(enabled)-1] {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	return done
}

// The ble_adv events go only to clients that asked for them with SubscribeHomeassistantServicesRequest, as
// ESPHome sends them.
func TestAdvEventsOnlyToSubscribers(t *testing.T) {
	adv := bleadv.New(bleadv.Config{}, &advRadio{wake: make(chan struct{}, 4)})
	adv.Setup(0, nil, nil) // armed, as after the integration's first call
	tc := startServer(t, testAdapter{}, withConfig(Config{Adv: adv}))
	s := tc.s
	waitFor(t, "hello", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		for c := range s.clients {
			return c.setUp()
		}
		return false
	})
	s.fireAdvEvent(ble.Advert{Addr: 1, Data: mustPayload(t, "0201061aff01")}) // not subscribed: not sent
	tc.send(msgSubscribeHAServicesRequest, nil)
	waitFor(t, "subscription", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		for c := range s.clients {
			return c.servicesSubscribed
		}
		return false
	})
	s.fireAdvEvent(ble.Advert{Addr: 2, Data: mustPayload(t, "0201061aff02")})
	fs := tc.expect(msgHomeassistantActionRequest)
	var raw string
	for _, f := range fs {
		if f.num == 2 {
			kv, _ := fields(f.data)
			if fieldText(kv, 1) == "raw" {
				raw = fieldText(kv, 2)
			}
		}
	}
	if raw != "0201061AFF02" {
		t.Fatalf("event raw %q, want the advertisement heard after the subscription", raw)
	}
}

// Numbers no client should send, NaN and the huge, neither panic nor overflow: the burst stays within the
// scheduler's cap.
func TestAdvServiceCallClampsNumbers(t *testing.T) {
	v1 := advServices[2]
	radio := &advRadio{wake: make(chan struct{}, 4)}
	adv := bleadv.New(bleadv.Config{Log: logx.Discard()}, radio)
	s := NewServer(Config{Name: "test", Adv: adv}, testAdapter{}, logx.Discard())
	local, remote := net.Pipe()
	t.Cleanup(func() { local.Close(); remote.Close() })
	c := newClient(s, local, logx.Discard())
	c.hello = true
	nan := float32(math.NaN())
	for _, call := range [][]any{
		{"0201061AFF01", nan, nan, "0201061AFF01", nan},
		{"0201061AFF02", float32(3e38), float32(3e38), "0201061AFF02", float32(-3e38)},
	} {
		if !c.handle(Frame{Type: msgExecuteServiceRequest, Payload: serviceCall(v1.key(), call...)}) {
			t.Fatal("the call was rejected")
		}
	}
	if got := adv.Pending(); got != 2 {
		t.Fatalf("%d bursts queued, want both calls", got)
	}
	setup := advServices[0]
	if !c.handle(Frame{Type: msgExecuteServiceRequest, Payload: serviceCall(setup.key(), nan, "x", "y")}) {
		t.Fatal("the setup call was rejected")
	}
}
