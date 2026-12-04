package api

import (
	"bytes"
	"math"
	"testing"

	"github.com/yuzi-co/btproxy/internal/ble"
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
	dur.fixed32(3, math.Float32bits(0.25)) // duration, in seconds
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
	if got := num(args, 1); got != 0.25 {
		t.Errorf("duration = %v, want 0.25", got)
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
