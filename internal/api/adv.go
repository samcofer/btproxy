package api

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/yuzi-co/btproxy/internal/ble"
	"github.com/yuzi-co/btproxy/internal/bleadv"
)

// Home Assistant's ha-ble-adv integration drives lamps, fans and switches by having a Bluetooth proxy
// advertise packets copied from their remote control, and it was written against ESPHome's ble_adv_proxy
// component. The proxy speaks that component's contract itself, on the adapter it already serves: three
// services, called over ExecuteServiceRequest, that queue an advertisement or set the filters, and one event
// per advertisement heard that the integration decodes. Nothing about it is ESP32-specific.

const (
	// advEventService is the event fired for every advertisement the proxy hears, and the one the
	// integration subscribes to. Home Assistant fires it as it is named here: esphome.<name>.
	advEventService = "esphome.ble_adv.raw_adv"

	// The component's services, with the arguments it registers for them.
	svcSetupV0 = "setup_svc_v0" // the ignore rules: how long, which company ids, which addresses
	svcAdv     = "adv_svc"      // one advertisement, sent as the component's three repeats
	svcAdvV1   = "adv_svc_v1"   // one advertisement, with the repeat count and the payloads to ignore

	// advRepeats is how many advertisements one adv_svc call becomes, the component's REPEAT_NB. The
	// duration it is given covers all of them, so each is advertised for a third of it.
	advRepeats = 3
)

// ServiceArgType values from api.proto. A call carries its arguments positionally, so the types matter only
// when the proxy reads them and when Home Assistant checks a call against them.
const (
	argBool uint32 = iota
	argInt
	argFloat
	argString
	argBoolArray
	argIntArray
	argFloatArray
	argStringArray
)

// advServiceArg is one argument of a service: its name and its type from api.proto.
type advServiceArg struct {
	name string
	typ  uint32
}

// advService is one service the proxy offers over the API, as the component registers it.
type advService struct {
	name string
	args []advServiceArg
}

// key is the service key, the same hash of the name the entities use: Home Assistant calls the service by the
// key it was listed with, and ESPHome derives both from the name.
func (s advService) key() uint32 { return entityKey(s.name) }

// info encodes ListEntitiesServicesResponse. The services go between the entities and ListEntitiesDone.
func (s advService) info() (uint32, []byte) {
	var m enc
	m.str(1, s.name)
	m.fixed32(2, s.key())
	for _, a := range s.args {
		var e enc
		e.str(1, a.name)
		e.uint(2, uint64(a.typ))
		m.msg(3, e.b)
	}
	return msgListEntitiesServicesResponse, m.b
}

// advServices are the services of the component, in the order it registers them. The argument names and types
// are the integration's: it fills a call from these, by name, and the order below is the order of the values
// in the call.
var advServices = []advService{
	{name: svcSetupV0, args: []advServiceArg{
		{"ignored_duration", argFloat},
		{"ignored_cids", argFloatArray},
		{"ignored_macs", argStringArray},
	}},
	{name: svcAdv, args: []advServiceArg{
		{"raw", argString},
		{"duration", argFloat},
	}},
	{name: svcAdvV1, args: []advServiceArg{
		{"raw", argString},
		{"duration", argFloat},
		{"repeat", argFloat},
		{"ignored_advs", argStringArray},
		{"ignored_duration", argFloat},
	}},
}

// find returns the service with key, if the proxy offers it.
func findAdvService(key uint32) (advService, bool) {
	for _, s := range advServices {
		if s.key() == key {
			return s, true
		}
	}
	return advService{}, false
}

// callArg is one argument of an ExecuteServiceRequest as it arrived. An argument is typed by the service, but
// it arrives as one of a few shapes, so the shapes are kept side by side and the service reads the one it
// declares: taking a string argument as a float would otherwise be a silent nothing.
type callArg struct {
	f  float32   // float_
	s  string    // string_
	fs []float32 // float_array
	ss []string  // string_array
}

// decExecuteService decodes an ExecuteServiceRequest into the key of the service called and its arguments, in
// order. call_id and return_response are not read: the services here answer nothing, and a client that asks
// for a response is answered by silence, as the component answers.
func decExecuteService(b []byte) (key uint32, args []callArg, err error) {
	fs, err := fields(b)
	if err != nil {
		return 0, nil, err
	}
	for _, f := range fs {
		switch f.num {
		case 1:
			key = uint32(f.v)
		case 2:
			a, err := decCallArg(f.data)
			if err != nil {
				return 0, nil, err
			}
			args = append(args, a)
		}
	}
	return key, args, nil
}

// decCallArg decodes one ExecuteServiceArgument. Only the shapes the ble_adv services take are read; an int or
// a bool argument, which none of them declares, is left alone.
func decCallArg(b []byte) (callArg, error) {
	var a callArg
	fs, err := fields(b)
	if err != nil {
		return a, err
	}
	for _, f := range fs {
		switch f.num {
		case 3: // float_
			a.f = math.Float32frombits(uint32(f.v))
		case 4: // string_
			a.s = string(f.data)
		case 8: // float_array, unpacked as api.proto asks, packed by clients that send it so
			switch {
			case f.data == nil:
				a.fs = append(a.fs, math.Float32frombits(uint32(f.v)))
			case len(f.data)%4 == 0:
				for i := 0; i < len(f.data); i += 4 {
					a.fs = append(a.fs, math.Float32frombits(binary.LittleEndian.Uint32(f.data[i:])))
				}
			default:
				return a, fmt.Errorf("float_array of %d bytes", len(f.data))
			}
		case 9: // string_array
			a.ss = append(a.ss, string(f.data))
		}
	}
	return a, nil
}

// num reads an argument as the number the service declares it to be, in the unit the component counts in
// (milliseconds and seconds are converted by the caller). NaN reads as zero, so that no conversion below meets
// it.
func num(args []callArg, i int) float64 {
	if i < len(args) && !math.IsNaN(float64(args[i].f)) {
		return float64(args[i].f)
	}
	return 0
}

// count turns a repeat count as the services carry it, a float, into an int: at least one, and at most a
// million, which the scheduler caps further, so that the conversion stays defined.
func count(v float64) int {
	return int(min(max(v, 1), 1e6))
}

// strs reads an argument as the strings the service declares it to be.
func strs(args []callArg, i int) []string {
	if i < len(args) {
		return args[i].ss
	}
	return nil
}

// floats reads an argument as the numbers the service declares it to be.
func floats(args []callArg, i int) []float32 {
	if i < len(args) {
		return args[i].fs
	}
	return nil
}

// text reads an argument as the string the service declares it to be.
func text(args []callArg, i int) string {
	if i < len(args) {
		return args[i].s
	}
	return ""
}

// millis turns the milliseconds a service is called with into a duration. Every duration the ble_adv services
// carry is in milliseconds: the component logs them as such and clamps the interval to 20..10240, bounds that
// are only meaningful in milliseconds, and Home Assistant fills the call from an interval configured as 10,
// meaning 10 ms. Taken as seconds, that is a 10 s advertising interval with a burst minutes long, which puts
// one packet on air where the component puts dozens, and a lamp that needs several to catch one stays dark.
// A negative value reads as zero, and the scheduler clamps the rest, which is where the interval's own limits
// live; the clamp here only keeps the conversion defined.
func millis(v float64) time.Duration {
	return time.Duration(min(max(v, 0), 1e9) * float64(time.Millisecond))
}

// executeService handles ExecuteServiceRequest: one call of a ble_adv service, by the key it was listed with.
// An unknown key is ignored, as an unknown switch or button key is.
func (c *client) executeService(f Frame) bool {
	key, args, err := decExecuteService(f.Payload)
	if err != nil {
		return c.bad(f.Type, err)
	}
	adv := c.s.adv
	if adv == nil {
		c.log.Debug("call for a service the proxy does not offer", "key", key)
		return true
	}
	svc, ok := findAdvService(key)
	if !ok {
		c.log.Debug("call for an unknown service", "key", key)
		return true
	}
	if len(args) != len(svc.args) {
		// Home Assistant sends every argument the service declares, a missing one included; a call that does
		// not is not one of these services, and reading what did arrive would send a lamp the wrong packet.
		c.log.Warn("service called with the wrong number of arguments",
			"service", svc.name, "args", len(args), "want", len(svc.args))
		return true
	}
	switch svc.name {
	case svcSetupV0:
		cids := make([]uint16, 0, len(floats(args, 1)))
		for _, v := range floats(args, 1) {
			if v >= 0 && v <= math.MaxUint16 { // NaN and the out of range are not a company id
				cids = append(cids, uint16(v))
			}
		}
		macs := strs(args, 2)
		adv.Setup(millis(num(args, 0)), cids, macs)
		c.log.Debug("advertisement filters set", "cids", len(cids), "macs", len(macs),
			"ignore_for", millis(num(args, 0)))
	case svcAdv:
		// The component turns a plain call into the repeated one: the duration covers the repeats.
		raw := text(args, 0)
		c.advertise(adv, raw, millis(num(args, 1))/advRepeats, advRepeats, []string{raw}, 0)
	case svcAdvV1:
		c.advertise(adv, text(args, 0), millis(num(args, 1)), count(num(args, 2)),
			strs(args, 3), millis(num(args, 4)))
	}
	return true
}

// advertise queues one advertisement for the radio. A payload that will not decode, or an empty one, is
// logged and dropped: the client is left alone, since a lamp that did not blink is better than a proxy that
// dropped the connection Home Assistant's other devices are using.
func (c *client) advertise(adv *bleadv.Transmitter, raw string, interval time.Duration, repeat int,
	ignored []string, ignoreFor time.Duration) {
	payload, err := decAdvPayload(raw)
	if err != nil {
		c.log.Warn("advertisement not sent", "err", err)
		return
	}
	var ignore [][]byte
	for _, s := range ignored {
		if p, err := decAdvPayload(s); err == nil && len(p) > 0 {
			ignore = append(ignore, p)
		}
	}
	if err := adv.Advertise(bleadv.Request{
		Payload: payload, Duration: interval, Repeat: repeat, Ignored: ignore, IgnoreFor: ignoreFor,
	}); err != nil {
		c.log.Warn("advertisement not queued", "len", len(payload), "err", err)
		return
	}
	c.log.Debug("advertisement queued", "len", len(payload), "interval", interval, "repeat", repeat)
}

// fireAdvEvent tells the clients about an advertisement the ble_adv integration asked for. The scheduler
// decides what is worth telling: nothing before a service has been called, since no integration is listening
// yet, and nothing the proxy has just advertised itself, which is how a lamp's own advertisement, heard back,
// does not become the next thing the integration acts on.
func (s *Server) fireAdvEvent(a ble.Advert) {
	adv := s.adv
	if adv == nil || !adv.Armed() || !adv.Allow(a) {
		return
	}
	ev := encAdvEvent(a)
	s.fanOut(func(c *client) {
		if c.setUp() && c.servicesSubscribed {
			c.send(msgHomeassistantActionRequest, ev)
		}
	})
}

// subscribeHAServices handles SubscribeHomeassistantServicesRequest, the client asking for the events the
// proxy fires. As ESPHome does, only the clients that asked get them: Home Assistant asks on every connection,
// and a client that did not would only have to throw them away.
func (c *client) subscribeHAServices(Frame) bool {
	c.s.mu.Lock()
	c.servicesSubscribed = true
	c.s.mu.Unlock()
	c.log.Debug("home assistant services subscribed")
	return true
}

// encAdvEvent encodes HomeassistantActionRequest for an advertisement heard: the event the integration
// decodes, with the payload as upper case hex and the address it came from in the form it compares against its
// ignore list.
func encAdvEvent(a ble.Advert) []byte {
	var m enc
	m.str(1, advEventService)
	for _, kv := range [2][2]string{
		{"raw", strings.ToUpper(hex.EncodeToString(a.Data))},
		{"orig", ble.FormatMAC(a.Addr)},
	} {
		var e enc
		e.str(1, kv[0])
		e.str(2, kv[1])
		m.msg(2, e.b)
	}
	m.bool(5, true) // is_event: Home Assistant fires the bus event instead of calling a service
	return m.b
}

// decAdvPayload decodes a payload as the services carry it: hex, upper or lower case, with or without the
// separators a device address or a copied packet comes with. An odd length or a stray character is an error,
// not a shorter packet: half a packet would advertise nonsense.
func decAdvPayload(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		switch r {
		case ' ', ':', '-', '_', '.':
			return -1
		}
		return r
	}, s)
	if s == "" {
		return nil, fmt.Errorf("empty advertisement")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("advertisement is not hex: %w", err)
	}
	return b, nil
}
