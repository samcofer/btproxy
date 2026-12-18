package bleadv

import (
	"bytes"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/yuzi-co/btproxy/internal/ble"
)

// clock is a clock the test moves by hand.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// radio records the commands the scheduler makes, so a test can read back the order and the payloads.
type radio struct {
	calls   []string
	params  []uint16
	data    [][]byte
	enabled []bool

	failSetData error // when set, SetData fails with it

	// notify, when set, is called the first few times a payload is sent, so a test can wait for Run to reach
	// the radio without reading the recorded commands behind its back.
	notify func()
}

func (r *radio) SetParams(interval uint16) error {
	r.calls = append(r.calls, "params")
	r.params = append(r.params, interval)
	return nil
}

func (r *radio) SetData(payload []byte) error {
	r.calls = append(r.calls, "data")
	if r.notify != nil {
		r.notify()
	}
	if r.failSetData != nil {
		r.data = append(r.data, nil)
		return r.failSetData
	}
	r.data = append(r.data, bytes.Clone(payload))
	return nil
}

func (r *radio) SetEnabled(on bool) error {
	r.calls = append(r.calls, "enable")
	r.enabled = append(r.enabled, on)
	return nil
}

// onAir reports whether the last thing the radio was told is to advertise.
func (r *radio) onAir() bool {
	return len(r.enabled) > 0 && r.enabled[len(r.enabled)-1]
}

func (r *radio) reset() {
	r.calls, r.params, r.data, r.enabled = nil, nil, nil, nil
}

// fixture is a transmitter with a hand-moved clock and a recording radio.
type fixture struct {
	t     *Transmitter
	radio *radio
	clock *clock
}

func newFixture(t *testing.T, tune func(*Config)) *fixture {
	t.Helper()
	c := newClock()
	cfg := Config{Now: c.Now}
	if tune != nil {
		tune(&cfg)
	}
	r := &radio{}
	return &fixture{t: New(cfg, r), radio: r, clock: c}
}

// payload makes an advertisement from hex, which keeps the company ids of the tests readable.
func payload(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// mac parses an address an advertisement reports, which is the wire form the filters compare against.
func mac(t *testing.T, s string) uint64 {
	t.Helper()
	a, err := ble.ParseMAC(s)
	if err != nil {
		t.Fatalf("bad address %q: %v", s, err)
	}
	return a
}

// drain steps the scheduler until the queue is empty and the radio is idle, or the test runs out of patience.
func (f *fixture) drain(t *testing.T) {
	t.Helper()
	for i := 0; i < 1000; i++ {
		if f.t.Pending() == 0 && !f.radio.onAir() {
			return
		}
		f.clock.advance(time.Millisecond)
		f.t.step()
	}
	t.Fatalf("queue did not drain: pending=%d onAir=%v", f.t.Pending(), f.radio.onAir())
}

func TestAdvInterval(t *testing.T) {
	tests := []struct {
		in   time.Duration
		want uint16
	}{
		{5 * time.Millisecond, 0x20},  // below the floor, raised to it
		{20 * time.Millisecond, 0x20}, // 20 ms * 1.6 = 32
		{30 * time.Millisecond, 48},   // 30 * 1.6 = 48
		{100 * time.Millisecond, 160}, // 100 * 1.6 = 160
		{120 * time.Millisecond, 192}, // 120 * 1.6 = 192
		{MinInterval, 0x20},           // the clamps are exact at both ends
		{MaxInterval, maxAdvInterval}, // 10240 * 1.6 = 16384
		{time.Minute, maxAdvInterval}, // above the ceiling, capped
	}
	for _, tc := range tests {
		if got := advInterval(tc.in); got != tc.want {
			t.Errorf("advInterval(%v) = %#x, want %#x", tc.in, got, tc.want)
		}
	}
}

func TestAdvertiseRejectsEmptyPayload(t *testing.T) {
	f := newFixture(t, nil)
	if err := f.t.Advertise(Request{Payload: nil, Duration: time.Second}); !errors.Is(err, ErrEmptyPayload) {
		t.Fatalf("Advertise(nil) = %v, want ErrEmptyPayload", err)
	}
	if n := f.t.Pending(); n != 0 {
		t.Fatalf("queue holds %d bursts after a refused advertisement", n)
	}
}

func TestAdvertiseTruncatesLongPayload(t *testing.T) {
	f := newFixture(t, nil)
	long := make([]byte, 40)
	for i := range long {
		long[i] = 0x11
	}
	if err := f.t.Advertise(Request{Payload: long, Duration: time.Second}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	f.t.step()
	if len(f.radio.data) != 1 {
		t.Fatalf("radio got %d payloads, want 1", len(f.radio.data))
	}
	if got := len(f.radio.data[0]); got != MaxPayload {
		t.Fatalf("advertised %d bytes, want %d", got, MaxPayload)
	}
	// The caller's slice stays as it was: the scheduler copies what it sends.
	if len(long) != 40 {
		t.Fatalf("caller's payload changed to %d bytes", len(long))
	}
}

func TestAdvertiseCopiesPayload(t *testing.T) {
	f := newFixture(t, nil)
	p := payload(t, "3412aabb")
	if err := f.t.Advertise(Request{Payload: p, Duration: time.Second}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	p[2] = 0xff // the API reuses its frame buffer after the call
	f.t.step()
	if !bytes.Equal(f.radio.data[0], payload(t, "3412aabb")) {
		t.Fatalf("advertised %x, want 3412aabb", f.radio.data[0])
	}
}

func TestAdvertiseBurstLength(t *testing.T) {
	tests := []struct {
		name     string
		duration time.Duration
		repeat   int
		want     time.Duration
	}{
		{"one repeat", 200 * time.Millisecond, 1, 200 * time.Millisecond},
		{"three repeats", 200 * time.Millisecond, 3, 600 * time.Millisecond},
		{"no repeat still sends once", 200 * time.Millisecond, 0, 200 * time.Millisecond},
		{"short request raised to the minimum", 10 * time.Millisecond, 1, DefaultMinTx},
		{"negative repeat still sends once", 200 * time.Millisecond, -2, 200 * time.Millisecond},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, nil)
			if err := f.t.Advertise(Request{Payload: payload(t, "34120102"), Duration: tc.duration, Repeat: tc.repeat}); err != nil {
				t.Fatalf("Advertise: %v", err)
			}
			f.t.step()
			// The burst stays on air for its length; one millisecond short of it, it is still going.
			f.clock.advance(tc.want - time.Millisecond)
			f.t.step()
			if !f.radio.onAir() {
				t.Fatalf("advertising stopped before %v", tc.want)
			}
			f.clock.advance(time.Millisecond)
			f.t.step()
			if f.radio.onAir() {
				t.Fatalf("advertising still on after %v", tc.want)
			}
		})
	}
}

func TestAdvertiseSetsIntervalAsMinAndMax(t *testing.T) {
	f := newFixture(t, nil)
	if err := f.t.Advertise(Request{Payload: payload(t, "34120102"), Duration: 100 * time.Millisecond}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	f.t.step()
	if len(f.radio.params) != 1 || f.radio.params[0] != 160 {
		t.Fatalf("parameters %v, want [160]", f.radio.params)
	}
	// The three commands go out in the order the controller needs them, the payload before the start.
	want := []string{"params", "data", "enable"}
	if len(f.radio.calls) != len(want) {
		t.Fatalf("calls %v, want %v", f.radio.calls, want)
	}
	for i := range want {
		if f.radio.calls[i] != want[i] {
			t.Fatalf("calls %v, want %v", f.radio.calls, want)
		}
	}
}

func TestAdvertiseExtendsBurstOnAir(t *testing.T) {
	f := newFixture(t, nil)
	p := payload(t, "34120102")
	if err := f.t.Advertise(Request{Payload: p, Duration: 400 * time.Millisecond}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	f.t.step()
	f.clock.advance(300 * time.Millisecond)

	// The same payload again, from another call: a second call extends the burst rather than restarting it.
	if err := f.t.Advertise(Request{Payload: p, Duration: 400 * time.Millisecond}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	if n := f.t.Pending(); n != 1 {
		t.Fatalf("queue holds %d bursts, want the one on air", n)
	}
	f.clock.advance(300 * time.Millisecond) // 600 ms served, the burst now lasts 300+400 = 700 ms
	f.t.step()
	if !f.radio.onAir() {
		t.Fatal("advertising stopped at 600 ms, before the extended 700 ms")
	}
	if len(f.radio.enabled) != 1 {
		t.Fatalf("radio was told to start %d times, want 1: the burst was restarted", len(f.radio.enabled))
	}
	f.clock.advance(100 * time.Millisecond)
	f.t.step()
	if f.radio.onAir() {
		t.Fatal("advertising still on past the extended burst")
	}
}

func TestAdvertiseMergesIntoBackOfQueue(t *testing.T) {
	f := newFixture(t, nil)
	first, second := payload(t, "34120102"), payload(t, "34120304")
	if err := f.t.Advertise(Request{Payload: first, Duration: time.Second}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	if err := f.t.Advertise(Request{Payload: second, Duration: 200 * time.Millisecond}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	f.t.step() // the first burst takes the radio

	// The second payload is at the back, so a call for it extends that burst instead of queueing behind it.
	if err := f.t.Advertise(Request{Payload: second, Duration: 300 * time.Millisecond, Repeat: 2}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	if n := f.t.Pending(); n != 2 {
		t.Fatalf("queue holds %d bursts, want 2", n)
	}
	f.drain(t)
	if len(f.radio.data) != 2 {
		t.Fatalf("radio sent %d payloads, want 2", len(f.radio.data))
	}
	if got := len(f.radio.enabled); got != 4 { // start/stop per burst
		t.Fatalf("radio saw %d enable calls, want 4", got)
	}
}

func TestAdvertisePreemptsBurstOnAir(t *testing.T) {
	f := newFixture(t, nil)
	onAir, urgent := payload(t, "34120102"), payload(t, "3412ff00")
	if err := f.t.Advertise(Request{Payload: onAir, Duration: 2 * time.Second}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	f.t.step()
	f.clock.advance(50 * time.Millisecond)

	if err := f.t.Advertise(Request{Payload: urgent, Duration: time.Second}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	// The burst on air is cut to the preemption length counted from when it started, so that the payload
	// just asked for goes out within Preempt rather than after the two seconds it was given.
	f.clock.advance(DefaultPreempt - 50*time.Millisecond - time.Millisecond)
	f.t.step()
	if len(f.radio.data) != 1 {
		t.Fatalf("radio sent %d payloads before the preemption length, want the one on air", len(f.radio.data))
	}
	f.clock.advance(time.Millisecond)
	f.t.step()
	if len(f.radio.data) != 2 || !bytes.Equal(f.radio.data[1], urgent) {
		t.Fatalf("payloads sent %x, want the urgent one at the preemption length", f.radio.data)
	}
}

func TestStepDropsPayloadTheRadioRefuses(t *testing.T) {
	f := newFixture(t, nil)
	f.radio.failSetData = errors.New("controller said no")
	if err := f.t.Advertise(Request{Payload: payload(t, "34120102"), Duration: time.Second}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	f.t.step()
	if n := f.t.Pending(); n != 0 {
		t.Fatalf("queue holds %d bursts after a refused payload, want 0", n)
	}
	if f.radio.onAir() {
		t.Fatal("advertising was started for a payload the radio refused")
	}
}

func TestStepStartsWithNextBurstInQueue(t *testing.T) {
	f := newFixture(t, nil)
	a, b := payload(t, "34120102"), payload(t, "3412a0a2")
	for _, p := range [][]byte{a, b} {
		if err := f.t.Advertise(Request{Payload: p, Duration: 200 * time.Millisecond}); err != nil {
			t.Fatalf("Advertise: %v", err)
		}
	}
	f.t.step()
	// A burst with work behind it is cut to the preemption length, not left to its full 200 ms.
	f.clock.advance(DefaultPreempt)
	f.t.step()
	if !f.radio.onAir() {
		t.Fatal("advertising stopped between bursts instead of moving to the next one")
	}
	f.drain(t)
	if len(f.radio.data) != 2 || !bytes.Equal(f.radio.data[1], b) {
		t.Fatalf("payloads sent %x, want %x then %x", f.radio.data, a, b)
	}
}

func TestRunSendsAndStopsOnShutdown(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Tick = time.Millisecond })
	started := make(chan struct{})
	var once sync.Once
	f.radio.notify = func() { once.Do(func() { close(started) }) }
	if err := f.t.Advertise(Request{Payload: payload(t, "34120102"), Duration: 100 * time.Millisecond}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.t.Run(stop)
	}()
	select {
	case <-started: // Run reached the radio
	case <-time.After(5 * time.Second):
		close(stop)
		<-done
		t.Fatal("Run never sent the queued advertisement")
	}
	close(stop)
	<-done
	// Nothing may be left advertising after Run returns: the lamp would keep hearing a stale payload.
	if f.radio.onAir() {
		t.Fatal("Run left advertising on after stop")
	}
}

func TestAllowGatesOnLength(t *testing.T) {
	f := newFixture(t, nil)
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"empty", nil, false},
		{"one byte", []byte{0x02}, false},
		{"four bytes", []byte{0x02, 0x01, 0x34, 0x12}, false}, // below the minimum
		{"five bytes", []byte{0x02, 0x01, 0x34, 0x12, 0x08}, true},
		{"thirty-one bytes", bytes.Repeat([]byte{0x11}, MaxPayload), true},
		{"thirty-two bytes", bytes.Repeat([]byte{0x22}, MaxPayload+1), false}, // above the maximum
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := f.t.Allow(ble.Advert{Data: tc.data, RSSI: -60})
			if got != tc.want {
				t.Fatalf("Allow(%d bytes) = %v, want %v", len(tc.data), got, tc.want)
			}
		})
	}
}

// The payloads below are five bytes or more, the shortest the proxy forwards: a company id and something after
// it, which is all the integration can decode.

func TestAllowSuppressesPrefixWithinWindow(t *testing.T) {
	f := newFixture(t, nil)
	short := payload(t, "3412aabbcc")
	long := payload(t, "3412aabbccddee") // the same advertisement with more of its payload filled in

	if !f.t.Allow(ble.Advert{Data: short}) {
		t.Fatal("the first advertisement was dropped")
	}
	if f.t.Allow(ble.Advert{Data: long}) {
		t.Fatal("an advertisement starting with one already seen was forwarded")
	}
	f.clock.advance(DefaultIgnoreFor - time.Millisecond)
	if f.t.Allow(ble.Advert{Data: long}) {
		t.Fatal("forwarded again before the window passed")
	}
	// Being covered restarted the window, so the payload comes back only after another full window.
	f.clock.advance(DefaultIgnoreFor)
	if !f.t.Allow(ble.Advert{Data: long}) {
		t.Fatal("still suppressed after the window passed")
	}
}

func TestAllowKeepsLongAdvertisementFromCoveringShort(t *testing.T) {
	f := newFixture(t, nil)
	long := payload(t, "3412aabbccddee")
	short := payload(t, "3412aabbcc")
	if !f.t.Allow(ble.Advert{Data: long}) {
		t.Fatal("the first advertisement was dropped")
	}
	// The shorter one is a prefix of the longer, but it is not the same advertisement: it keeps its last bytes.
	if !f.t.Allow(ble.Advert{Data: short}) {
		t.Fatal("a shorter advertisement was hidden by a longer one already seen")
	}
}

func TestAllowExtendsWindowOnRepeat(t *testing.T) {
	f := newFixture(t, nil)
	p := payload(t, "3412aabbcc")
	if !f.t.Allow(ble.Advert{Data: p}) {
		t.Fatal("the first advertisement was dropped")
	}
	f.clock.advance(DefaultIgnoreFor - time.Second)
	if f.t.Allow(ble.Advert{Data: p}) {
		t.Fatal("forwarded a repeat inside the window")
	}
	// The repeat restarted the window, so it is still covered a moment before the original deadline was due.
	f.clock.advance(2 * time.Second)
	if f.t.Allow(ble.Advert{Data: p}) {
		t.Fatal("the window did not restart on the repeat")
	}
	f.clock.advance(DefaultIgnoreFor)
	if !f.t.Allow(ble.Advert{Data: p}) {
		t.Fatal("still suppressed after the restarted window passed")
	}
}

func TestAllowUsesSetupWindow(t *testing.T) {
	f := newFixture(t, nil)
	f.t.Setup(time.Second, nil, nil)
	p := payload(t, "3412aabbcc")
	if !f.t.Allow(ble.Advert{Data: p}) {
		t.Fatal("the first advertisement was dropped")
	}
	f.clock.advance(time.Second)
	if !f.t.Allow(ble.Advert{Data: p}) {
		t.Fatal("the setup window was not the one applied")
	}
}

func TestAllowDefaultsWindowWithoutSetup(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.IgnoreFor = 2 * time.Second })
	p := payload(t, "3412aabbcc")
	if !f.t.Allow(ble.Advert{Data: p}) {
		t.Fatal("the first advertisement was dropped")
	}
	f.clock.advance(2 * time.Second)
	if !f.t.Allow(ble.Advert{Data: p}) {
		t.Fatal("the default ignore window was not applied")
	}
}

func TestAllowDropsIgnoredCompanyAndAddress(t *testing.T) {
	f := newFixture(t, nil)
	f.t.Setup(0, []uint16{0x1234}, []string{"AA:BB:CC:DD:EE:FF"})
	// The company id sits in the manufacturer-specific field, at bytes 2 and 3 of the payload, low byte first:
	// [0] the field's length, [1] the manufacturer-specific type, [2..3] the company id.
	byCID := payload(t, "0eff3412aabb") // company id 0x1234, ignored
	byMAC := payload(t, "0eff7856aabb") // company id 0x5678, allowed

	if f.t.Allow(ble.Advert{Data: byCID}) {
		t.Fatal("an advertisement of an ignored company id was forwarded")
	}
	if f.t.Allow(ble.Advert{Data: byMAC, Addr: mac(t, "aa:bb:cc:dd:ee:ff")}) {
		t.Fatal("an advertisement of an ignored address was forwarded")
	}
	if !f.t.Allow(ble.Advert{Data: byMAC, Addr: mac(t, "11:22:33:44:55:66")}) {
		t.Fatal("an advertisement of another address and company was dropped")
	}
}

func TestSetupClearsPayloadTable(t *testing.T) {
	f := newFixture(t, nil)
	p := payload(t, "3412aabbcc")
	if !f.t.Allow(ble.Advert{Data: p}) {
		t.Fatal("the first advertisement was dropped")
	}
	// The caller is starting over: it has just told the proxy what it sent, so nothing older is suppressed.
	f.t.Setup(0, nil, nil)
	if !f.t.Allow(ble.Advert{Data: p}) {
		t.Fatal("the payload table was not cleared by setup")
	}
}

func TestArmed(t *testing.T) {
	f := newFixture(t, nil)
	if f.t.Armed() {
		t.Fatal("a proxy no service was called on reports itself armed")
	}
	if err := f.t.Advertise(Request{Payload: payload(t, "34120102"), Duration: time.Second}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	if !f.t.Armed() {
		t.Fatal("an advertise call did not arm the proxy")
	}
	g := newFixture(t, nil)
	g.t.Setup(0, nil, nil)
	if !g.t.Armed() {
		t.Fatal("a setup call did not arm the proxy")
	}
}

// A full queue drops the oldest burst waiting behind the one on air, never the one on air, and keeps the newest.
func TestAdvertiseQueueStaysBounded(t *testing.T) {
	f := newFixture(t, nil)
	first := payload(t, "3412000000")
	if err := f.t.Advertise(Request{Payload: first, Duration: time.Second}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	f.t.step() // first is on air
	for i := range MaxQueue + 5 {
		if err := f.t.Advertise(Request{Payload: []byte{0x34, 0x12, byte(i), 1, 1}, Duration: time.Second}); err != nil {
			t.Fatalf("Advertise: %v", err)
		}
	}
	if got := f.t.Pending(); got != MaxQueue {
		t.Fatalf("%d bursts held, want %d", got, MaxQueue)
	}
	f.t.mu.Lock()
	head, second, last := f.t.queue[0].payload, f.t.queue[1].payload, f.t.queue[MaxQueue-1].payload
	f.t.mu.Unlock()
	if !bytes.Equal(head, first) {
		t.Fatalf("the burst on air was dropped: head %x", head)
	}
	if second[2] != 6 || last[2] != MaxQueue+4 {
		t.Fatalf("waiting %x .. %x, want the oldest dropped and the newest kept", second, last)
	}
}

// Whatever duration and repeat count a call asks for, the burst is capped, and a huge or negative figure
// neither overflows nor wraps around.
func TestAdvertiseCapsBurst(t *testing.T) {
	for _, tc := range []struct {
		name     string
		duration time.Duration
		repeat   int
		want     time.Duration
	}{
		{"huge repeat", 10 * time.Millisecond, 1 << 40, 10 * time.Second},
		{"huge duration", 1 << 62, 1 << 40, MaxBurst},
		{"negative duration", -time.Hour, 5, DefaultMinTx},
		{"negative repeat", 200 * time.Millisecond, -7, 200 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, nil)
			if err := f.t.Advertise(Request{Payload: payload(t, "3412010203"), Duration: tc.duration, Repeat: tc.repeat}); err != nil {
				t.Fatalf("Advertise: %v", err)
			}
			f.t.mu.Lock()
			got := f.t.queue[0].duration
			f.t.mu.Unlock()
			if got != tc.want {
				t.Fatalf("burst of %v, want %v", got, tc.want)
			}
		})
	}
}

// blockingRadio holds SetEnabled until released, standing in for a controller slow to answer.
type blockingRadio struct {
	radio
	entered chan struct{}
	release chan struct{}
}

func (r *blockingRadio) SetEnabled(on bool) error {
	r.entered <- struct{}{}
	<-r.release
	return r.radio.SetEnabled(on)
}

// While a radio command is outstanding, the advertisement path and new requests go on: neither waits for the
// controller.
func TestRadioCommandsDoNotBlockScanner(t *testing.T) {
	r := &blockingRadio{entered: make(chan struct{}, 1), release: make(chan struct{})}
	tr := New(Config{}, r)
	if err := tr.Advertise(Request{Payload: payload(t, "3412010203"), Duration: time.Second}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	done := make(chan struct{})
	go func() { defer close(done); tr.step() }() // blocks in SetEnabled(true)
	<-r.entered
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		tr.Allow(ble.Advert{Data: payload(t, "3412aabbcc")})
		_ = tr.Advertise(Request{Payload: payload(t, "3412ddeeff"), Duration: time.Second})
		tr.Pending()
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("Allow or Advertise waited for the radio")
	}
	close(r.release)
	<-done
	if got := tr.Pending(); got != 2 {
		t.Fatalf("%d bursts held, want the one on air and the one queued meanwhile", got)
	}
}

// A request for the payload of a burst being stopped queues a burst of its own rather than merging into the
// one on its way out.
func TestAdvertiseDoesNotMergeIntoStoppingBurst(t *testing.T) {
	r := &blockingRadio{entered: make(chan struct{}, 1), release: make(chan struct{})}
	c := newClock()
	tr := New(Config{Now: c.Now}, r)
	p := payload(t, "3412010203")
	if err := tr.Advertise(Request{Payload: p, Duration: 100 * time.Millisecond}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	go tr.step()
	<-r.entered
	r.release <- struct{}{} // on air once start has recorded it, which the clock must not run ahead of
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		tr.mu.Lock()
		on := tr.st == advertising
		tr.mu.Unlock()
		if on {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the burst never went on air")
		}
	}
	c.advance(time.Second)
	done := make(chan struct{})
	go func() { defer close(done); tr.step() }() // the burst is over: SetEnabled(false)
	<-r.entered
	if err := tr.Advertise(Request{Payload: p, Duration: 100 * time.Millisecond}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	r.release <- struct{}{} // stopped
	// The same step goes on to start the new request, which only a burst of its own would.
	select {
	case <-r.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the request made while stopping was not started")
	}
	r.release <- struct{}{}
	<-done
	if got := tr.Pending(); got != 1 {
		t.Fatalf("%d bursts held after the stop, want the new request kept", got)
	}
}

// With nothing to send, Run waits for a request instead of ticking, and still sends one as soon as it comes.
func TestRunSleepsWhenIdle(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Tick = time.Millisecond })
	if f.t.busy() {
		t.Fatal("a new transmitter reports itself busy")
	}
	sent := make(chan struct{})
	var once sync.Once
	f.radio.notify = func() { once.Do(func() { close(sent) }) }
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { defer close(done); f.t.Run(stop) }()
	time.Sleep(20 * time.Millisecond) // Run is waiting on its kick
	if err := f.t.Advertise(Request{Payload: payload(t, "34120102"), Duration: 100 * time.Millisecond}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("Run never woke for the request")
	}
	close(stop)
	<-done
}
