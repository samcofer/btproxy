// Package bleadv paces BLE advertisements for Home Assistant's ha-ble-adv integration: raw advertisements
// arrive through the API, wait in one queue, and go out one burst at a time through a Radio that drives the
// controller.
//
// The scheduling mirrors ESPHome's ble_adv_proxy component, which the integration was written against. A burst
// lasts at least MinTx and is cut short to Preempt when another advertisement waits, an advertisement identical
// to the one already queued or on air merges into it instead of queueing, and the advertising interval follows
// the requested duration. The payloads the proxy sends are also kept in a table of advertisements not to
// forward, so that Home Assistant does not hear the proxy's own advertising come back to it.
package bleadv

import (
	"bytes"
	"sync"
	"time"

	"github.com/yuzi-co/btproxy/internal/ble"
)

// MaxPayload is the longest payload a legacy advertisement holds, and so the longest the proxy sends. Longer
// payloads are truncated, as ESPHome truncates them, not refused: a lamp's advertisement keeps its useful part.
const MaxPayload = 31

// minViable is the shortest advertisement worth forwarding: two length/type pairs, enough to hold a company id
// and a payload. The component drops shorter ones, which carry nothing the integration can decode.
const minViable = 5

// The advertising interval is clamped to 20 ms..10.24 s before the factor, as the component clamps it, and
// set to interval*1.6 in the controller's 0.625 ms units, which leaves the scanner a window of its own. A
// codec asking for 10 ms is therefore sent at 20 ms * 1.6 = 0x20, the same as the component sends it.
const (
	MinInterval = 20 * time.Millisecond
	MaxInterval = 10240 * time.Millisecond

	intervalFactor = 1.6
	minAdvInterval = 0x20   // 20 ms
	maxAdvInterval = 0x4000 // 10.24 s
)

// Defaults for Config. The two burst lengths are the component's 120 ms, and the ignore window is the 20 s it
// keeps a sent payload from being forwarded back.
const (
	DefaultMinTx     = 120 * time.Millisecond
	DefaultPreempt   = 120 * time.Millisecond
	DefaultIgnoreFor = 20 * time.Second
	DefaultTick      = 5 * time.Millisecond
)

// ErrEmptyPayload is returned for an advertisement with no payload at all, which the controller cannot send.
var ErrEmptyPayload = errEmptyPayload{}

type errEmptyPayload struct{}

func (errEmptyPayload) Error() string { return "bleadv: empty advertisement payload" }

// Logger reports what the scheduler could not do. A nil Logger keeps it quiet.
type Logger interface {
	Warn(msg string, kv ...any)
	Debug(msg string, kv ...any)
}

// Radio is the controller side of advertising: the three commands one burst needs, in the order they are
// called. Interval is in Bluetooth's 0.625 ms units and is set as both the minimum and the maximum, so the
// controller does not stretch the schedule on its own. Every call is made from the goroutine running Run, one
// burst at a time, and should return once the command is complete.
type Radio interface {
	// SetParams sets the advertising parameters, with the legacy, non-connectable advertising the payloads
	// here are made for.
	SetParams(interval uint16) error
	// SetData sets the payload advertised from now on.
	SetData(payload []byte) error
	// SetEnabled starts or stops advertising.
	SetEnabled(on bool) error
}

// Request is one adv_svc_v1 call: an advertisement to send, and the payloads not to forward when heard back.
type Request struct {
	Payload  []byte        // the advertisement; longer than MaxPayload is truncated
	Duration time.Duration // the advertising interval asked for, clamped to MinInterval..MaxInterval
	Repeat   int           // how many advertisements; below one counts as one
	Ignored  [][]byte      // payloads not to forward when heard back, the one sent among them
	// IgnoreFor is how long the ignored payloads stay ignored. Zero takes Config.IgnoreFor: a caller that
	// omits it means to be ignored for the usual time, and taking zero literally would let the proxy hear its
	// own advertisement and hand it straight back.
	IgnoreFor time.Duration
}

// Config tunes the scheduler. The zero Config is usable: every field falls back to the component's default.
type Config struct {
	MinTx     time.Duration // shortest time a payload stays on air
	Preempt   time.Duration // the length a burst is cut to when another advertisement waits
	IgnoreFor time.Duration // default ignore window for payloads heard back
	Tick      time.Duration // how often Run checks its deadlines
	Log       Logger
	// Now is the clock the scheduler reads; nil uses time.Now. The tests set it.
	Now func() time.Time
}

// state is what the radio is doing. Advertising is either off or on: the commands are synchronous, so there is
// no window between asking for a burst and it being up.
type state uint8

const (
	idle state = iota
	advertising
)

// burst is one advertisement waiting its turn.
type burst struct {
	payload  []byte
	duration time.Duration // how long it stays on air
	interval time.Duration // the interval asked for, before the 1.6 factor
}

// Transmitter queues advertisements and puts them on air one at a time. It is safe for use from several
// goroutines: the API may take requests while the scanner delivers advertisements.
type Transmitter struct {
	cfg   Config
	radio Radio

	mu    sync.Mutex
	queue []burst
	st    state
	since time.Time     // when the burst on air started
	upto  time.Duration // and how long it lasts
	dupe  dupe          // payloads not forwarded, see Allow
	rules rules         // company ids and addresses never forwarded
	armed bool          // a service has been called: Home Assistant is using the proxy
}

// New makes a transmitter that sends through radio. Call Run to have it send.
func New(cfg Config, radio Radio) *Transmitter {
	if cfg.MinTx <= 0 {
		cfg.MinTx = DefaultMinTx
	}
	if cfg.Preempt <= 0 {
		cfg.Preempt = DefaultPreempt
	}
	if cfg.IgnoreFor <= 0 {
		cfg.IgnoreFor = DefaultIgnoreFor
	}
	if cfg.Tick <= 0 {
		cfg.Tick = DefaultTick
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Transmitter{cfg: cfg, radio: radio}
}

func (t *Transmitter) now() time.Time { return t.cfg.Now() }

func (t *Transmitter) log() Logger {
	if t.cfg.Log != nil {
		return t.cfg.Log
	}
	return nopLogger{}
}

type nopLogger struct{}

func (nopLogger) Warn(string, ...any)  {}
func (nopLogger) Debug(string, ...any) {}

// Run sends the queued advertisements until stop is closed, then stops advertising, so that a proxy being shut
// down does not leave a lamp's advertisement on air.
func (t *Transmitter) Run(stop <-chan struct{}) {
	tick := time.NewTicker(t.cfg.Tick)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			t.shutdown()
			return
		case <-tick.C:
			t.step()
		}
	}
}

// shutdown stops the burst on air. Called by Run as it returns.
func (t *Transmitter) shutdown() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.st != advertising {
		return
	}
	if err := t.radio.SetEnabled(false); err != nil {
		t.log().Warn("advertising not stopped", "err", err)
	}
	t.st = idle
	t.drop()
}

// step advances the schedule: ends the burst whose time is up, then starts the next one. Called by Run.
func (t *Transmitter) step() {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.dupe.expire(now)
	if t.st == advertising && now.Sub(t.since) >= t.upto {
		if err := t.radio.SetEnabled(false); err != nil {
			t.log().Warn("advertising not stopped", "err", err)
		}
		t.st = idle
		t.drop()
	}
	if t.st == idle && len(t.queue) > 0 {
		t.start(now)
	}
}

// start puts the head of the queue on air, or drops it if the radio will not take it: a payload the controller
// refuses would otherwise be retried forever. Called with mu held.
func (t *Transmitter) start(now time.Time) {
	b := t.queue[0]
	if err := t.radio.SetParams(advInterval(b.interval)); err != nil {
		t.log().Warn("advertising parameters not set", "err", err)
		t.drop()
		return
	}
	if err := t.radio.SetData(b.payload); err != nil {
		t.log().Warn("advertising data not set", "len", len(b.payload), "err", err)
		t.drop()
		return
	}
	if err := t.radio.SetEnabled(true); err != nil {
		t.log().Warn("advertising not started", "err", err)
		t.drop()
		return
	}
	// A burst with more work behind it is cut short, so the next payload goes out within Preempt.
	d := b.duration
	if len(t.queue) > 1 {
		d = min(d, t.cfg.Preempt)
	}
	t.since, t.upto, t.st = now, d, advertising
}

// drop removes the head of the queue. Called with mu held.
func (t *Transmitter) drop() {
	if len(t.queue) == 0 {
		return
	}
	t.queue[0] = burst{}
	t.queue = t.queue[1:]
}

// Advertise queues an advertisement, as one adv_svc_v1 call asks. Identical to the one at the back of the
// queue, it extends that burst instead of queueing another, and one that is already on air is kept up longer
// rather than stopped and started again. Otherwise the burst on air is cut to Preempt so the new payload goes
// out at once: a lamp is told to change state, not to wait behind whatever else was going out.
func (t *Transmitter) Advertise(r Request) error {
	if len(r.Payload) == 0 {
		return ErrEmptyPayload
	}
	payload := r.Payload
	if len(payload) > MaxPayload {
		payload = payload[:MaxPayload] // truncated, as the component truncates, not refused
	}
	payload = bytes.Clone(payload) // the frame that carried it is reused after the call

	total := max(t.cfg.MinTx, r.Duration*time.Duration(max(1, r.Repeat)))
	interval := min(max(r.Duration, MinInterval), MaxInterval)
	ignoreFor := r.IgnoreFor
	if ignoreFor <= 0 {
		ignoreFor = t.cfg.IgnoreFor
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	t.armed = true
	now := t.now()
	b := burst{payload: payload, duration: total, interval: interval}
	same := len(t.queue) > 0 && bytes.Equal(t.queue[len(t.queue)-1].payload, payload)
	switch {
	case same && len(t.queue) == 1 && t.st == advertising:
		// This payload is the one on air: keep it there, counting the time it has already served, rather
		// than stopping and restarting it.
		if keep := now.Sub(t.since) + total; keep > t.upto {
			t.upto = keep
		}
	case same:
		if n := len(t.queue) - 1; t.queue[n].duration < total {
			t.queue[n].duration = total
		}
	default:
		if t.st == advertising && t.upto > t.cfg.Preempt {
			t.upto = t.cfg.Preempt
		}
		t.queue = append(t.queue, b)
	}
	for _, ig := range r.Ignored {
		if len(ig) > 0 {
			t.dupe.add(ig, now.Add(ignoreFor))
		}
	}
	return nil
}

// Setup applies the ignore rules of setup_svc_v0: how long a payload heard back stays ignored, the company ids
// never forwarded, and the addresses never forwarded. It clears the payload table, as the component does: the
// caller is starting over and knows what it has sent.
func (t *Transmitter) Setup(ignoreFor time.Duration, cids []uint16, macs []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.armed = true
	if ignoreFor > 0 {
		t.rules.ignoreFor = ignoreFor
	}
	t.rules.cids = make(map[uint16]bool, len(cids))
	for _, id := range cids {
		t.rules.cids[id] = true
	}
	t.rules.macs = make(map[string]bool, len(macs))
	for _, mac := range macs {
		t.rules.macs[mac] = true
	}
	t.dupe = dupe{}
	t.log().Debug("advertisement filters set", "cids", len(cids), "macs", len(macs))
}

// Armed reports whether a service has been called, that is whether Home Assistant is using the proxy. Before
// that the proxy forwards nothing: a stream nobody asked for would only be load.
func (t *Transmitter) Armed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.armed
}

// Allow reports whether an advertisement heard should be forwarded to Home Assistant, and records it in the
// payload table. Advertisements too short or too long to be one of the integration's are dropped, as are those
// of an ignored company or address, and those seen within their window, which is how the proxy's own
// advertising is kept from coming back to the caller that asked for it.
func (t *Transmitter) Allow(a ble.Advert) bool {
	if len(a.Data) < minViable || len(a.Data) > MaxPayload {
		return false
	}
	cid := uint16(a.Data[3])<<8 | uint16(a.Data[2]) // the company id every ble_adv payload carries
	mac := ble.FormatMAC(a.Addr)

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.rules.cids[cid] || t.rules.macs[mac] {
		return false
	}
	now := t.now()
	// Before a setup call has said how long to ignore for, the default window applies; taking the zero
	// literally would ignore every repeat of the payload for the rest of the session.
	window := t.rules.ignoreFor
	if window <= 0 {
		window = t.cfg.IgnoreFor
	}
	t.dupe.expire(now)
	covered := t.dupe.has(a.Data)
	t.dupe.add(a.Data, now.Add(window)) // an entry already covering it takes the later deadline
	return !covered
}

// Pending reports how many bursts are waiting, for the status file and the tests.
func (t *Transmitter) Pending() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.queue)
}

// rules are the advertisements never forwarded, from setup_svc_v0.
type rules struct {
	ignoreFor time.Duration // zero until Setup, see Allow
	cids      map[uint16]bool
	macs      map[string]bool
}

// advInterval converts an advertising interval to the controller's 0.625 ms units. The upper bound is exact:
// MaxInterval*1.6/0.625 is maxAdvInterval, so the clamp only guards the arithmetic.
func advInterval(d time.Duration) uint16 {
	v := uint16(float32(d/time.Millisecond) * intervalFactor)
	return min(max(v, minAdvInterval), maxAdvInterval)
}
