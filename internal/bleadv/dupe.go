package bleadv

import (
	"bytes"
	"time"
)

// dupe is the table of payloads heard within their ignore window, either because the proxy sent them itself or
// because they arrived a moment ago. A payload counts as already seen when it starts with one already in the
// table: devices re-send the same advertisement with the tail changing, and the component treats that as the
// same advertisement, so the proxy does too.
type dupe struct {
	entries []dupeEntry
}

type dupeEntry struct {
	payload  []byte
	deadline time.Time // when the entry stops covering payloads
}

// has reports whether payload is covered by an entry whose window has not passed at now.
func (d *dupe) has(payload []byte, now time.Time) bool {
	for i := range d.entries {
		if live(d.entries[i], now) && covered(d.entries[i].payload, payload) {
			return true
		}
	}
	return false
}

// add records payload until deadline. An entry that already covers it takes the later deadline instead of a
// second entry: the same advertisement heard again restarts its window rather than shadowing itself. A full
// table first drops the entries whose window has passed at now, then the one closest to its deadline.
func (d *dupe) add(payload []byte, deadline, now time.Time) {
	for i := range d.entries {
		if covered(d.entries[i].payload, payload) {
			if !live(d.entries[i], now) || deadline.After(d.entries[i].deadline) {
				d.entries[i].deadline = deadline
			}
			return
		}
	}
	if len(d.entries) >= maxDupe {
		d.expire(now)
	}
	if len(d.entries) >= maxDupe {
		first := 0
		for i := range d.entries {
			if d.entries[i].deadline.Before(d.entries[first].deadline) {
				first = i
			}
		}
		d.entries[first] = d.entries[len(d.entries)-1]
		d.entries[len(d.entries)-1] = dupeEntry{}
		d.entries = d.entries[:len(d.entries)-1]
	}
	d.entries = append(d.entries, dupeEntry{payload: bytes.Clone(payload), deadline: deadline})
}

// expire drops the entries whose window has passed.
func (d *dupe) expire(now time.Time) {
	kept := d.entries[:0]
	for _, e := range d.entries {
		if live(e, now) {
			kept = append(kept, e)
		}
	}
	for i := len(kept); i < len(d.entries); i++ {
		d.entries[i] = dupeEntry{} // let the payload go
	}
	d.entries = kept
}

// live tells whether e still covers payloads at now.
func live(e dupeEntry, now time.Time) bool { return now.Before(e.deadline) }

// len reports how many entries the table holds, for the status file and the tests.
func (d *dupe) len() int { return len(d.entries) }

// covered reports whether stored is a prefix of payload. The other way round does not count: a longer
// advertisement already seen does not cover the shorter one that shares its start, because the shorter one
// carries its own last bytes.
func covered(stored, payload []byte) bool {
	return len(stored) <= len(payload) && bytes.Equal(stored, payload[:len(stored)])
}
