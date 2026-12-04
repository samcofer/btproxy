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
	deadline time.Time // when the entry stops covering payloads; the zero time means never
}

// has reports whether payload is covered by an entry. Callers expire the table first.
func (d *dupe) has(payload []byte) bool {
	for i := range d.entries {
		if covered(d.entries[i].payload, payload) {
			return true
		}
	}
	return false
}

// add records payload until deadline. An entry that already covers it takes the later deadline instead of a
// second entry: the same advertisement heard again restarts its window rather than shadowing itself.
func (d *dupe) add(payload []byte, deadline time.Time) {
	for i := range d.entries {
		if covered(d.entries[i].payload, payload) {
			if deadline.After(d.entries[i].deadline) {
				d.entries[i].deadline = deadline
			}
			return
		}
	}
	d.entries = append(d.entries, dupeEntry{payload: bytes.Clone(payload), deadline: deadline})
}

// expire drops the entries whose window has passed, keeping an entry with no deadline, which was added as
// covered for good.
func (d *dupe) expire(now time.Time) {
	kept := d.entries[:0]
	for _, e := range d.entries {
		if e.deadline.IsZero() || now.Before(e.deadline) {
			kept = append(kept, e)
		}
	}
	for i := len(kept); i < len(d.entries); i++ {
		d.entries[i] = dupeEntry{} // let the payload go
	}
	d.entries = kept
}

// len reports how many entries the table holds, for the status file and the tests.
func (d *dupe) len() int { return len(d.entries) }

// covered reports whether stored is a prefix of payload. The other way round does not count: a longer
// advertisement already seen does not cover the shorter one that shares its start, because the shorter one
// carries its own last bytes.
func covered(stored, payload []byte) bool {
	return len(stored) <= len(payload) && bytes.Equal(stored, payload[:len(stored)])
}
