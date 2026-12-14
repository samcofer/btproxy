package bleadv

import (
	"bytes"
	"testing"
	"time"
)

func TestCovered(t *testing.T) {
	tests := []struct {
		name    string
		stored  []byte
		payload []byte
		want    bool
	}{
		{"identical", []byte{1, 2, 3}, []byte{1, 2, 3}, true},
		{"stored is the start", []byte{1, 2}, []byte{1, 2, 3, 4}, true},
		{"stored is longer", []byte{1, 2, 3}, []byte{1, 2}, false},
		{"same length, different tail", []byte{1, 2, 3}, []byte{1, 2, 9}, false},
		{"different start", []byte{9, 2, 3}, []byte{1, 2, 3}, false},
		{"empty stored", []byte{}, []byte{1}, true}, // every payload starts with nothing
		{"empty payload", []byte{1}, []byte{}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := covered(tc.stored, tc.payload); got != tc.want {
				t.Fatalf("covered(%x, %x) = %v, want %v", tc.stored, tc.payload, got, tc.want)
			}
		})
	}
}

func TestDupeAddsAndFinds(t *testing.T) {
	var d dupe
	now := time.Now()
	if d.has([]byte{1, 2}, now) {
		t.Fatal("an empty table covers a payload")
	}
	d.add([]byte{1, 2}, now.Add(time.Second), now)
	if !d.has([]byte{1, 2, 3}, now) {
		t.Fatal("a payload starting with the stored one is not covered")
	}
	if d.has([]byte{1}, now) {
		t.Fatal("a shorter payload is covered by a longer stored one")
	}
	if got := d.len(); got != 1 {
		t.Fatalf("table holds %d entries, want 1", got)
	}
}

func TestDupeAddKeepsLaterDeadline(t *testing.T) {
	var d dupe
	now := time.Now()
	d.add([]byte{1, 2}, now.Add(time.Second), now)
	d.add([]byte{1, 2, 3}, now.Add(5*time.Second), now) // a longer payload covering the same advertisement
	if got := d.len(); got != 1 {
		t.Fatalf("the table grew to %d entries, want the entry extended", got)
	}
	if got := d.entries[0].deadline; !got.Equal(now.Add(5 * time.Second)) {
		t.Fatalf("deadline %v, want the later one", got)
	}
	// An earlier deadline never shortens an entry: the payload stays covered as long as it was.
	d.add([]byte{1, 2}, now.Add(2*time.Second), now)
	if got := d.entries[0].deadline; !got.Equal(now.Add(5 * time.Second)) {
		t.Fatalf("deadline shortened to %v", got)
	}
}

// An entry whose window has passed covers nothing, before any expiry has run, and a payload heard again
// restarts it with the new deadline even if that is earlier than the old one.
func TestDupeWindowPasses(t *testing.T) {
	var d dupe
	now := time.Now()
	d.add([]byte{1}, now.Add(time.Second), now)
	later := now.Add(2 * time.Second)
	if d.has([]byte{1}, later) {
		t.Fatal("an entry covers a payload after its window")
	}
	d.add([]byte{1}, later.Add(500*time.Millisecond), later)
	if !d.has([]byte{1}, later) {
		t.Fatal("a payload heard again after its window is not covered anew")
	}
}

func TestDupeExpires(t *testing.T) {
	var d dupe
	now := time.Now()
	d.add([]byte{1}, now.Add(time.Second), now)
	d.add([]byte{2}, now.Add(-time.Second), now) // already due
	d.expire(now)
	if got := d.len(); got != 1 {
		t.Fatalf("table holds %d entries after expiry, want 1", got)
	}
	if !d.has([]byte{1}, now) {
		t.Fatal("expiry dropped an entry that was still live")
	}
}

func TestDupeExpireDropsPayloads(t *testing.T) {
	var d dupe
	now := time.Now()
	d.add([]byte{1, 2, 3}, now.Add(-time.Second), now)
	d.expire(now)
	if d.entries != nil && cap(d.entries) > 0 && d.entries[:1][0].payload != nil {
		t.Fatal("expiry kept the payload of a dropped entry")
	}
}

func TestDupeAddCopiesPayload(t *testing.T) {
	var d dupe
	p := []byte{1, 2, 3}
	now := time.Now()
	d.add(p, now.Add(time.Minute), now)
	p[0] = 9 // the caller reuses its buffer
	if !bytes.Equal(d.entries[0].payload, []byte{1, 2, 3}) {
		t.Fatalf("stored payload changed to %x", d.entries[0].payload)
	}
}

// A full table makes room by dropping what has expired, then the entry closest to its deadline, and never
// grows past maxDupe however many distinct payloads arrive.
func TestDupeStaysBounded(t *testing.T) {
	var d dupe
	now := time.Now()
	for i := range maxDupe {
		d.add([]byte{byte(i >> 8), byte(i), 0xaa}, now.Add(time.Minute+time.Duration(i)*time.Millisecond), now)
	}
	d.add([]byte{0xff, 0xff, 0xbb}, now.Add(2*time.Minute), now)
	if got := d.len(); got != maxDupe {
		t.Fatalf("table holds %d entries, want %d", got, maxDupe)
	}
	if d.has([]byte{0, 0, 0xaa}, now) {
		t.Fatal("the entry closest to its deadline was kept")
	}
	if !d.has([]byte{0xff, 0xff, 0xbb}, now) || !d.has([]byte{0, 1, 0xaa}, now) {
		t.Fatal("a full table lost the new entry or a later one")
	}
	// With expired entries in it, those go first.
	later := now.Add(time.Minute + 10*time.Millisecond) // the first ten have passed
	d.add([]byte{0xee, 0xee, 0xcc}, later.Add(time.Minute), later)
	if got := d.len(); got != maxDupe-9 {
		t.Fatalf("table holds %d entries after the expired ones went, want %d", got, maxDupe-9)
	}
}
