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
	if d.has([]byte{1, 2}) {
		t.Fatal("an empty table covers a payload")
	}
	d.add([]byte{1, 2}, now.Add(time.Second))
	if !d.has([]byte{1, 2, 3}) {
		t.Fatal("a payload starting with the stored one is not covered")
	}
	if d.has([]byte{1}) {
		t.Fatal("a shorter payload is covered by a longer stored one")
	}
	if got := d.len(); got != 1 {
		t.Fatalf("table holds %d entries, want 1", got)
	}
}

func TestDupeAddKeepsLaterDeadline(t *testing.T) {
	var d dupe
	now := time.Now()
	d.add([]byte{1, 2}, now.Add(time.Second))
	d.add([]byte{1, 2, 3}, now.Add(5*time.Second)) // a longer payload covering the same advertisement
	if got := d.len(); got != 1 {
		t.Fatalf("the table grew to %d entries, want the entry extended", got)
	}
	if got := d.entries[0].deadline; !got.Equal(now.Add(5 * time.Second)) {
		t.Fatalf("deadline %v, want the later one", got)
	}
	// An earlier deadline never shortens an entry: the payload stays covered as long as it was.
	d.add([]byte{1, 2}, now.Add(2*time.Second))
	if got := d.entries[0].deadline; !got.Equal(now.Add(5 * time.Second)) {
		t.Fatalf("deadline shortened to %v", got)
	}
}

func TestDupeExpires(t *testing.T) {
	var d dupe
	now := time.Now()
	d.add([]byte{1}, now.Add(time.Second))
	d.add([]byte{2}, now.Add(-time.Second)) // already due
	d.add([]byte{3}, time.Time{})           // no deadline: covered for good
	d.expire(now)
	if got := d.len(); got != 2 {
		t.Fatalf("table holds %d entries after expiry, want 2", got)
	}
	if !d.has([]byte{1}) || !d.has([]byte{3}) {
		t.Fatal("expiry dropped an entry that was still live")
	}
	if d.has([]byte{2}) {
		t.Fatal("expiry kept an entry that was due")
	}
}

func TestDupeExpireDropsPayloads(t *testing.T) {
	var d dupe
	d.add([]byte{1, 2, 3}, time.Now().Add(-time.Second))
	d.expire(time.Now())
	if d.entries != nil && cap(d.entries) > 0 && d.entries[:1][0].payload != nil {
		t.Fatal("expiry kept the payload of a dropped entry")
	}
}

func TestDupeAddCopiesPayload(t *testing.T) {
	var d dupe
	p := []byte{1, 2, 3}
	d.add(p, time.Now().Add(time.Minute))
	p[0] = 9 // the caller reuses its buffer
	if !bytes.Equal(d.entries[0].payload, []byte{1, 2, 3}) {
		t.Fatalf("stored payload changed to %x", d.entries[0].payload)
	}
}
