package psrpmsg

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// The GUIDs travel in .NET byte order: this header is the start of a
// pypsrp RUNSPACEPOOL_STATE message for pool 6dcfa456-1a33-43f8-9e47-07b3264a5fcc.
func TestMessageHeaderByteOrder(t *testing.T) {
	raw, _ := hex.DecodeString("0100000005100200" + "56a4cf6d331af8439e4707b3264a5fcc" + "00000000000000000000000000000000" + "efbbbf3c533e")
	m, err := Unmarshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if m.Destination != ToClient || m.Type != RunspacePoolState || hex.EncodeToString(m.RPID[:]) != "6dcfa4561a3343f89e4707b3264a5fcc" {
		t.Fatalf("header: %+v", m)
	}
	if string(m.Data) != "<S>" {
		t.Fatalf("BOM not dropped: %q", m.Data)
	}
	m.Data = append([]byte("\xef\xbb\xbf"), m.Data...)
	if !bytes.Equal(m.Marshal(), raw) {
		t.Fatal("Marshal is not the inverse of Unmarshal")
	}
}

func TestFragmentRoundTrip(t *testing.T) {
	f := Fragmenter{MaxSize: 64}
	var d Defragmenter
	msgs := [][]byte{{}, []byte("short"), bytes.Repeat([]byte("abcdefgh"), 100)}
	for _, m := range msgs {
		frags := f.Fragment(m)
		for _, fr := range frags[:len(frags)-1] {
			if len(fr) != 64 {
				t.Fatalf("fragment of %d bytes", len(fr))
			}
		}
		var got [][]byte
		for _, fr := range frags {
			out, err := d.Feed(fr)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, out...)
		}
		if len(got) != 1 || !bytes.Equal(got[0], m) {
			t.Fatalf("message of %d bytes came back as %d messages", len(m), len(got))
		}
	}
	// Several messages packed into shared blobs come back in order.
	blobs := f.Pack(msgs...)
	var got [][]byte
	for _, b := range blobs {
		out, err := d.Feed(b)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, out...)
	}
	if len(got) != len(msgs) || !bytes.Equal(got[2], msgs[2]) {
		t.Fatalf("packed: %d messages", len(got))
	}
}

func TestDefragmenterRejects(t *testing.T) {
	f := Fragmenter{MaxSize: 30}
	frags := f.Fragment(bytes.Repeat([]byte("x"), 40))
	var d Defragmenter
	if _, err := d.Feed(frags[1]); err == nil {
		t.Fatal("a middle fragment without its start was accepted")
	}
	if _, err := (&Defragmenter{}).Feed(frags[0][:10]); err == nil {
		t.Fatal("a truncated header was accepted")
	}
	small := Defragmenter{MaxMessage: 15}
	if _, err := small.Feed(frags[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := small.Feed(frags[1]); err == nil {
		t.Fatal("a message over MaxMessage was accepted")
	}
}

func FuzzDefragment(f *testing.F) {
	fr := Fragmenter{MaxSize: 40}
	for _, b := range fr.Pack([]byte("hello"), bytes.Repeat([]byte("y"), 90)) {
		f.Add(b)
	}
	junk := make([]byte, 64)
	rand.Read(junk)
	f.Add(junk)
	f.Fuzz(func(t *testing.T, b []byte) {
		d := Defragmenter{MaxMessage: 1 << 16}
		_, _ = d.Feed(b)
	})
}

// Many unfinished objects together may not hold more than one message's
// worth of memory.
func TestDefragmenterBoundsPendingObjects(t *testing.T) {
	d := Defragmenter{MaxMessage: 1000}
	frag := func(id uint64) []byte {
		b := make([]byte, fragmentHeader+400)
		binary.BigEndian.PutUint64(b, id)
		b[16] = 1 // start, no end
		binary.BigEndian.PutUint32(b[17:], 400)
		return b
	}
	var err error
	for id := range uint64(10) {
		if _, err = d.Feed(frag(id)); err != nil {
			break
		}
	}
	if err == nil {
		t.Fatal("ten unfinished objects of 400 bytes accepted with a 1000-byte limit")
	}
}
