package bluuapproval

import (
	"bytes"
	"reflect"
	"testing"
)

func TestOrderedProofWire(t *testing.T) {
	p := OrderedProof{Regular: []BLSVote{{Index: 7, Signature: [96]byte{1}}, {Index: 9, Signature: [96]byte{2}}}}
	for i := range p.Super {
		p.Super[i].Index = byte(i)
		p.Super[i].Signature[0] = byte(i + 2)
	}
	raw, e := p.MarshalBinary()
	if e != nil {
		t.Fatal(e)
	}
	got, e := DecodeOrderedProof(raw, 2)
	if e != nil || !reflect.DeepEqual(got, p) {
		t.Fatalf("round trip: %v", e)
	}
	for _, v := range [][]byte{nil, raw[:len(raw)-1], append(bytes.Clone(raw), 0), append([]byte{99}, raw[1:]...)} {
		if _, e := DecodeOrderedProof(v, 2); e == nil {
			t.Fatal("malformed proof accepted")
		}
	}
	if _, e := DecodeOrderedProof(raw, 1); e == nil {
		t.Fatal("committee limit ignored")
	}
	p.Regular[1].Index = 7
	if _, e := p.MarshalBinary(); e == nil {
		t.Fatal("duplicate signer encoded")
	}
}

func FuzzOrderedProofWire(f *testing.F) {
	f.Add([]byte{})
	p := OrderedProof{Super: [3]Vote{{Index: 0}, {Index: 1}, {Index: 2}}, Regular: []BLSVote{{Index: 1}}}
	b, e := p.MarshalBinary()
	if e != nil {
		f.Fatal(e)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		p, e := DecodeOrderedProof(b, 64)
		if e != nil {
			return
		}
		canonical, e := p.MarshalBinary()
		if e != nil || !bytes.Equal(b, canonical) {
			t.Fatalf("noncanonical accepted proof: %v", e)
		}
	})
}
