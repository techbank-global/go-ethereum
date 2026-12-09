package vm

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

func TestBluuPossessionKeyEncoding(t *testing.T) {
	// One y per torsion pair; test both signs, including noncanonical sign aliases.
	for _, s := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"} {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			t.Fatal("invalid test key")
		}
		for _, sign := range []byte{0, 128} {
			b[31] |= sign
			if bluuPossessionKey([32]byte(b)) {
				t.Fatal("invalid key accepted", s, sign)
			}
		}
	}
}

func TestBluuEd25519(t *testing.T) {
	p := BluuEd25519Verify{}
	priv := ed25519.NewKeyFromSeed(make([]byte, 32))
	pub := priv.Public().(ed25519.PublicKey)
	msg := make([]byte, 32)
	input := append(append(append([]byte{}, pub...), msg...), ed25519.Sign(priv, msg)...)
	check := func(input []byte, valid bool) {
		t.Helper()
		want := make([]byte, 32)
		if valid {
			want[31] = 1
		}
		got, err := p.Run(input)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("unexpected result %x (%v)", got, err)
		}
		if p.RequiredGas(input) != 10000 {
			t.Fatal("wrong gas")
		}
	}
	check(input, true)
	check(input[:127], false)
	check(append(bytes.Clone(input), 0), false)
	check(nil, false)
	for _, i := range []int{0, 32, 64, 127} {
		b := bytes.Clone(input)
		b[i] ^= 1
		check(b, false)
	}
}
