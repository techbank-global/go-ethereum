package bluuapproval

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestOrderedApprovals(t *testing.T) {
	var r Rules
	r.ChainID = 20261203
	r.Activation = 100
	r.Genesis[0] = 1
	r.Round = 8
	r.Randomness[0] = 9
	var sk [15]ed25519.PrivateKey
	for i := range sk {
		pub, k, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		sk[i] = k
		if i < 5 {
			copy(r.Super[i][:], pub)
		} else {
			copy(r.Regular[i-5][:], pub)
		}
	}
	tx := []byte{2, 1, 2, 3}
	var anchor [32]byte
	anchor[0] = 7
	c := Certificate{Start: 110, End: 115}
	upper := r.SuperMessage(tx, anchor, c)
	for i := 0; i < 3; i++ {
		c.Super[i].Index = byte(i)
		copy(c.Super[i].Signature[:], ed25519.Sign(sk[i], upper[:]))
	}
	lower := r.RegularMessage(tx, anchor, c)
	committee, err := r.Committee()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		k := committee[i]
		c.Regular[i].Index = k
		copy(c.Regular[i].Signature[:], ed25519.Sign(sk[5+k], lower[:]))
	}
	t.Run("valid both tiers", func(t *testing.T) {
		if e := r.Verify(tx, anchor, 112, &c); e != nil {
			t.Fatal(e)
		}
	})
	t.Run("pre-fork transaction", func(t *testing.T) {
		if e := r.Verify(tx, anchor, 99, nil); e != nil {
			t.Fatal(e)
		}
	})
	bad := []struct {
		name   string
		tx     []byte
		anchor [32]byte
		height uint64
		cert   *Certificate
	}{
		{"raw bypass", tx, anchor, 112, nil}, {"changed bytes", []byte{2, 1, 2, 4}, anchor, 112, &c}, {"different parent", tx, [32]byte{2}, 112, &c}, {"expired", tx, anchor, 116, &c},
	}
	wrong := c
	wrong.Super[0].Signature[0] ^= 1
	bad = append(bad, struct {
		name   string
		tx     []byte
		anchor [32]byte
		height uint64
		cert   *Certificate
	}{"bad authority", tx, anchor, 112, &wrong})
	dup := c
	dup.Regular[1] = dup.Regular[0]
	bad = append(bad, struct {
		name   string
		tx     []byte
		anchor [32]byte
		height uint64
		cert   *Certificate
	}{"duplicate regular", tx, anchor, 112, &dup})
	reordered := c
	reordered.Super[0], reordered.Super[1] = reordered.Super[1], reordered.Super[0]
	bad = append(bad, struct {
		name   string
		tx     []byte
		anchor [32]byte
		height uint64
		cert   *Certificate
	}{"regular not bound to authority proof", tx, anchor, 112, &reordered})
	for _, x := range bad {
		t.Run(x.name, func(t *testing.T) {
			if r.Verify(x.tx, x.anchor, x.height, x.cert) == nil {
				t.Fatal("invalid approval accepted")
			}
		})
	}
}
