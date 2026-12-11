// Package approval is an isolated certificate verifier, not a wired Geth fork.
package bluuapproval

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

type Rules struct {
	ChainID, Activation uint64
	Round               uint64
	Randomness          [32]byte
	Genesis             [32]byte
	Super               [5][32]byte
	Regular             [10][32]byte
}
type Vote struct {
	Index     byte
	Signature [64]byte
}
type Certificate struct {
	Start, End     uint64
	Super, Regular [3]Vote
}

func (r Rules) message(domain string, tx []byte, anchor [32]byte, c Certificate, bind bool) [32]byte {
	h := sha256.New()
	h.Write([]byte(domain))
	var w [8]byte
	for _, n := range []uint64{r.ChainID, r.Activation, r.Round, c.Start, c.End} {
		binary.BigEndian.PutUint64(w[:], n)
		h.Write(w[:])
	}
	h.Write(r.Genesis[:])
	h.Write(r.Randomness[:])
	h.Write(anchor[:])
	digest := sha256.Sum256(tx)
	h.Write(digest[:])
	for _, p := range r.Super {
		h.Write(p[:])
	}
	for _, p := range r.Regular {
		h.Write(p[:])
	}
	if bind {
		for _, v := range c.Super {
			h.Write([]byte{v.Index})
			h.Write(v.Signature[:])
		}
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
func (r Rules) SuperMessage(tx []byte, anchor [32]byte, c Certificate) [32]byte {
	return r.message("bluu-super-approval/v1", tx, anchor, c, false)
}
func (r Rules) RegularMessage(tx []byte, anchor [32]byte, c Certificate) [32]byte {
	return r.message("bluu-regular-approval/v1", tx, anchor, c, true)
}
func (r Rules) Committee() ([5]byte, error) {
	return SelectRegular(r.ChainID, r.Genesis, r.Round, r.Randomness, r.Regular)
}
func (r Rules) Verify(tx []byte, anchor [32]byte, height uint64, c *Certificate) error {
	if height < r.Activation {
		return nil
	}
	if c == nil || len(tx) == 0 {
		return errors.New("missing approval proof")
	}
	if c.Start < r.Activation || c.End < c.Start || c.End-c.Start > 8 || height < c.Start || height > c.End {
		return errors.New("invalid approval height window")
	}
	seen := map[[32]byte]bool{}
	for _, set := range [][][32]byte{r.Super[:], r.Regular[:]} {
		for _, p := range set {
			if p == ([32]byte{}) || seen[p] {
				return errors.New("invalid pinned roster")
			}
			seen[p] = true
		}
	}
	upper := r.SuperMessage(tx, anchor, *c)
	for i, v := range c.Super {
		if int(v.Index) >= len(r.Super) || i > 0 && v.Index <= c.Super[i-1].Index || !ed25519.Verify(r.Super[v.Index][:], upper[:], v.Signature[:]) {
			return errors.New("invalid supernode proof")
		}
	}
	committee, err := r.Committee()
	if err != nil {
		return err
	}
	allowed := map[byte]bool{}
	for _, i := range committee {
		allowed[i] = true
	}
	lower := r.RegularMessage(tx, anchor, *c)
	for _, v := range c.Regular {
		if !allowed[v.Index] || !ed25519.Verify(r.Regular[v.Index][:], lower[:], v.Signature[:]) {
			return errors.New("invalid regular committee proof")
		}
		delete(allowed, v.Index)
	}
	return nil
}
