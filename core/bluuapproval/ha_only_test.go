package bluuapproval

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"testing"
)

func TestHAOnlyDomainVector(t *testing.T) {
	parent := [32]byte(bytes.Repeat([]byte{2}, 32))
	r := OrderedRules{HA: &HADomain{Parent: parent, Genesis: [32]byte(bytes.Repeat([]byte{1}, 32)), ChainID: 123456789}, RosterVersion: 12801}
	for i := range r.Super {
		r.Super[i] = [32]byte(bytes.Repeat([]byte{byte(i)}, 32))
	}
	if got := fmt.Sprintf("%x", r.SuperMessage([]byte("example binary envelope\x00"))); got != "37df92344ccb270731d388b5cc32647ee154b679cd026f9331cabdbb86675bc9" {
		t.Fatal(got)
	}
}
func TestHAOnlyBoundVotes(t *testing.T) {
	parent := [32]byte{5}
	r := OrderedRules{HA: &HADomain{Parent: parent, Genesis: [32]byte{1}, ChainID: 7}, RosterVersion: 3}
	var keys [3]ed25519.PrivateKey
	var votes [3]Vote
	for i := range keys {
		keys[i] = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i)}, 32))
		r.Super[i] = [32]byte(keys[i].Public().(ed25519.PublicKey))
	}
	raw := []byte{1, 3}
	d := r.SuperMessage(raw)
	for i, k := range keys {
		votes[i].Index = byte(i)
		copy(votes[i].Signature[:], ed25519.Sign(k, d[:]))
	}
	record := EncodeSuperProof(votes)
	verify := func(r OrderedRules, tx, p []byte) error { return r.VerifyBlockBundle([][]byte{tx}, [][]byte{p}) }
	if e := verify(r, raw, record); e != nil {
		t.Fatal(e)
	}
	for name, mutate := range map[string]func(*OrderedRules){"genesis": func(c *OrderedRules) { c.HA.Genesis[0]++ }, "chain": func(c *OrderedRules) { c.HA.ChainID++ }, "parent": func(c *OrderedRules) { c.HA.Parent[0]++ }, "version": func(c *OrderedRules) { c.RosterVersion++ }, "unused key": func(c *OrderedRules) { c.Super[4][0]++ }, "duplicate key": func(c *OrderedRules) { c.Super[4] = c.Super[0] }, "vacant signer": func(c *OrderedRules) { c.Super[1] = [32]byte{} }} {
		c := r
		d := *r.HA
		c.HA = &d
		mutate(&c)
		if verify(c, raw, record) == nil {
			t.Fatal(name)
		}
	}
	// Genesis storage need not have passed the possession precompile. An invalid
	// occupied slot is not a canonical roster, even when not one of the voters.
	weak := r
	weak.Super[4] = [32]byte{1}
	msg := weak.SuperMessage(raw)
	var weakVotes [3]Vote
	for i, k := range keys {
		weakVotes[i].Index = byte(i)
		copy(weakVotes[i].Signature[:], ed25519.Sign(k, msg[:]))
	}
	if verify(weak, raw, EncodeSuperProof(weakVotes)) == nil {
		t.Fatal("accepted weak occupied genesis key")
	}
	for _, proof := range [][]byte{record[:130], append(bytes.Clone(record), 0), append(bytes.Clone(record[:65]), record[:130]...), append(bytes.Clone(record[65:130]), record[:130]...)} {
		if verify(r, raw, proof) == nil {
			t.Fatal("noncanonical quorum")
		}
	}
	if verify(r, []byte{1, 4}, record) == nil {
		t.Fatal("transaction substitution")
	}
}
