package bluuapproval

import "testing"

func TestRoundCommittee(t *testing.T) {
	var genesis, checkpoint [32]byte
	genesis[0], checkpoint[0] = 1, 2
	var roster [10][32]byte
	for i := range roster {
		roster[i][0] = byte(i + 1)
	}
	c, err := SelectRegular(20261203, genesis, 8, checkpoint, roster)
	if err != nil {
		t.Fatal(err)
	}
	again, err := SelectRegular(20261203, genesis, 8, checkpoint, roster)
	if err != nil || c != again {
		t.Fatal("same round produced different committees")
	}
	seen := map[uint8]bool{}
	for _, i := range c {
		if i >= 10 || seen[i] {
			t.Fatal("invalid committee")
		}
		seen[i] = true
	}
	different := false
	for round := uint64(9); round < 20; round++ {
		next, e := SelectRegular(20261203, genesis, round, checkpoint, roster)
		if e != nil {
			t.Fatal(e)
		}
		different = different || next != c
	}
	if !different {
		t.Fatal("round did not affect selection")
	}
	roster[1] = roster[0]
	if _, e := SelectRegular(20261203, genesis, 8, checkpoint, roster); e == nil {
		t.Fatal("duplicate roster was accepted")
	}
	roster[1][0] = 2
	if _, e := SelectRegular(20261203, genesis, 8, [32]byte{}, roster); e == nil {
		t.Fatal("zero randomness was accepted")
	}
}
