package types

import (
	"bytes"
	"testing"

	"github.com/ethereum/go-ethereum/rlp"
)

func TestBluuBodyWire(t *testing.T) {
	for _, records := range [][][]byte{nil, {}, {{1, 2}, {3}}} {
		b := NewBlockWithHeader(&Header{}).WithBody(Body{Withdrawals: Withdrawals{}, BluuApprovalBundle: records})
		encoded, err := rlp.EncodeToBytes(b)
		if err != nil {
			t.Fatal(err)
		}
		var c Block
		if err := rlp.DecodeBytes(encoded, &c); err != nil {
			t.Fatal(err)
		}
		got := c.Body().BluuApprovalBundle
		if (got == nil) != (records == nil) || len(got) != len(records) {
			t.Fatalf("lost presence: %#v", got)
		}
		for i := range got {
			if !bytes.Equal(got[i], records[i]) {
				t.Fatal("lost proof")
			}
		}
	}
}
