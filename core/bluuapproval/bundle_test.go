package bluuapproval

import "testing"

func TestVerifyBlockBundle(t *testing.T) {
	r := OrderedRules{Size: 5, Quorum: 3}
	if err := r.VerifyBlockBundle(nil, nil); err != nil {
		t.Fatalf("empty block: %v", err)
	}
	for _, tc := range []struct {
		name        string
		txs, proofs [][]byte
	}{
		{"missing proof", [][]byte{{2, 1}}, nil},
		{"surplus proof", nil, [][]byte{{1}}},
		{"malformed proof", [][]byte{{2, 1}}, [][]byte{{1}}},
		{"truncated bundle", [][]byte{{2, 1}, {2, 2}}, [][]byte{{1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if r.VerifyBlockBundle(tc.txs, tc.proofs) == nil {
				t.Fatal("invalid bundle accepted")
			}
		})
	}
}
