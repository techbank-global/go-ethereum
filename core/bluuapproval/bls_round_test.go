package bluuapproval

import (
	blst "github.com/supranational/blst/bindings/go"
	"testing"
)

func TestBLSRoundProof(t *testing.T) {
	ctx := BLSRound{ChainID: 1, Epoch: 12}
	ctx.Genesis[0] = 1
	ctx.Randao[0] = 2
	var keys []*blst.SecretKey
	for i := 0; i < 12; i++ {
		ikm := make([]byte, 32)
		ikm[0] = byte(i + 1)
		sk := blst.KeyGen(ikm)
		keys = append(keys, sk)
		var v BLSValidator
		v.Index = uint64(i)
		copy(v.PublicKey[:], new(blst.P1Affine).From(sk).Compress())
		ctx.Eligible = append(ctx.Eligible, v)
	}
	selected, err := ctx.Committee(5)
	if err != nil {
		t.Fatal(err)
	}
	next := ctx
	next.Epoch++
	changed, err := next.Committee(5)
	if err != nil {
		t.Fatal(err)
	}
	if selected[0].Index == changed[0].Index && selected[1].Index == changed[1].Index && selected[2].Index == changed[2].Index {
		t.Fatal("expected distinct epoch draw")
	}
	tx := []byte{2, 7}
	authority := []byte{1, 42}
	msg := ctx.ApprovalMessage(tx, authority)
	votes := make([]BLSVote, 3)
	for i := range votes {
		v := selected[i]
		votes[i].Index = v.Index
		copy(votes[i].Signature[:], new(blst.P2Affine).Sign(keys[v.Index], msg[:], []byte(blsApprovalDST)).Compress())
	}
	verify := func(c BLSRound, tx, auth []byte, v []BLSVote) error { return c.VerifyRegular(5, 3, tx, auth, v) }
	if err := verify(ctx, tx, authority, votes); err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		name     string
		c        BLSRound
		tx, auth []byte
		votes    []BLSVote
	}{
		{"old epoch", next, tx, authority, votes}, {"different transaction", ctx, []byte{2, 8}, authority, votes}, {"different supernode proof", ctx, tx, []byte{1, 43}, votes}, {"no votes", ctx, tx, authority, nil}, {"duplicate vote", ctx, tx, authority, []BLSVote{votes[0], votes[1], votes[0]}},
	} {
		t.Run(v.name, func(t *testing.T) {
			if verify(v.c, v.tx, v.auth, v.votes) == nil {
				t.Fatal("incorrect approval accepted")
			}
		})
	}
	t.Run("ordinary Ethereum signing domain", func(t *testing.T) {
		v := append([]BLSVote(nil), votes...)
		copy(v[0].Signature[:], new(blst.P2Affine).Sign(keys[v[0].Index], msg[:], []byte("BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_")).Compress())
		if verify(ctx, tx, authority, v) == nil {
			t.Fatal("cross-domain signature accepted")
		}
	})
}
