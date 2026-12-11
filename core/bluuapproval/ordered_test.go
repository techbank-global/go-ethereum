package bluuapproval

import (
	"crypto/ed25519"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	blst "github.com/supranational/blst/bindings/go"
	"math/big"
	"sort"
	"testing"
)

func TestOrderedBLSWithSignedTransaction(t *testing.T) {
	r := OrderedRules{Round: BLSRound{ChainID: 123, Epoch: 12, Genesis: [32]byte{1}, Randao: [32]byte{2}}, Size: 5, Quorum: 3}
	var super [5]ed25519.PrivateKey
	for i := range super {
		seed := [32]byte{byte(i + 1)}
		super[i] = ed25519.NewKeyFromSeed(seed[:])
		copy(r.Super[i][:], super[i].Public().(ed25519.PublicKey))
	}
	var keys []*blst.SecretKey
	for i := 0; i < 12; i++ {
		seed := [32]byte{byte(i + 1)}
		key := blst.KeyGen(seed[:])
		keys = append(keys, key)
		v := BLSValidator{Index: uint64(i)}
		copy(v.PublicKey[:], new(blst.P1Affine).From(key).Compress())
		r.Round.Eligible = append(r.Round.Eligible, v)
	}
	wallet, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	to := common.Address{1}
	chain := big.NewInt(123)
	signed, err := types.SignNewTx(wallet, types.LatestSignerForChainID(chain), &types.DynamicFeeTx{ChainID: chain, To: &to, Gas: 21000, Value: big.NewInt(1), GasFeeCap: big.NewInt(2), GasTipCap: big.NewInt(1)})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := signed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var c OrderedProof
	d := r.SuperMessage(raw)
	for i := range c.Super {
		c.Super[i].Index = byte(i)
		copy(c.Super[i].Signature[:], ed25519.Sign(super[i], d[:]))
	}
	makeVotes := func(proof [3]Vote) []BLSVote {
		sel, e := r.Round.Committee(5)
		if e != nil {
			t.Fatal(e)
		}
		d := r.Round.ApprovalMessage(raw, EncodeSuperProof(proof))
		out := make([]BLSVote, 3)
		for i := range out {
			out[i].Index = sel[i].Index
			copy(out[i].Signature[:], new(blst.P2Affine).Sign(keys[sel[i].Index], d[:], []byte(blsApprovalDST)).Compress())
		}
		return out
	}
	c.Regular = makeVotes(c.Super)
	sort.Slice(c.Regular, func(i, j int) bool { return c.Regular[i].Index < c.Regular[j].Index })
	wire, err := c.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	c, err = DecodeOrderedProof(wire, r.Size)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Verify(raw, &c); err != nil {
		t.Fatal(err)
	}
	t.Run("unused roster slots are permitted but never count", func(t *testing.T) {
		vacancy := r
		vacancy.Super[4] = [32]byte{}
		var proof [3]Vote
		msg := vacancy.SuperMessage(raw)
		for i := range proof {
			proof[i].Index = byte(i)
			copy(proof[i].Signature[:], ed25519.Sign(super[i], msg[:]))
		}
		if err := vacancy.VerifySuper(raw, proof); err != nil {
			t.Fatal(err)
		}
		proof[2].Index = 4
		if vacancy.VerifySuper(raw, proof) == nil {
			t.Fatal("vacant seat was counted")
		}
	})
	t.Run("block bundle binds proof to signed bytes", func(t *testing.T) {
		if err := r.VerifyBlockBundle([][]byte{raw}, [][]byte{wire}); err != nil {
			t.Fatal(err)
		}
		changed := append([]byte(nil), raw...)
		changed[len(changed)-1] ^= 1
		if r.VerifyBlockBundle([][]byte{raw, changed}, [][]byte{wire, wire}) == nil {
			t.Fatal("accepted copied proof for different transaction")
		}
	})
	t.Run("missing certificate", func(t *testing.T) {
		if r.Verify(raw, nil) == nil {
			t.Fatal("accepted missing proof")
		}
	})
	t.Run("invalid super proof cannot be blessed by BLS votes", func(t *testing.T) {
		bad := c
		bad.Super[0].Signature[1] ^= 1
		bad.Regular = makeVotes(bad.Super)
		if r.Verify(raw, &bad) == nil {
			t.Fatal("accepted forged super proof")
		}
	})
	t.Run("different valid super quorum cannot reuse regular votes", func(t *testing.T) {
		bad := c
		bad.Super[2].Index = 3
		copy(bad.Super[2].Signature[:], ed25519.Sign(super[3], d[:]))
		if r.Verify(raw, &bad) == nil {
			t.Fatal("accepted votes for another super quorum")
		}
	})
	t.Run("next epoch rejects existing proof", func(t *testing.T) {
		next := r
		next.Round.Epoch++
		if next.Verify(raw, &c) == nil {
			t.Fatal("accepted prior epoch proof")
		}
	})
	t.Run("new roster version rejects prior proof even if keys are unchanged", func(t *testing.T) {
		next := r
		next.RosterVersion++
		if next.Verify(raw, &c) == nil {
			t.Fatal("accepted prior roster proof")
		}
	})
}
