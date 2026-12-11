package types

import (
	"bytes"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"math/big"
	"testing"
)

func TestBluuTaggedHeaderAcrossForks(t *testing.T) {
	z := uint64(0)
	root := common.Hash{1}
	h := Header{Number: big.NewInt(1), Difficulty: big.NewInt(0), BaseFee: big.NewInt(1), WithdrawalsHash: &root, BlobGasUsed: &z, ExcessBlobGas: &z, ParentBeaconRoot: &root, Extra: []byte("ordinary extra")}
	for _, fork := range []string{"Cancun", "Prague", "Amsterdam"} {
		if fork == "Prague" {
			h.RequestsHash = &root
		}
		if fork == "Amsterdam" {
			h.BlockAccessListHash = &root
			h.SlotNumber = &z
		}
		h.BluuApprovalRoot = nil
		native, e := rlp.EncodeToBytes(&h)
		if e != nil {
			t.Fatal(e)
		}
		elems, e := rlp.SplitListValues(native)
		if e != nil {
			t.Fatal(e)
		}
		ext := append([]byte{0xe1, 0xa0}, root[:]...)
		want, e := rlp.MergeListValues(append(elems, ext))
		if e != nil {
			t.Fatal(e)
		}
		h.BluuApprovalRoot = &root
		enc, e := rlp.EncodeToBytes(&h)
		if e != nil || !bytes.Equal(enc, want) || h.Hash() != crypto.Keccak256Hash(want) {
			t.Fatal(fork, "wire/hash", e)
		}
		var dec Header
		if e = rlp.DecodeBytes(want, &dec); e != nil || dec.Hash() != h.Hash() || dec.BluuApprovalRoot == nil || *dec.BluuApprovalRoot != root {
			t.Fatal(fork, e)
		}
		if e = rlp.DecodeBytes(native, &dec); e != nil || dec.BluuApprovalRoot != nil || dec.Hash() != crypto.Keccak256Hash(native) {
			t.Fatal(fork, "legacy", e)
		}
		for _, bad := range [][]byte{{0xc0}, {0xc1, 0x80}, append([]byte{0xe2, 0xa0}, append(root.Bytes(), 0x80)...)} {
			badwire, _ := rlp.MergeListValues(append(elems, bad))
			if rlp.DecodeBytes(badwire, &dec) == nil {
				t.Fatal(fork, "malformed extension")
			}
		}
	}
}
