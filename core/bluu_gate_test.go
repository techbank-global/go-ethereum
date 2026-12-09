package core

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
)

func TestHAOnlyForkBoundary(t *testing.T) {
	root := types.EmptyBluuBundleRoot
	h := &types.Header{Number: big.NewInt(1), Time: 10, ParentBeaconRoot: &root, Extra: []byte("unchanged")}
	config := &params.ChainConfig{BluuApproval: &params.BluuApprovalConfig{Mode: params.BluuHAOnly, Time: 10}}
	plain := func() *types.Block { return types.NewBlockWithHeader(h) }
	body := types.Body{Withdrawals: types.Withdrawals{}, BluuApprovalBundle: [][]byte{}}
	expect := func(b *types.Block, ok bool) {
		if err := CheckBluuCarrier(config, b); (err == nil) != ok {
			t.Fatalf("%d/%d: %v", h.Number, h.Time, err)
		}
	}
	h.Time = 9
	expect(plain(), true)
	h.BluuApprovalRoot = &root
	expect(plain().WithBody(body), false)
	h.Time = 10
	expect(plain().WithBody(body), true)
	expect(plain(), false)
	h.BluuApprovalRoot = nil
	expect(plain().WithBody(body), false)
	expect(plain(), false)
	h.Number.SetInt64(0)
	expect(plain(), true)
	h.BluuApprovalRoot = &root
	expect(plain().WithBody(body), false)
}

func TestBluuRejectMissingCarrier(t *testing.T) {
	c := &params.ChainConfig{BluuApproval: &params.BluuApprovalConfig{}}
	b := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(1)})
	if CheckBluuCarrier(c, b) == nil {
		t.Fatal("missing carrier accepted")
	}
	root := common.Hash{1}
	h := b.Header()
	h.ParentBeaconRoot = &root
	h.Extra = types.BluuBundleRoot(nil).Bytes()
	empty := types.NewBlockWithHeader(h).WithBody(types.Body{BluuApprovalBundle: [][]byte{}})
	if err := CheckBluuCarrier(c, empty); err != nil {
		t.Fatal(err)
	}
	if CheckBluuCarrier(&params.ChainConfig{}, empty) == nil {
		t.Fatal("legacy chain accepted carrier")
	}
	h.Extra[0] ^= 1
	if CheckBluuCarrier(c, empty.WithSeal(h)) == nil {
		t.Fatal("accepted incorrect root")
	}
	if CheckBluuCarrier(c, empty.WithBody(types.Body{BluuApprovalBundle: [][]byte{{1}}})) == nil {
		t.Fatal("accepted surplus proof")
	}
	if CheckBluuCarrier(&params.ChainConfig{}, b) != nil {
		t.Fatal("legacy block rejected")
	}
}
