package core

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/bluuapproval"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
)

func TestBluuBootstrapEvidenceExpiry(t *testing.T) {
	s, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatal(err)
	}
	seats := []bluuapproval.Seat{{Index: 1}, {Index: 2}, {Index: 3}}
	snapshot := bluuReadiness{identity: common.Hash{1}, live: seats, collector: true}
	for n := uint64(1); n <= 11; n++ {
		phase, err := readBluuPhase(s, n-1)
		if err != nil {
			t.Fatal(err)
		}
		var ids []uint16
		if n == 1 {
			ids = []uint16{1, 2, 3}
		}
		phase.advance(s, n, snapshot, ids)
		for i := range seats {
			seats[i].LastLiveness = 1
		}
		if n == 10 { // A registry-only refresh cannot revive expired local evidence.
			for i := range seats {
				seats[i].LastLiveness = 10
			}
		}
		got, err := readBluuPhase(s, n)
		if err != nil || (n <= 9 && got.streak != n) || (n >= 10 && (got.streak != 0 || got.floor != 11)) {
			t.Fatalf("block %d: %+v, %v", n, got, err)
		}
	}
}

func TestBluuBootstrapCarrier(t *testing.T) {
	c := &params.ChainConfig{BluuApproval: &params.BluuApprovalConfig{Mode: params.BluuHABootstrap}}
	root := types.EmptyBluuBundleRoot
	h := &types.Header{Number: big.NewInt(1), ParentBeaconRoot: &root, BluuApprovalRoot: &root}
	body := types.Body{Transactions: []*types.Transaction{types.NewTx(&types.LegacyTx{})}, BluuApprovalBundle: [][]byte{}}
	block := types.NewBlockWithHeader(h).WithBody(body)
	if err := CheckBluuCarrier(c, block); err != nil {
		t.Fatal(err)
	}
	body.BluuApprovalBundle = nil
	if CheckBluuCarrier(c, block.WithBody(body)) == nil {
		t.Fatal("missing bundle")
	}
	c.BluuApproval.Mode = params.BluuHADynamic
	if CheckBluuCarrier(c, block) == nil {
		t.Fatal("legacy bypass")
	}
}

func TestBluuBootstrapTurnover(t *testing.T) {
	db := state.NewDatabaseForTesting()
	s, err := state.New(types.EmptyRootHash, db)
	if err != nil {
		t.Fatal(err)
	}
	seats := []bluuapproval.Seat{{Index: 1}, {Index: 2}, {Index: 3}}
	snapshot := bluuReadiness{identity: common.Hash{1}, live: seats, collector: true}
	fork := params.Rules{IsEIP158: true}
	for n := uint64(1); n <= 20; n++ {
		phase, err := readBluuPhase(s, n-1)
		if err != nil {
			t.Fatal(err)
		}
		if phase.enforced() != (n >= 20) {
			t.Fatalf("wrong phase %d: %+v", n, phase)
		}
		var ids []uint16
		if n == 2 || n == 4 || n == 12 {
			ids = []uint16{1, 2, 3}
		}
		if n == 3 {
			snapshot.identity = common.Hash{2}
		}
		if n == 20 {
			snapshot.collector = false
		}
		phase.advance(s, n, snapshot, ids)
		for i := range ids {
			seats[i].LastLiveness = n
		}
		root, err := s.Commit(fork, n)
		if err != nil {
			t.Fatal(err)
		}
		s, err = state.New(root, db)
		if err != nil {
			t.Fatal(err)
		}
	}
	phase, err := readBluuPhase(s, 20)
	if err != nil || !phase.enforced() {
		t.Fatal("enforcement lost", err)
	}
}
