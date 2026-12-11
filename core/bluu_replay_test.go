package core

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/bluuapproval"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"math/big"
	"testing"
)

func TestBluuHistoricalContextRestart(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	c := *params.TestChainConfig
	z := uint64(0)
	c.CancunTime = &z
	c.ShanghaiTime = &z
	c.BlobScheduleConfig = params.DefaultBlobSchedule
	c.TerminalTotalDifficulty = big.NewInt(0)
	reg := common.Address{0x49}
	c.BluuApproval = &params.BluuApprovalConfig{Registry: reg, CommitteeSize: 2, Quorum: 1}
	gen := &Genesis{Config: &c, Alloc: types.GenesisAlloc{reg: {Balance: big.NewInt(0), Code: []byte{0}, Storage: map[common.Hash]common.Hash{{31: 10}: {31: 4}}}}}
	open := func(g *Genesis) *BlockChain {
		bc, err := NewBlockChain(db, g, beacon.New(ethash.NewFaker()), nil)
		if err != nil {
			t.Fatal(err)
		}
		return bc
	}
	bc := open(gen)
	root := common.Hash{2}
	h := &types.Header{ParentHash: bc.Genesis().Hash(), Number: big.NewInt(1), Time: 2, ParentBeaconRoot: &root}
	round := bluuapproval.BLSRound{Epoch: 5, Randao: common.Hash{3}}
	if err := bc.RegisterBluuContext(h.ParentHash, root, h.Time, round); err != nil {
		t.Fatal(err)
	}
	bc.Stop()
	bc = open(nil)
	defer bc.Stop()
	r, err := bc.BluuRules(h)
	if err != nil || r.Round.Epoch != 5 || r.RosterVersion != 4 {
		t.Fatalf("restart lost paired state: %v %+v", err, r)
	}
	for _, what := range []string{"beacon root", "execution parent", "child timestamp"} {
		b := types.CopyHeader(h)
		switch what {
		case "beacon root":
			b.ParentBeaconRoot[2]++
		case "execution parent":
			b.ParentHash[2]++
		case "child timestamp":
			b.Time++
		}
		if _, err = bc.BluuRules(b); err == nil {
			t.Errorf("reused paired context for wrong %s", what)
		}
	}
}
