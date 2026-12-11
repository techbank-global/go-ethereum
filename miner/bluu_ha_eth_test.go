package miner

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/beacon/engine"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/bluuapproval"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/txpool/legacypool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
)

func TestHAEthBuilderIndependentImport(t *testing.T) {
	ctx := context.Background()
	cfg := *params.TestChainConfig
	zero := uint64(0)
	cfg.TerminalTotalDifficulty = big.NewInt(0)
	cfg.CancunTime = &zero
	cfg.ShanghaiTime = &zero
	cfg.BlobScheduleConfig = params.DefaultBlobSchedule
	addr := common.Address{0xba}
	if err := json.Unmarshal([]byte(`{"mode":"ha-only-v2"}`), &cfg.BluuApproval); err != nil {
		t.Fatal(err)
	}
	cfg.BluuApproval.Registry = addr
	storage := map[common.Hash]common.Hash{}
	var keys [3]*ecdsa.PrivateKey
	for i := range keys {
		var err error
		keys[i], err = crypto.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		storage[common.BytesToHash([]byte{byte(i)})] = common.BytesToHash(crypto.PubkeyToAddress(keys[i].PublicKey).Bytes())
	}
	storage[common.Hash{31: 10}] = common.Hash{31: 7}
	gen := &core.Genesis{Config: &cfg, Alloc: types.GenesisAlloc{testBankAddress: {Balance: testBankFunds}, addr: {Code: []byte{0}, Balance: big.NewInt(0), Storage: storage}}}
	cons := beacon.New(ethash.NewFaker())
	chain := func() *core.BlockChain {
		bc, e := core.NewBlockChain(rawdb.NewMemoryDatabase(), gen, cons, nil)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(bc.Stop)
		return bc
	}
	bc := chain()
	pool, e := txpool.New(testTxPoolConfig.PriceLimit, bc, []txpool.SubPool{legacypool.New(testTxPoolConfig, bc)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { pool.Close() })
	m := New(&testWorkerBackend{chain: bc, txPool: pool}, testConfig, cons)
	if err := m.SetExtra([]byte("preserve-me")); err != nil {
		t.Fatal(err)
	}
	tx := pendingTxs[0]
	if err := pool.Add([]*types.Transaction{tx}, true)[0]; err != nil {
		t.Fatal(err)
	}
	root := common.Hash{3}
	p := &generateParams{parentHash: bc.Genesis().Hash(), timestamp: 1, forceTime: true, beaconRoot: &root}
	build := func() *newPayloadResult { return m.generateWork(ctx, p, false) }
	empty := build()
	if empty.err != nil || len(empty.block.Transactions()) != 0 || empty.block.Body().BluuApprovalBundle == nil {
		t.Fatalf("uncertified tx handling: %v", empty.err)
	}
	r, e := bc.BluuRules(empty.block.Header())
	if e != nil || r.RosterVersion != 7 {
		t.Fatalf("parent registry: %+v %v", r, e)
	}
	raw, _ := tx.MarshalBinary()
	var roster [5]common.Address
	for i := range keys {
		roster[i] = crypto.PubkeyToAddress(keys[i].PublicKey)
	}
	digest := bluuapproval.EthMessage(r.HA.ChainID, r.HA.Genesis, r.HA.Parent, r.RosterVersion, roster, raw)
	var votes [3]bluuapproval.EthVote
	for i, key := range keys {
		sig, err := bluuapproval.SignEth(digest, key)
		if err != nil {
			t.Fatal(err)
		}
		votes[i] = bluuapproval.EthVote{Index: byte(i), Signature: sig}
	}
	record := bluuapproval.EncodeEthProof(votes)
	if e = bc.StageBluuProof(tx.Hash(), record); e != nil {
		t.Fatal(e)
	}
	full := build()
	if full.err != nil || len(full.block.Transactions()) != 1 {
		t.Fatalf("certified build: %v", full.err)
	}
	data := engine.BlockToExecutableData(full.block, big.NewInt(0), nil, nil).ExecutionPayload
	enc, e := json.Marshal(data)
	if e != nil {
		t.Fatal(e)
	}
	var decoded engine.ExecutableData
	if e = json.Unmarshal(enc, &decoded); e != nil {
		t.Fatal(e)
	}
	if !bytes.Contains(enc, []byte(`"bluuApprovalRoot"`)) || !bytes.Equal(decoded.ExtraData, []byte("preserve-me")) {
		t.Fatal("no dedicated header root")
	}
	if !bytes.Equal(decoded.Transactions[0], raw) {
		t.Fatal("wallet bytes changed")
	}
	block, e := engine.ExecutableDataToBlock(decoded, nil, &root, nil)
	if e != nil {
		t.Fatal(e)
	}
	independent := chain()
	bad := block.Body()
	bad.BluuApprovalBundle = [][]byte{bytes.Clone(record)}
	bad.BluuApprovalBundle[0][6] ^= 1
	h := block.Header()
	broot := types.BluuBundleRoot(bad.BluuApprovalBundle)
	h.BluuApprovalRoot = &broot
	if _, e = independent.InsertBlockWithoutSetHead(ctx, types.NewBlockWithHeader(h).WithBody(*bad), false); e == nil {
		t.Fatal("accepted modified proof with matching root")
	}
	if _, e = independent.InsertBlockWithoutSetHead(ctx, block, false); e != nil {
		t.Fatal(e)
	}
	if _, e = independent.InsertBlockWithoutSetHead(ctx, block.WithBody(*bad), false); e == nil {
		t.Fatal("accepted known hash with changed proof")
	}
	changed := block.Body()
	changed.Transactions = []*types.Transaction{types.NewTx(&types.LegacyTx{Nonce: 99})}
	if _, e = independent.InsertBlockWithoutSetHead(ctx, block.WithBody(*changed), false); e == nil {
		t.Fatal("accepted known hash with substituted transaction")
	}
	if _, e := independent.SetCanonical(block); e != nil {
		t.Fatal(e)
	}
	var archive bytes.Buffer
	if e := independent.ExportN(&archive, 1, 1); e != nil {
		t.Fatal(e)
	}
	var fromDisk types.Block
	if e := rlp.Decode(&archive, &fromDisk); e != nil {
		t.Fatal(e)
	}
	replay := chain()
	if _, e := replay.InsertChain(types.Blocks{&fromDisk}); e != nil {
		t.Fatal("full standalone RLP replay", e)
	}
	if replay.CurrentBlock().Hash() != block.Hash() {
		t.Fatal("standalone replay head mismatch")
	}
	stored := independent.GetBlockByHash(block.Hash())
	if stored == nil || !bytes.Equal(stored.Body().BluuApprovalBundle[0], record) {
		t.Fatal("lost imported approval")
	}
}
