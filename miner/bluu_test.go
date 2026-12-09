package miner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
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
	"github.com/ethereum/go-ethereum/params"
	blst "github.com/supranational/blst/bindings/go"
)

func TestBluuBuilderIndependentImport(t *testing.T) {
	ctx := context.Background()
	cfg := *params.TestChainConfig
	zero := uint64(0)
	cfg.TerminalTotalDifficulty = big.NewInt(0)
	cfg.CancunTime = &zero
	cfg.ShanghaiTime = &zero
	cfg.BlobScheduleConfig = params.DefaultBlobSchedule
	addr := common.Address{0xba}
	cfg.BluuApproval = &params.BluuApprovalConfig{Registry: addr, CommitteeSize: 1, Quorum: 1}
	storage := map[common.Hash]common.Hash{}
	var keys [3]ed25519.PrivateKey
	for i := range keys {
		seed := [32]byte{byte(i + 1)}
		keys[i] = ed25519.NewKeyFromSeed(seed[:])
		storage[common.BytesToHash([]byte{byte(i)})] = common.BytesToHash(keys[i].Public().(ed25519.PublicKey))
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
	tx := pendingTxs[0]
	if err := pool.Add([]*types.Transaction{tx}, true)[0]; err != nil {
		t.Fatal(err)
	}
	root := common.Hash{3}
	p := &generateParams{parentHash: bc.Genesis().Hash(), timestamp: 1, forceTime: true, beaconRoot: &root}
	build := func() *newPayloadResult { return m.generateWork(ctx, p, false) }
	if !errors.Is(build().err, core.ErrBluuContext) {
		t.Fatal("standalone build did not fail closed")
	}
	sk := blst.KeyGen(bytes.Repeat([]byte{42}, 32))
	val := bluuapproval.BLSValidator{PublicKey: [48]byte(new(blst.P1Affine).From(sk).Compress())}
	round := bluuapproval.BLSRound{Epoch: 1, Randao: [32]byte{5}, Eligible: []bluuapproval.BLSValidator{val}}
	register := func(bc *core.BlockChain) {
		if err := bc.RegisterBluuContext(p.parentHash, root, 1, round); err != nil {
			t.Fatal(err)
		}
	}
	register(bc)
	empty := build()
	if empty.err != nil || len(empty.block.Transactions()) != 0 || empty.block.Body().BluuApprovalBundle == nil {
		t.Fatalf("uncertified tx handling: %v", empty.err)
	}
	r, e := bc.BluuRules(empty.block.Header())
	if e != nil || r.RosterVersion != 7 {
		t.Fatalf("parent registry: %+v %v", r, e)
	}
	raw, _ := tx.MarshalBinary()
	d := r.SuperMessage(raw)
	proof := bluuapproval.OrderedProof{}
	for i, k := range keys {
		proof.Super[i].Index = byte(i)
		copy(proof.Super[i].Signature[:], ed25519.Sign(k, d[:]))
	}
	d = r.Round.ApprovalMessage(raw, bluuapproval.EncodeSuperProof(proof.Super))
	proof.Regular = []bluuapproval.BLSVote{{Signature: [96]byte(new(blst.P2Affine).Sign(sk, d[:], []byte("BLUU_REGULAR_APPROVAL_BLS12381G2_XMD:SHA-256_SSWU_RO_V1_")).Compress())}}
	record, e := proof.MarshalBinary()
	if e != nil {
		t.Fatal(e)
	}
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
	if !bytes.Equal(decoded.Transactions[0], raw) {
		t.Fatal("wallet bytes changed")
	}
	block, e := engine.ExecutableDataToBlock(decoded, nil, &root, nil)
	if e != nil {
		t.Fatal(e)
	}
	independent := chain()
	if _, e = independent.InsertBlockWithoutSetHead(ctx, block, false); !errors.Is(e, core.ErrBluuContext) {
		t.Fatalf("standalone import: %v", e)
	}
	register(independent)
	bad := block.Body()
	bad.BluuApprovalBundle = [][]byte{bytes.Clone(record)}
	bad.BluuApprovalBundle[0][6] ^= 1
	h := block.Header()
	h.Extra = types.BluuBundleRoot(bad.BluuApprovalBundle).Bytes()
	if _, e = independent.InsertBlockWithoutSetHead(ctx, types.NewBlockWithHeader(h).WithBody(*bad), false); e == nil {
		t.Fatal("accepted modified proof with matching root")
	}
	if _, e = independent.InsertBlockWithoutSetHead(ctx, block, false); e != nil {
		t.Fatal(e)
	}
	stored := independent.GetBlockByHash(block.Hash())
	if stored == nil || !bytes.Equal(stored.Body().BluuApprovalBundle[0], record) {
		t.Fatal("lost imported approval")
	}
}
