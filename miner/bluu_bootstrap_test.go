package miner

import (
	"context"
	"crypto/ecdsa"
	"encoding/binary"
	"math/big"
	"strings"
	"testing"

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

// Fixed ABI fixture, not the release registry. Zero genesis marks are live
// but cannot advance the phase without actual parent-bound signatures.
func bootstrapRuntime(keys []*ecdsa.PrivateKey) []byte {
	var code []byte
	respond := func(method string, id byte, words ...common.Hash) {
		code = append(code, 0x5f, 0x35, 0x60, 224, 0x1c, 0x63)
		code = append(code, crypto.Keccak256([]byte(method))[:4]...)
		code = append(code, 0x14)
		if id != 0 {
			code = append(code, 0x60, 4, 0x35, 0x60, id, 0x14, 0x16)
		}
		code = append(code, 0x15, 0x61, 0, 0, 0x57)
		offset := len(code) - 3
		for i, w := range words {
			code = append(code, 0x7f)
			code = append(code, w[:]...)
			code = append(code, 0x61, byte(i>>3), byte(i*32), 0x52)
		}
		code = append(code, 0x61, byte(len(words)>>3), byte(len(words)*32), 0x5f, 0xf3)
		binary.BigEndian.PutUint16(code[offset:], uint16(len(code)))
		code = append(code, 0x5b)
	}
	word := func(n int64) common.Hash { return common.BigToHash(big.NewInt(n)) }
	respond("activeCollectorCount()", 0, word(1))
	respond("collectorRevision()", 0, common.Hash{0: 1})
	respond("participationRecorder()", 0, common.BytesToHash(params.SystemAddress.Bytes()))
	seats := []common.Hash{word(1), word(160), word(288), word(416), word(544), word(3), word(1), word(2), word(3), word(3)}
	for i, k := range keys {
		addr := common.BytesToHash(crypto.PubkeyToAddress(k.PublicKey).Bytes())
		seats = append(seats, addr)
		respond("approvalSeatBinding(uint16)", byte(i+1), addr, addr, word(1), word(1))
	}
	for range 2 {
		seats = append(seats, word(3), word(0), word(0), word(0))
	}
	respond("approvalSeats()", 0, seats...)
	respond("recordSigningActivity((uint16,address,address,uint256,uint256)[],bool)", 0)
	return append(code, 0x5f, 0x5f, 0xfd)
}

func TestBluuBootstrapIndependentImport(t *testing.T) {
	ctx := context.Background()
	cfg := *params.TestChainConfig
	zero := uint64(0)
	cfg.ChainID = big.NewInt(36911)
	cfg.TerminalTotalDifficulty = big.NewInt(0)
	cfg.ShanghaiTime = &zero
	cfg.CancunTime = &zero
	cfg.PragueTime = &zero
	cfg.BlobScheduleConfig = params.DefaultBlobSchedule
	keys := make([]*ecdsa.PrivateKey, 3)
	for i := range keys {
		k, err := crypto.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = k
	}
	addr := common.Address{0xba}
	code := bootstrapRuntime(keys)
	cfg.BluuApproval = &params.BluuApprovalConfig{Mode: params.BluuHABootstrap, StabilizationBlocks: 16, Registry: addr, RegistryCodeHash: crypto.Keccak256Hash(code)}
	gen := &core.Genesis{Config: &cfg, Difficulty: new(big.Int), GasLimit: 30000000, Alloc: types.GenesisAlloc{testBankAddress: {Balance: testBankFunds}, addr: {Code: code, Balance: new(big.Int)}}}
	for address, account := range core.SystemContractAllocs() {
		gen.Alloc[address] = account
	}
	cons := beacon.New(ethash.NewFaker())
	chain := func() *core.BlockChain {
		bc, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), gen, cons, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(bc.Stop)
		return bc
	}
	bc := chain()
	db := rawdb.NewMemoryDatabase()
	other, err := core.NewBlockChain(db, gen, cons, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if other != nil {
			other.Stop()
		}
	}()
	pool, err := txpool.New(testTxPoolConfig.PriceLimit, bc, []txpool.SubPool{legacypool.New(testTxPoolConfig, bc)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	miner := New(&testWorkerBackend{chain: bc, txPool: pool}, testConfig, cons)
	root := common.Hash{1}
	genesis := bc.Genesis().Hash()
	for n := uint64(1); n <= 18; n++ {
		if n == 18 {
			// Recover the activation boundary from persisted state, without a genesis override.
			other.Stop()
			other, err = core.NewBlockChain(db, nil, cons, nil)
			if err != nil {
				t.Fatal(err)
			}
			if other.CurrentBlock().Hash() != bc.CurrentBlock().Hash() {
				t.Fatal("lost activation head")
			}
		}
		parent := bc.CurrentBlock().Hash()
		p := &generateParams{parentHash: parent, timestamp: n, forceTime: true, beaconRoot: &root, withdrawals: types.Withdrawals{}}
		rules, err := other.BluuRules(&types.Header{ParentHash: parent, Number: new(big.Int).SetUint64(n), Time: n, ParentBeaconRoot: &root})
		if err != nil || rules.Dynamic.Bootstrap != (n < 18) {
			t.Fatal("wrong importer phase", n, err)
		}
		if n == 1 || n == 18 {
			nonce := uint64(0)
			if n == 18 {
				nonce = 1
			}
			tx := types.MustSignNewTx(testBankKey, types.LatestSigner(&cfg), &types.LegacyTx{Nonce: nonce, To: &testBankAddress, Gas: 21000, GasPrice: big.NewInt(3000000000)})
			if err := pool.Add([]*types.Transaction{tx}, true)[0]; err != nil {
				t.Fatal(err)
			}
			if n == 18 {
				unsigned := miner.generateWork(ctx, p, false)
				if unsigned.err != nil || len(unsigned.block.Transactions()) != 0 {
					t.Fatal("uncertified build", unsigned.err)
				}
				raw, err := tx.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				if rules.VerifyBlockBundle([][]byte{raw}, [][]byte{}) == nil {
					t.Fatal("importer allowed empty proof")
				}
				roster, err := bluuapproval.NewDynamicRoster(rules.Dynamic.LiveSeats(), n-1)
				if err != nil {
					t.Fatal(err)
				}
				hash := bluuapproval.DynamicMessage(cfg.ChainID.Uint64(), genesis, parent, addr, 1, roster.Commitment(), raw)
				var votes []bluuapproval.DynamicVote
				for i, k := range keys {
					sig, err := crypto.Sign(hash[:], k)
					if err != nil {
						t.Fatal(err)
					}
					votes = append(votes, bluuapproval.DynamicVote{SeatID: uint16(i + 1), Signature: [65]byte(sig)})
				}
				proof, err := bluuapproval.EncodeDynamicProof(votes)
				if err != nil {
					t.Fatal(err)
				}
				if err := bc.StageBluuProof(tx.Hash(), proof); err != nil {
					t.Fatal(err)
				}
			}
		} else {
			var votes []bluuapproval.DynamicVote
			for i, k := range keys {
				id := uint16(i + 1)
				digest := bluuapproval.DynamicLivenessMessage(cfg.ChainID.Uint64(), genesis, parent, addr, id, crypto.PubkeyToAddress(k.PublicKey))
				sig, err := crypto.Sign(digest[:], k)
				if err != nil {
					t.Fatal(err)
				}
				votes = append(votes, bluuapproval.DynamicVote{SeatID: id, Signature: [65]byte(sig)})
			}
			record, err := bluuapproval.EncodeDynamicLiveness(votes)
			if err != nil {
				t.Fatal(err)
			}
			if err := bc.StageBluuLiveness(parent, n, record); err != nil {
				t.Fatal(n, err)
			}
		}
		result := miner.generateWork(ctx, p, false)
		if result.err != nil {
			t.Fatal(n, result.err)
		}
		b := result.block
		if n == 18 {
			header, body := b.Header(), b.Body()
			empty := types.EmptyBluuBundleRoot
			header.BluuApprovalRoot = &empty
			body.BluuApprovalBundle = [][]byte{}
			stripped := types.NewBlockWithHeader(header).WithBody(*body)
			if err := core.CheckBluuCarrier(&cfg, stripped); err != nil {
				t.Fatal(err)
			}
			if _, err := other.InsertChain(types.Blocks{stripped}); err == nil || !strings.Contains(err.Error(), "dynamic HA approval count") {
				t.Fatalf("expected approval count rejection after restart, got %v", err)
			}
		}
		if (len(b.Transactions()) == 1) != (n == 1 || n == 18) || b.Body().BluuApprovalBundle == nil || b.BluuRoot() == nil {
			t.Fatalf("wrong carrier at %d", n)
		}
		if n > 1 && n < 18 && len(b.Body().BluuApprovalBundle) != 1 {
			t.Fatal("missing liveness", n)
		}
		data, err := rlp.EncodeToBytes(b)
		if err != nil {
			t.Fatal(err)
		}
		var replay types.Block
		if err := rlp.DecodeBytes(data, &replay); err != nil {
			t.Fatal(err)
		}
		for _, chain := range []*core.BlockChain{bc, other} {
			if _, err := chain.InsertChain(types.Blocks{&replay}); err != nil {
				t.Fatal(n, err)
			}
			if chain.CurrentBlock().Root != b.Root() {
				t.Fatal("root mismatch", n)
			}
		}
		if err := pool.Sync(); err != nil {
			t.Fatal(err)
		}
	}
}
