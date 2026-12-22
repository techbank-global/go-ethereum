package miner

import (
	"context"
	"encoding/json"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/bluuapproval"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/txpool/legacypool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/stretchr/testify/require"
)

// Set BLUU_CONTRACT_SCRIPT to a trusted contract-script checkout with npm dependencies installed.
func TestBluuProxyLifecycle(t *testing.T) {
	checkout := os.Getenv("BLUU_CONTRACT_SCRIPT")
	if checkout == "" {
		t.Skip("set BLUU_CONTRACT_SCRIPT to run the external proxy fixture")
	}
	ctx := context.Background()
	dir := t.TempDir()
	script, err := filepath.Abs("testdata/bluu-proxy.cjs")
	require.NoError(t, err)
	cmd := exec.CommandContext(ctx, "node", script, dir)
	cmd.Dir = checkout
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	load := func(name string, dst any) {
		data, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(data, dst))
	}
	var gen core.Genesis
	var txs struct {
		Setup, Enforced []hexutil.Bytes
		Next            common.Address
	}
	load("genesis.json", &gen)
	load("transactions.json", &txs)
	require.Len(t, txs.Setup, 14)
	require.Len(t, txs.Enforced, 3)
	addr := gen.Config.BluuApproval.Registry
	chainID := gen.Config.ChainID.Uint64()
	require.Equal(t, uint64(963611025), chainID)
	cons := beacon.New(ethash.NewFaker())
	bc, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), &gen, cons, nil)
	require.NoError(t, err)
	defer bc.Stop()
	db := rawdb.NewMemoryDatabase()
	other, err := core.NewBlockChain(db, &gen, beacon.New(ethash.NewFaker()), nil)
	require.NoError(t, err)
	defer func() {
		if other != nil {
			other.Stop()
		}
	}()
	pool, err := txpool.New(testTxPoolConfig.PriceLimit, bc, []txpool.SubPool{legacypool.New(testTxPoolConfig, bc)})
	require.NoError(t, err)
	defer pool.Close()
	m := New(&testWorkerBackend{chain: bc, txPool: pool}, testConfig, cons)
	genesis := bc.Genesis().Hash()
	root := common.Hash{1}
	slot := common.HexToHash("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
	original := gen.Alloc[addr].Storage[slot]
	require.NotZero(t, original)
	check := func(impl common.Hash, bootstrap bool) {
		head := other.CurrentBlock()
		s, err := other.State()
		require.NoError(t, err)
		require.Equal(t, impl, s.GetState(addr, slot))
		require.NoError(t, s.Error())
		rules, err := other.BluuRules(&types.Header{ParentHash: head.Hash(), Number: new(big.Int).Add(head.Number, big.NewInt(1)), Time: head.Time + 1, ParentBeaconRoot: &root})
		require.NoError(t, err)
		require.Equal(t, bootstrap, rules.Dynamic.Bootstrap, "after block %d", head.Number)
	}
	var fork *types.Block
	build := func(raw []byte, live, certify bool) {
		t.Helper()
		head := bc.CurrentBlock()
		parent := head.Hash()
		n := head.Number.Uint64() + 1
		p := &generateParams{parentHash: parent, timestamp: n, forceTime: true, beaconRoot: &root, withdrawals: types.Withdrawals{}}
		rules, err := other.BluuRules(&types.Header{ParentHash: parent, Number: new(big.Int).SetUint64(n), Time: n, ParentBeaconRoot: &root})
		require.NoError(t, err)
		require.Equal(t, !certify, rules.Dynamic.Bootstrap, "block %d", n)
		var tx types.Transaction
		if raw != nil {
			require.NoError(t, tx.UnmarshalBinary(raw))
			require.NoError(t, pool.Add([]*types.Transaction{&tx}, true)[0])
		}
		if live || certify {
			roster, err := bluuapproval.NewDynamicRoster(rules.Dynamic.LiveSeats(), n-1)
			require.NoError(t, err)
			if live && fork == nil {
				require.Empty(t, rules.Dynamic.LiveSeats())
				// Keep a real sibling without evidence to reorg back across activation.
				alt := m.generateWork(ctx, p, false)
				require.NoError(t, alt.err)
				fork = alt.block
				require.Empty(t, fork.Body().BluuApprovalBundle)
			} else {
				require.Len(t, rules.Dynamic.LiveSeats(), 5)
			}
			if certify {
				unsigned := m.generateWork(ctx, p, false)
				require.NoError(t, unsigned.err)
				require.Empty(t, unsigned.block.Transactions())
				require.Error(t, rules.VerifyBlockBundle([][]byte{raw}, [][]byte{}))
			}
			var votes []bluuapproval.DynamicVote
			for id := uint16(1); id <= 5; id++ {
				key, err := crypto.ToECDSA(common.LeftPadBytes([]byte{byte(id)}, 32))
				require.NoError(t, err)
				signer := crypto.PubkeyToAddress(key.PublicKey)
				require.Equal(t, signer, rules.Dynamic.SeatedSigner(id))
				digest := bluuapproval.DynamicLivenessMessage(chainID, genesis, parent, addr, id, signer)
				if certify {
					digest = bluuapproval.DynamicMessage(chainID, genesis, parent, addr, 5, roster.Commitment(), raw)
				}
				sig, err := crypto.Sign(digest[:], key)
				require.NoError(t, err)
				votes = append(votes, bluuapproval.DynamicVote{SeatID: id, Signature: [65]byte(sig)})
			}
			if live {
				record, err := bluuapproval.EncodeDynamicLiveness(votes)
				require.NoError(t, err)
				require.NoError(t, bc.StageBluuLiveness(parent, n, record))
			} else {
				require.Equal(t, 4, roster.Quorum())
				proof, err := bluuapproval.EncodeDynamicProof(votes[:roster.Quorum()])
				require.NoError(t, err)
				require.NoError(t, bc.StageBluuProof(tx.Hash(), proof))
			}
		}
		result := m.generateWork(ctx, p, false)
		require.NoError(t, result.err, "block %d", n)
		b := result.block
		if raw != nil {
			require.Len(t, b.Transactions(), 1)
			require.Equal(t, tx.Hash(), b.Transactions()[0].Hash())
		} else {
			require.Empty(t, b.Transactions())
		}
		data, err := rlp.EncodeToBytes(b)
		require.NoError(t, err)
		for _, chain := range []*core.BlockChain{bc, other} {
			var replay types.Block
			require.NoError(t, rlp.DecodeBytes(data, &replay))
			_, err := chain.InsertChain(types.Blocks{&replay})
			require.NoError(t, err, "block %d", n)
			require.Equal(t, b.Root(), chain.CurrentBlock().Root)
			if raw != nil {
				receipts := chain.GetReceiptsByHash(b.Hash())
				require.Len(t, receipts, 1)
				require.Equal(t, types.ReceiptStatusSuccessful, receipts[0].Status, "block %d", n)
			}
		}
		require.NoError(t, pool.Sync())
	}
	for _, raw := range txs.Setup {
		build(raw, false, false)
	}
	// Non-genesis bindings must first prove liveness before the parent has quorum.
	build(nil, true, false)
	for range 16 {
		build(nil, true, false)
	}
	check(original, false)
	build(txs.Enforced[0], false, true)
	build(txs.Enforced[1], false, true)
	upgraded := common.BytesToHash(txs.Next.Bytes())
	require.NotEqual(t, original, upgraded)
	check(upgraded, false)
	tip := other.GetBlockByNumber(other.CurrentBlock().Number.Uint64())
	_, err = other.InsertBlockWithoutSetHead(ctx, fork, false)
	require.NoError(t, err)
	_, err = other.SetCanonical(fork)
	require.NoError(t, err)
	require.Equal(t, fork.Hash(), other.CurrentBlock().Hash())
	check(original, true)
	_, err = other.SetCanonical(tip)
	require.NoError(t, err)
	check(upgraded, false)
	other.Stop()
	other, err = core.NewBlockChain(db, nil, beacon.New(ethash.NewFaker()), nil)
	require.NoError(t, err)
	require.Equal(t, tip.Hash(), other.CurrentBlock().Hash())
	check(upgraded, false)
	build(txs.Enforced[2], false, true)
	check(upgraded, false)
}
