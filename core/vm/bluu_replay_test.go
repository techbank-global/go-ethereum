package vm_test

import (
	"bytes"
	"crypto/ed25519"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
)

// Replay historical calls on a fresh StateDB using normal EVM construction, without RPC overrides.
func TestBluuPossessionEVMReplay(t *testing.T) {
	cfg := *params.AllDevChainProtocolChanges
	cfg.OsakaTime, cfg.PragueTime, cfg.BogotaTime = nil, nil, nil
	cfg.BluuApproval = &params.BluuApprovalConfig{Mode: params.BluuHAOnly, Time: 42, Registry: common.HexToAddress("0x7001")}
	addr := common.HexToAddress("0x0000000000000000000000000000000000b10001")
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	msg := make([]byte, 32)
	data := append(append(bytes.Clone(key.Public().(ed25519.PublicKey)), msg...), ed25519.Sign(key, msg)...)
	for _, times := range [][]uint64{{41, 42, 43}, {43, 42, 41}} {
		db, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		if err != nil {
			t.Fatal(err)
		}
		for _, ts := range times {
			ctx := vm.BlockContext{BlockNumber: big.NewInt(int64(ts)), Time: ts, Random: new(common.Hash)}
			evm := vm.NewEVM(ctx, db, &cfg, vm.Config{})
			rules := cfg.Rules(ctx.BlockNumber, true, ts)
			db.Prepare(rules, cfg.BluuApproval.Registry, ctx.Coinbase, nil, vm.ActivePrecompiles(rules), nil)
			out, left, err := evm.StaticCall(cfg.BluuApproval.Registry, addr, data, vm.NewGasBudget(10000, 0))
			if err != nil {
				t.Fatal(err)
			}
			if ts < 42 {
				if len(out) != 0 || left.ExecutionGas != 10000 || db.AddressInAccessList(addr) {
					t.Fatal("inactive block dispatched or warmed verifier")
				}
			} else if !bytes.Equal(out, common.BigToHash(big.NewInt(1)).Bytes()) || left.ExecutionGas != 0 || !db.AddressInAccessList(addr) {
				t.Fatalf("bad active call: %x %v", out, left)
			}
		}
	}
}
