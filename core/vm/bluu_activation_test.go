package vm

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"math/big"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/params"
)

func TestBluuPossessionActivation(t *testing.T) {
	addr := common.HexToAddress("0x0000000000000000000000000000000000b10001")
	for _, tc := range []struct {
		name, policy  string
		block, time   int64
		merge, active bool
	}{
		{"absent", "null", 1, 42, true, false}, {"paired", `{"time":42}`, 1, 42, true, false},
		{"genesis", `{"mode":"ha-only-v1","time":42}`, 0, 42, true, false},
		{"before", `{"mode":"ha-only-v1","time":42}`, 1, 41, true, false},
		{"premerge", `{"mode":"ha-only-v1","time":42}`, 1, 42, false, false},
		{"boundary", `{"mode":"ha-only-v1","time":42}`, 1, 42, true, true},
		{"later", `{"mode":"ha-only-v1","time":42}`, 2, 43, true, true},
		{"replay-before", `{"mode":"ha-only-v1","time":42}`, 1, 41, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := *params.AllDevChainProtocolChanges
			if err := json.Unmarshal([]byte(tc.policy), &cfg.BluuApproval); err != nil {
				t.Fatal(err)
			}
			r := cfg.Rules(big.NewInt(tc.block), tc.merge, uint64(tc.time))
			pcs := ActivePrecompiledContracts(r)
			_, dispatch := pcs[addr]
			warm := slices.Contains(ActivePrecompiles(r), addr)
			if dispatch != tc.active || warm != tc.active {
				t.Fatalf("dispatch=%v warm=%v want %v", dispatch, warm, tc.active)
			}
		})
	}
}

func TestBluuPossessionForkSets(t *testing.T) {
	addr := common.HexToAddress("0x0000000000000000000000000000000000b10001")
	for _, r := range []params.Rules{{}, {IsByzantium: true}, {IsIstanbul: true}, {IsBerlin: true}, {IsCancun: true}, {IsCancun: true, IsPrague: true}, {IsCancun: true, IsOsaka: true}, {IsCancun: true, IsBogota: true}} {
		base := activePrecompiledContracts(r)
		if _, ok := (*base)[addr]; ok || slices.Contains(ActivePrecompiles(r), addr) {
			t.Fatal("standard fork collision")
		}
		if !r.IsCancun {
			continue
		}
		r.IsBluuPossession = true
		ha := activePrecompiledContracts(r)
		if ha == base || ha != activePrecompiledContracts(r) {
			t.Fatal("cache scope not distinct/stable")
		}
		warm := ActivePrecompiles(r)
		if len(warm) != len(*base)+1 || len(*ha) != len(warm) {
			t.Fatal("bad overlay size")
		}
		for a, p := range *base {
			if (*ha)[a] != p || !slices.Contains(warm, a) {
				t.Fatalf("changed base precompile %s", a)
			}
		}
		p := (*ha)[addr]
		if p == nil || !slices.Contains(warm, addr) {
			t.Fatal("missing native verifier")
		}
		if _, _, err := RunPrecompiledContract(nil, p, addr, nil, NewGasBudget(9999, 0), nil, r, nil); err != ErrOutOfGas {
			t.Fatal("missing gas rejection", err)
		}
		if out, left, err := RunPrecompiledContract(nil, p, addr, nil, NewGasBudget(10000, 0), nil, r, nil); err != nil || left.ExecutionGas != 0 || !bytes.Equal(out, make([]byte, 32)) {
			t.Fatal("wrong gas boundary", left, err)
		}
	}
}

func BenchmarkBluuPossession(b *testing.B) {
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	msg := make([]byte, 32)
	good := append(append(bytes.Clone(key.Public().(ed25519.PublicKey)), msg...), ed25519.Sign(key, msg)...)
	bad := bytes.Clone(good)
	bad[32] ^= 1
	for _, tc := range []struct {
		name  string
		input []byte
	}{{"valid", good}, {"wrong-message", bad}, {"short", good[:127]}} {
		b.Run(tc.name, func(b *testing.B) {
			p := BluuEd25519Verify{}
			addr := common.HexToAddress("0xb10001")
			b.ReportAllocs()
			for b.Loop() {
				RunPrecompiledContract(nil, p, addr, tc.input, NewGasBudget(10000, 0), nil, params.Rules{}, nil)
			}
			b.ReportMetric(10000, "gas/op")
		})
	}
}
