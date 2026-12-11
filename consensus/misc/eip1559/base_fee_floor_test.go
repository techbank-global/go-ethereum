package eip1559

import (
	"encoding/json"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"math/big"
	"testing"
)

func TestBaseFeeFloor(t *testing.T) {
	const floor = uint64(47619047620)
	cfg := *params.AllEthashProtocolChanges
	if err := json.Unmarshal([]byte(`{"minBaseFee":47619047620}`), &cfg); err != nil {
		t.Fatal(err)
	}
	p := &types.Header{Number: big.NewInt(1), GasLimit: 30000000, BaseFee: new(big.Int).SetUint64(floor)}
	for _, tc := range []struct{ gas, want uint64 }{{0, floor}, {15000000, floor}, {30000000, floor + floor/8}} {
		p.GasUsed = tc.gas
		fee := CalcBaseFee(&cfg, p)
		if fee.Uint64() != tc.want {
			t.Fatalf("gas %d: got %s want %d", tc.gas, fee, tc.want)
		}
		h := &types.Header{Number: big.NewInt(2), GasLimit: p.GasLimit, BaseFee: fee}
		if err := VerifyEIP1559Header(&cfg, p, h); err != nil {
			t.Fatal(err)
		}
	}
	p.GasUsed = 0
	if err := VerifyEIP1559Header(&cfg, p, &types.Header{GasLimit: p.GasLimit, BaseFee: new(big.Int).SetUint64(floor - 1)}); err == nil {
		t.Fatal("accepted below-floor header")
	}
	p.BaseFee.SetUint64(floor + floor/8)
	if got := CalcBaseFee(&cfg, p); got.Uint64() != floor {
		t.Fatalf("failed to return to floor: %s", got)
	}
	cfg = *params.AllEthashProtocolChanges
	p.BaseFee.SetUint64(floor)
	if got := CalcBaseFee(&cfg, p); got.Uint64() != floor-floor/8 {
		t.Fatalf("changed stock behavior: %s", got)
	}
}
