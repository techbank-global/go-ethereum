package core

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

func TestCreditBaseFeeTreasuryUsesPostRefundGas(t *testing.T) {
	activation := uint64(100)
	treasury := common.HexToAddress("0x45550a964135B427a35D32799c37D630f8386701")
	config := &params.ChainConfig{LondonBlock: big.NewInt(0), BaseFeeTreasuryTime: &activation, BaseFeeTreasury: treasury}
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatal(err)
	}
	header := &types.Header{Number: new(big.Int), Time: activation, BaseFee: big.NewInt(7)}
	if err := CreditBaseFeeTreasury(config, header, statedb, 21_000); err != nil {
		t.Fatal(err)
	}
	want := new(big.Int).Mul(header.BaseFee, new(big.Int).SetUint64(21_000))
	if got := statedb.GetBalance(treasury).ToBig(); got.Cmp(want) != 0 {
		t.Fatalf("treasury balance mismatch: have %v want %v", got, want)
	}
}

func TestCreditBaseFeeTreasuryRejectsBalanceOverflowWithoutMutation(t *testing.T) {
	activation := uint64(100)
	treasury := common.HexToAddress("0x45550a964135B427a35D32799c37D630f8386701")
	config := &params.ChainConfig{LondonBlock: big.NewInt(0), BaseFeeTreasuryTime: &activation, BaseFeeTreasury: treasury}
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatal(err)
	}
	nearMax := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	statedb.SetBalance(treasury, uint256.MustFromBig(nearMax), tracing.BalanceIncreaseGenesisBalance)
	header := &types.Header{Number: new(big.Int), Time: activation, BaseFee: big.NewInt(1)}
	before := statedb.GetBalance(treasury).ToBig()
	if err := CreditBaseFeeTreasury(config, header, statedb, 1); err == nil {
		t.Fatal("expected treasury balance overflow to be rejected")
	}
	if got := statedb.GetBalance(treasury).ToBig(); got.Cmp(before) != 0 {
		t.Fatalf("treasury balance mutated after rejected overflow: have %v want %v", got, before)
	}
}

func TestCreditBaseFeeTreasuryLeavesPreForkStateUnchanged(t *testing.T) {
	activation := uint64(100)
	treasury := common.HexToAddress("0x45550a964135B427a35D32799c37D630f8386701")
	config := &params.ChainConfig{LondonBlock: big.NewInt(0), BaseFeeTreasuryTime: &activation, BaseFeeTreasury: treasury}
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatal(err)
	}
	header := &types.Header{Number: new(big.Int), Time: activation - 1, BaseFee: big.NewInt(7)}
	if err := CreditBaseFeeTreasury(config, header, statedb, 21_000); err != nil {
		t.Fatal(err)
	}
	if got := statedb.GetBalance(treasury).Sign(); got != 0 {
		t.Fatalf("pre-fork treasury balance changed: %v", got)
	}
}
