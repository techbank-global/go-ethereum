package forkid

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
)

func TestBaseFeeTreasuryTimestampAppearsInForkID(t *testing.T) {
	activation := uint64(100)
	config := &params.ChainConfig{
		ChainID:             big.NewInt(1),
		LondonBlock:         big.NewInt(0),
		BaseFeeTreasuryTime: &activation,
		BaseFeeTreasury:     common.HexToAddress("0x45550a964135B427a35D32799c37D630f8386701"),
	}
	genesis := types.NewBlockWithHeader(&types.Header{Time: 0})
	if got := NewID(config, genesis, 0, 0); got.Next != activation {
		t.Fatalf("fork ID next timestamp: have %d want %d", got.Next, activation)
	}
	if got := NewID(config, genesis, 0, activation); got.Next != 0 {
		t.Fatalf("fork ID retained passed treasury timestamp: %#v", got)
	}
}
