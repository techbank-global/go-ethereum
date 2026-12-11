package params

import (
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

func testBluuDynamicConfig(chainID int64) ChainConfig {
	zero := uint64(0)
	return ChainConfig{
		ChainID: big.NewInt(chainID), CancunTime: &zero, PragueTime: &zero,
		BluuApproval: &BluuApprovalConfig{
			Mode: BluuHADynamic, Registry: common.Address{0xaa}, RegistryCodeHash: common.Hash{0xbb},
		},
	}
}

func TestBluuDynamicGuardRejectsOtherChain(t *testing.T) {
	for _, id := range []int64{1, 20261024, 963611026} {
		c := testBluuDynamicConfig(id)
		if err := c.validateBluuApproval(); !errors.Is(err, ErrBluuHADynamicUnreleased) {
			t.Fatalf("chain %d: expected unreleased guard, got %v", id, err)
		}
	}
}
