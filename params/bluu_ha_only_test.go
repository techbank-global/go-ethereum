package params

import (
	"github.com/ethereum/go-ethereum/common"
	"math/big"
	"testing"
)

func TestBluuHAOnlyConfiguration(t *testing.T) {
	z := uint64(0)
	policy := BluuApprovalConfig{Mode: BluuHAOnly, Registry: common.Address{1}}
	cfg := ChainConfig{ChainID: big.NewInt(5), CancunTime: &z, BluuApproval: &policy}
	if err := cfg.validateBluuApproval(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*ChainConfig){func(c *ChainConfig) { c.BluuApproval.Quorum = 2 }, func(c *ChainConfig) { c.BluuApproval.CommitteeSize = 1 }, func(c *ChainConfig) { c.BluuApproval.Mode = "unknown" }, func(c *ChainConfig) { c.ChainID = new(big.Int).Lsh(big.NewInt(1), 64) }, func(c *ChainConfig) { c.CancunTime = nil }, func(c *ChainConfig) { late := uint64(1); c.CancunTime = &late }, func(c *ChainConfig) { c.BluuApproval.Registry = common.Address{} }} {
		c := cfg
		a := policy
		c.BluuApproval = &a
		mutate(&c)
		if c.validateBluuApproval() == nil {
			t.Fatal("accepted invalid config", c)
		}
	}
}
