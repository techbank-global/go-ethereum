//go:build bluu_rehearsal

package params

import (
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

func TestBluuDynamicPrivateRehearsalConfiguration(t *testing.T) {
	c := testBluuDynamicConfig(963611025)
	if err := c.validateBluuApproval(); err != nil {
		t.Fatalf("private rehearsal config rejected: %v", err)
	}
	for name, mutate := range map[string]func(*ChainConfig){
		"missing runtime pin": func(c *ChainConfig) { c.BluuApproval.RegistryCodeHash = common.Hash{} },
		"missing registry":    func(c *ChainConfig) { c.BluuApproval.Registry = common.Address{} },
		"no Cancun":           func(c *ChainConfig) { c.CancunTime = nil },
		"fixed quorum":        func(c *ChainConfig) { c.BluuApproval.Quorum = 3 },
		"fixed committee":     func(c *ChainConfig) { c.BluuApproval.CommitteeSize = 5 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := testBluuDynamicConfig(963611025)
			mutate(&bad)
			if err := bad.validateBluuApproval(); err == nil {
				t.Fatal("accepted invalid private rehearsal config")
			}
		})
	}
}
