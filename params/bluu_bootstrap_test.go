package params

import "testing"

func TestBluuBootstrapGuard(t *testing.T) {
	c := testBluuDynamicConfig(36911)
	if err := c.validateBluuApproval(); err != ErrBluuHADynamicUnreleased {
		t.Fatalf("legacy guard: %v", err)
	}
	a := c.BluuApproval
	a.Mode = "ha-only-v3-bootstrap"
	if !a.HADynamic() {
		t.Fatal("bootstrap must use dynamic carrier")
	}
	if c.validateBluuApproval() == nil {
		t.Fatal("missing stabilization accepted")
	}
	a.StabilizationBlocks = 16
	if err := c.validateBluuApproval(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*ChainConfig){
		"short":         func(c *ChainConfig) { c.BluuApproval.StabilizationBlocks = 15 },
		"long":          func(c *ChainConfig) { c.BluuApproval.StabilizationBlocks = 17 },
		"late":          func(c *ChainConfig) { c.BluuApproval.Time = 1 },
		"no Prague":     func(c *ChainConfig) { c.PragueTime = nil },
		"unbound proxy": func(c *ChainConfig) { c.BluuApproval.RegistryCodeHash = [32]byte{} },
		"fixed quorum":  func(c *ChainConfig) { c.BluuApproval.Quorum = 3 },
	} {
		bad, approval := c, *a
		bad.BluuApproval = &approval
		mutate(&bad)
		if bad.validateBluuApproval() == nil {
			t.Errorf("accepted %s", name)
		}
	}
}
