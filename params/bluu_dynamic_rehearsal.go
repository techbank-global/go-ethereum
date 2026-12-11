//go:build bluu_rehearsal

package params

// allowBluuPrivateRehearsal is only linked into explicitly tagged, test-only
// binaries. It must never enable ha-only-v3 on any other chain.
func allowBluuPrivateRehearsal(c *ChainConfig) bool {
	return c.ChainID != nil && c.ChainID.IsUint64() && c.ChainID.Uint64() == 963611025
}
