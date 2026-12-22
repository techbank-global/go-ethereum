package params

import (
	"errors"

	"github.com/ethereum/go-ethereum/common"
)

type BluuApprovalConfig struct {
	StabilizationBlocks uint64         `json:"stabilizationBlocks,omitempty"`
	Mode                string         `json:"mode,omitempty"`
	Time                uint64         `json:"time"`
	Registry            common.Address `json:"registry"`
	RegistryCodeHash    common.Hash    `json:"registryCodeHash,omitzero"` // v3 registry runtime code, not creation code
	CommitteeSize       int            `json:"committeeSize"`
	Quorum              int            `json:"quorum"`
}

func (c *ChainConfig) IsBluuApproval(number, time uint64) bool {
	return c.BluuApproval != nil && number > 0 && time >= c.BluuApproval.Time
}

const (
	BluuHAOnly              = "ha-only-v1"
	BluuHAEth               = "ha-only-v2"
	BluuHADynamic           = "ha-only-v3"
	BluuHABootstrap         = "ha-only-v3-bootstrap"
	BluuStabilizationBlocks = 16
)

// ErrBluuHADynamicUnreleased prevents a genesis or persisted configuration
// from selecting a pre-release consensus mode without acceptance evidence.
var ErrBluuHADynamicUnreleased = errors.New("Bluu ha-only-v3 is unreleased: bootstrap, independent state-root parity, and the paired fork profile have not been verified")

func (a *BluuApprovalConfig) HAOnly() bool      { return a != nil && a.Mode == BluuHAOnly }
func (a *BluuApprovalConfig) HAEth() bool       { return a != nil && a.Mode == BluuHAEth }
func (a *BluuApprovalConfig) HABootstrap() bool { return a != nil && a.Mode == BluuHABootstrap }
func (a *BluuApprovalConfig) HADynamic() bool {
	return a != nil && (a.Mode == BluuHADynamic || a.HABootstrap())
}
func (a *BluuApprovalConfig) HASeats() bool { return a.HAOnly() || a.HAEth() || a.HADynamic() }
func (c *ChainConfig) SameBluuApproval(other *ChainConfig) bool {
	a, b := c.BluuApproval, other.BluuApproval
	return a == b || a != nil && b != nil && *a == *b
}
func (c *ChainConfig) validateBluuApproval() error {
	a := c.BluuApproval
	if a == nil {
		return nil
	}
	if a.HABootstrap() {
		if a.Time != 0 || a.StabilizationBlocks != BluuStabilizationBlocks || c.PragueTime == nil || *c.PragueTime != 0 {
			return errors.New("Bluu bootstrap requires genesis Prague and 16 stabilization blocks")
		}
	} else if a.StabilizationBlocks != 0 {
		return errors.New("stabilization requires Bluu bootstrap")
	}
	// Only the explicitly configured bootstrap profile is released.
	if a.Mode == BluuHADynamic && !allowBluuPrivateRehearsal(c) {
		return ErrBluuHADynamicUnreleased
	}
	if a.Registry == (common.Address{}) || c.ChainID == nil || !c.ChainID.IsUint64() || c.ChainID.Sign() == 0 || c.CancunTime == nil || *c.CancunTime > a.Time {
		return errors.New("Bluu requires a nonzero registry, positive uint64 chain ID and Cancun by activation")
	}
	switch a.Mode {
	case BluuHADynamic, BluuHABootstrap:
		if a.RegistryCodeHash == (common.Hash{}) || a.CommitteeSize != 0 || a.Quorum != 0 {
			return errors.New("Bluu v3 requires a registry runtime code hash and no fixed committee or quorum")
		}
	case BluuHAOnly, BluuHAEth:
		if a.CommitteeSize != 0 || a.Quorum != 0 {
			return errors.New("HA-only has fixed 3-of-5 quorum; do not configure regular committee fields")
		}
	case "":
		if a.CommitteeSize < 1 || a.CommitteeSize > 1024 || a.Quorum < 1 || a.Quorum > a.CommitteeSize {
			return errors.New("invalid Bluu regular committee quorum")
		}
	default:
		return errors.New("unknown Bluu approval mode")
	}
	return nil
}
