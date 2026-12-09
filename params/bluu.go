package params

import (
	"errors"

	"github.com/ethereum/go-ethereum/common"
)

type BluuApprovalConfig struct {
	Mode          string         `json:"mode,omitempty"`
	Time          uint64         `json:"time"`
	Registry      common.Address `json:"registry"`
	CommitteeSize int            `json:"committeeSize"`
	Quorum        int            `json:"quorum"`
}

func (c *ChainConfig) IsBluuApproval(number, time uint64) bool {
	return c.BluuApproval != nil && number > 0 && time >= c.BluuApproval.Time
}

const BluuHAOnly = "ha-only-v1"

func (a *BluuApprovalConfig) HAOnly() bool { return a != nil && a.Mode == BluuHAOnly }
func (c *ChainConfig) SameBluuApproval(other *ChainConfig) bool {
	a, b := c.BluuApproval, other.BluuApproval
	return a == b || a != nil && b != nil && *a == *b
}
func (c *ChainConfig) validateBluuApproval() error {
	a := c.BluuApproval
	if a == nil {
		return nil
	}
	if a.Registry == (common.Address{}) || c.ChainID == nil || !c.ChainID.IsUint64() || c.ChainID.Sign() == 0 || c.CancunTime == nil || *c.CancunTime > a.Time {
		return errors.New("Bluu requires a nonzero registry, positive uint64 chain ID and Cancun by activation")
	}
	switch a.Mode {
	case BluuHAOnly:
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
