package catalyst

import (
	"context"
	"errors"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/bluuapproval"
	"github.com/ethereum/go-ethereum/node"
)

type BluuValidatorV1 struct {
	Index     *hexutil.Uint64 `json:"index"`
	PublicKey hexutil.Bytes   `json:"publicKey"`
}
type BluuContextV1 struct {
	ParentHash            common.Hash       `json:"parentHash"`
	ParentBeaconBlockRoot common.Hash       `json:"parentBeaconBlockRoot"`
	Timestamp             *hexutil.Uint64   `json:"timestamp"`
	Epoch                 *hexutil.Uint64   `json:"epoch"`
	Randao                *common.Hash      `json:"randao"`
	Eligible              []BluuValidatorV1 `json:"eligible"`
}

func (api *ConsensusAPI) SetBluuApprovalContextV1(ctx context.Context, c BluuContextV1) (bool, error) {
	if !node.JWTAuthenticated(ctx) {
		return false, errors.New("Bluu context requires authenticated HTTP Engine transport")
	}
	if c.Randao == nil || c.Timestamp == nil || c.Epoch == nil || c.Eligible == nil || len(c.Eligible) > 65536 {
		return false, errors.New("invalid paired context fields")
	}
	r := bluuapproval.BLSRound{Epoch: uint64(*c.Epoch), Randao: *c.Randao}
	for _, v := range c.Eligible {
		if len(v.PublicKey) != 48 || v.Index == nil {
			return false, errors.New("invalid paired validator")
		}
		r.Eligible = append(r.Eligible, bluuapproval.BLSValidator{Index: uint64(*v.Index), PublicKey: [48]byte(v.PublicKey)})
	}
	err := api.eth.BlockChain().RegisterBluuContext(c.ParentHash, c.ParentBeaconBlockRoot, uint64(*c.Timestamp), r)
	return err == nil, err
}
