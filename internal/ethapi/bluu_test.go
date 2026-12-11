package ethapi

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"math/big"
	"testing"
)

func TestHAOnlyRPCBlockExposesProofBytes(t *testing.T) {
	root := common.Hash{1}
	h := &types.Header{Number: big.NewInt(1), Difficulty: big.NewInt(0), BluuApprovalRoot: &root}
	for _, tc := range []struct {
		records [][]byte
		json    string
	}{{[][]byte{}, "[]"}, {[][]byte{{0xab}}, `["0xab"]`}} {
		b := types.NewBlockWithHeader(h).WithBody(types.Body{BluuApprovalBundle: tc.records})
		m := RPCMarshalBlock(b, true, false, params.TestChainConfig)
		j, _ := json.Marshal(m["bluuApprovalBundle"])
		if string(j) != tc.json {
			t.Fatal(string(j))
		}
	}
}

type restageBackend struct {
	Backend
	stageErr error
}

func (b restageBackend) StageBluuCertificate(*types.Transaction, []byte, common.Hash, common.Hash, uint64) error {
	return b.stageErr
}
func (b restageBackend) RPCTxFeeCap() float64     { return 0 }
func (b restageBackend) UnprotectedAllowed() bool { return true }
func (b restageBackend) SendTx(context.Context, *types.Transaction) error {
	return txpool.ErrAlreadyKnown
}
func (b restageBackend) ChainConfig() *params.ChainConfig {
	return &params.ChainConfig{BluuApproval: &params.BluuApprovalConfig{Mode: params.BluuHAOnly}}
}
func TestHAOnlyRestageAlreadyPooled(t *testing.T) {
	tx := types.NewTx(&types.LegacyTx{Nonce: 99})
	raw, _ := tx.MarshalBinary()
	ctx := context.Background()
	api := TransactionAPI{b: restageBackend{}}
	submit := func() (common.Hash, error) {
		return api.SendBluuCertifiedTransaction(ctx, raw, nil, common.Hash{}, common.Hash{}, 0)
	}
	if h, e := submit(); e != nil || h != tx.Hash() {
		t.Fatal(h, e)
	}
	api.b = restageBackend{stageErr: errors.New("bad certificate")}
	if _, e := submit(); e == nil {
		t.Fatal("known hash bypassed verification")
	}
}
