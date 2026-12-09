package ethclient

import (
	"context"
	"encoding/json"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rpc"
	"math/big"
	"testing"
)

type bluuBodyService struct{ Data map[string]any }

func (s *bluuBodyService) GetBlockByNumber(string, bool) map[string]any { return s.Data }
func TestHAOnlyBlockReadBack(t *testing.T) {
	root := types.EmptyBluuBundleRoot
	h := types.Header{Number: big.NewInt(1), Difficulty: big.NewInt(0), UncleHash: types.EmptyUncleHash, TxHash: types.EmptyTxsHash, BluuApprovalRoot: &root}
	enc, _ := json.Marshal(h)
	var data map[string]any
	json.Unmarshal(enc, &data)
	data["bluuApprovalBundle"] = []string{}
	srv := rpc.NewServer()
	defer srv.Stop()
	if err := srv.RegisterName("eth", &bluuBodyService{data}); err != nil {
		t.Fatal(err)
	}
	c := NewClient(rpc.DialInProc(srv))
	defer c.Close()
	get := func() (*types.Block, error) { return c.BlockByNumber(context.Background(), nil) }
	b, e := get()
	if e != nil || b.Body().BluuApprovalBundle == nil {
		t.Fatal("lost mandatory empty list", e)
	}
	data["bluuApprovalBundle"] = nil
	if _, e = get(); e == nil {
		t.Fatal("accepted missing bundle")
	}
	data["bluuApprovalBundle"] = []string{}
	data["bluuApprovalRoot"] = common.Hash{1}
	if _, e = get(); e == nil {
		t.Fatal("accepted wrong root")
	}
}
