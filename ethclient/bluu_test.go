package ethclient

import (
	"bytes"
	"context"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/bluuapproval"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/ethereum/go-ethereum/trie"
)

type bluuBodyService struct{ Data map[string]any }

func (s *bluuBodyService) GetBlockByNumber(string, bool) map[string]any    { return s.Data }
func (s *bluuBodyService) GetBlockByHash(common.Hash, bool) map[string]any { return s.Data }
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

func TestBluuV3RPCBlockReadBack(t *testing.T) {
	votes := []bluuapproval.DynamicVote{{SeatID: 1}, {SeatID: 2}, {SeatID: 3}, {SeatID: 25}}
	proof, err := bluuapproval.EncodeDynamicProof(votes)
	if err != nil {
		t.Fatal(err)
	}
	liveness, err := bluuapproval.EncodeDynamicLiveness(votes)
	if err != nil {
		t.Fatal(err)
	}
	txs := types.Transactions{types.NewTransaction(0, common.Address{1}, big.NewInt(0), 21000, big.NewInt(1), nil)}
	for _, tc := range []struct {
		name   string
		txs    types.Transactions
		record []byte
		ok     bool
	}{
		{"bootstrap transaction", txs, nil, true},
		{"v3 transaction", txs, proof, true},
		{"v3 liveness", nil, liveness, true},
		{"fixed ethereum", txs, make([]byte, 198), true},
		{"fixed ed25519", txs, make([]byte, 195), true},
		{"transaction proof on empty block", nil, proof, false},
		{"liveness on nonempty block", txs, liveness, false},
		{"invalid v3 seat order", txs, append([]byte{0, 0}, proof[2:]...), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records := [][]byte{}
			wire := []hexutil.Bytes{}
			if tc.record != nil {
				records = append(records, tc.record)
				wire = append(wire, tc.record)
			}
			root := types.BluuBundleRoot(records)
			header := types.Header{Number: big.NewInt(1), Difficulty: new(big.Int), UncleHash: types.EmptyUncleHash,
				TxHash: types.DeriveSha(tc.txs, trie.NewStackTrie(nil)), BluuApprovalRoot: &root}
			enc, err := json.Marshal(header)
			if err != nil {
				t.Fatal(err)
			}
			var data map[string]any
			if err := json.Unmarshal(enc, &data); err != nil {
				t.Fatal(err)
			}
			data["hash"] = header.Hash()
			data["transactions"] = tc.txs
			data["bluuApprovalBundle"] = wire
			srv := rpc.NewServer()
			defer srv.Stop()
			if err := srv.RegisterName("eth", &bluuBodyService{data}); err != nil {
				t.Fatal(err)
			}
			c := NewClient(rpc.DialInProc(srv))
			defer c.Close()
			ctx := context.Background()
			for _, read := range []func() (*types.Block, error){
				func() (*types.Block, error) { return c.BlockByNumber(ctx, big.NewInt(1)) },
				func() (*types.Block, error) { return c.BlockByHash(ctx, header.Hash()) },
			} {
				b, err := read()
				if !tc.ok {
					if err == nil {
						t.Fatal("accepted invalid approval carrier")
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				got := b.Body().BluuApprovalBundle
				if b.Hash() != header.Hash() || got == nil || len(got) != len(records) || (len(got) == 1 && !bytes.Equal(got[0], tc.record)) {
					t.Fatal("RPC readback changed block identity or approval carrier")
				}
			}
		})
	}
}
