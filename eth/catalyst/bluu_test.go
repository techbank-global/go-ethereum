package catalyst

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/ethereum/go-ethereum/beacon/engine"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/node"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rpc"
)

func TestBluuAuthenticatedRegistration(t *testing.T) { testBluuPayload(t, false) }
func TestHAOnlyKnownEnginePayload(t *testing.T)      { testBluuPayload(t, true) }
func testBluuPayload(t *testing.T, ha bool) {
	gen, _ := generateMergeChain(0, true)
	c := *gen.Config
	gen.Config = &c
	zero := uint64(0)
	c.CancunTime = &zero
	c.ShanghaiTime = &zero
	c.BlobScheduleConfig = params.DefaultBlobSchedule
	c.BluuApproval = &params.BluuApprovalConfig{Registry: common.Address{0x99}, CommitteeSize: 3, Quorum: 2}
	if ha {
		c.BluuApproval = &params.BluuApprovalConfig{Mode: params.BluuHAOnly, Registry: c.BluuApproval.Registry}
	}
	gen.Alloc[c.BluuApproval.Registry] = types.Account{Code: []byte{0}, Balance: common.Big0}
	n, eth := startEthService(t, gen, nil)
	defer n.Close()
	api := newConsensusAPIWithoutHeartbeat(eth)
	ctx := context.Background()
	childTime := hexutil.Uint64(gen.Timestamp + 1)
	one := hexutil.Uint64(1)
	mix := common.Hash{3}
	arg := BluuContextV1{ParentHash: eth.BlockChain().Genesis().Hash(), ParentBeaconBlockRoot: common.Hash{4}, Timestamp: &childTime, Epoch: &one, Randao: &mix, Eligible: []BluuValidatorV1{}}
	srv := rpc.NewServer()
	defer srv.Stop()
	if err := srv.RegisterName("engine", api); err != nil {
		t.Fatal(err)
	}
	secret := [32]byte{1}
	server := httptest.NewServer(node.NewHTTPHandlerStack(srv, nil, nil, secret[:], true))
	defer server.Close()
	client, e := rpc.DialOptions(ctx, server.URL, rpc.WithHTTPAuth(node.NewJWTAuth(secret)))
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	inproc := rpc.DialInProc(srv)
	defer inproc.Close()
	var result bool
	method := "engine_setBluuApprovalContextV1"
	if e = inproc.Call(&result, method, arg); e == nil {
		t.Fatal("accepted unauthenticated RPC")
	}
	if ha {
		if e = client.Call(&result, method, arg); e == nil {
			t.Fatal("HA-only accepted CL context")
		}
	} else {
		if e = client.Call(&result, method, arg); e != nil || !result {
			t.Fatalf("authorized RPC: %v %v", result, e)
		}
		if e = client.Call(&result, method, arg); e != nil {
			t.Fatal(e)
		}
	}
	var fc engine.ForkChoiceResponse
	attrs := engine.PayloadAttributes{Timestamp: uint64(childTime), BeaconRoot: &arg.ParentBeaconBlockRoot, Withdrawals: []*types.Withdrawal{}}
	if e = client.Call(&fc, "engine_forkchoiceUpdatedV3", engine.ForkchoiceStateV1{HeadBlockHash: arg.ParentHash}, attrs); e != nil || fc.PayloadID == nil {
		t.Fatalf("forkchoice: %v %+v", e, fc)
	}
	var payload engine.ExecutionPayloadEnvelope
	if e = client.Call(&payload, "engine_getPayloadV3", fc.PayloadID); e != nil {
		t.Fatal(e)
	}
	if payload.ExecutionPayload.BluuApprovalBundle == nil || len(*payload.ExecutionPayload.BluuApprovalBundle) != 0 {
		t.Fatal("missing explicit empty carrier")
	}
	var status engine.PayloadStatusV1
	if e = client.Call(&status, "engine_newPayloadV3", payload.ExecutionPayload, []common.Hash{}, arg.ParentBeaconBlockRoot); e != nil || status.Status != engine.VALID {
		t.Fatalf("newPayload: %v %+v", e, status)
	}
	if ha {
		ep := payload.ExecutionPayload
		if ep.BluuApprovalRoot == nil || *ep.BluuApprovalRoot != types.EmptyBluuBundleRoot {
			t.Fatal("wrong HA root")
		}
		root := ep.BluuApprovalRoot
		ep.BluuApprovalRoot = nil
		if e = client.Call(&status, "engine_newPayloadV3", ep, []common.Hash{}, arg.ParentBeaconBlockRoot); e != nil || status.Status != engine.INVALID {
			t.Fatal("known hash omitted root", e, status)
		}
		ep.BluuApprovalRoot = root
	}
	payload.ExecutionPayload.BluuApprovalBundle = nil
	if e = client.Call(&status, "engine_newPayloadV3", payload.ExecutionPayload, []common.Hash{}, arg.ParentBeaconBlockRoot); e != nil || status.Status != engine.INVALID {
		t.Fatalf("known payload accepted without carrier: %v %+v", e, status)
	}
	mix[1]++
	if e = client.Call(&result, method, arg); e == nil {
		t.Fatal("allowed conflicting re-registration")
	}
}
