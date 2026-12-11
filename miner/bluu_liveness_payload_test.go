package miner

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/beacon/engine"
	"github.com/ethereum/go-ethereum/core/bluuapproval"
	"github.com/ethereum/go-ethereum/core/types"
)

func TestBluuPayloadRecommitRetainsLateLiveness(t *testing.T) {
	// generateWork only puts a verified liveness record on an empty payload.
	// Model its output before and after a fast proposer receives the record.
	candidate := func(votes ...bluuapproval.DynamicVote) *newPayloadResult {
		bundle := [][]byte{}
		if len(votes) != 0 {
			record, err := bluuapproval.EncodeDynamicLiveness(votes)
			if err != nil {
				t.Fatal(err)
			}
			bundle = append(bundle, record)
		}
		root := types.BluuBundleRoot(bundle)
		header := &types.Header{Number: big.NewInt(1), Difficulty: new(big.Int), BluuApprovalRoot: &root}
		return &newPayloadResult{block: types.NewBlockWithHeader(header).WithBody(types.Body{BluuApprovalBundle: bundle}), fees: new(big.Int)}
	}
	empty := candidate()
	payload := newPayload(empty.block, nil, nil, engine.PayloadID{})
	payload.update(empty, 0)
	complete := candidate(bluuapproval.DynamicVote{SeatID: 1}, bluuapproval.DynamicVote{SeatID: 2}, bluuapproval.DynamicVote{SeatID: 3})
	payload.update(complete, 0)
	payload.update(candidate(bluuapproval.DynamicVote{SeatID: 1}), 0)
	payload.update(empty, 0)
	got := payload.Resolve().ExecutionPayload.BluuApprovalBundle
	want := complete.block.Body().BluuApprovalBundle[0]
	if got == nil || len(*got) != 1 || !bytes.Equal((*got)[0], want) {
		t.Fatal("later zero-fee payload with more valid liveness votes was not retained")
	}
}
