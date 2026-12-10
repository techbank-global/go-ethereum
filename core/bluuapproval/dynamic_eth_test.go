package bluuapproval

import (
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

func TestDynamicQuorumUsesAllTwentyFiveLiveSeats(t *testing.T) {
	parent := common.Hash{1}
	genesis := common.Hash{2}
	registry := common.Address{3}
	domain := HADomain{ChainID: 8, Genesis: genesis, Parent: parent}
	var seats []Seat
	for i := 1; i <= 25; i++ {
		key, err := crypto.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		seats = append(seats, Seat{Index: uint16(i), Address: crypto.PubkeyToAddress(key.PublicKey), Admitted: 10, LastLiveness: 18})
	}
	rules, err := NewDynamicApprovalRules(domain, registry, 3, seats, 18)
	if err != nil {
		t.Fatal(err)
	}
	if got := rules.Quorum(); got != 17 || len(rules.LiveSeats()) != 25 {
		t.Fatalf("quorum %d instead of 17 out of all 25 live seats", got)
	}
	// No trimming or a collector-declared subset after the eighth block.
	aged, err := NewDynamicApprovalRules(domain, registry, 3, seats, 27)
	if err != nil || aged.Quorum() != 0 {
		t.Fatalf("outage must not yield a signing quorum: %v", err)
	}
	if _, err := aged.VerifyBundle(nil, nil); err != nil {
		t.Fatalf("an ordinary empty block stays valid: %v", err)
	}
}

func TestDynamicLivenessCannotApproveUserTransaction(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	parent := common.Hash{1}
	genesis := common.Hash{2}
	registry := common.Address{3}
	address := crypto.PubkeyToAddress(key.PublicKey)
	domain := HADomain{ChainID: 8, Genesis: genesis, Parent: parent}
	rules, err := NewDynamicApprovalRules(domain, registry, 3, []Seat{{Index: 42, Address: address, Admitted: 18}}, 18)
	if err != nil {
		t.Fatal(err)
	}
	vote := DynamicVote{SeatID: 42}
	digest := DynamicLivenessMessage(domain.ChainID, genesis, parent, registry, vote.SeatID, address)
	sig, err := crypto.Sign(digest[:], key)
	if err != nil {
		t.Fatal(err)
	}
	copy(vote.Signature[:], sig)
	record, err := EncodeDynamicLiveness([]DynamicVote{vote})
	if err != nil {
		t.Fatal(err)
	}
	ids, err := rules.VerifyBundle(nil, [][]byte{record})
	if err != nil || len(ids) != 1 || ids[0] != 42 {
		t.Fatalf("empty-block recovery must verify without a live quorum: %v (ids: %v)", err, ids)
	}
	if _, err := rules.VerifyBundle([][]byte{{1}}, [][]byte{record}); err == nil {
		t.Fatal("liveness alone must not authorize a user transaction")
	}
}
