package bluuapproval

import (
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

func TestCommitteeIgnoresSilentSeats(t *testing.T) {
	var seats []Seat
	for i := 0; i < 25; i++ {
		seats = append(seats, Seat{Index: uint16(i + 1), Address: common.Address{byte(i + 1)}, Admitted: 99})
	}
	// Only six seats posted liveness inside the window. The other 19 must not raise quorum.
	for i := 0; i < 6; i++ {
		seats[i].LastLiveness = 100
	}
	committee, err := Committee(seats, 108, [32]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	if len(committee) != 6 {
		t.Fatalf("committee = %d, want 6 live seats, not 25", len(committee))
	}
	if got := Quorum(len(committee)); got != 4 {
		t.Fatalf("quorum = %d, want 4", got)
	}
	short, err := Committee(seats[:2], 108, [32]byte{9})
	if err != nil || len(short) != 2 || Quorum(len(short)) != 0 {
		t.Fatalf("two live seats must keep the chain running and refuse certification: %v %d", err, len(short))
	}
	three := seats[:3]
	for i := range three {
		three[i].LastLiveness = 100
	}
	exact, err := Committee(three, 108, [32]byte{9})
	if err != nil || len(exact) != 3 || Quorum(len(exact)) != 3 {
		t.Fatalf("three live seats must approve only with all three: %v len=%d quorum=%d", err, len(exact), Quorum(len(exact)))
	}
}

func TestQuorumTracksLiveCommittee(t *testing.T) {
	if Quorum(5) != 4 || Quorum(9) != 6 || Quorum(3) != 3 {
		t.Fatalf("unexpected quorum table: 5=%d 9=%d 3=%d", Quorum(5), Quorum(9), Quorum(3))
	}
	if Quorum(1) != 0 || Quorum(2) != 0 {
		t.Fatal("threshold below 3 must not approve a transaction")
	}
}

func TestLivenessWindowAndEjection(t *testing.T) {
	seat := Seat{Index: 1, Address: common.Address{7}, LastLiveness: 100, Admitted: 90}
	if !seat.Live(108) || seat.Eject(108) {
		t.Fatal("age 8 must still be live")
	}
	if seat.Live(109) || seat.Eject(109) {
		t.Fatal("age 9 must leave the committee without ejection")
	}
	if !seat.Eject(117) {
		t.Fatal("age 17 must eject")
	}
	never := Seat{Index: 2, Address: common.Address{8}, Admitted: 100}
	if never.Live(108) || !never.Eject(117) {
		t.Fatal("a seat that never served must be ejected after two windows")
	}
}
