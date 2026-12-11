package bluuapproval

import (
	"errors"
	"sort"

	"github.com/ethereum/go-ethereum/common"
)

const (
	MinLive        = 3
	LivenessPeriod = 8
	EjectAfter     = 16
)

// Seat is one approved HA identity. LastLiveness is the execution block that
// included its latest bound liveness signature. Zero means it has never served.
type Seat struct {
	Index        uint16
	Address      common.Address
	LastLiveness uint64
	Admitted     uint64
}

// Quorum is ceil(2k/3) and never below 3. Fewer than 3 live seats cannot
// approve a transaction. That is not a chain halt: empty blocks remain valid.
func Quorum(k int) int {
	if k < MinLive {
		return 0
	}
	q := (2*k + 2) / 3
	if q < MinLive {
		return MinLive
	}
	return q
}

// Committee returns every live seat, ordered by stable seat ID. The parent
// hash is no longer used to sample or rank participants.
// A shorter set is returned, not an error: empty blocks stay valid. Quorum
// reports whether a certified transaction can be approved.
func Committee(seats []Seat, parent uint64, _ [32]byte) ([]Seat, error) {
	live := make([]Seat, 0, len(seats))
	seen := make(map[common.Address]bool, len(seats))
	ids := make(map[uint16]bool, len(seats))
	for _, seat := range seats {
		if seat.Address == (common.Address{}) {
			continue
		}
		if seen[seat.Address] || ids[seat.Index] || seat.Admitted > parent || seat.LastLiveness > parent || (seat.LastLiveness != 0 && seat.LastLiveness < seat.Admitted) {
			return nil, errors.New("invalid or duplicate parent HA seat")
		}
		seen[seat.Address] = true
		ids[seat.Index] = true
		if !seat.Live(parent) {
			continue
		}
		live = append(live, seat)
	}
	sort.Slice(live, func(i, j int) bool { return live[i].Index < live[j].Index })
	return live, nil
}

func (s Seat) Live(parent uint64) bool {
	if s.Address == (common.Address{}) || s.Admitted > parent || s.LastLiveness > parent || (s.LastLiveness != 0 && s.LastLiveness < s.Admitted) {
		return false
	}
	if s.LastLiveness == 0 {
		// An untracked genesis signer is eligible until its first mark.
		// Other new seats need a verifiable liveness mark before they vote.
		return s.Admitted == 0
	}
	return parent-s.LastLiveness <= LivenessPeriod
}

// Eject is true after two missed liveness windows. A seat that never served is
// ejected the same way after admission, so a joined-but-dead worker cannot sit
// in the pool. Restarting the process does not clear this.
func (s Seat) Eject(parent uint64) bool {
	if s.Address == (common.Address{}) || parent == 0 {
		return false
	}
	since := s.LastLiveness
	if since == 0 {
		since = s.Admitted
	}
	return since > 0 && parent > since && parent-since > EjectAfter
}
