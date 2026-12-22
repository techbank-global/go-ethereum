package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/bluuapproval"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
)

// A reserved STOP account survives EIP-161 and cannot delegate or execute
// storage writes. Its storage is deliberately separate from the upgradeable
// registry. Slot 0 packs the evidence floor and streak; 1 holds membership;
// slots 2..257 hold the last locally verified liveness block for each seat.
var bluuPhaseAddress = common.BytesToAddress(crypto.Keccak256([]byte("bluu/ha-bootstrap/v3")))

type bluuTransition struct {
	pending  bool
	phase    bluuPhase
	snapshot bluuReadiness
	ids      []uint16
	domain   bluuapproval.HADomain
}

// Child state can veto readiness (especially on the sixteenth block), but
// never supply a new signer or lower the parent quorum for this block.
func (t bluuTransition) apply(chain ChainContext, h *types.Header, s *state.StateDB, target vm.StateDB, a *params.BluuApprovalConfig) error {
	n := h.Number.Uint64()
	child, err := newBluuParentRegistry(chain, h, s.Copy(), a)
	if err != nil {
		return err
	}
	defer child.evm.Release()
	out, err := child.staticCall(bluuApprovalSeatsSelector)
	if err != nil {
		return err
	}
	version, seats, err := decodeBluuApprovalSeats(out)
	if err != nil {
		return err
	}
	rules, err := bluuapproval.NewDynamicApprovalRules(t.domain, a.Registry, version, seats, n)
	if err != nil {
		return err
	}
	after, err := child.readiness(version, seats, rules)
	if err != nil {
		return err
	}
	if after.identity != t.snapshot.identity || rules.Quorum() == 0 {
		t.snapshot.collector = false
	}
	t.phase.advance(target, n, t.snapshot, t.ids)
	return s.Error()
}

type bluuPhase struct {
	floor, streak uint64
	identity      common.Hash
}

func (p bluuPhase) enforced() bool { return p.streak == params.BluuStabilizationBlocks }

func readBluuPhase(s *state.StateDB, parent uint64) (bluuPhase, error) {
	code := s.GetCode(bluuPhaseAddress)
	word := s.GetState(bluuPhaseAddress, common.Hash{})
	p := bluuPhase{binary.BigEndian.Uint64(word[16:]), binary.BigEndian.Uint64(word[24:]), s.GetState(bluuPhaseAddress, common.Hash{31: 1})}
	if err := s.Error(); err != nil {
		return p, fmt.Errorf("%w: bootstrap state: %v", ErrBluuContext, err)
	}
	if parent == 0 && !s.Exist(bluuPhaseAddress) {
		return p, nil
	}
	if parent == 0 || !bytes.Equal(code, []byte{0}) || [16]byte(word[:16]) != [16]byte{} || p.streak > params.BluuStabilizationBlocks || p.streak > parent || p.floor == 0 || p.floor-1 > parent {
		return p, errors.New("invalid Bluu bootstrap state")
	}
	return p, nil
}

type bluuReadiness struct {
	identity  common.Hash
	live      []bluuapproval.Seat
	collector bool
}

func (r *bluuParentRegistry) readiness(version uint64, seats []bluuapproval.Seat, rules *bluuapproval.DynamicApprovalRules) (bluuReadiness, error) {
	var words [2]common.Hash
	for i, method := range []string{"activeCollectorCount()", "collectorRevision()"} {
		out, err := r.staticCall(crypto.Keccak256([]byte(method))[:4])
		if err != nil {
			return bluuReadiness{}, fmt.Errorf("Bluu %s: %w", method, err)
		}
		if len(out) != 32 {
			return bluuReadiness{}, fmt.Errorf("invalid Bluu %s result", method)
		}
		words[i] = common.Hash(out)
	}
	// Include every authorized seat, not just live seats. Refreshing a mark
	// does not itself change the roster. Both collector words are full uint256.
	buf := binary.BigEndian.AppendUint64(nil, version)
	for _, seat := range seats {
		buf = binary.BigEndian.AppendUint16(buf, seat.Index)
		buf = append(buf, seat.Address[:]...)
		buf = binary.BigEndian.AppendUint64(buf, seat.Admitted)
	}
	return bluuReadiness{crypto.Keccak256Hash(words[0][:], words[1][:], buf), rules.LiveSeats(), words[0] != (common.Hash{})}, nil
}

func bluuEvidenceSlot(id uint16) (slot common.Hash) {
	binary.BigEndian.PutUint16(slot[30:], id+1)
	return slot
}

// A mark from the proxy alone is not evidence. Match it against a signature
// verified on this branch, or a verified vote in the current empty block.
func (p bluuPhase) advance(s vm.StateDB, n uint64, r bluuReadiness, ids []uint16) {
	if p.enforced() {
		return
	}
	if n == 1 {
		s.SetCode(bluuPhaseAddress, []byte{0}, tracing.CodeChangeContractCreation)
	}
	if p.identity != r.identity || n == 1 {
		p = bluuPhase{identity: r.identity, floor: n}
	}
	var mark common.Hash
	binary.BigEndian.PutUint64(mark[24:], n)
	for _, id := range ids {
		s.SetState(bluuPhaseAddress, bluuEvidenceSlot(id), mark)
	}
	fresh := 0
	for _, seat := range r.live {
		word := s.GetState(bluuPhaseAddress, bluuEvidenceSlot(seat.Index))
		last := binary.BigEndian.Uint64(word[24:])
		if last >= p.floor && last <= n && n-last <= bluuapproval.LivenessPeriod && (last == n || last == seat.LastLiveness) {
			fresh++
		}
	}
	q := bluuapproval.Quorum(len(r.live))
	if r.collector && q > 0 && fresh >= q {
		p.streak++
	} else {
		if p.streak != 0 || !r.collector || q == 0 {
			p.floor = n + 1
		}
		p.streak = 0
	}
	var word common.Hash
	binary.BigEndian.PutUint64(word[16:], p.floor)
	binary.BigEndian.PutUint64(word[24:], p.streak)
	s.SetState(bluuPhaseAddress, common.Hash{}, word)
	s.SetState(bluuPhaseAddress, common.Hash{31: 1}, p.identity)
}
