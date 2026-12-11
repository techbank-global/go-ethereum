package bluuapproval

import (
	"encoding/binary"
	"errors"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// DynamicSeatLimit is the on-wire seat ID range. It is not a selection cap:
// the roster must never be truncated to fit it. Registry admission must bound
// the ID space before a chain activates this wire version.
const (
	DynamicSeatLimit = 256
	DynamicVoteSize  = 67
	DynamicMaxVotes  = (2*DynamicSeatLimit + 2) / 3
	DynamicProofMax  = DynamicVoteSize * DynamicMaxVotes
)

// DynamicVote refers to a stable registry seat, not the positional index of
// a response in a collector's worker list.
type DynamicVote struct {
	SeatID    uint16
	Signature [65]byte
}

// DynamicRoster snapshots an authenticated execution parent's live seats. The
// returned roster is immutable to callers. No network or clock input is used.
type DynamicRoster struct {
	live       []Seat
	commitment common.Hash
}

func NewDynamicRoster(seats []Seat, parentNumber uint64) (DynamicRoster, error) {
	if len(seats) > DynamicSeatLimit {
		return DynamicRoster{}, errors.New("too many registry signing seats")
	}
	for _, seat := range seats {
		if seat.Index == 0 || seat.Index > DynamicSeatLimit || seat.Address == (common.Address{}) {
			return DynamicRoster{}, errors.New("invalid registry signing seat")
		}
	}
	live, err := Committee(seats, parentNumber, [32]byte{})
	if err != nil {
		return DynamicRoster{}, err
	}
	return NewDynamicLiveRoster(live)
}

// NewDynamicLiveRoster is for transport/signing code that receives an already
// derived list. Consensus callers must use NewDynamicRoster on parent records.
func NewDynamicLiveRoster(live []Seat) (DynamicRoster, error) {
	if len(live) > DynamicSeatLimit {
		return DynamicRoster{}, errors.New("too many live HA seats")
	}
	buf := binary.BigEndian.AppendUint16(nil, uint16(len(live)))
	seen := make(map[common.Address]bool, len(live))
	var prev uint16
	for _, seat := range live {
		if seat.Index <= prev || seat.Index > DynamicSeatLimit || seat.Address == (common.Address{}) || seen[seat.Address] {
			return DynamicRoster{}, errors.New("invalid or unordered live HA seats")
		}
		prev = seat.Index
		seen[seat.Address] = true
		buf = binary.BigEndian.AppendUint16(buf, seat.Index)
		buf = append(buf, seat.Address[:]...)
	}
	return DynamicRoster{append([]Seat(nil), live...), crypto.Keccak256Hash(buf)}, nil
}

func (r DynamicRoster) Quorum() int             { return Quorum(len(r.live)) }
func (r DynamicRoster) LiveCount() int          { return len(r.live) }
func (r DynamicRoster) Commitment() common.Hash { return r.commitment }

func (r DynamicRoster) Signer(id uint16) common.Address {
	// The live set is ordered. Binary search keeps validation work bounded
	// without a per-transaction table allocation.
	lo, hi := 0, len(r.live)
	for lo < hi {
		mid := lo + (hi-lo)/2
		if r.live[mid].Index < id {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo < len(r.live) && r.live[lo].Index == id {
		return r.live[lo].Address
	}
	return common.Address{}
}

// DynamicMessage uses a new signing domain. It can be reconstructed by the HA
// signer from the full canonical live roster and the unchanged signed wallet
// bytes. The caller must authenticate rosterCommitment against the parent.
func DynamicMessage(chainID uint64, genesis, parent common.Hash, registry common.Address, version uint64, rosterCommitment common.Hash, raw []byte) common.Hash {
	buf := append([]byte("bluu/ha-eth/v3"), genesis[:]...)
	buf = binary.BigEndian.AppendUint64(buf, chainID)
	buf = append(buf, parent[:]...)
	buf = append(buf, registry[:]...)
	buf = binary.BigEndian.AppendUint64(buf, version)
	buf = append(buf, rosterCommitment[:]...)
	buf = append(buf, crypto.Keccak256(raw)...)
	return crypto.Keccak256Hash(buf)
}

func DecodeDynamicProof(proof []byte) ([]DynamicVote, error) {
	if len(proof) < MinLive*DynamicVoteSize || len(proof) > DynamicProofMax || len(proof)%DynamicVoteSize != 0 {
		return nil, errors.New("invalid dynamic HA proof length")
	}
	return decodeDynamicVotes(proof)
}

func decodeDynamicVotes(proof []byte) ([]DynamicVote, error) {
	votes := make([]DynamicVote, len(proof)/DynamicVoteSize)
	var prev uint16
	for i := range votes {
		entry := proof[i*DynamicVoteSize:][:DynamicVoteSize]
		id := binary.BigEndian.Uint16(entry[:2])
		if id <= prev || id > DynamicSeatLimit {
			return nil, errors.New("invalid or unordered dynamic HA seat ID")
		}
		votes[i].SeatID = id
		copy(votes[i].Signature[:], entry[2:])
		prev = id
	}
	return votes, nil
}

func EncodeDynamicProof(votes []DynamicVote) ([]byte, error) {
	if len(votes) < MinLive || len(votes) > DynamicMaxVotes {
		return nil, errors.New("invalid dynamic HA vote count")
	}
	return appendDynamicVotes(make([]byte, 0, len(votes)*DynamicVoteSize), votes)
}

func appendDynamicVotes(proof []byte, votes []DynamicVote) ([]byte, error) {
	var prev uint16
	for _, vote := range votes {
		if vote.SeatID <= prev || vote.SeatID > DynamicSeatLimit {
			return nil, errors.New("invalid or unordered dynamic HA seat ID")
		}
		proof = binary.BigEndian.AppendUint16(proof, vote.SeatID)
		proof = append(proof, vote.Signature[:]...)
		prev = vote.SeatID
	}
	return proof, nil
}

func (r DynamicRoster) VerifyProof(domain HADomain, registry common.Address, version uint64, raw, proof []byte) ([]uint16, error) {
	q := r.Quorum()
	if len(raw) == 0 || q == 0 || len(proof) != q*DynamicVoteSize {
		return nil, errors.New("dynamic HA transaction quorum not satisfied")
	}
	votes, err := DecodeDynamicProof(proof)
	if err != nil {
		return nil, err
	}
	digest := DynamicMessage(domain.ChainID, domain.Genesis, domain.Parent, registry, version, r.commitment, raw)
	ids := make([]uint16, 0, q)
	for _, vote := range votes {
		addr := r.Signer(vote.SeatID)
		if err := verifyDynamicSignature(addr, digest, vote.Signature[:]); err != nil {
			return nil, err
		}
		ids = append(ids, vote.SeatID)
	}
	return ids, nil
}
