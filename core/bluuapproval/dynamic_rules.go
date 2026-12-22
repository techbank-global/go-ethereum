package bluuapproval

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

const (
	DynamicLivenessTag = 1
	DynamicLivenessMax = 1 + DynamicSeatLimit*DynamicVoteSize
)

// DynamicApprovalRules is pinned to one authenticated parent. All admitted
// signing seats may prove liveness, but only live seats can approve a wallet
// transaction. The arrays are snapshots, not a connection roster.
type DynamicApprovalRules struct {
	// Bootstrap is selected only from the authenticated execution parent.
	Bootstrap bool
	domain    HADomain
	registry  common.Address
	version   uint64
	live      DynamicRoster
	admitted  [DynamicSeatLimit + 1]common.Address
}

func NewDynamicApprovalRules(domain HADomain, registry common.Address, version uint64, seats []Seat, parentNumber uint64) (*DynamicApprovalRules, error) {
	if domain.ChainID == 0 || domain.Parent == ([32]byte{}) || domain.Genesis == ([32]byte{}) || registry == (common.Address{}) {
		return nil, errors.New("invalid dynamic HA approval domain")
	}
	live, err := NewDynamicRoster(seats, parentNumber)
	if err != nil {
		return nil, err
	}
	r := &DynamicApprovalRules{domain: domain, registry: registry, version: version, live: live}
	for _, s := range seats {
		r.admitted[s.Index] = s.Address
	}
	return r, nil
}

func (r *DynamicApprovalRules) Quorum() int { return r.live.Quorum() }

func (r *DynamicApprovalRules) LiveSeats() []Seat {
	return append([]Seat(nil), r.live.live...)
}

func (r *DynamicApprovalRules) SeatedSigner(id uint16) common.Address {
	if id == 0 || id > DynamicSeatLimit {
		return common.Address{}
	}
	return r.admitted[id]
}

// VerifyVote lets collectors discard invalid replies before constructing a
// certificate. It never permits publishing a proof with fewer than quorum.
func (r *DynamicApprovalRules) VerifyVote(raw []byte, vote DynamicVote) error {
	if len(raw) == 0 || r.Quorum() == 0 {
		return errors.New("dynamic HA transaction quorum not available")
	}
	digest := DynamicMessage(r.domain.ChainID, r.domain.Genesis, r.domain.Parent, r.registry, r.version, r.live.commitment, raw)
	return verifyDynamicSignature(r.live.Signer(vote.SeatID), digest, vote.Signature[:])
}

// DynamicLivenessMessage does not authenticate any user transaction. It is
// fresh for exactly one parent; it cannot be converted into an approval vote.
func DynamicLivenessMessage(chainID uint64, genesis, parent common.Hash, registry common.Address, seatID uint16, signer common.Address) common.Hash {
	buf := append([]byte("bluu/ha-liveness/v3"), genesis[:]...)
	buf = binary.BigEndian.AppendUint64(buf, chainID)
	buf = append(buf, parent[:]...)
	buf = append(buf, registry[:]...)
	buf = binary.BigEndian.AppendUint16(buf, seatID)
	buf = append(buf, signer[:]...)
	return crypto.Keccak256Hash(buf)
}

// DecodeDynamicLiveness decodes the sole optional record in a zero-user-tx
// block. Its distinct tag and signature domain cannot satisfy tx approval.
func DecodeDynamicLiveness(record []byte) ([]DynamicVote, error) {
	if len(record) <= 1 || len(record) > DynamicLivenessMax || record[0] != DynamicLivenessTag || (len(record)-1)%DynamicVoteSize != 0 {
		return nil, errors.New("invalid dynamic HA liveness record")
	}
	return decodeDynamicVotes(record[1:])
}

func EncodeDynamicLiveness(votes []DynamicVote) ([]byte, error) {
	if len(votes) == 0 || len(votes) > DynamicSeatLimit {
		return nil, errors.New("invalid dynamic HA liveness vote count")
	}
	record := make([]byte, 1, 1+len(votes)*DynamicVoteSize)
	record[0] = DynamicLivenessTag
	return appendDynamicVotes(record, votes)
}

func (r *DynamicApprovalRules) VerifyLivenessVote(vote DynamicVote) error {
	addr := r.SeatedSigner(vote.SeatID)
	digest := DynamicLivenessMessage(r.domain.ChainID, r.domain.Genesis, r.domain.Parent, r.registry, vote.SeatID, addr)
	return verifyDynamicSignature(addr, digest, vote.Signature[:])
}

func verifyDynamicSignature(addr common.Address, digest common.Hash, sig []byte) error {
	if addr == (common.Address{}) || len(sig) != 65 || !crypto.ValidateSignatureValues(sig[64], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:64]), true) {
		return errors.New("invalid dynamic HA vote")
	}
	pub, err := crypto.SigToPub(digest[:], sig)
	if err != nil || crypto.PubkeyToAddress(*pub) != addr {
		return errors.New("dynamic HA vote does not match parent signing seat")
	}
	return nil
}

// VerifyBundle returns distinct parent seat IDs in ascending order. The caller
// must credit them as transaction participation only for a nonempty tx list;
// liveness-only blocks may refresh a key but must not count towards rewards.
func (r *DynamicApprovalRules) VerifyBundle(txs, records [][]byte) ([]uint16, error) {
	if r.Bootstrap {
		if records == nil || (len(txs) > 0 && len(records) != 0) {
			return nil, errors.New("bootstrap requires an explicit empty transaction approval bundle")
		}
		if len(txs) > 0 {
			return nil, nil
		}
	}
	if len(txs) == 0 {
		if len(records) == 0 {
			return nil, nil
		}
		if len(records) != 1 {
			return nil, errors.New("invalid empty-block HA bundle")
		}
		votes, err := DecodeDynamicLiveness(records[0])
		if err != nil {
			return nil, err
		}
		ids := make([]uint16, 0, len(votes))
		for _, vote := range votes {
			if err := r.VerifyLivenessVote(vote); err != nil {
				return nil, err
			}
			ids = append(ids, vote.SeatID)
		}
		return ids, nil
	}
	if len(txs) != len(records) {
		return nil, errors.New("dynamic HA approval count does not match user tx count")
	}
	var included [DynamicSeatLimit + 1]bool
	for i, raw := range txs {
		ids, err := r.live.VerifyProof(r.domain, r.registry, r.version, raw, records[i])
		if err != nil {
			return nil, fmt.Errorf("transaction %d approval: %w", i, err)
		}
		for _, id := range ids {
			included[id] = true
		}
	}
	ids := make([]uint16, 0, r.live.LiveCount())
	for id, present := range included {
		if present {
			ids = append(ids, uint16(id))
		}
	}
	return ids, nil
}
