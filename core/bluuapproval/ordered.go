package bluuapproval

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"github.com/ethereum/go-ethereum/crypto/bluued25519"
)

// HADomain is obtained entirely from the execution chain, without a CL context.
type HADomain struct {
	ChainID         uint64
	Genesis, Parent [32]byte
}

// OrderedRules authenticates proofs against an immutable parent-state roster.
// When HA is nil the original paired BLS round is required.
type OrderedRules struct {
	HA            *HADomain
	Round         BLSRound
	Super         [5][32]byte
	Size, Quorum  int
	RosterVersion uint64
	Eth           bool
	Dynamic       *DynamicApprovalRules
}
type OrderedProof struct {
	Super   [3]Vote
	Regular []BLSVote
}

func (r OrderedRules) SuperMessage(raw []byte) [32]byte {
	if r.HA != nil {
		b := append([]byte("bluu/ha-only/v1"), r.HA.Genesis[:]...)
		b = binary.LittleEndian.AppendUint64(b, r.HA.ChainID)
		b = append(b, r.HA.Parent[:]...)
		b = binary.LittleEndian.AppendUint64(b, r.RosterVersion)
		for _, key := range r.Super {
			b = append(b, key[:]...)
		}
		tx := sha256.Sum256(raw)
		return sha256.Sum256(append(b, tx[:]...))
	}
	b := append([]byte("bluu/super-before-bls/v1"), r.Round.Genesis[:]...)
	b = binary.LittleEndian.AppendUint64(b, r.Round.ChainID)
	b = binary.LittleEndian.AppendUint64(b, r.Round.Epoch)
	b = binary.LittleEndian.AppendUint64(b, r.RosterVersion)
	b = append(b, r.Round.Randao[:]...)
	for _, key := range r.Super {
		b = append(b, key[:]...)
	}
	tx := sha256.Sum256(raw)
	return sha256.Sum256(append(b, tx[:]...))
}

// EncodeSuperProof is the fixed-size canonical representation signed by tier two.
// Verify rejects indices that are not strictly ascending.
func EncodeSuperProof(super [3]Vote) []byte {
	b := make([]byte, 0, 3*65)
	for _, v := range super {
		b = append(b, v.Index)
		b = append(b, v.Signature[:]...)
	}
	return b
}

// Verify checks tier one before treating any regular signature as an approval.
// Signature verification is distinct from verifying Ethereum transaction validity.
func (r OrderedRules) Verify(raw []byte, p *OrderedProof) error {
	if p == nil || len(raw) == 0 {
		return errors.New("missing ordered approval proof or signed transaction")
	}
	if err := r.VerifySuper(raw, p.Super); err != nil {
		return err
	}
	return r.Round.VerifyRegular(r.Size, r.Quorum, raw, EncodeSuperProof(p.Super), p.Regular)
}

// VerifySuper checks the first proof; vacant roster entries never count.
func (r OrderedRules) VerifySuper(raw []byte, proof [3]Vote) error {
	if len(raw) == 0 {
		return errors.New("missing signed transaction")
	}
	seen := make(map[[32]byte]bool, len(r.Super))
	for _, k := range r.Super {
		if k == ([32]byte{}) {
			continue
		}
		if seen[k] || (r.HA != nil && !bluued25519.CanonicalKey(k)) {
			return errors.New("invalid supernode roster")
		}
		seen[k] = true
	}
	msg := r.SuperMessage(raw)
	for i, v := range proof {
		if int(v.Index) >= len(r.Super) || r.Super[v.Index] == ([32]byte{}) || i > 0 && v.Index <= proof[i-1].Index || !ed25519.Verify(r.Super[v.Index][:], msg[:], v.Signature[:]) {
			return errors.New("invalid or noncanonical supernode proof")
		}
	}
	return nil
}
