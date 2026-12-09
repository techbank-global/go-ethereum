package bluuapproval

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"

	blst "github.com/supranational/blst/bindings/go"
)

const blsApprovalDST = "BLUU_REGULAR_APPROVAL_BLS12381G2_XMD:SHA-256_SSWU_RO_V1_"

type BLSValidator struct {
	Index     uint64
	PublicKey [48]byte
}
type BLSVote struct {
	Index     uint64
	Signature [96]byte
}

// BLSRound is context provided by the consensus validator, not by a transaction
// or proof submitter. The package does not authenticate the beacon snapshot.
type BLSRound struct {
	ChainID, Epoch  uint64
	Genesis, Randao [32]byte
	Eligible        []BLSValidator
}

func (r BLSRound) Committee(n int) ([]BLSValidator, error) {
	if len(r.Eligible) > 1<<40 || n < 1 || n > len(r.Eligible) || r.ChainID == 0 || r.Genesis == ([32]byte{}) || r.Randao == ([32]byte{}) {
		return nil, errors.New("invalid BLS round context")
	}
	keys := make(map[[48]byte]bool, len(r.Eligible))
	for i, v := range r.Eligible {
		if v.PublicKey == ([48]byte{}) || keys[v.PublicKey] || i > 0 && v.Index <= r.Eligible[i-1].Index {
			return nil, errors.New("invalid canonical validator list")
		}
		keys[v.PublicKey] = true
	}
	b := append([]byte("bluu/bls-committee/v1"), r.Genesis[:]...)
	b = binary.LittleEndian.AppendUint64(b, r.ChainID)
	b = binary.LittleEndian.AppendUint64(b, r.Epoch)
	b = append(b, r.Randao[:]...)
	seed := sha256.Sum256(b)
	out := make([]BLSValidator, n)
	for i := range out {
		out[i] = r.Eligible[shuffledIndex(uint64(i), uint64(len(r.Eligible)), seed)]
	}
	return out, nil
}

// Ethereum compute_shuffled_index, with the 90-round mainnet shuffle constant.
func shuffledIndex(index, count uint64, seed [32]byte) uint64 {
	var b [37]byte
	copy(b[:], seed[:])
	for round := byte(0); round < 90; round++ {
		b[32] = round
		h := sha256.Sum256(b[:33])
		pivot := binary.LittleEndian.Uint64(h[:8]) % count
		flip := (pivot + count - index) % count
		position := max(index, flip)
		binary.LittleEndian.PutUint32(b[33:], uint32(position/256))
		source := sha256.Sum256(b[:])
		if (source[(position%256)/8]>>(position%8))&1 != 0 {
			index = flip
		}
	}
	return index
}

func (r BLSRound) ApprovalMessage(tx, supernodeProof []byte) [32]byte {
	b := append([]byte("bluu/bls-regular-vote/v1"), r.Genesis[:]...)
	b = binary.LittleEndian.AppendUint64(b, r.ChainID)
	b = binary.LittleEndian.AppendUint64(b, r.Epoch)
	b = append(b, r.Randao[:]...)
	t := sha256.Sum256(tx)
	s := sha256.Sum256(supernodeProof)
	b = append(b, t[:]...)
	b = append(b, s[:]...)
	return sha256.Sum256(b)
}

// VerifyRegular verifies only tier two. Callers must first authenticate the
// context and verify the exact canonical supernode proof separately.
func (r BLSRound) VerifyRegular(n, quorum int, tx, supernodeProof []byte, votes []BLSVote) error {
	if quorum < 1 || quorum > n || len(votes) < quorum || len(votes) > n || len(tx) == 0 || len(supernodeProof) == 0 {
		return errors.New("missing BLS approval quorum or input")
	}
	committee, e := r.Committee(n)
	if e != nil {
		return e
	}
	allowed := make(map[uint64][48]byte, n)
	for _, v := range committee {
		allowed[v.Index] = v.PublicKey
	}
	msg := r.ApprovalMessage(tx, supernodeProof)
	for _, v := range votes {
		p, ok := allowed[v.Index]
		if !ok {
			return errors.New("duplicate or noncommittee voter")
		}
		delete(allowed, v.Index)
		pk := new(blst.P1Affine).Uncompress(p[:])
		sig := new(blst.P2Affine).Uncompress(v.Signature[:])
		if pk == nil || sig == nil || !pk.KeyValidate() || !sig.SigValidate(true) || !sig.Verify(true, pk, true, msg[:], []byte(blsApprovalDST)) {
			return errors.New("invalid BLS committee signature")
		}
	}
	return nil
}
