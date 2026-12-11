package bluuapproval

import (
	"encoding/binary"
	"errors"
)

const (
	proofWireVersion = 1
	proofHeaderSize  = 3 + 3*65
	regularVoteSize  = 104
	maxWireVotes     = 1024
)

func (p OrderedProof) canonicalOrder() bool {
	for i, v := range p.Super {
		if v.Index >= 5 || i > 0 && v.Index <= p.Super[i-1].Index {
			return false
		}
	}
	for i, v := range p.Regular {
		if i > 0 && v.Index <= p.Regular[i-1].Index {
			return false
		}
	}
	return true
}

// MarshalBinary encodes proof bytes only. The block carrier is not yet implemented.
func (p OrderedProof) MarshalBinary() ([]byte, error) {
	n := len(p.Regular)
	if n < 1 || n > maxWireVotes || !p.canonicalOrder() {
		return nil, errors.New("noncanonical approval proof")
	}
	b := make([]byte, 0, proofHeaderSize+n*regularVoteSize)
	b = append(b, proofWireVersion)
	b = binary.LittleEndian.AppendUint16(b, uint16(n))
	b = append(b, EncodeSuperProof(p.Super)...)
	for _, v := range p.Regular {
		b = binary.LittleEndian.AppendUint64(b, v.Index)
		b = append(b, v.Signature[:]...)
	}
	return b, nil
}

func DecodeHAProof(raw []byte) ([3]Vote, error) {
	var p OrderedProof
	if len(raw) != len(p.Super)*65 {
		return p.Super, errors.New("invalid HA proof length")
	}
	for i := range p.Super {
		p.Super[i].Index = raw[i*65]
		copy(p.Super[i].Signature[:], raw[i*65+1:(i+1)*65])
	}
	if !p.canonicalOrder() {
		return p.Super, errors.New("noncanonical HA votes")
	}
	return p.Super, nil
}

// DecodeOrderedProof enforces canonical encoding and bounds allocations by a
// caller-pinned committee limit. It does not authenticate approval signatures.
func DecodeOrderedProof(raw []byte, committeeLimit int) (OrderedProof, error) {
	var p OrderedProof
	if len(raw) < proofHeaderSize || raw[0] != proofWireVersion {
		return p, errors.New("invalid approval proof header")
	}
	n := int(binary.LittleEndian.Uint16(raw[1:3]))
	if n < 1 || n > maxWireVotes || n > committeeLimit || len(raw) != proofHeaderSize+n*regularVoteSize {
		return p, errors.New("invalid approval proof length")
	}
	pos := 3
	for i := range p.Super {
		p.Super[i].Index = raw[pos]
		copy(p.Super[i].Signature[:], raw[pos+1:pos+65])
		pos += 65
	}
	p.Regular = make([]BLSVote, n)
	for i := range p.Regular {
		p.Regular[i].Index = binary.LittleEndian.Uint64(raw[pos : pos+8])
		copy(p.Regular[i].Signature[:], raw[pos+8:pos+regularVoteSize])
		pos += regularVoteSize
	}
	if !p.canonicalOrder() {
		return OrderedProof{}, errors.New("noncanonical signer indices")
	}
	return p, nil
}
