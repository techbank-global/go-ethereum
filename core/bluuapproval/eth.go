package bluuapproval

import (
	"crypto/ecdsa"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

const EthProofSize = 198

type EthVote struct {
	Index     byte
	Signature [65]byte
}

// EthMessage is the Keccak digest a dedicated HA key signs. It is not an
// Ethereum transaction and must not be passed to a generic signing API.
func EthMessage(chainID uint64, genesis, parent [32]byte, version uint64, roster [5]common.Address, raw []byte) []byte {
	buf := make([]byte, 0, 16+32*4+100+32)
	buf = append(buf, []byte("bluu/ha-eth/v2")...)
	buf = append(buf, genesis[:]...)
	var wide [32]byte
	binary.BigEndian.PutUint64(wide[24:], chainID)
	buf = append(buf, wide[:]...)
	buf = append(buf, parent[:]...)
	binary.BigEndian.PutUint64(wide[24:], version)
	buf = append(buf, wide[:]...)
	for _, seat := range roster {
		buf = append(buf, seat.Bytes()...)
	}
	buf = append(buf, crypto.Keccak256(raw)...)
	return crypto.Keccak256(buf)
}

func SignEth(digest []byte, key *ecdsa.PrivateKey) ([65]byte, error) {
	var out [65]byte
	sig, err := crypto.Sign(digest, key)
	if err != nil || len(sig) != 65 {
		return out, errors.New("ethereum HA signature failed")
	}
	copy(out[:], sig)
	return out, nil
}

func DecodeEthProof(raw []byte) ([3]EthVote, error) {
	var votes [3]EthVote
	if len(raw) != EthProofSize {
		return votes, errors.New("invalid Ethereum HA proof length")
	}
	for i := range votes {
		off := i * 66
		votes[i].Index = raw[off]
		copy(votes[i].Signature[:], raw[off+1:off+66])
		if votes[i].Index >= 5 || i > 0 && votes[i].Index <= votes[i-1].Index {
			return votes, errors.New("noncanonical Ethereum HA votes")
		}
	}
	return votes, nil
}

func EncodeEthProof(votes [3]EthVote) []byte {
	out := make([]byte, 0, EthProofSize)
	for _, vote := range votes {
		out = append(out, vote.Index)
		out = append(out, vote.Signature[:]...)
	}
	return out
}

func AddressFromSlot(slot common.Hash) (common.Address, error) {
	for _, b := range slot[:12] {
		if b != 0 {
			return common.Address{}, errors.New("HA seat is not an Ethereum address")
		}
	}
	return common.BytesToAddress(slot[12:]), nil
}

// VerifyEth checks three distinct parent-roster addresses. The caller supplies
// the execution parent roster and must still validate the wallet transaction.
func VerifyEth(chainID uint64, genesis, parent [32]byte, version uint64, slots [5][32]byte, raw, proof []byte) error {
	if len(raw) == 0 {
		return errors.New("missing signed transaction")
	}
	votes, err := DecodeEthProof(proof)
	if err != nil {
		return err
	}
	var roster [5]common.Address
	seen := map[common.Address]bool{}
	for i, slot := range slots {
		roster[i], err = AddressFromSlot(common.BytesToHash(slot[:]))
		if err != nil {
			return err
		}
		if roster[i] == (common.Address{}) {
			continue
		}
		if seen[roster[i]] {
			return errors.New("duplicate HA address")
		}
		seen[roster[i]] = true
	}
	digest := EthMessage(chainID, genesis, parent, version, roster, raw)
	for _, vote := range votes {
		seat := roster[vote.Index]
		r := new(big.Int).SetBytes(vote.Signature[:32])
		s := new(big.Int).SetBytes(vote.Signature[32:64])
		if seat == (common.Address{}) || !crypto.ValidateSignatureValues(vote.Signature[64], r, s, true) {
			return errors.New("invalid Ethereum HA signature")
		}
		pub, err := crypto.SigToPub(digest, vote.Signature[:])
		if err != nil || crypto.PubkeyToAddress(*pub) != seat {
			return errors.New("HA signer is not the parent-roster address")
		}
	}
	return nil
}
