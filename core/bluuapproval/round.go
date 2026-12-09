// Package bluuapproval implements approval protocol primitives for modified Bluu.
package bluuapproval

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sort"
)

// SelectRegular selects five indices from the ordered ten-key roster. All inputs
// must come from consensus state, never a proof submitter. The caller must pin
// the randomness source and roster for the entire round. This primitive does
// not establish that a proposed randomness value is canonical or unbiased.
func SelectRegular(chainID uint64, genesis [32]byte, round uint64, randomness [32]byte, roster [10][32]byte) ([5]uint8, error) {
	var selected [5]uint8
	if chainID == 0 || genesis == ([32]byte{}) || randomness == ([32]byte{}) {
		return selected, errors.New("missing consensus round context")
	}
	h := sha256.New()
	h.Write([]byte("bluu/regular-round/v1"))
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], chainID)
	h.Write(n[:])
	h.Write(genesis[:])
	binary.BigEndian.PutUint64(n[:], round)
	h.Write(n[:])
	h.Write(randomness[:])
	seen := make(map[[32]byte]bool, len(roster))
	var rank [10][32]byte
	var indices [10]uint8
	for _, key := range roster {
		if key == ([32]byte{}) || seen[key] {
			return selected, errors.New("invalid regular roster")
		}
		seen[key] = true
		h.Write(key[:])
	}
	var input [33]byte
	copy(input[:32], h.Sum(nil))
	for i := range roster {
		indices[i] = uint8(i)
		input[32] = uint8(i)
		rank[i] = sha256.Sum256(input[:])
	}
	sort.Slice(indices[:], func(i, j int) bool {
		a, b := indices[i], indices[j]
		c := bytes.Compare(rank[a][:], rank[b][:])
		return c < 0 || c == 0 && a < b
	})
	copy(selected[:], indices[:])
	return selected, nil
}
