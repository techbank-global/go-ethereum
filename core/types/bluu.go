package types

import (
	"slices"

	"github.com/ethereum/go-ethereum/common"
)

const MaxBluuBytes = 1 << 20
const MaxBluuRecords = 2048

var EmptyBluuBundleRoot = BluuBundleRoot([][]byte{})

func cloneApprovalBundle(b [][]byte) [][]byte {
	out := slices.Clone(b)
	for i := range out {
		out[i] = slices.Clone(b[i])
	}
	return out
}
func BluuBundleRoot(b [][]byte) common.Hash { return rlpHash(b) }
