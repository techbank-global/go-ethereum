// Package bluued25519 implements the HA-only v1 Ed25519 key policy.
package bluued25519

import "github.com/ethereum/go-ethereum/common"

// RFC 8032 encodes y little-endian with the sign of x in its high bit.
// Verify checks the curve equation; additionally reject noncanonical y and
// every small-order key, since verification alone is not proof of ownership.
var (
	order8Y1  = common.HexToHash("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")
	order8Y2  = common.HexToHash("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
	pMinusOne = common.HexToHash("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
)

func CanonicalKey(y [32]byte) bool {
	y[31] &= 0x7f
	if y == ([32]byte{}) || y == ([32]byte{1}) || y == order8Y1 || y == order8Y2 {
		return false
	}
	// y == p-1 is the order-two point; y >= p is noncanonical.
	for i := 31; i >= 0; i-- {
		if y[i] != pMinusOne[i] {
			return y[i] < pMinusOne[i]
		}
	}
	return false
}
