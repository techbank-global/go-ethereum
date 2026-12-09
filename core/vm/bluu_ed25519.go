package vm

import (
	"crypto/ed25519"
	"maps"
	"slices"

	"github.com/ethereum/go-ethereum/common"
)

// BluuEd25519Verify is an experimental HA-only precompile. Input is
// public key || 32-byte message || signature; output is a single ABI bool.
// No standard fork table or standard warm-address list includes this primitive.
type BluuEd25519Verify struct{}

// Private overlays retain stable cache identities without changing standard fork tables.
type bluuPossessionSet struct {
	contracts *PrecompiledContracts
	addresses []common.Address
}

var bluuPossessionSets = func() map[*PrecompiledContracts]bluuPossessionSet {
	sets := make(map[*PrecompiledContracts]bluuPossessionSet)
	addr := common.HexToAddress("0x0000000000000000000000000000000000b10001")
	for _, base := range []*PrecompiledContracts{&PrecompiledContractsCancun, &PrecompiledContractsPrague, &PrecompiledContractsOsaka} {
		pc := maps.Clone(*base)
		if _, exists := pc[addr]; exists {
			panic("Bluu possession address collision")
		}
		pc[addr] = BluuEd25519Verify{}
		sets[base] = bluuPossessionSet{&pc, slices.Collect(maps.Keys(pc))}
	}
	return sets
}()

func (BluuEd25519Verify) Name() string              { return "BLUU_ED25519_VERIFY" }
func (BluuEd25519Verify) RequiredGas([]byte) uint64 { return 10000 }
func (BluuEd25519Verify) Run(input []byte) ([]byte, error) {
	out := make([]byte, 32)
	if len(input) == 128 && bluuPossessionKey([32]byte(input[:32])) && ed25519.Verify(input[:32], input[32:64], input[64:]) {
		out[31] = 1
	}
	return out, nil
}

// RFC 8032 encodes y little-endian with the sign of x in its high bit.
// Verify checks the curve equation; additionally reject noncanonical y and
// every small-order key, since verification alone is not proof of ownership.
var (
	bluuOrder8Y1  = common.HexToHash("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")
	bluuOrder8Y2  = common.HexToHash("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
	bluuPMinusOne = common.HexToHash("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
)

func bluuPossessionKey(y [32]byte) bool {
	y[31] &= 0x7f
	if y == ([32]byte{}) || y == ([32]byte{1}) || y == bluuOrder8Y1 || y == bluuOrder8Y2 {
		return false
	}
	// y == p-1 is the order-two point; y >= p is noncanonical.
	for i := 31; i >= 0; i-- {
		if y[i] != bluuPMinusOne[i] {
			return y[i] < bluuPMinusOne[i]
		}
	}
	return false
}
