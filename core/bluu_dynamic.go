package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/lru"
	"github.com/ethereum/go-ethereum/core/bluuapproval"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

const (
	// The roster read is not a transaction. This is an independent protocol
	// gas cap, not a node RPC setting or a deduction from the child gas pool.
	bluuApprovalSeatsGas = 5_000_000
	bluuABIWord          = 32
	bluuLivenessParents  = 16
)

var bluuApprovalSeatsSelector = crypto.Keccak256([]byte("approvalSeats()"))[:4]

func (bc *BlockChain) bluuDynamicRules(h *types.Header, a *params.BluuApprovalConfig) (*bluuapproval.DynamicApprovalRules, error) {
	parent := bc.GetHeader(h.ParentHash, h.Number.Uint64()-1)
	if parent == nil {
		return nil, ErrBluuContext
	}
	statedb, err := bc.StateAt(parent.Root, parent.Number, parent.Time)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBluuContext, err)
	}
	registry, err := newBluuParentRegistry(bc, parent, statedb, a)
	if err != nil {
		return nil, err
	}
	defer registry.evm.Release()
	return registry.rules(bc.bluuHADomain(h.ParentHash), parent.Number.Uint64())
}

type bluuParentRegistry struct {
	bootstrap   bool
	phase       bluuPhase
	snapshot    bluuReadiness
	address     common.Address
	state       *state.StateDB
	evm         *vm.EVM
	precompiles []common.Address
}

func newBluuParentRegistry(chain ChainContext, parent *types.Header, statedb *state.StateDB, a *params.BluuApprovalConfig) (*bluuParentRegistry, error) {
	blockContext := NewEVMBlockContext(parent, chain, &parent.Coinbase)
	forkRules := chain.Config().Rules(parent.Number, blockContext.Random != nil, parent.Time)
	precompiles := vm.ActivePrecompiles(forkRules)
	// Pin the deployed runtime (proxy, not implementation, for bootstrap).
	// In particular, an EIP-7702 delegation is not the registry's code.
	code := statedb.GetCode(a.Registry)
	if err := statedb.Error(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBluuContext, err)
	}
	if !matchBluuRegistryCode(code, a.RegistryCodeHash) {
		return nil, errors.New("unexpected Bluu v3 registry runtime code at parent")
	}
	if slices.Contains(precompiles, a.Registry) {
		return nil, errors.New("Bluu v3 registry address is a precompile at parent")
	}
	// Both the state and EVM block context belong to the exact execution
	// parent, never the child under construction or the current chain tip.
	// Discard this StateDB after the read, including STATICCALL's touches.
	return &bluuParentRegistry{bootstrap: a.HABootstrap(), address: a.Registry, state: statedb, evm: vm.NewEVM(blockContext, statedb, chain.Config(), vm.Config{}), precompiles: precompiles}, nil
}

func matchBluuRegistryCode(code []byte, expected common.Hash) bool {
	_, delegated := types.ParseDelegation(code)
	return !delegated && len(code) != 0 && expected != (common.Hash{}) && crypto.Keccak256Hash(code) == expected
}

func (r *bluuParentRegistry) staticCall(input []byte) ([]byte, error) {
	var caller common.Address
	r.state.Prepare(r.evm.GetRules(), caller, r.evm.Context.Coinbase, &r.address, r.precompiles, nil)
	r.evm.SetTxContext(vm.TxContext{Origin: caller, GasPrice: new(uint256.Int)})
	out, _, callErr := r.evm.StaticCall(caller, r.address, input, vm.NewGasBudget(bluuApprovalSeatsGas, 0))
	if err := r.state.Error(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBluuContext, err)
	}
	return out, callErr
}

func (r *bluuParentRegistry) rules(domain bluuapproval.HADomain, parentNumber uint64) (*bluuapproval.DynamicApprovalRules, error) {
	out, err := r.staticCall(bluuApprovalSeatsSelector)
	if err != nil {
		return nil, fmt.Errorf("Bluu v3 approvalSeats static call: %w", err)
	}
	version, seats, err := decodeBluuApprovalSeats(out)
	if err != nil {
		return nil, err
	}
	rules, err := bluuapproval.NewDynamicApprovalRules(domain, r.address, version, seats, parentNumber)
	if err != nil || !r.bootstrap {
		return rules, err
	}
	r.phase, err = readBluuPhase(r.state, parentNumber)
	if err != nil {
		return nil, err
	}
	rules.Bootstrap = !r.phase.enforced()
	if rules.Bootstrap {
		r.snapshot, err = r.readiness(version, seats, rules)
	}
	return rules, err
}

// decodeBluuApprovalSeats accepts precisely the canonical ABI for
// (uint64,uint16[],address[],uint64[],uint64[]). The four parallel arrays
// have one common bounded length, with consecutive tails and no trailing
// data. Reject overwide words before converting them to narrower Go types.
func decodeBluuApprovalSeats(out []byte) (uint64, []bluuapproval.Seat, error) {
	const head = 5 * bluuABIWord
	const tails = 4
	invalid := errors.New("noncanonical Bluu v3 approvalSeats result")
	if len(out) < head+tails*bluuABIWord || len(out) > head+tails*(1+bluuapproval.DynamicSeatLimit)*bluuABIWord {
		return 0, nil, invalid
	}
	version, versionOK := bluuABIUint64(out[:bluuABIWord])
	n, lengthOK := bluuABIUint64(out[head : head+bluuABIWord])
	if !versionOK || !lengthOK || n > bluuapproval.DynamicSeatLimit {
		return 0, nil, invalid
	}
	stride := (1 + int(n)) * bluuABIWord
	if len(out) != head+tails*stride {
		return 0, nil, invalid
	}
	var data [tails][]byte
	for i := range data {
		offset, offsetOK := bluuABIUint64(out[(i+1)*bluuABIWord : (i+2)*bluuABIWord])
		start := head + i*stride
		length, lengthOK := bluuABIUint64(out[start : start+bluuABIWord])
		if !offsetOK || offset != uint64(start) || !lengthOK || length != n {
			return 0, nil, invalid
		}
		data[i] = out[start+bluuABIWord : start+stride]
	}
	var addressPadding [12]byte
	seats := make([]bluuapproval.Seat, int(n))
	var prevID uint64
	for i := range seats {
		start, end := i*bluuABIWord, (i+1)*bluuABIWord
		id, idOK := bluuABIUint64(data[0][start:end])
		signer := data[1][start:end]
		admitted, admittedOK := bluuABIUint64(data[2][start:end])
		included, includedOK := bluuABIUint64(data[3][start:end])
		if !idOK || id <= prevID || id > bluuapproval.DynamicSeatLimit || !bytes.Equal(signer[:12], addressPadding[:]) || !admittedOK || !includedOK {
			return 0, nil, invalid
		}
		seats[i] = bluuapproval.Seat{Index: uint16(id), Address: common.Address(signer[12:]), Admitted: admitted, LastLiveness: included}
		prevID = id
	}
	return version, seats, nil
}

func bluuABIUint64(word []byte) (uint64, bool) {
	var padding [24]byte
	return binary.BigEndian.Uint64(word[24:]), bytes.Equal(word[:24], padding[:])
}

// StageBluuLiveness verifies a recovery record for a local build on the
// current head. The cache supplies candidates to the builder, not importers.
func (bc *BlockChain) StageBluuLiveness(parentHash common.Hash, childTime uint64, record []byte) error {
	a := bc.Config().BluuApproval
	if !a.HADynamic() {
		return errors.New("Bluu v3 liveness is not configured")
	}
	if _, err := bluuapproval.DecodeDynamicLiveness(record); err != nil {
		return err
	}
	parent := bc.CurrentBlock()
	if parent == nil || parent.Hash() != parentHash || childTime <= parent.Time {
		return errors.New("stale parent or child time")
	}
	h := &types.Header{Number: new(big.Int).Add(parent.Number, common.Big1), Time: childTime, ParentHash: parentHash}
	rules, err := bc.BluuRules(h)
	if err != nil {
		return err
	}
	if rules == nil || rules.Dynamic == nil {
		return errors.New("Bluu v3 liveness is not active")
	}
	if _, err := rules.Dynamic.VerifyBundle(nil, [][]byte{record}); err != nil {
		return err
	}
	bc.bluuMu.Lock()
	defer bc.bluuMu.Unlock()
	if bc.bluuLiveness == nil {
		bc.bluuLiveness = lru.NewCache[common.Hash, []byte](bluuLivenessParents)
	}
	// Allow a collector to add votes, but don't let someone suppress them by
	// resubmitting a subset. Canonical record length increases with vote count.
	if prior, ok := bc.bluuLiveness.Get(parentHash); ok && len(prior) >= len(record) {
		return nil
	}
	bc.bluuLiveness.Add(parentHash, slices.Clone(record))
	return nil
}

// BluuLiveness returns a local candidate; callers must recheck the record
// against the build's parent and include it only when there are no user txs.
func (bc *BlockChain) BluuLiveness(parentHash common.Hash) []byte {
	bc.bluuMu.Lock()
	defer bc.bluuMu.Unlock()
	if bc.bluuLiveness == nil {
		return nil
	}
	record, _ := bc.bluuLiveness.Get(parentHash)
	return slices.Clone(record)
}
