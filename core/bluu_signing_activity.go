package core

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/bluuapproval"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
)

var (
	bluuApprovalSeatBindingSelector   = crypto.Keccak256([]byte("approvalSeatBinding(uint16)"))[:4]
	bluuParticipationRecorderSelector = crypto.Keccak256([]byte("participationRecorder()"))[:4]
	bluuRecordSigningActivitySelector = crypto.Keccak256([]byte("recordSigningActivity((uint16,address,address,uint256,uint256)[],bool)"))[:4]
)

// CheckBluuSigningExecution rejects execution profiles with no v3 state-write
// support. In particular, Amsterdam needs a BAL-aware implementation, and a
// witness needs to cover the separate parent-state reads as well as the write.
func CheckBluuSigningExecution(config *params.ChainConfig, header *types.Header, witness bool) error {
	if !config.BluuApproval.HADynamic() || !config.IsBluuApproval(header.Number.Uint64(), header.Time) {
		return nil
	}
	if witness {
		return fmt.Errorf("%w: Bluu v3 execution witnesses are unsupported", ErrBluuContext)
	}
	number, time := header.Number, header.Time
	if header.Difficulty == nil || header.Difficulty.Sign() != 0 || header.ParentBeaconRoot == nil || !config.IsCancun(number, time) {
		return errors.New("Bluu v3 signing activity requires post-Merge Cancun and a parent beacon root")
	}
	if config.IsAmsterdam(number, time) || config.IsBogota(number, time) || config.IsPBT(number, time) {
		return errors.New("Bluu v3 signing activity does not support Amsterdam, Bogota, or PBT")
	}
	return nil
}

// ProcessBluuSigningActivity runs once after user transactions and before
// PostExecution (treasury, withdrawals and exit queues). It is a system call,
// not a transaction or a source of user receipts or execution requests.
func ProcessBluuSigningActivity(chain ChainContext, header *types.Header, body *types.Body, evm *vm.EVM, statedb *state.StateDB) error {
	config := chain.Config()
	a := config.BluuApproval
	if !a.HADynamic() || !config.IsBluuApproval(header.Number.Uint64(), header.Time) {
		return nil
	}
	if err := CheckBluuSigningExecution(config, header, statedb.Witness() != nil); err != nil {
		return err
	}
	var transition bluuTransition
	input, err := bluuSigningActivityInput(chain, header, body, statedb.Database(), a, &transition)
	if err != nil {
		return err
	}
	// The write must reach the same pinned runtime after user transactions.
	// A no-code success or dispatch to a precompile is not a registry write.
	rules := evm.GetRules()
	registry := a.Registry
	code := evm.StateDB.GetCode(registry)
	if err := statedb.Error(); err != nil {
		return fmt.Errorf("%w: reading Bluu v3 child registry: %v", ErrBluuContext, err)
	}
	if !matchBluuRegistryCode(code, a.RegistryCodeHash) || slices.Contains(vm.ActivePrecompiles(rules), registry) {
		return errors.New("unexpected Bluu v3 registry runtime code after user transactions")
	}
	if tracer := evm.Config.Tracer; tracer != nil {
		onSystemCallStart(tracer, evm.GetVMContext())
		if tracer.OnSystemCallEnd != nil {
			defer tracer.OnSystemCallEnd()
		}
	}
	_, budget := systemCallGasBudget(evm)
	evm.SetTxContext(NewEVMTxContext(&Message{From: params.SystemAddress, GasPrice: common.U2560}))
	evm.StateDB.Prepare(rules, common.Address{}, common.Address{}, nil, nil, nil)
	evm.StateDB.SetTxContext(common.Hash{}, 0, uint32(len(body.Transactions)+1))
	evm.StateDB.AddAddressToAccessList(registry)
	out, _, callErr := evm.Call(params.SystemAddress, registry, input, budget, common.U2560)
	if err := statedb.Error(); err != nil {
		return fmt.Errorf("%w: calling Bluu v3 recorder: %v", ErrBluuContext, err)
	}
	if callErr != nil {
		return fmt.Errorf("Bluu v3 recordSigningActivity system call: %w", callErr)
	}
	if len(out) != 0 {
		return errors.New("unexpected Bluu v3 recordSigningActivity return data")
	}
	evm.StateDB.Finalise(rules)
	if transition.pending {
		if err := transition.apply(chain, header, statedb, evm.StateDB, a); err != nil {
			return err
		}
		evm.StateDB.Finalise(rules)
	}
	return nil
}

func bluuSigningActivityInput(chain ChainContext, header *types.Header, body *types.Body, db state.Database, a *params.BluuApprovalConfig, transition *bluuTransition) ([]byte, error) {
	parent := chain.GetHeader(header.ParentHash, header.Number.Uint64()-1)
	genesis := chain.GetHeaderByNumber(0)
	if parent == nil || genesis == nil {
		return nil, fmt.Errorf("%w: missing Bluu v3 parent or genesis header", ErrBluuContext)
	}
	// Reopen the exact parent's root. Never derive a binding from the child
	// StateDB, in which the user transactions may have changed seat ownership.
	parentState, err := state.New(parent.Root, db)
	if err != nil {
		return nil, fmt.Errorf("%w: opening Bluu v3 parent state: %v", ErrBluuContext, err)
	}
	registry, err := newBluuParentRegistry(chain, parent, parentState, a)
	if err != nil {
		return nil, err
	}
	defer registry.evm.Release()
	chainID := chain.Config().ChainID
	if chainID == nil || !chainID.IsUint64() || chainID.Sign() == 0 {
		return nil, errors.New("Bluu v3 requires a positive uint64 chain ID")
	}
	domain := bluuapproval.HADomain{Parent: header.ParentHash, Genesis: genesis.Hash(), ChainID: chainID.Uint64()}
	rules, err := registry.rules(domain, parent.Number.Uint64())
	if err != nil {
		return nil, err
	}

	raw := make([][]byte, len(body.Transactions))
	for i, tx := range body.Transactions {
		raw[i], err = tx.WithoutBlobTxSidecar().MarshalBinary()
		if err != nil {
			return nil, err
		}
	}
	ids, err := rules.VerifyBundle(raw, body.BluuApprovalBundle)
	if err != nil {
		return nil, err
	}

	if rules.Bootstrap {
		*transition = bluuTransition{true, registry.phase, registry.snapshot, ids, domain}
	}
	out, err := registry.staticCall(bluuParticipationRecorderSelector)
	if err != nil {
		return nil, fmt.Errorf("Bluu v3 participationRecorder static call: %w", err)
	}
	var recorderWord [bluuABIWord]byte
	copy(recorderWord[12:], params.SystemAddress[:])
	if len(out) != bluuABIWord || [bluuABIWord]byte(out) != recorderWord {
		return nil, errors.New("Bluu v3 parent participationRecorder is not the system address")
	}

	// The tuple's four binding fields already have ABI word encoding. Preserve
	// applicationId and nonce as full uint256s; do not infer them from the seat.
	const headWords, tupleWords = 3, 5 // array offset, bool, array length; id + binding
	const selectorSize = 4
	input := make([]byte, selectorSize+(headWords+tupleWords*len(ids))*bluuABIWord)
	copy(input, bluuRecordSigningActivitySelector)
	args := input[selectorSize:]
	args[bluuABIWord-1] = 2 * bluuABIWord
	if len(raw) != 0 && !rules.Bootstrap {
		args[2*bluuABIWord-1] = 1 // transaction participation; a liveness-only bundle is false
	}
	binary.BigEndian.PutUint64(args[headWords*bluuABIWord-8:], uint64(len(ids)))
	for i, id := range ids { // VerifyBundle yields unique, ascending seat IDs.
		tuple := args[(headWords+i*tupleWords)*bluuABIWord:][:tupleWords*bluuABIWord]
		binary.BigEndian.PutUint16(tuple[bluuABIWord-2:], id)
		var call [selectorSize + bluuABIWord]byte
		copy(call[:], bluuApprovalSeatBindingSelector)
		copy(call[selectorSize:], tuple[:bluuABIWord])
		binding, err := registry.staticCall(call[:])
		if err != nil {
			return nil, fmt.Errorf("Bluu v3 approvalSeatBinding(%d) static call: %w", id, err)
		}
		var addressPadding [12]byte
		if len(binding) != 4*bluuABIWord || [12]byte(binding[:12]) != addressPadding || [12]byte(binding[bluuABIWord:]) != addressPadding {
			return nil, fmt.Errorf("noncanonical Bluu v3 approvalSeatBinding(%d) result", id)
		}
		operator := common.Address(binding[12:bluuABIWord])
		signer := common.Address(binding[bluuABIWord+12 : 2*bluuABIWord])
		if operator == (common.Address{}) || signer == (common.Address{}) || signer != rules.SeatedSigner(id) {
			return nil, fmt.Errorf("Bluu v3 approvalSeatBinding(%d) does not match the parent seat", id)
		}
		copy(tuple[bluuABIWord:], binding)
	}
	return input, nil
}
