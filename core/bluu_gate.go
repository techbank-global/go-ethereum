package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/lru"
	"github.com/ethereum/go-ethereum/core/bluuapproval"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
)

const MaxBluuBytes = types.MaxBluuBytes
const MaxBluuRecords = types.MaxBluuRecords

var ErrBluuContext = errors.New("paired Bluu context unavailable")

func CheckBluuCarrier(c *params.ChainConfig, b *types.Block) error {
	records := b.Body().BluuApprovalBundle
	active := c.IsBluuApproval(b.NumberU64(), b.Time())
	ha := active && c.BluuApproval.HASeats()
	if ha != (b.BluuRoot() != nil) {
		return errors.New("unexpected or missing Bluu approval root")
	}
	if !active {
		if records != nil {
			return errors.New("unexpected Bluu carrier")
		}
		return nil
	}
	txCount := len(b.Transactions())
	livenessOnly := c.BluuApproval.HADynamic() && txCount == 0 && len(records) == 1
	// Stateless checks cannot determine the parent phase. VerifyBundle does.
	bootstrapEmpty := c.BluuApproval.HABootstrap() && len(records) == 0
	if b.BeaconRoot() == nil || records == nil || (!bootstrapEmpty && !livenessOnly && len(records) != txCount) || len(records) > MaxBluuRecords {
		return errors.New("invalid Bluu carrier shape")
	}
	if livenessOnly {
		if _, err := bluuapproval.DecodeDynamicLiveness(records[0]); err != nil {
			return err
		}
	}
	total := 0
	for _, record := range records {
		if len(record) > MaxBluuBytes-total {
			return errors.New("oversized Bluu bundle")
		}
		total += len(record)
	}
	root := types.BluuBundleRoot(records)
	if (ha && *b.BluuRoot() != root) || (!ha && !bytes.Equal(b.Extra(), root[:])) {
		return errors.New("Bluu bundle commitment mismatch")
	}
	return nil
}
func bluuContextKey(parent, beacon common.Hash, time uint64) []byte {
	k := append([]byte("Bluu/paired-context/v1/"), parent[:]...)
	k = append(k, beacon[:]...)
	return binary.BigEndian.AppendUint64(k, time)
}

// RegisterBluuContext accepts trusted local consensus data only. Keys include both branch identities.
func (bc *BlockChain) RegisterBluuContext(parent, beacon common.Hash, time uint64, r bluuapproval.BLSRound) error {
	a := bc.Config().BluuApproval
	if a == nil || a.HASeats() || time < a.Time || parent == (common.Hash{}) || beacon == (common.Hash{}) || len(r.Eligible) > 65536 {
		return errors.New("invalid Bluu context")
	}
	r.ChainID = bc.Config().ChainID.Uint64()
	r.Genesis = bc.Genesis().Hash()
	// An undersized validator set or an initial all-zero mix cannot certify
	// transactions under the v1 verifier, but must not prohibit empty blocks.
	seen := make(map[[48]byte]bool, len(r.Eligible))
	for i, v := range r.Eligible {
		if v.PublicKey == ([48]byte{}) || seen[v.PublicKey] || i > 0 && v.Index <= r.Eligible[i-1].Index {
			return errors.New("invalid canonical paired validator list")
		}
		seen[v.PublicKey] = true
	}
	key := bluuContextKey(parent, beacon, time)
	data, err := rlp.EncodeToBytes(r)
	if err != nil {
		return err
	}
	digest := crypto.Keccak256Hash(data)
	bc.bluuMu.Lock()
	defer bc.bluuMu.Unlock()
	exists, err := bc.db.Has(key)
	if err != nil {
		return err
	}
	if exists {
		old, err := bc.db.Get(key)
		if err != nil {
			return err
		}
		if !bytes.Equal(old, digest[:]) {
			return errors.New("conflicting paired context")
		}
		return nil
	}
	// Many slots share one eligibility snapshot. Store it once and publish the
	// immutable slot-to-round reference in the same database batch.
	roundKey := append([]byte("Bluu/paired-round/v1/"), digest[:]...)
	have, err := bc.db.Has(roundKey)
	if err != nil {
		return err
	}
	batch := bc.db.NewBatch()
	if !have {
		if err := batch.Put(roundKey, data); err != nil {
			return err
		}
	}
	if err := batch.Put(key, digest[:]); err != nil {
		return err
	}
	return batch.Write()
}
func (bc *BlockChain) BluuRules(h *types.Header) (*bluuapproval.OrderedRules, error) {
	a := bc.Config().BluuApproval
	if !bc.Config().IsBluuApproval(h.Number.Uint64(), h.Time) {
		return nil, nil
	}
	if a.HADynamic() {
		dynamic, err := bc.bluuDynamicRules(h, a)
		if err != nil {
			return nil, err
		}
		return &bluuapproval.OrderedRules{Dynamic: dynamic}, nil
	}
	r := &bluuapproval.OrderedRules{Size: a.CommitteeSize, Quorum: a.Quorum}
	if a.HASeats() {
		domain := bc.bluuHADomain(h.ParentHash)
		r.HA = &domain
		r.Eth = a.HAEth()
	} else {
		if h.ParentBeaconRoot == nil {
			return nil, ErrBluuContext
		}
		digest, err := bc.db.Get(bluuContextKey(h.ParentHash, *h.ParentBeaconRoot, h.Time))
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrBluuContext, err)
		}
		if len(digest) != 32 {
			return nil, ErrBluuContext
		}
		data, err := bc.db.Get(append([]byte("Bluu/paired-round/v1/"), digest...))
		if err != nil || !bytes.Equal(crypto.Keccak256(data), digest) {
			return nil, ErrBluuContext
		}

		if err := rlp.DecodeBytes(data, &r.Round); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrBluuContext, err)
		}
	}
	parent := bc.GetHeader(h.ParentHash, h.Number.Uint64()-1)
	if parent == nil {
		return nil, ErrBluuContext
	}
	state, err := bc.StateAt(parent.Root, parent.Number, parent.Time)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBluuContext, err)
	}
	code := state.GetCode(a.Registry)
	if err := state.Error(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBluuContext, err)
	}
	if len(code) == 0 {
		return nil, errors.New("missing HA registry at parent")
	}
	for i := range r.Super {
		r.Super[i] = state.GetState(a.Registry, common.BytesToHash([]byte{byte(i)}))
	}
	v := state.GetState(a.Registry, common.BytesToHash([]byte{10}))
	r.RosterVersion = binary.BigEndian.Uint64(v[24:])
	if err := state.Error(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBluuContext, err)
	}
	return r, nil
}

func (bc *BlockChain) bluuHADomain(parent common.Hash) bluuapproval.HADomain {
	return bluuapproval.HADomain{Parent: parent, Genesis: bc.Genesis().Hash(), ChainID: bc.Config().ChainID.Uint64()}
}

func (bc *BlockChain) verifyBluuBlock(b *types.Block) error {
	if !bc.Config().IsBluuApproval(b.NumberU64(), b.Time()) {
		return nil
	}
	r, err := bc.BluuRules(b.Header())
	if err != nil {
		return err
	}
	txs := make([][]byte, len(b.Transactions()))
	for i, tx := range b.Transactions() {
		txs[i], err = tx.MarshalBinary()
		if err != nil {
			return err
		}
	}
	return r.VerifyBlockBundle(txs, b.Body().BluuApprovalBundle)
}

// StageBluuProof holds untrusted certificates, not eligibility. Recheck at build time.
func (bc *BlockChain) StageBluuProof(hash common.Hash, proof []byte) error {
	a := bc.Config().BluuApproval
	if a == nil {
		return errors.New("Bluu disabled")
	}
	if a.HADynamic() {
		if _, err := bluuapproval.DecodeDynamicProof(proof); err != nil {
			return err
		}
	} else if a.HAEth() {
		if _, err := bluuapproval.DecodeEthProof(proof); err != nil {
			return err
		}
	} else if a.HAOnly() {
		if _, err := bluuapproval.DecodeHAProof(proof); err != nil {
			return err
		}
	} else if _, err := bluuapproval.DecodeOrderedProof(proof, a.CommitteeSize); err != nil {
		return err
	}
	bc.bluuMu.Lock()
	defer bc.bluuMu.Unlock()
	if bc.bluuProofs == nil {
		bc.bluuProofs = lru.NewCache[common.Hash, []byte](256)
	}
	bc.bluuProofs.Add(hash, slices.Clone(proof))
	return nil
}
func (bc *BlockChain) BluuProof(hash common.Hash) []byte {
	bc.bluuMu.Lock()
	defer bc.bluuMu.Unlock()
	if bc.bluuProofs != nil {
		p, _ := bc.bluuProofs.Get(hash)
		return slices.Clone(p)
	}
	return nil
}
