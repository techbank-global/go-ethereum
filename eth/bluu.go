package eth

import (
	"errors"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

// StageBluuCertificate verifies against the local parent state. Only paired mode needs CL eligibility.
func (b *EthAPIBackend) StageBluuCertificate(tx *types.Transaction, proof []byte, parent, beacon common.Hash, time uint64) error {
	bc := b.eth.BlockChain()
	p := bc.CurrentBlock()
	if p.Hash() != parent || time <= p.Time {
		return errors.New("stale parent or child time")
	}
	h := &types.Header{Number: new(big.Int).Add(p.Number, common.Big1), Time: time, ParentHash: parent, ParentBeaconRoot: &beacon}
	r, err := bc.BluuRules(h)
	if err != nil {
		return err
	}
	if r == nil {
		return errors.New("Bluu not active")
	}
	raw, err := tx.WithoutBlobTxSidecar().MarshalBinary()
	if err != nil {
		return err
	}
	if err = r.VerifyBlockBundle([][]byte{raw}, [][]byte{proof}); err != nil {
		return err
	}
	return bc.StageBluuProof(tx.Hash(), proof)
}

// StageBluuLiveness forwards a recovery record to this node's local builder.
// It is neither transaction submission nor a consensus context registration.
func (b *EthAPIBackend) StageBluuLiveness(parent common.Hash, time uint64, record []byte) error {
	return b.eth.BlockChain().StageBluuLiveness(parent, time, record)
}
