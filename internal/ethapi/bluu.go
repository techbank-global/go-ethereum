package ethapi

import (
	"context"
	"errors"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/types"
)

// SendBluuCertifiedTransaction stages a checked certificate, then uses ordinary raw transaction submission.
func (api *TransactionAPI) SendBluuCertifiedTransaction(ctx context.Context, raw, proof hexutil.Bytes, parent, beacon common.Hash, timestamp hexutil.Uint64) (common.Hash, error) {
	b, ok := api.b.(interface {
		StageBluuCertificate(*types.Transaction, []byte, common.Hash, common.Hash, uint64) error
	})
	if !ok {
		return common.Hash{}, errors.New("Bluu unsupported")
	}
	var tx types.Transaction
	if err := tx.UnmarshalBinary(raw); err != nil {
		return common.Hash{}, err
	}
	if err := b.StageBluuCertificate(&tx, proof, parent, beacon, uint64(timestamp)); err != nil {
		return common.Hash{}, err
	}
	hash, err := api.SendRawTransaction(ctx, raw)
	if errors.Is(err, txpool.ErrAlreadyKnown) && api.b.ChainConfig().BluuApproval.HASeats() {
		return tx.Hash(), nil
	}
	return hash, err
}

// StageBluuLiveness stages a checked v3 recovery record for a zero-transaction
// local payload. Success is not a guarantee of inclusion.
func (api *TransactionAPI) StageBluuLiveness(parent common.Hash, timestamp hexutil.Uint64, record hexutil.Bytes) (bool, error) {
	b, ok := api.b.(interface {
		StageBluuLiveness(common.Hash, uint64, []byte) error
	})
	if !ok {
		return false, errors.New("Bluu unsupported")
	}
	if err := b.StageBluuLiveness(parent, uint64(timestamp), record); err != nil {
		return false, err
	}
	return true, nil
}
