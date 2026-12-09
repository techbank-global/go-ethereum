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
	if errors.Is(err, txpool.ErrAlreadyKnown) && api.b.ChainConfig().BluuApproval.HAOnly() {
		return tx.Hash(), nil
	}
	return hash, err
}
