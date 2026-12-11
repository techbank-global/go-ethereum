package engine

import "github.com/ethereum/go-ethereum/common/hexutil"

func BluuWireBundle(records [][]byte) *[]hexutil.Bytes {
	if records == nil {
		return nil
	}
	out := make([]hexutil.Bytes, len(records))
	for i, v := range records {
		out[i] = v
	}
	return &out
}
