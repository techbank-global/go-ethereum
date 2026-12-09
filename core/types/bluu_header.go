package types

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/rlp"
	"io"
)

// EthereumHeaderRLP deliberately excludes the extension from reflection-based RLP.
// Its generated encoder is the unmodified Ethereum header layout.
type EthereumHeaderRLP Header

func (h *Header) EncodeRLP(w io.Writer) error {
	n := (*EthereumHeaderRLP)(h)
	if h.BluuApprovalRoot == nil {
		return n.EncodeRLP(w)
	}
	native, err := rlp.EncodeToBytes(n)
	if err != nil {
		return err
	}
	fields, _, err := rlp.SplitList(native)
	if err != nil {
		return err
	}
	out := rlp.NewEncoderBuffer(w)
	l := out.List()
	out.Write(fields)
	tag := out.List()
	out.WriteBytes(h.BluuApprovalRoot[:])
	out.ListEnd(tag)
	out.ListEnd(l)
	return out.Flush()
}

func (h *Header) DecodeRLP(s *rlp.Stream) error {
	raw, err := s.Raw()
	if err != nil {
		return err
	}
	var root *common.Hash
	// The only accepted extension has the suffix e1 a0 <bytes32>. A native
	// scalar may contain the same suffix, so also verify the item boundary.
	if len(raw) >= 34 && raw[len(raw)-34] == 0xe1 && raw[len(raw)-33] == 0xa0 {
		fields, _, err := rlp.SplitList(raw)
		if err != nil {
			return err
		}
		for pos := fields; len(pos) > 0; {
			kind, _, rest, e := rlp.Split(pos)
			if e != nil {
				return e
			}
			if len(pos) == 34 && kind == rlp.List {
				v := common.BytesToHash(pos[2:])
				root = &v
				out := rlp.NewEncoderBuffer(nil)
				l := out.List()
				out.Write(fields[:len(fields)-34])
				out.ListEnd(l)
				raw = out.ToBytes()
				out.Flush()
				break
			}
			pos = rest
		}
	}
	var n EthereumHeaderRLP
	if err := rlp.DecodeBytes(raw, &n); err != nil {
		return err
	}
	*h = Header(n)
	h.BluuApprovalRoot = root
	return nil
}
