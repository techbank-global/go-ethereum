package bluuapproval

import (
	"crypto/ecdsa"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

func TestEthProofBindsTransactionAndRoster(t *testing.T) {
	var keys [3]*ecdsa.PrivateKey
	var slots [5][32]byte
	var roster [5]common.Address
	for i := range keys {
		var err error
		keys[i], err = crypto.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		roster[i] = crypto.PubkeyToAddress(keys[i].PublicKey)
		copy(slots[i][12:], roster[i][:])
	}
	raw := []byte{0x02, 0x01, 0x02}
	genesis, parent := [32]byte{1}, [32]byte{2}
	digest := EthMessage(7, genesis, parent, 3, roster, raw)
	var votes [3]EthVote
	for i, key := range keys {
		sig, err := SignEth(digest, key)
		if err != nil {
			t.Fatal(err)
		}
		votes[i] = EthVote{Index: byte(i), Signature: sig}
	}
	proof := EncodeEthProof(votes)
	if err := VerifyEth(7, genesis, parent, 3, slots, raw, proof); err != nil {
		t.Fatal(err)
	}
	changed := append([]byte(nil), raw...)
	changed[2] ^= 1
	if VerifyEth(7, genesis, parent, 3, slots, changed, proof) == nil {
		t.Fatal("accepted proof for different transaction")
	}
	proof[6] ^= 1
	if VerifyEth(7, genesis, parent, 3, slots, raw, proof) == nil {
		t.Fatal("accepted altered signature")
	}
	if VerifyEth(7, genesis, parent, 4, slots, raw, EncodeEthProof(votes)) == nil {
		t.Fatal("accepted stale roster version")
	}
	vacant := slots
	vacant[1] = [32]byte{}
	if VerifyEth(7, genesis, parent, 3, vacant, raw, EncodeEthProof(votes)) == nil {
		t.Fatal("accepted vacant seat")
	}
}
