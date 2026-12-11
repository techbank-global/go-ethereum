package bluuapproval

import "fmt"

// VerifyBlockBundle checks a positional list of certificates using one common
// parent-state roster and epoch context. The caller must authenticate that
// context and the bundle commitment, enforce block-level resource limits and
// perform ordinary transaction validation. An empty block needs no votes.
func (r OrderedRules) VerifyBlockBundle(signedTxs, proofBytes [][]byte) error {
	if r.Dynamic != nil {
		_, err := r.Dynamic.VerifyBundle(signedTxs, proofBytes)
		return err
	}
	if len(signedTxs) != len(proofBytes) {
		return fmt.Errorf("approval count %d does not match transaction count %d", len(proofBytes), len(signedTxs))
	}
	for i, raw := range signedTxs {
		if r.Eth {
			if err := VerifyEth(r.HA.ChainID, r.HA.Genesis, r.HA.Parent, r.RosterVersion, r.Super, raw, proofBytes[i]); err != nil {
				return fmt.Errorf("transaction %d approval: %w", i, err)
			}
			continue
		}
		if r.HA != nil {
			votes, err := DecodeHAProof(proofBytes[i])
			if err != nil {
				return err
			}
			if err := r.VerifySuper(raw, votes); err != nil {
				return err
			}
			continue
		}
		proof, err := DecodeOrderedProof(proofBytes[i], r.Size)
		if err != nil {
			return fmt.Errorf("approval record %d: %w", i, err)
		}
		if err := r.Verify(raw, &proof); err != nil {
			return fmt.Errorf("transaction %d approval: %w", i, err)
		}
	}
	return nil
}
