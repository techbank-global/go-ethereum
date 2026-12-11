//go:build !bluu_rehearsal

package params

import (
	"errors"
	"testing"
)

func TestBluuDynamicDefaultBuildGuard(t *testing.T) {
	c := testBluuDynamicConfig(963611025)
	if err := c.validateBluuApproval(); !errors.Is(err, ErrBluuHADynamicUnreleased) {
		t.Fatalf("default build accepted rehearsal config: %v", err)
	}
}
