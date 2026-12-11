//go:build !bluu_rehearsal

package params

func allowBluuPrivateRehearsal(*ChainConfig) bool { return false }
