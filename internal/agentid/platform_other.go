//go:build !linux && !darwin

package agentid

import (
	"fmt"
	"os"
)

// statUIDGID is unavailable off Unix: ownership checks fail closed
// (callers treat ok=false conservatively).
func statUIDGID(info os.FileInfo) (int, int, bool) {
	return 0, 0, false
}

// lockFileExclusive is unavailable off Unix: cross-process sink locking
// refuses rather than silently running unlocked (fail-closed).
func lockFileExclusive(f *os.File) error {
	return fmt.Errorf("cross-process sink lock unsupported on this platform")
}

func unlockFile(f *os.File) error { return nil }
