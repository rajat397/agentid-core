//go:build !linux && !darwin

package agentid

import (
	"fmt"
	"os"
)

// statUIDGID is unavailable off Unix: ownership/writability checks
// degrade open (ok=false reads as "not writable by agent", so NB-E003
// writability refusals do not fire) — honest limitation, not fail-closed.
// Sink locking below IS fail-closed.
func statUIDGID(info os.FileInfo) (int, int, bool) {
	return 0, 0, false
}

// lockFileExclusive is unavailable off Unix: cross-process sink locking
// refuses rather than silently running unlocked (fail-closed).
func lockFileExclusive(f *os.File) error {
	return fmt.Errorf("cross-process sink lock unsupported on this platform")
}

func unlockFile(f *os.File) error { return nil }
