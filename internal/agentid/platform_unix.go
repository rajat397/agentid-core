//go:build linux || darwin

package agentid

import (
	"os"
	"syscall"
)

// statUIDGID extracts ownership ids where the platform exposes them.
func statUIDGID(info os.FileInfo) (uid int, gid int, ok bool) {
	stat, isStat := info.Sys().(*syscall.Stat_t)
	if !isStat {
		return 0, 0, false
	}
	return int(stat.Uid), int(stat.Gid), true
}

// lockFileExclusive takes an exclusive advisory lock on f.
func lockFileExclusive(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
}

func unlockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
