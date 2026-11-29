//go:build linux || darwin

package observe

import (
	"io/fs"
	"syscall"
)

// allocatedBytes is how much of the host's disk a file really occupies: its blocks (st_blocks, in 512-byte units on Linux and on
// macOS, where the tests run), from the lstat already made. For a sparse volume image this is at most its apparent size plus the
// filesystem's own metadata, and an upper bound on what is used inside the volume. ok is false when the lstat has no block count.
func allocatedBytes(info fs.FileInfo) (int64, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Blocks < 0 {
		return 0, false
	}
	return int64(st.Blocks) * 512, true
}
