//go:build !linux && !darwin

package observe

import "io/fs"

// allocatedBytes is not known on this system: VolumeDisk.AllocatedBytes is left out.
func allocatedBytes(fs.FileInfo) (int64, bool) { return 0, false }
