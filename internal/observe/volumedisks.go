package observe

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/volume"
)

// MaxVolumeDisks bounds the volume disks the runtime observation lists (the platform keeps within the same limit). More than this many
// sends the first MaxVolumeDisks in name order and VolumeDisksCapped.
const MaxVolumeDisks = 500

// VolumeDisk is one persistent volume image on a Nuit Container Service node (nuit-cloud/nuit-cloud#225): its name as the volume tasks
// take it (`t-<tenant uuid>/<name>.img`), its apparent size, how much of it is allocated on the host (nuit-cloud/nuit-cloud#231) and when
// it was last written, to the hour. Nothing inside it is read.
type VolumeDisk struct {
	Volume    string `json:"volume"`
	SizeBytes int64  `json:"sizeBytes"`
	// AllocatedBytes is what the image really occupies on the host's disk (its blocks: the images are sparse), an upper bound on what is
	// used inside the volume. Left out where the agent cannot tell (a system without a block count); the observation's version follows it
	// only in steps (allocatedStep), so ordinary writes do not resend it while a volume filling up does.
	AllocatedBytes *int64 `json:"allocatedBytes,omitempty"`
	// Modified is the image's modification time rounded down to the hour, in UTC (RFC 3339): a disk a pod is writing moves it at most
	// once an hour, so the observation is not resent at every read.
	Modified string `json:"modified"`
}

var tenantDirRe = regexp.MustCompile(`^t-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// volumeDisks lists the volume images under root: only regular files named exactly `t-<tenant uuid>/<name>.img` (volume.ValidVolume, the
// check volume-remove makes), in plain tenant directories. Symbolic links, other files and other directories are skipped, and no file is
// opened: a directory listing and each entry's own lstat. ok is false when the list cannot be known (root is not a plain directory, or
// cannot be read); a missing root is a node with no volumes yet, an empty list.
func volumeDisks(root string) (disks []VolumeDisk, capped bool, ok bool) {
	fi, err := os.Lstat(root)
	if errors.Is(err, fs.ErrNotExist) {
		return []VolumeDisk{}, false, true
	}
	if err != nil || !fi.IsDir() {
		return nil, false, false
	}
	tenants, err := os.ReadDir(root)
	if err != nil {
		return nil, false, false
	}
	disks = []VolumeDisk{}
	for _, t := range tenants {
		// DirEntry.Type comes from the listing (lstat): a link to a directory is not a directory here
		if !t.IsDir() || !tenantDirRe.MatchString(t.Name()) {
			continue
		}
		entries, err := os.ReadDir(filepath.Join(root, t.Name()))
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := t.Name() + "/" + e.Name()
			if !e.Type().IsRegular() || !volume.ValidVolume(name) {
				continue
			}
			info, err := e.Info() // lstat: never follows a link
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			d := VolumeDisk{Volume: name, SizeBytes: info.Size(), Modified: info.ModTime().UTC().Truncate(time.Hour).Format(time.RFC3339)}
			if n, ok := allocatedBytes(info); ok {
				d.AllocatedBytes = &n
			}
			disks = append(disks, d)
		}
	}
	sort.Slice(disks, func(i, j int) bool { return disks[i].Volume < disks[j].Volume })
	if len(disks) > MaxVolumeDisks {
		disks, capped = disks[:MaxVolumeDisks], true
	}
	return disks, capped, true
}

// minAllocatedStep is the smallest step the version follows allocatedBytes in.
const minAllocatedStep = 4 << 20

// allocatedStep is the step the runtime observation's version follows a disk's allocatedBytes in: one percent of its apparent size, and
// never less than 4 MiB. A write that stays within a step leaves the version as it was; filling a volume crosses a step at least every
// percent of it, so a volume filling up is resent as it fills.
func allocatedStep(sizeBytes int64) int64 {
	if step := sizeBytes / 100; step > minAllocatedStep {
		return step
	}
	return minAllocatedStep
}

// volumeDisksKey is what was reported, for the runtime observation's version: the same list gives the same key, and allocatedBytes counts
// only by which step it is in. A disk whose allocation is not known keeps the key it had before allocatedBytes was sent.
func volumeDisksKey(disks []VolumeDisk, capped bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "|volumes capped=%t", capped)
	for _, d := range disks {
		fmt.Fprintf(&b, "|%s,%d,%s", d.Volume, d.SizeBytes, d.Modified)
		if d.AllocatedBytes != nil {
			fmt.Fprintf(&b, ",a%d", *d.AllocatedBytes/allocatedStep(d.SizeBytes))
		}
	}
	return b.String()
}
