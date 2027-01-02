package observe

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Boot is which boot of the machine this is (nuit-cloud/nuit-cloud#252): the kernel's boot id, new at every boot, and when the machine booted. The
// platform judges a reboot it asked for by it: a new boot id is a reboot done, the same one after the action was armed is a reboot that did not happen.
const Boot = "boot"

// BootFacts is the `boot` observation.
type BootFacts struct {
	// BootID is /proc/sys/kernel/random/boot_id: a lower-case UUID.
	BootID string `json:"bootId"`
	// BootedAt is the btime line of /proc/stat, as RFC 3339 UTC to the second; left out when /proc/stat has no usable btime line.
	BootedAt string `json:"bootedAt,omitempty"`
}

var bootIDShape = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// maxProcStat bounds what is read of /proc/stat (btime is near its end on a machine with many CPUs, but never this far in).
const maxProcStat = 1 << 20

// BootID is this boot's id under procRoot (/proc), or "" when it cannot be read or is not one.
func BootID(procRoot string) string {
	raw, err := readCapped(filepath.Join(procRoot, "sys", "kernel", "random", "boot_id"), 128)
	if err != nil {
		return ""
	}
	if id := strings.TrimSpace(raw); bootIDShape.MatchString(id) {
		return id
	}
	return ""
}

// boot reads the boot id and the boot time from ProcRoot. Without a boot id of the right shape nothing is sent (the observation is that id); a
// missing or malformed btime leaves bootedAt out and still sends the id.
func (c Collector) boot() (any, string, error) {
	if c.ProcRoot == "" {
		return nil, "", nil
	}
	id := BootID(c.ProcRoot)
	if id == "" {
		return nil, "", nil
	}
	facts := BootFacts{BootID: id}
	if stat, err := readCapped(filepath.Join(c.ProcRoot, "stat"), maxProcStat); err == nil {
		if at, ok := btime(stat); ok {
			facts.BootedAt = at.UTC().Format(time.RFC3339)
		}
	}
	sum := sha256.Sum256([]byte(id + "|" + facts.BootedAt))
	return facts, "b" + hex.EncodeToString(sum[:])[:12], nil
}

// btime finds the `btime <seconds since the epoch>` line of /proc/stat.
func btime(stat string) (time.Time, bool) {
	for _, line := range strings.Split(stat, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || f[0] != "btime" {
			continue
		}
		s, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil || s <= 0 || s > 1<<40 {
			return time.Time{}, false
		}
		return time.Unix(s, 0), true
	}
	return time.Time{}, false
}

// readCapped reads at most max bytes of a file.
func readCapped(path string, max int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max))
	return string(b), err
}
