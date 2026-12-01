package observe

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/volume"
)

// EventsJournal is the runtime's node event journal (oci-saas docs/events.md): one JSON record per line, every Sandbox's events in time order.
const EventsJournal = "/var/lib/oci-saas/events/journal.jsonl"

// MaxJournalTail bounds how much of the end of the events journal the runtime observation reads: the journal grows until logrotate cuts it,
// and only recent grows are wanted, so the agent never reads the whole file.
const MaxJournalTail = 2 << 20

// MaxVolumeGrowths bounds the volume growths the runtime observation sends: the most recent ones (by grownAt), then in volume order.
const MaxVolumeGrowths = 100

// guestVolumePrefix is how the runtime names a persistent volume inside the guest (oci-saas crates/shim/src/pvolumes.rs GUEST_PREFIX): the
// guest's filesystem_grown says `pv-<name>`, without the tenant.
const guestVolumePrefix = "pv-"

// VolumeGrowth is a persistent volume the node grew (oci-saas ADR-0013, nuit-cloud/nuit-cloud#237), keyed as volumeDisks are
// (`t-<tenant uuid>/<name>.img`): the host's `volume_grown` (its size before and after, in MiB, and when), and what the guest then said of
// its filesystem. FilesystemGrownAt is when the guest said it grew the filesystem to fill the longer disk (`filesystem_grown`);
// FilesystemGrowFailedAt when it said it could not (`filesystem_grow_failed`: the volume is in use at its old filesystem size, and the next
// mount tries again). Both are the guest's own claims, never facts the host checked; neither is there while nothing is known. A later
// filesystem_grown replaces an earlier failure. Only the latest grow of each volume is sent.
type VolumeGrowth struct {
	Volume                 string `json:"volume"`
	FromMib                int64  `json:"fromMib"`
	ToMib                  int64  `json:"toMib"`
	GrownAt                string `json:"grownAt"`
	FilesystemGrownAt      string `json:"filesystemGrownAt,omitempty"`
	FilesystemGrowFailedAt string `json:"filesystemGrowFailedAt,omitempty"`
}

// journalRecord is the part of an events journal record the growths are read from. Every other field and event is ignored.
type journalRecord struct {
	V         int    `json:"v"`
	TsMs      int64  `json:"ts_ms"`
	SandboxID string `json:"sandbox_id"`
	Event     string `json:"event"`
	Tenant    string `json:"tenant"`
	// Volume is the plain name in volume_grown, `pv-<name>` in filesystem_grown and filesystem_grow_failed.
	Volume  string            `json:"volume"`
	FromMib int64             `json:"from_mib"`
	ToMib   int64             `json:"to_mib"`
	Volumes []json.RawMessage `json:"volumes"`
}

// volumeGrowths reads the recent grows from the events journal at path. ok is false when the journal is there but cannot be read (it is
// then left out of the observation, not reported as none); a missing journal is a node that has written no events yet: none.
func volumeGrowths(path string) (growths []VolumeGrowth, ok bool) {
	// nothing a journal holds may take the runtime observation down with it
	defer func() {
		if recover() != nil {
			growths, ok = nil, false
		}
	}()
	tail, err := readTail(path, MaxJournalTail)
	if errors.Is(err, fs.ErrNotExist) {
		return []VolumeGrowth{}, true
	}
	if err != nil {
		return nil, false
	}
	return growthsFromJournal(tail), true
}

// readTail returns at most max bytes from the end of the regular file at path, starting at a line: when the read starts inside the file, what
// comes before the first newline (a partial record) is dropped. A link or anything but a regular file is refused.
func readTail(path string, max int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	// what was opened is what was looked at: a file swapped for a link in between is refused
	if !os.SameFile(fi, opened) {
		return nil, fmt.Errorf("%s changed while it was opened", path)
	}
	start := int64(0)
	if size := opened.Size(); size > max {
		start = size - max
	}
	// a section of at most max bytes, however much the file has grown since it was looked at
	buf, err := io.ReadAll(io.NewSectionReader(f, start, max))
	if err != nil {
		return nil, err
	}
	if start > 0 {
		// the byte before start may itself be a newline; read it so a whole first line is not taken for a partial one
		var before [1]byte
		if _, err := f.ReadAt(before[:], start-1); err != nil || before[0] != '\n' {
			if i := bytes.IndexByte(buf, '\n'); i >= 0 {
				buf = buf[i+1:]
			} else {
				buf = nil
			}
		}
	}
	return buf, nil
}

// sandboxVolumes is what the journal says a Sandbox has: its Tenant and the plain names of its persistent volumes.
type sandboxVolumes struct {
	tenant  string
	volumes map[string]bool
}

// growthsFromJournal reads volume growths from journal lines, in the order they were written. A line that is not a version 1 record of one
// of the events read here, or whose fields are not what the runtime writes, is skipped; nothing in the journal fails the read. The guest's
// filesystem_grown and filesystem_grow_failed name no tenant (only `pv-<name>`), so each is matched to its volume through the same Sandbox's
// volume_grown or volumes_attached, and counts for that volume's latest grow only when it comes after it.
func growthsFromJournal(journal []byte) []VolumeGrowth {
	sandboxes := map[string]*sandboxVolumes{}
	byVolume := map[string]*VolumeGrowth{}
	grownAtMs := map[string]int64{}
	sandboxHas := func(id, tenant, name string) {
		s := sandboxes[id]
		if s == nil || s.tenant != tenant {
			s = &sandboxVolumes{tenant: tenant, volumes: map[string]bool{}}
			sandboxes[id] = s
		}
		s.volumes[name] = true
	}
	sc := bufio.NewScanner(bytes.NewReader(journal))
	sc.Buffer(make([]byte, 0, 64<<10), MaxJournalTail)
	for sc.Scan() {
		line := sc.Bytes()
		// a cheap filter before decoding: most of the journal is other events
		if !bytes.Contains(line, []byte(`"volume`)) && !bytes.Contains(line, []byte(`"filesystem_grow`)) {
			continue
		}
		var r journalRecord
		if json.Unmarshal(line, &r) != nil || r.V != 1 || r.TsMs <= 0 || r.SandboxID == "" {
			continue
		}
		switch r.Event {
		case "volumes_attached":
			if !tenantDirRe.MatchString(r.Tenant) {
				continue
			}
			for _, raw := range r.Volumes {
				var pair []json.RawMessage
				var name string
				if json.Unmarshal(raw, &pair) != nil || len(pair) == 0 || json.Unmarshal(pair[0], &name) != nil {
					continue
				}
				if _, ok := volumeKey(r.Tenant, name); ok {
					sandboxHas(r.SandboxID, r.Tenant, name)
				}
			}
		case "volume_grown":
			key, ok := volumeKey(r.Tenant, r.Volume)
			if !ok || r.FromMib <= 0 || r.ToMib <= r.FromMib {
				continue
			}
			sandboxHas(r.SandboxID, r.Tenant, r.Volume)
			byVolume[key] = &VolumeGrowth{Volume: key, FromMib: r.FromMib, ToMib: r.ToMib, GrownAt: journalTime(r.TsMs)}
			grownAtMs[key] = r.TsMs
		case "filesystem_grown", "filesystem_grow_failed":
			name, found := strings.CutPrefix(r.Volume, guestVolumePrefix)
			s := sandboxes[r.SandboxID]
			if !found || s == nil || !s.volumes[name] {
				continue
			}
			key, ok := volumeKey(s.tenant, name)
			g := byVolume[key]
			if !ok || g == nil || r.TsMs < grownAtMs[key] || g.FilesystemGrownAt != "" {
				continue
			}
			if r.Event == "filesystem_grown" {
				g.FilesystemGrownAt, g.FilesystemGrowFailedAt = journalTime(r.TsMs), ""
			} else {
				g.FilesystemGrowFailedAt = journalTime(r.TsMs)
			}
		}
	}
	growths := make([]VolumeGrowth, 0, len(byVolume))
	for _, g := range byVolume {
		growths = append(growths, *g)
	}
	if len(growths) > MaxVolumeGrowths {
		// the most recent ones; of two at the same moment, the first by volume
		sort.Slice(growths, func(i, j int) bool {
			a, b := grownAtMs[growths[i].Volume], grownAtMs[growths[j].Volume]
			return a > b || (a == b && growths[i].Volume < growths[j].Volume)
		})
		growths = growths[:MaxVolumeGrowths]
	}
	sort.Slice(growths, func(i, j int) bool { return growths[i].Volume < growths[j].Volume })
	return growths
}

// volumeKey is a volume's name as volumeDisks lists it, `t-<tenant uuid>/<name>.img`, and whether the journal's tenant and name make one the
// volume tasks would take (volume.ValidVolume).
func volumeKey(tenant, name string) (string, bool) {
	if !tenantDirRe.MatchString(tenant) {
		return "", false
	}
	key := tenant + "/" + name + ".img"
	return key, volume.ValidVolume(key)
}

// journalTime is a journal timestamp (milliseconds since the epoch, the host's clock) as RFC 3339 in UTC, to the millisecond.
func journalTime(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z07:00")
}

// volumeGrowthsKey is what was reported, for the runtime observation's version.
func volumeGrowthsKey(growths []VolumeGrowth) string {
	var b strings.Builder
	b.WriteString("|growths")
	for _, g := range growths {
		fmt.Fprintf(&b, "|%s,%d,%d,%s,%s,%s", g.Volume, g.FromMib, g.ToMib, g.GrownAt, g.FilesystemGrownAt, g.FilesystemGrowFailedAt)
	}
	return b.String()
}
