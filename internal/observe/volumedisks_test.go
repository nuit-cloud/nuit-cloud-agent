package observe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	tenantA = "t-0b8f2c1e-1111-4a2b-9c3d-123456789abc"
	tenantB = "t-7e6d5c4b-2222-4a2b-9c3d-abcdefabcdef"
)

// poolNode is a Collector for a machine with the runtime, its volumes kept under root.
func poolNode(root string) Collector {
	return Collector{
		Run:         func(context.Context, string, ...string) (string, error) { return `{"leftovers":[]}`, nil },
		VolumesRoot: root,
	}
}

func runtimeFacts(t *testing.T, c Collector) (RuntimeFacts, string, map[string]any) {
	t.Helper()
	d, v, err := c.Collect(context.Background(), Runtime)
	if err != nil || d == nil {
		t.Fatalf("runtime observation: %v %v", d, err)
	}
	b, _ := json.Marshal(d)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return d.(RuntimeFacts), v, m
}

func write(t *testing.T, path string, size int64) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("secret contents"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, size); err != nil {
		t.Fatal(err)
	}
}

// A pool node lists exactly the images named t-<tenant uuid>/<name>.img, as volume-remove names them; anything else in the directory
// (links, other files, other directories, an import still arriving) is not a volume disk and is left out.
func TestTheRuntimeObservationListsOnlyTheVolumeImagesTheVolumeTasksName(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	write(t, filepath.Join(outside, "elsewhere.img"), 10)
	when := time.Date(2026, 11, 29, 14, 37, 12, 0, time.UTC)

	write(t, filepath.Join(root, tenantA, "data.img"), 1<<30)
	write(t, filepath.Join(root, tenantA, "pg_17.main-2.img"), 4096)
	write(t, filepath.Join(root, tenantB, "cache.img"), 0)
	for _, p := range []string{filepath.Join(root, tenantA, "data.img"), filepath.Join(root, tenantA, "pg_17.main-2.img"), filepath.Join(root, tenantB, "cache.img")} {
		if err := os.Chtimes(p, when, when); err != nil {
			t.Fatal(err)
		}
	}
	// an image the agent cannot read is still listed: only its directory entry is looked at, never its contents
	if err := os.Chmod(filepath.Join(root, tenantB, "cache.img"), 0); err != nil {
		t.Fatal(err)
	}

	// none of these is a volume disk (no two differ only in case: the test may run on a case-insensitive filesystem)
	write(t, filepath.Join(root, "loose.img"), 1)
	write(t, filepath.Join(root, tenantA, "notes.txt"), 1)
	write(t, filepath.Join(root, tenantA, ".data.img.incoming-0b8f2c1e-1111-4a2b-9c3d-123456789abc"), 1)
	write(t, filepath.Join(root, tenantA, "-dash.img"), 1)
	write(t, filepath.Join(root, tenantA, strings.Repeat("a", 64)+".img"), 1)
	write(t, filepath.Join(root, tenantA, "other.IMG"), 1)
	write(t, filepath.Join(root, strings.ToUpper(tenantA[:2])+tenantA[2:]+"X", "x.img"), 1)
	write(t, filepath.Join(root, "t-ABCDEF01-4444-4A2B-9C3D-123456789ABC", "upper.img"), 1)
	write(t, filepath.Join(root, "t-not-a-uuid", "x.img"), 1)
	write(t, filepath.Join(root, tenantA, "nested.img", "inner.img"), 1) // a directory named like an image
	if err := os.Symlink(filepath.Join(outside, "elsewhere.img"), filepath.Join(root, tenantA, "link.img")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "t-99999999-3333-4a2b-9c3d-000000000000")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, tenantB, "pipe.img"), 0o600); err != nil {
		t.Fatal(err)
	}

	f, v, m := runtimeFacts(t, poolNode(root))
	if f.VolumeDisks == nil {
		t.Fatal("no volumeDisks on a pool node")
	}
	want := []VolumeDisk{
		{Volume: tenantA + "/data.img", SizeBytes: 1 << 30, Modified: "2026-11-29T14:00:00Z"},
		{Volume: tenantA + "/pg_17.main-2.img", SizeBytes: 4096, Modified: "2026-11-29T14:00:00Z"},
		{Volume: tenantB + "/cache.img", SizeBytes: 0, Modified: "2026-11-29T14:00:00Z"},
	}
	if fmt.Sprint(withoutAllocated(*f.VolumeDisks)) != fmt.Sprint(want) || f.VolumeDisksCapped {
		t.Errorf("listed %+v (capped %t)", *f.VolumeDisks, f.VolumeDisksCapped)
	}
	if _, ok := m["volumeDisksCapped"]; ok {
		t.Errorf("a list that is not capped says so: %v", m)
	}
	first := m["volumeDisks"].([]any)[0].(map[string]any)
	fields := 3
	if blocksKnown() {
		fields = 4
	}
	if len(first) != fields || first["volume"] != tenantA+"/data.img" || first["sizeBytes"] != float64(1<<30) || first["modified"] != "2026-11-29T14:00:00Z" {
		t.Errorf("the wire shape is %v", first)
	}
	if !versionOK.MatchString(v) {
		t.Errorf("version %q", v)
	}
}

// The version is what was reported: the same disks give the same version (writes within the hour included), and a disk added, grown or
// written in a later hour moves it, so a node whose disks do not change does not resend them.
func TestTheRuntimeVersionMovesOnlyWhenTheVolumeDisksDo(t *testing.T) {
	root := t.TempDir()
	img := filepath.Join(root, tenantA, "data.img")
	write(t, img, 4096)
	at := func(ts time.Time) {
		if err := os.Chtimes(img, ts, ts); err != nil {
			t.Fatal(err)
		}
	}
	at(time.Date(2026, 11, 29, 14, 5, 0, 0, time.UTC))
	c := poolNode(root)
	_, v0, _ := runtimeFacts(t, c)
	if _, again, _ := runtimeFacts(t, c); again != v0 {
		t.Errorf("unchanged disks: %q then %q", v0, again)
	}
	at(time.Date(2026, 11, 29, 14, 55, 0, 0, time.UTC))
	if _, v, _ := runtimeFacts(t, c); v != v0 {
		t.Errorf("a write in the same hour moved the version")
	}
	at(time.Date(2026, 11, 29, 15, 1, 0, 0, time.UTC))
	_, v1, _ := runtimeFacts(t, c)
	if v1 == v0 {
		t.Errorf("a write in a later hour did not move the version")
	}
	if err := os.Truncate(img, 8192); err != nil {
		t.Fatal(err)
	}
	at(time.Date(2026, 11, 29, 15, 1, 0, 0, time.UTC))
	_, v2, _ := runtimeFacts(t, c)
	if v2 == v1 {
		t.Errorf("a grown disk did not move the version")
	}
	write(t, filepath.Join(root, tenantB, "new.img"), 1)
	if _, v3, _ := runtimeFacts(t, c); v3 == v2 {
		t.Errorf("a new disk did not move the version")
	}
}

// More than MaxVolumeDisks images: the first MaxVolumeDisks in name order, and the observation says it was capped.
func TestTheVolumeDiskListIsCappedAndSaysSo(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, tenantA), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxVolumeDisks+7; i++ {
		if err := os.WriteFile(filepath.Join(root, tenantA, fmt.Sprintf("v%04d.img", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f, _, m := runtimeFacts(t, poolNode(root))
	if len(*f.VolumeDisks) != MaxVolumeDisks || !f.VolumeDisksCapped || m["volumeDisksCapped"] != true {
		t.Fatalf("listed %d, capped %t", len(*f.VolumeDisks), f.VolumeDisksCapped)
	}
	if (*f.VolumeDisks)[0].Volume != tenantA+"/v0000.img" || (*f.VolumeDisks)[MaxVolumeDisks-1].Volume != fmt.Sprintf("%s/v%04d.img", tenantA, MaxVolumeDisks-1) {
		t.Errorf("not the first in name order: %s .. %s", (*f.VolumeDisks)[0].Volume, (*f.VolumeDisks)[MaxVolumeDisks-1].Volume)
	}
}

// Only a machine with the runtime reports volume disks; a pool node with no volumes yet reports an empty list; a volumes directory that
// is not a plain directory (a link could lead anywhere) or is not listed at all leaves the field out, which is "unknown", not "none".
func TestVolumeDisksAreSentOnlyByARuntimeNodeThatCanListThem(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, tenantA, "data.img"), 1)

	noRuntime := poolNode(root)
	noRuntime.Run = func(context.Context, string, ...string) (string, error) { return "", errors.New("no runtime") }
	if d, _, _ := noRuntime.Collect(context.Background(), Runtime); d != nil {
		t.Errorf("a machine without the runtime reported %v", d)
	}

	_, vNotRead, m := runtimeFacts(t, poolNode(""))
	if _, ok := m["volumeDisks"]; ok {
		t.Errorf("not read but sent: %v", m)
	}
	// an agent that does not list volumes keeps the version it always had
	_, vOld, _ := runtimeFacts(t, Collector{Run: func(context.Context, string, ...string) (string, error) { return `{"leftovers":[]}`, nil }})
	if vNotRead != vOld {
		t.Errorf("the version moved without volume disks: %q vs %q", vNotRead, vOld)
	}

	_, vEmpty, m := runtimeFacts(t, poolNode(filepath.Join(root, "missing")))
	if l, ok := m["volumeDisks"].([]any); !ok || len(l) != 0 {
		t.Errorf("no volumes directory yet: %v", m)
	}
	if vEmpty == vNotRead {
		t.Error("an empty list has the version of an absent one")
	}

	link := filepath.Join(t.TempDir(), "volumes")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	if _, _, m := runtimeFacts(t, poolNode(link)); m["volumeDisks"] != nil {
		t.Errorf("a linked volumes directory was listed: %v", m)
	}
	file := filepath.Join(t.TempDir(), "volumes")
	write(t, file, 1)
	if _, _, m := runtimeFacts(t, poolNode(file)); m["volumeDisks"] != nil {
		t.Errorf("a file as the volumes directory was listed: %v", m)
	}
}

// blocksKnown says whether this system tells the agent a file's blocks (Linux, where nodes run, and macOS, where the tests run).
func blocksKnown() bool { return runtime.GOOS == "linux" || runtime.GOOS == "darwin" }

func withoutAllocated(disks []VolumeDisk) []VolumeDisk {
	out := make([]VolumeDisk, len(disks))
	for i, d := range disks {
		d.AllocatedBytes = nil
		out[i] = d
	}
	return out
}

// writeAt writes n real bytes into an image at off, to disk, so its blocks are allocated.
func writeAt(t *testing.T, path string, off int64, n int) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	buf := make([]byte, n)
	for i := range buf {
		buf[i] = byte(i%251 + 1)
	}
	if _, err := f.WriteAt(buf, off); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
}

// A volume image is sparse: its apparent size is what the volume can hold, and allocatedBytes is what it really occupies on the host,
// which grows as the volume is written. A system that cannot tell leaves the field out rather than sending a guess.
func TestEachVolumeDiskSaysHowMuchOfItsImageIsAllocatedOnTheHost(t *testing.T) {
	root := t.TempDir()
	img := filepath.Join(root, tenantA, "data.img")
	write(t, img, 1<<30)

	f, _, m := runtimeFacts(t, poolNode(root))
	d := (*f.VolumeDisks)[0]
	wire := m["volumeDisks"].([]any)[0].(map[string]any)
	if !blocksKnown() {
		if _, ok := wire["allocatedBytes"]; ok || d.AllocatedBytes != nil {
			t.Fatalf("a system without block counts sent allocatedBytes: %v", wire)
		}
		return
	}
	if d.AllocatedBytes == nil {
		t.Fatalf("no allocatedBytes: %v", wire)
	}
	sparse := *d.AllocatedBytes
	if sparse < 0 || sparse >= 1<<20 || wire["allocatedBytes"] != float64(sparse) {
		t.Errorf("a 1 GiB image holding 15 bytes is allocated %d (wire %v)", sparse, wire["allocatedBytes"])
	}

	writeAt(t, img, 100<<20, 8<<20)
	f, _, m = runtimeFacts(t, poolNode(root))
	written := *(*f.VolumeDisks)[0].AllocatedBytes
	if written < sparse+8<<20 || written > 1<<30+1<<20 {
		t.Errorf("after 8 MiB written the image is allocated %d (was %d)", written, sparse)
	}
	if (*f.VolumeDisks)[0].SizeBytes != 1<<30 {
		t.Errorf("writing inside the image changed its apparent size: %d", (*f.VolumeDisks)[0].SizeBytes)
	}

	// a link to an image is still not a volume disk, so a link cannot make the agent report another file's blocks
	if err := os.Symlink(img, filepath.Join(root, tenantA, "link.img")); err != nil {
		t.Fatal(err)
	}
	if f, _, _ = runtimeFacts(t, poolNode(root)); len(*f.VolumeDisks) != 1 {
		t.Errorf("a link was listed: %+v", *f.VolumeDisks)
	}
}

// The version follows allocatedBytes only by which step it is in (one percent of the apparent size, at least 4 MiB): a write within a
// step leaves it alone, crossing into the next step moves it, and a disk whose allocation is not known keeps the key it had before.
func TestTheVersionFollowsAllocatedBytesOnlyInSteps(t *testing.T) {
	key := func(size, allocated int64) string {
		return volumeDisksKey([]VolumeDisk{{Volume: tenantA + "/data.img", SizeBytes: size, Modified: "2026-11-29T14:00:00Z", AllocatedBytes: &allocated}}, false)
	}
	const gib = int64(1) << 30
	onePercent := gib / 100 // 10737418 bytes, more than 4 MiB
	for _, c := range []struct {
		name       string
		size, a, b int64
		same       bool
	}{
		{"a few small writes into a 1 GiB volume", gib, 0, 4096 * 3, true},
		{"writes up to just short of one percent", gib, 1, onePercent - 1, true},
		{"crossing one percent", gib, onePercent - 1, onePercent, false},
		{"within the fortieth percent", gib, 40 * onePercent, 41*onePercent - 1, true},
		{"filling up", gib, 40 * onePercent, 90 * onePercent, false},
		{"a small volume: within 4 MiB", 100 << 20, 0, 4<<20 - 1, true},
		{"a small volume: crossing 4 MiB", 100 << 20, 4<<20 - 1, 4 << 20, false},
		{"an empty image: within 4 MiB", 0, 0, 4<<20 - 1, true},
		{"an empty image: crossing 4 MiB", 0, 4<<20 - 1, 4 << 20, false},
	} {
		if got := key(c.size, c.a) == key(c.size, c.b); got != c.same {
			t.Errorf("%s: %d then %d allocated, same key %t", c.name, c.a, c.b, got)
		}
	}

	unknown := volumeDisksKey([]VolumeDisk{{Volume: tenantA + "/data.img", SizeBytes: gib, Modified: "2026-11-29T14:00:00Z"}}, false)
	if unknown != "|volumes capped=false|"+tenantA+"/data.img,1073741824,2026-11-29T14:00:00Z" {
		t.Errorf("a disk without allocatedBytes has the key %q", unknown)
	}
}

// End to end on a real image: small writes inside a volume do not resend the observation; writing enough to cross a step does.
func TestSmallWritesDoNotMoveTheRuntimeVersionButAFillingVolumeDoes(t *testing.T) {
	if !blocksKnown() {
		t.Skip("no block counts on " + runtime.GOOS)
	}
	root := t.TempDir()
	img := filepath.Join(root, tenantA, "data.img")
	write(t, img, 1<<30)
	when := time.Date(2026, 11, 29, 14, 5, 0, 0, time.UTC)
	at := func() {
		if err := os.Chtimes(img, when, when); err != nil {
			t.Fatal(err)
		}
	}
	at()
	c := poolNode(root)
	_, v0, _ := runtimeFacts(t, c)
	for i := int64(1); i <= 4; i++ {
		writeAt(t, img, i<<20, 4096)
	}
	at()
	if _, v, _ := runtimeFacts(t, c); v != v0 {
		t.Errorf("16 KiB written into a 1 GiB volume moved the version")
	}
	writeAt(t, img, 200<<20, 32<<20)
	at()
	if _, v, _ := runtimeFacts(t, c); v == v0 {
		t.Errorf("32 MiB written into a 1 GiB volume did not move the version")
	}
}
