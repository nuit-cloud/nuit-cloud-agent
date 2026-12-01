package observe

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// journalLine is one events journal record as the runtime writes it (oci-saas docs/events.md).
func journalLine(ts int64, sandbox, event string, fields map[string]any) string {
	r := map[string]any{"v": 1, "ts_ms": ts, "level": "info", "component": "shim", "sandbox_id": sandbox, "event": event}
	for k, v := range fields {
		r[k] = v
	}
	b, _ := json.Marshal(r)
	return string(b) + "\n"
}

// t0 is 2026-12-01T00:00:00Z in milliseconds.
const t0 = int64(1796083200000)

func writeJournal(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func growthNode(journal string) Collector {
	c := poolNode("")
	c.EventsJournal = journal
	return c
}

// The guest's filesystem_grown names only `pv-<name>`: it is matched to its Tenant's volume through the same Sandbox's volume_grown, and a
// grow whose guest has said nothing yet is sent without either time.
func TestAVolumeGrowIsSentWithTheFilesystemGrowTheSameSandboxsGuestReported(t *testing.T) {
	journal := writeJournal(t,
		journalLine(t0, "sb-1", "volume_grown", map[string]any{"tenant": tenantA, "volume": "ncs-0b8f2c1e-etc-pihole", "from_mib": 256, "to_mib": 512}),
		journalLine(t0+1, "sb-1", "volumes_attached", map[string]any{"tenant": tenantA, "volumes": [][]any{{"ncs-0b8f2c1e-etc-pihole", 512}}}),
		journalLine(t0+2, "sb-1", "booted", map[string]any{"artifacts_version": "0.1.8"}),
		journalLine(t0+1500, "sb-1", "filesystem_grown", map[string]any{"volume": "pv-ncs-0b8f2c1e-etc-pihole", "guest_reported_block_size": 4096, "guest_reported_from_blocks": 65536, "guest_reported_to_blocks": 131072}),
		// another Tenant's grow, its guest silent so far
		journalLine(t0+2000, "sb-2", "volume_grown", map[string]any{"tenant": tenantB, "volume": "data", "from_mib": 64, "to_mib": 128}),
	)
	facts, _, m := runtimeFacts(t, growthNode(journal))
	want := []VolumeGrowth{
		{Volume: tenantA + "/ncs-0b8f2c1e-etc-pihole.img", FromMib: 256, ToMib: 512, GrownAt: "2026-12-01T00:00:00.000Z", FilesystemGrownAt: "2026-12-01T00:00:01.500Z"},
		{Volume: tenantB + "/data.img", FromMib: 64, ToMib: 128, GrownAt: "2026-12-01T00:00:02.000Z"},
	}
	if facts.VolumeGrowths == nil || !reflect.DeepEqual(*facts.VolumeGrowths, want) {
		t.Fatalf("growths: %+v", facts.VolumeGrowths)
	}
	// the wire shape: keyed as volumeDisks are, and no guest block count is passed on
	first := m["volumeGrowths"].([]any)[0].(map[string]any)
	if len(first) != 5 || first["volume"] != tenantA+"/ncs-0b8f2c1e-etc-pihole.img" || first["fromMib"] != float64(256) || first["filesystemGrownAt"] == nil {
		t.Fatalf("wire: %v", first)
	}
	if second := m["volumeGrowths"].([]any)[1].(map[string]any); len(second) != 4 {
		t.Fatalf("a grow the guest has not spoken of has no filesystem times: %v", second)
	}
}

// A guest's report counts only for the volume its own Sandbox has: the same `pv-<name>` in a Sandbox of another Tenant, a Sandbox the journal
// says nothing of, or a report from before the grow, confirms nothing.
func TestAFilesystemReportIsMatchedOnlyThroughItsOwnSandbox(t *testing.T) {
	journal := writeJournal(t,
		// sb-old mounted the volume before it was grown: its report is older than the grow
		journalLine(t0-5000, "sb-old", "volumes_attached", map[string]any{"tenant": tenantA, "volumes": [][]any{{"data", 64}}}),
		journalLine(t0-4000, "sb-old", "filesystem_grown", map[string]any{"volume": "pv-data"}),
		journalLine(t0, "sb-1", "volume_grown", map[string]any{"tenant": tenantA, "volume": "data", "from_mib": 64, "to_mib": 128}),
		// tenant B has a volume called data too, in its own Sandbox
		journalLine(t0+10, "sb-b", "volumes_attached", map[string]any{"tenant": tenantB, "volumes": [][]any{{"data", 64}}}),
		journalLine(t0+20, "sb-b", "filesystem_grown", map[string]any{"volume": "pv-data"}),
		journalLine(t0+30, "sb-unknown", "filesystem_grown", map[string]any{"volume": "pv-data"}),
		// sb-1 has no volume called other
		journalLine(t0+40, "sb-1", "filesystem_grown", map[string]any{"volume": "pv-other"}),
	)
	facts, _, _ := runtimeFacts(t, growthNode(journal))
	want := []VolumeGrowth{{Volume: tenantA + "/data.img", FromMib: 64, ToMib: 128, GrownAt: "2026-12-01T00:00:00.000Z"}}
	if !reflect.DeepEqual(*facts.VolumeGrowths, want) {
		t.Fatalf("nothing confirms tenant A's grow: %+v", *facts.VolumeGrowths)
	}
}

// A failed grow is said as failed; the guest tries again at the next mount, which may be in a new Sandbox for the same pod (no grow there,
// only volumes_attached), and its filesystem_grown then replaces the failure.
func TestAFailedFilesystemGrowIsSaidAndALaterGrowInAnotherSandboxConfirmsIt(t *testing.T) {
	grow := journalLine(t0, "sb-1", "volume_grown", map[string]any{"tenant": tenantA, "volume": "data", "from_mib": 64, "to_mib": 128})
	failed := journalLine(t0+100, "sb-1", "filesystem_grow_failed", map[string]any{"volume": "pv-data", "guest": map[string]any{"untrusted": "EIO", "truncated": false, "bytes": 3}})
	facts, _, _ := runtimeFacts(t, growthNode(writeJournal(t, grow, failed)))
	if g := (*facts.VolumeGrowths)[0]; g.FilesystemGrowFailedAt != "2026-12-01T00:00:00.100Z" || g.FilesystemGrownAt != "" {
		t.Fatalf("failed: %+v", g)
	}

	retried := writeJournal(t, grow, failed,
		journalLine(t0+60000, "sb-2", "volumes_attached", map[string]any{"tenant": tenantA, "volumes": [][]any{{"data", 128}}}),
		journalLine(t0+61000, "sb-2", "filesystem_grown", map[string]any{"volume": "pv-data"}),
	)
	facts, _, _ = runtimeFacts(t, growthNode(retried))
	if g := (*facts.VolumeGrowths)[0]; g.FilesystemGrownAt != "2026-12-01T00:01:01.000Z" || g.FilesystemGrowFailedAt != "" {
		t.Fatalf("grown on the retry: %+v", g)
	}
}

// A volume grown twice is sent once, for its latest grow; what the guest said of the first grow does not confirm the second.
func TestOnlyTheLatestGrowOfAVolumeIsSent(t *testing.T) {
	journal := writeJournal(t,
		journalLine(t0, "sb-1", "volume_grown", map[string]any{"tenant": tenantA, "volume": "data", "from_mib": 64, "to_mib": 128}),
		journalLine(t0+100, "sb-1", "filesystem_grown", map[string]any{"volume": "pv-data"}),
		journalLine(t0+5000, "sb-2", "volume_grown", map[string]any{"tenant": tenantA, "volume": "data", "from_mib": 128, "to_mib": 256}),
	)
	facts, _, _ := runtimeFacts(t, growthNode(journal))
	want := []VolumeGrowth{{Volume: tenantA + "/data.img", FromMib: 128, ToMib: 256, GrownAt: "2026-12-01T00:00:05.000Z"}}
	if !reflect.DeepEqual(*facts.VolumeGrowths, want) {
		t.Fatalf("%+v", *facts.VolumeGrowths)
	}
}

// Nothing in the journal breaks the read: a malformed, truncated or foreign line, another schema version, a name the volume tasks would not
// take, a size that is not a grow, are each skipped and the rest is read.
func TestMalformedJournalLinesAreSkippedAndTheRestIsRead(t *testing.T) {
	journal := writeJournal(t,
		"not json at all\n",
		`{"v":1,"ts_ms":`+fmt.Sprint(t0)+`,"sandbox_id":"sb-x","event":"volume_grown","tenant":"`+tenantA+`","volume":"cut"`+"\n",
		"\n",
		`[1,2,3]`+"\n",
		`{"v":1,"ts_ms":"soon","sandbox_id":"sb-x","event":"volume_grown"}`+"\n",
		journalLine(t0, "sb-x", "volume_grown", map[string]any{"tenant": tenantA, "volume": "../../etc/passwd", "from_mib": 1, "to_mib": 2}),
		journalLine(t0, "sb-x", "volume_grown", map[string]any{"tenant": "acme", "volume": "data", "from_mib": 1, "to_mib": 2}),
		journalLine(t0, "sb-x", "volume_grown", map[string]any{"tenant": tenantA, "volume": "shrunk", "from_mib": 512, "to_mib": 256}),
		journalLine(t0, "", "volume_grown", map[string]any{"tenant": tenantA, "volume": "nosandbox", "from_mib": 1, "to_mib": 2}),
		strings.Replace(journalLine(t0, "sb-x", "volume_grown", map[string]any{"tenant": tenantA, "volume": "future", "from_mib": 1, "to_mib": 2}), `"v":1`, `"v":2`, 1),
		journalLine(t0, "sb-x", "volumes_attached", map[string]any{"tenant": tenantA, "volumes": "data"}),
		journalLine(t0, "sb-x", "volumes_attached", map[string]any{"tenant": tenantA, "volumes": []any{7, []any{}, []any{3, 4}}}),
		journalLine(t0+1, "sb-ok", "volume_grown", map[string]any{"tenant": tenantA, "volume": "data", "from_mib": 64, "to_mib": 128}),
		`{"v":1,"ts_ms":`+fmt.Sprint(t0+2)+`,"sandbox_id":"sb-ok","event":"filesystem_grown","volume":42}`+"\n",
		journalLine(t0+3, "sb-ok", "filesystem_grown", map[string]any{"volume": "pv-data"}),
		"\x00\xff garbage without a newline at the end",
	)
	facts, _, _ := runtimeFacts(t, growthNode(journal))
	want := []VolumeGrowth{{Volume: tenantA + "/data.img", FromMib: 64, ToMib: 128, GrownAt: "2026-12-01T00:00:00.001Z", FilesystemGrownAt: "2026-12-01T00:00:00.003Z"}}
	if facts.VolumeGrowths == nil || !reflect.DeepEqual(*facts.VolumeGrowths, want) {
		t.Fatalf("%+v", facts.VolumeGrowths)
	}
}

// Only the end of the journal is read (MaxJournalTail), starting at a whole line: a grow written long ago, before megabytes of other events,
// is no longer sent, and the record the read starts inside is skipped rather than misread.
func TestOnlyTheEndOfTheJournalIsRead(t *testing.T) {
	old := journalLine(t0, "sb-old", "volume_grown", map[string]any{"tenant": tenantA, "volume": "old", "from_mib": 64, "to_mib": 128})
	filler := journalLine(t0+1, "sb-busy", "container_state_unknown", map[string]any{"container": "web", "pad": strings.Repeat("x", 900)})
	var lines []string
	lines = append(lines, old)
	for size := 0; size < MaxJournalTail+len(filler); size += len(filler) {
		lines = append(lines, filler)
	}
	recent := journalLine(t0+2, "sb-new", "volume_grown", map[string]any{"tenant": tenantA, "volume": "new", "from_mib": 64, "to_mib": 128})
	lines = append(lines, recent)
	facts, _, _ := runtimeFacts(t, growthNode(writeJournal(t, lines...)))
	if got := *facts.VolumeGrowths; len(got) != 1 || got[0].Volume != tenantA+"/new.img" {
		t.Fatalf("%+v", got)
	}

	// the tail starts inside a volume_grown record: its end is not taken for a record of its own
	tail, err := readTail(writeJournal(t, old, recent), int64(len(recent))+10)
	if err != nil || string(tail) != recent {
		t.Fatalf("tail %q %v", tail, err)
	}
	// and starting exactly at a line keeps that line
	tail, err = readTail(writeJournal(t, old, recent), int64(len(recent)))
	if err != nil || string(tail) != recent {
		t.Fatalf("tail at a line %q %v", tail, err)
	}
}

// A node with no journal yet has grown nothing; a journal that is there but cannot be read (a directory, a link) leaves the growths out and
// the rest of the runtime observation is still sent.
func TestAMissingJournalIsNoGrowthsAndAnUnreadableOneIsLeftOut(t *testing.T) {
	facts, _, m := runtimeFacts(t, growthNode(filepath.Join(t.TempDir(), "no-journal.jsonl")))
	if facts.VolumeGrowths == nil || len(*facts.VolumeGrowths) != 0 || m["volumeGrowths"] == nil {
		t.Fatalf("missing journal: %+v %v", facts.VolumeGrowths, m["volumeGrowths"])
	}

	real := writeJournal(t, journalLine(t0, "sb-1", "volume_grown", map[string]any{"tenant": tenantA, "volume": "data", "from_mib": 64, "to_mib": 128}))
	link := filepath.Join(t.TempDir(), "journal.jsonl")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"a directory": t.TempDir(), "a link": link} {
		facts, _, m := runtimeFacts(t, growthNode(path))
		if facts.VolumeGrowths != nil || m["volumeGrowths"] != nil {
			t.Errorf("%s: %+v", name, facts.VolumeGrowths)
		}
		if _, ok := m["leftoverSupervisors"]; !ok {
			t.Errorf("%s: the rest of the observation is still sent: %v", name, m)
		}
	}

	// a machine the journal is not read on (no EventsJournal) says nothing of growths
	if _, _, m := runtimeFacts(t, poolNode("")); m["volumeGrowths"] != nil {
		t.Fatalf("not read: %v", m["volumeGrowths"])
	}
}

// At most MaxVolumeGrowths are sent: the most recent, in volume order.
func TestTheGrowthsSentAreBoundedToTheMostRecent(t *testing.T) {
	var lines []string
	for i := 0; i < MaxVolumeGrowths+20; i++ {
		lines = append(lines, journalLine(t0+int64(i), "sb", "volume_grown", map[string]any{"tenant": tenantA, "volume": fmt.Sprintf("v%03d", i), "from_mib": 1, "to_mib": 2}))
	}
	facts, _, _ := runtimeFacts(t, growthNode(writeJournal(t, lines...)))
	got := *facts.VolumeGrowths
	if len(got) != MaxVolumeGrowths || got[0].Volume != tenantA+"/v020.img" || got[len(got)-1].Volume != fmt.Sprintf("%s/v%03d.img", tenantA, MaxVolumeGrowths+19) {
		t.Fatalf("%d: %s … %s", len(got), got[0].Volume, got[len(got)-1].Volume)
	}
}

// The observation's version moves when a grow or what the guest said of it changes, and not otherwise.
func TestTheRuntimeVersionMovesWithTheGrowths(t *testing.T) {
	grow := journalLine(t0, "sb-1", "volume_grown", map[string]any{"tenant": tenantA, "volume": "data", "from_mib": 64, "to_mib": 128})
	other := journalLine(t0+5, "sb-1", "container_started", map[string]any{"container": "web"})
	_, v1, _ := runtimeFacts(t, growthNode(writeJournal(t, grow)))
	_, v2, _ := runtimeFacts(t, growthNode(writeJournal(t, grow, other)))
	_, v3, _ := runtimeFacts(t, growthNode(writeJournal(t, grow, other, journalLine(t0+9, "sb-1", "filesystem_grown", map[string]any{"volume": "pv-data"}))))
	if v1 != v2 || v2 == v3 {
		t.Fatalf("versions %s %s %s", v1, v2, v3)
	}
}
