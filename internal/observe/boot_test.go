package observe

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const goodBootID = "4f1c2b9e-7d3a-4c5b-9e8f-0a1b2c3d4e5f"

const procStat = "cpu  10 0 20 300 0 0 0 0 0 0\nintr 12345\nctxt 999\nbtime 1796731200\nprocesses 42\n"

// bootProc is a scratch /proc with the given boot_id and stat (a file is left out when its text is "-").
func bootProc(t *testing.T, bootID, stat string) string {
	t.Helper()
	root := t.TempDir()
	if bootID != "-" {
		dir := filepath.Join(root, "sys", "kernel", "random")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "boot_id"), []byte(bootID), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if stat != "-" {
		if err := os.WriteFile(filepath.Join(root, "stat"), []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func collectBoot(t *testing.T, root string) (map[string]any, string) {
	t.Helper()
	c := Collector{ProcRoot: root}
	if !c.Known(Boot) {
		t.Fatal("boot is not a known kind")
	}
	data, version, err := c.Collect(context.Background(), Boot)
	if err != nil {
		t.Fatal(err)
	}
	if data == nil {
		return nil, version
	}
	b, _ := json.Marshal(data)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m, version
}

func TestTheBootObservationSaysWhichBootThisIsAndWhenItStarted(t *testing.T) {
	m, version := collectBoot(t, bootProc(t, goodBootID+"\n", procStat))
	if m["bootId"] != goodBootID || m["bootedAt"] != "2026-12-08T12:00:00Z" || len(m) != 2 || version == "" {
		t.Errorf("%v %q", m, version)
	}
	// another boot is another version, so it is sent at once
	other, otherVersion := collectBoot(t, bootProc(t, "0a1b2c3d-4e5f-4a5b-8c7d-6e5f4a3b2c1d\n", procStat))
	if other["bootId"] != "0a1b2c3d-4e5f-4a5b-8c7d-6e5f4a3b2c1d" || otherVersion == version {
		t.Errorf("%v %q", other, otherVersion)
	}
}

func TestABootIDThatIsNotAUUIDIsNotSent(t *testing.T) {
	for _, id := range []string{
		"-", // not there
		"",
		"4F1C2B9E-7D3A-4C5B-9E8F-0A1B2C3D4E5F", // the kernel writes lower case
		"4f1c2b9e7d3a4c5b9e8f0a1b2c3d4e5f",
		"4f1c2b9e-7d3a-4c5b-9e8f-0a1b2c3d4e5f\n4f1c2b9e-7d3a-4c5b-9e8f-0a1b2c3d4e5f",
		"4f1c2b9e-7d3a-4c5b-9e8f-0a1b2c3d4e5f; reboot",
		"not-a-boot-id",
	} {
		if m, version := collectBoot(t, bootProc(t, id, procStat)); m != nil || version != "" {
			t.Errorf("%q was sent: %v %q", id, m, version)
		}
	}
}

func TestAMissingOrMalformedBootTimeIsLeftOutAndTheBootIDStillSent(t *testing.T) {
	for _, stat := range []string{
		"-",
		"cpu  10 0 20 300\nprocesses 42\n",
		"btime\n",
		"btime yesterday\n",
		"btime -5\n",
		"btime 1796731200 extra\n",
		"btime 99999999999999999999\n",
	} {
		m, version := collectBoot(t, bootProc(t, goodBootID, stat))
		if m == nil || m["bootId"] != goodBootID || version == "" {
			t.Errorf("%q: the boot id was not sent: %v", stat, m)
			continue
		}
		if _, ok := m["bootedAt"]; ok {
			t.Errorf("%q: a boot time was sent: %v", stat, m)
		}
	}
}

func TestTheBootIsNotReadWithoutAProcRoot(t *testing.T) {
	if data, version, err := (Collector{}).Collect(context.Background(), Boot); data != nil || version != "" || err != nil {
		t.Errorf("%v %q %v", data, version, err)
	}
}
