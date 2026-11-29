package runner

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/cmdrec"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/ocisaascerts"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/runtimeinstall"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/taskverify"
)

type stagedBundle struct{ path string }

func (s stagedBundle) StageBundle(context.Context, runtimeinstall.Params) (string, func(), error) {
	return s.path, func() {}, nil
}

// certsRunner has an installed runtime record, a bundle with the layout of an oci-saas bundle and a stand-in for its programs that
// records every call; the installer exits with exit.
func certsRunner(t *testing.T, exit int) (Runner, *[]string, string) {
	t.Helper()
	root := t.TempDir()
	key := strings.Repeat("5a", 32)
	kb, _ := hex.DecodeString(key)
	h := sha256.Sum256(kb)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range map[string]string{"b/bin/guest-artifacts": "x", "b/packaging/dedicated/install.sh": "x", "b/artifacts.pub": "root " + key + "\n"} {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	bundle := filepath.Join(root, "bundle.tar.gz")
	os.WriteFile(bundle, buf.Bytes(), 0o600)
	record := filepath.Join(root, "installed-bundle")
	os.WriteFile(record, []byte("x\n"), 0o644)
	var calls []string
	exec := func(_ context.Context, _ []string, name string, args ...string) (string, int, error) {
		calls = append(calls, filepath.Base(name)+" "+strings.Join(args[:2], " "))
		if strings.HasSuffix(name, "install.sh") {
			if exit != 0 {
				return "FAIL: policy-signer.json is not valid now\n", exit, nil
			}
			return "== done\n", 0, nil
		}
		return "certificate: expires in 90 days", 0, nil
	}
	r := newRunner()
	r.OCISaaSCertificates = ocisaascerts.Installer{Bundles: stagedBundle{bundle}, WorkDir: filepath.Join(root, "stage"), Record: record, Exec: cmdrec.Func(exec)}
	return r, &calls, hex.EncodeToString(h[:])
}

func certsTask(fp string, edit func(map[string]any)) *taskverify.Task {
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	p := map[string]any{
		"action": "renew-certificates",
		"files":  map[string]any{"signer.json": enc("{}"), "signer.sig": enc("a"), "policy-signer.json": enc("{}"), "policy-signer.sig": enc("b")},
		"runtime": map[string]any{"bundleVersion": "v4", "bundleSha256": strings.Repeat("b", 64), "containerdVersion": "2.2.10", "containerdSha256": strings.Repeat("c", 64),
			"crictlVersion": "1.37.0", "crictlSha256": strings.Repeat("d", 64), "rootFingerprint": fp},
	}
	if edit != nil {
		edit(p)
	}
	return &taskverify.Task{Name: "oci-saas-certificates", TimeoutSeconds: 600, Params: p}
}

func TestOCISaaSCertificatesRunsTheInstallerAndReportsTheTrustStatus(t *testing.T) {
	r, calls, fp := certsRunner(t, 0)
	rep := r.Run(context.Background(), certsTask(fp, nil))
	if rep.Status != "done" || *rep.ExitCode != 0 {
		t.Fatalf("%+v", rep)
	}
	res := rep.Result.(*ocisaascerts.Result)
	if !res.OK || res.Refused || res.Action != "renew-certificates" || res.TrustStatus.Artifacts == "" || res.TrustStatus.Policy == "" {
		t.Errorf("%+v", res)
	}
	if len(res.Commands) != 3 || filepath.Base(res.Commands[0].Argv[0]) != "install.sh" || res.Commands[0].Exit != 0 || filepath.Base(res.Commands[1].Argv[0]) != "guest-artifacts" {
		t.Errorf("records %+v", res.Commands)
	}
	if len(*calls) != 3 || !strings.HasPrefix((*calls)[0], "install.sh --renew-certificates /") || (*calls)[1] != "guest-artifacts trust status" || (*calls)[2] != "guest-artifacts trust status" {
		t.Errorf("calls %q", *calls)
	}
}

func TestOCISaaSCertificatesRefusalIsAFailedTaskWithTheTrustStatus(t *testing.T) {
	r, calls, fp := certsRunner(t, 1)
	rep := r.Run(context.Background(), certsTask(fp, nil))
	if rep.Status != "failed" || *rep.ExitCode != 1 || !strings.Contains(rep.Output, "refused --renew-certificates") || !strings.Contains(rep.Output, "FAIL: policy-signer.json") {
		t.Fatalf("%+v", rep)
	}
	res := rep.Result.(*ocisaascerts.Result)
	if res.OK || !res.Refused || res.TrustStatus.Artifacts == "" || res.TrustStatus.Policy == "" || len(*calls) != 3 {
		t.Errorf("%+v %q", res, *calls)
	}
}

func TestAHostileOCISaaSCertificatesTaskRunsNothing(t *testing.T) {
	r, calls, fp := certsRunner(t, 0)
	for name, edit := range map[string]func(map[string]any){
		"another action":      func(p map[string]any) { p["action"] = "--fetch-prerequisites" },
		"a command":           func(p map[string]any) { p["command"] = "rm -rf /" },
		"a path as file name": func(p map[string]any) { p["files"].(map[string]any)["../../etc/shadow"] = "eA==" },
		"a missing file":      func(p map[string]any) { delete(p["files"].(map[string]any), "signer.sig") },
		"a foreign root":      func(p map[string]any) { p["runtime"].(map[string]any)["rootFingerprint"] = strings.Repeat("0", 64) },
	} {
		rep := r.Run(context.Background(), certsTask(fp, edit))
		if rep.Status != "failed" {
			t.Errorf("%s was accepted: %+v", name, rep)
		}
	}
	if len(*calls) != 0 {
		t.Errorf("something ran: %q", *calls)
	}
	found := false
	for _, n := range r.Names() {
		found = found || n == "oci-saas-certificates"
	}
	if !found {
		t.Error("oci-saas-certificates is not in the catalog")
	}
}
