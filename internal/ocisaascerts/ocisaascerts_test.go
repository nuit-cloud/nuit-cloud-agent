package ocisaascerts

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/cmdrec"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/runtimeinstall"
)

const rootKeyHex = "8f2a1c0e5b7d9f3a4c6e8b0d2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4b6d8f0a"

func rootFP() string {
	b, _ := hex.DecodeString(rootKeyHex)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

type entry struct {
	name, body, link string
	mode             int64
	kind             byte
}

func tgz(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		kind := e.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Mode: e.mode, Typeflag: kind, Size: int64(len(e.body)), Linkname: e.link}
		if kind != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if kind == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// goodBundle has the layout of an oci-saas bundle, with keys chaining to rootKeyHex.
func goodBundle(t *testing.T, keys string) []byte {
	return tgz(t, []entry{
		{name: "oci-saas-v4/", kind: tar.TypeDir, mode: 0o755},
		{name: "oci-saas-v4/bin/guest-artifacts", body: "#!/bin/sh\n", mode: 0o755},
		{name: "oci-saas-v4/packaging/dedicated/install.sh", body: "#!/bin/sh\n", mode: 0o755},
		{name: "oci-saas-v4/artifacts.pub", body: keys, mode: 0o644},
		{name: "oci-saas-v4/policy.pub", body: keys, mode: 0o644},
	})
}

// fakeStager hands over a bundle with the given bytes, as the real one would after its checksum matched.
type fakeStager struct {
	bundle []byte
	err    error
	calls  int
}

func (f *fakeStager) StageBundle(_ context.Context, _ runtimeinstall.Params) (string, func(), error) {
	f.calls++
	if f.err != nil {
		return "", nil, f.err
	}
	dir, err := os.MkdirTemp("", "bundle-test-")
	if err != nil {
		return "", nil, err
	}
	p := filepath.Join(dir, "b.tar.gz")
	os.WriteFile(p, f.bundle, 0o600)
	return p, func() { os.RemoveAll(dir) }, nil
}

type call struct {
	env  []string
	name string
	args []string
	// what the files dir held when the installer ran
	files map[string]string
	mode  os.FileMode
}

type fakeExec struct {
	calls     []call
	installer func() (string, int, error)
	status    string
}

func (f *fakeExec) run(_ context.Context, env []string, name string, args ...string) (string, int, error) {
	c := call{env: env, name: name, args: args}
	if strings.HasSuffix(name, "install.sh") {
		dir := args[1]
		fi, _ := os.Stat(dir)
		c.mode = fi.Mode().Perm()
		c.files = map[string]string{}
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
			c.files[e.Name()] = string(b)
		}
		f.calls = append(f.calls, c)
		if f.installer != nil {
			return f.installer()
		}
		return "== done\n", 0, nil
	}
	f.calls = append(f.calls, c)
	return f.status + " " + args[3], 0, nil
}

func runtimeParams() map[string]any {
	return map[string]any{
		"bundleVersion": "v4", "bundleSha256": strings.Repeat("b", 64),
		"containerdVersion": "2.2.10", "containerdSha256": strings.Repeat("c", 64),
		"crictlVersion": "1.37.0", "crictlSha256": strings.Repeat("d", 64),
		"rootFingerprint": rootFP(),
	}
}

func renewParams() map[string]any {
	return map[string]any{
		"action": "renew-certificates",
		"files": map[string]any{
			"signer.json": b64(`{"id":"release-2"}`), "signer.sig": b64("aa"),
			"policy-signer.json": b64(`{"id":"policy-2"}`), "policy-signer.sig": b64("bb"),
		},
		"runtime": runtimeParams(),
	}
}

func setup(t *testing.T, bundle []byte) (Installer, *fakeExec, *fakeStager, string) {
	t.Helper()
	root := t.TempDir()
	record := filepath.Join(root, "installed-bundle")
	os.WriteFile(record, []byte(strings.Repeat("b", 64)+"\n"), 0o644)
	work := filepath.Join(root, "stage")
	fe := &fakeExec{status: "keys (x):"}
	fs := &fakeStager{bundle: bundle}
	return Installer{Bundles: fs, WorkDir: work, Record: record, Exec: cmdrec.Func(fe.run)}, fe, fs, work
}

func TestParseAcceptsExactlyEachActionsFiles(t *testing.T) {
	p, err := Parse(renewParams())
	if err != nil || p.Action != "renew-certificates" || len(p.Files) != 4 || string(p.Files["signer.json"]) != `{"id":"release-2"}` || p.Runtime.RootFingerprint != rootFP() {
		t.Fatalf("%+v %v", p, err)
	}
	p, err = Parse(map[string]any{"action": "trust-keys", "files": map[string]any{"artifacts.pub": b64("root aa\n"), "policy.pub": b64("root aa\n")}, "runtime": runtimeParams()})
	if err != nil || p.Action != "trust-keys" || len(p.Files) != 2 {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestParseRefusesEverythingElse(t *testing.T) {
	with := func(edit func(m map[string]any)) map[string]any {
		m := renewParams()
		f := map[string]any{}
		for k, v := range m["files"].(map[string]any) {
			f[k] = v
		}
		m["files"] = f
		edit(m)
		return m
	}
	files := func(m map[string]any) map[string]any { return m["files"].(map[string]any) }
	cases := map[string]map[string]any{
		"wrong action":         with(func(m map[string]any) { m["action"] = "install" }),
		"no action":            with(func(m map[string]any) { delete(m, "action") }),
		"a command":            with(func(m map[string]any) { m["action"] = "renew-certificates; rm -rf /" }),
		"extra key":            with(func(m map[string]any) { m["argv"] = []any{"--fetch-prerequisites"} }),
		"missing file":         with(func(m map[string]any) { delete(files(m), "policy-signer.sig") }),
		"extra file":           with(func(m map[string]any) { files(m)["artifacts.pub"] = b64("root aa") }),
		"other action's files": with(func(m map[string]any) { m["action"] = "trust-keys" }),
		"path name":            with(func(m map[string]any) { delete(files(m), "signer.json"); files(m)["../signer.json"] = b64("x") }),
		"absolute name":        with(func(m map[string]any) { files(m)["/etc/oci-saas/artifacts.pub"] = b64("x") }),
		"nested name":          with(func(m map[string]any) { files(m)["sub/signer.json"] = b64("x") }),
		"oversized":            with(func(m map[string]any) { files(m)["signer.json"] = b64(strings.Repeat("x", MaxFileBytes+1)) }),
		"huge encoded":         with(func(m map[string]any) { files(m)["signer.json"] = strings.Repeat("A", 200000) }),
		"empty file":           with(func(m map[string]any) { files(m)["signer.json"] = "" }),
		"not base64":           with(func(m map[string]any) { files(m)["signer.json"] = "not base64!" }),
		"not a string":         with(func(m map[string]any) { files(m)["signer.json"] = 7.0 }),
		"files not an object":  with(func(m map[string]any) { m["files"] = []any{"signer.json"} }),
		"no runtime":           with(func(m map[string]any) { delete(m, "runtime") }),
		"bad root fingerprint": with(func(m map[string]any) { rt := runtimeParams(); rt["rootFingerprint"] = "xyz"; m["runtime"] = rt }),
		"bad bundle version":   with(func(m map[string]any) { rt := runtimeParams(); rt["bundleVersion"] = "v4; reboot"; m["runtime"] = rt }),
		"unknown architecture": with(func(m map[string]any) { rt := runtimeParams(); rt["arch"] = "riscv64"; m["runtime"] = rt }),
	}
	for name, m := range cases {
		if _, err := Parse(m); err == nil {
			t.Errorf("%s was accepted", name)
		} else if strings.Contains(err.Error(), strings.Repeat("x", 50)) {
			t.Errorf("%s: the refusal repeats the contents: %v", name, err)
		}
	}
	// exactly 64 KiB is allowed
	m := with(func(m map[string]any) { files(m)["signer.json"] = b64(strings.Repeat("x", MaxFileBytes)) })
	if _, err := Parse(m); err != nil {
		t.Errorf("a 64 KiB file was refused: %v", err)
	}
}

func TestRunsTheBundlesInstallerWithExactlyTheFixedArguments(t *testing.T) {
	in, fe, _, work := setup(t, goodBundle(t, "root "+rootKeyHex+"\n"))
	p, err := Parse(renewParams())
	if err != nil {
		t.Fatal(err)
	}
	res, exit, err := in.Run(context.Background(), p)
	if err != nil || exit != 0 || res == nil || !res.OK || res.Refused || res.Action != "renew-certificates" || res.InstallerOutput != "== done\n" {
		t.Fatalf("%+v %d %v", res, exit, err)
	}
	if len(fe.calls) != 3 {
		t.Fatalf("calls %+v", fe.calls)
	}
	inst := fe.calls[0]
	if !strings.HasSuffix(inst.name, "/oci-saas-v4/packaging/dedicated/install.sh") || !strings.HasPrefix(inst.name, work+"/oci-saas-certificates-") {
		t.Errorf("installer %q", inst.name)
	}
	bundle := strings.TrimSuffix(inst.name, "/packaging/dedicated/install.sh")
	want := []string{"--renew-certificates", filepath.Join(filepath.Dir(filepath.Dir(bundle)), "files"), "--bin", bundle + "/bin"}
	if strings.Join(inst.args, "|") != strings.Join(want, "|") {
		t.Errorf("argv %q, want %q", inst.args, want)
	}
	if strings.Join(inst.env, "|") != strings.Join(Env, "|") {
		t.Errorf("env %q", inst.env)
	}
	if inst.mode != 0o700 || len(inst.files) != 4 || inst.files["signer.json"] != `{"id":"release-2"}` || inst.files["policy-signer.sig"] != "bb" {
		t.Errorf("files dir %o %q", inst.mode, inst.files)
	}
	gax := bundle + "/bin/guest-artifacts"
	wantA := []string{"trust", "status", "--keys", ArtifactsKeys, "--cert", ArtifactsCert, "--cert-sig", ArtifactsCertSig}
	wantP := []string{"trust", "status", "--keys", PolicyKeys, "--cert", PolicyCert, "--cert-sig", PolicyCertSig}
	if fe.calls[1].name != gax || strings.Join(fe.calls[1].args, " ") != strings.Join(wantA, " ") {
		t.Errorf("artifacts status %q %q", fe.calls[1].name, fe.calls[1].args)
	}
	if fe.calls[2].name != gax || strings.Join(fe.calls[2].args, " ") != strings.Join(wantP, " ") {
		t.Errorf("policy status %q %q", fe.calls[2].name, fe.calls[2].args)
	}
	if res.TrustStatus.Artifacts != "keys (x): "+ArtifactsKeys || res.TrustStatus.Policy != "keys (x): "+PolicyKeys {
		t.Errorf("trust status %+v", res.TrustStatus)
	}
	if ents, _ := os.ReadDir(work); len(ents) != 0 {
		t.Errorf("the work directory was left behind: %v", ents)
	}
}

func TestTrustKeysPassesItsOwnOptionAndFiles(t *testing.T) {
	in, fe, _, _ := setup(t, goodBundle(t, "root "+rootKeyHex+"\n"))
	p, err := Parse(map[string]any{"action": "trust-keys", "files": map[string]any{"artifacts.pub": b64("root 01\n"), "policy.pub": b64("root 02\n")}, "runtime": runtimeParams()})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := in.Run(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	inst := fe.calls[0]
	if inst.args[0] != "--trust-keys" || len(inst.files) != 2 || inst.files["artifacts.pub"] != "root 01\n" || inst.files["policy.pub"] != "root 02\n" {
		t.Errorf("%q %q", inst.args, inst.files)
	}
}

func TestARefusalIsReportedWithTheTrustStatusStillRead(t *testing.T) {
	in, fe, _, work := setup(t, goodBundle(t, "root "+rootKeyHex+"\n"))
	fe.installer = func() (string, int, error) {
		return "== checking\nFAIL: signer.json is not issued by a root listed in /etc/oci-saas/artifacts.pub\n", 1, nil
	}
	p, _ := Parse(renewParams())
	res, exit, err := in.Run(context.Background(), p)
	if err != nil || exit != 1 || res == nil || res.OK || !res.Refused || !strings.Contains(res.InstallerOutput, "FAIL: signer.json") {
		t.Fatalf("%+v %d %v", res, exit, err)
	}
	if len(fe.calls) != 3 || res.TrustStatus.Artifacts == "" || res.TrustStatus.Policy == "" {
		t.Errorf("the trust status was not read after the refusal: %+v", fe.calls)
	}
	if len(res.Commands) != 3 || res.Commands[0].Exit != 1 || res.Commands[0].StdoutBytes == 0 || res.Commands[1].Exit != 0 || res.Commands[2].Argv[4] != PolicyKeys {
		t.Errorf("records: %+v", res.Commands)
	}
	if ents, _ := os.ReadDir(work); len(ents) != 0 {
		t.Errorf("the work directory was left behind: %v", ents)
	}
}

func TestAnInstallerThatCannotStartStillReadsTheTrustStatus(t *testing.T) {
	in, fe, _, _ := setup(t, goodBundle(t, "root "+rootKeyHex+"\n"))
	fe.installer = func() (string, int, error) { return "", 0, errors.New("exec format error") }
	p, _ := Parse(renewParams())
	res, _, err := in.Run(context.Background(), p)
	if err == nil || res == nil || res.OK || res.Refused || len(fe.calls) != 3 {
		t.Fatalf("%+v %v %+v", res, err, fe.calls)
	}
	if len(res.Commands) != 3 || res.Commands[0].Exit != -1 {
		t.Errorf("records: %+v", res.Commands)
	}
}

func TestInstallerOutputIsCapped(t *testing.T) {
	in, fe, _, _ := setup(t, goodBundle(t, "root "+rootKeyHex+"\n"))
	fe.installer = func() (string, int, error) {
		return "START" + strings.Repeat("x", 100<<10) + "END", 1, nil
	}
	p, _ := Parse(renewParams())
	res, _, _ := in.Run(context.Background(), p)
	if len(res.InstallerOutput) > MaxInstallerOutput || !strings.HasPrefix(res.InstallerOutput, "START") || !strings.HasSuffix(res.InstallerOutput, "END") || !strings.Contains(res.InstallerOutput, "output cut") {
		t.Errorf("output of %d bytes: %.80q", len(res.InstallerOutput), res.InstallerOutput)
	}
}

func TestNothingRunsWithoutAnInstalledRuntime(t *testing.T) {
	in, fe, fs, _ := setup(t, goodBundle(t, "root "+rootKeyHex+"\n"))
	os.Remove(in.Record)
	p, _ := Parse(renewParams())
	res, _, err := in.Run(context.Background(), p)
	if err == nil || res != nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("%+v %v", res, err)
	}
	if len(fe.calls) != 0 || fs.calls != 0 {
		t.Errorf("something ran: %+v, %d stagings", fe.calls, fs.calls)
	}
}

func TestABundleThatFailsItsChecksRunsNothing(t *testing.T) {
	wrongRoot := goodBundle(t, "root "+strings.Repeat("ab", 32)+"\n")
	noRoot := goodBundle(t, "signer "+rootKeyHex+"\n")
	noInstaller := tgz(t, []entry{
		{name: "oci-saas-v4/bin/guest-artifacts", body: "x", mode: 0o755},
		{name: "oci-saas-v4/artifacts.pub", body: "root " + rootKeyHex + "\n", mode: 0o644},
	})
	escapes := tgz(t, []entry{{name: "../../etc/evil", body: "x", mode: 0o644}})
	absolute := tgz(t, []entry{{name: "/etc/evil", body: "x", mode: 0o644}})
	throughLink := tgz(t, []entry{
		{name: "oci-saas-v4/", kind: tar.TypeDir, mode: 0o755},
		{name: "oci-saas-v4/out", kind: tar.TypeSymlink, link: "/etc"},
		{name: "oci-saas-v4/out/evil", body: "x", mode: 0o644},
	})
	device := tgz(t, []entry{{name: "oci-saas-v4/dev", kind: tar.TypeChar}})
	twoDirs := tgz(t, []entry{
		{name: "a/bin/guest-artifacts", body: "x", mode: 0o755},
		{name: "b/bin/guest-artifacts", body: "x", mode: 0o755},
	})
	for name, b := range map[string][]byte{
		"wrong root": wrongRoot, "no root": noRoot, "no installer": noInstaller, "escapes": escapes, "absolute": absolute,
		"through a link": throughLink, "device": device, "two dirs": twoDirs, "not a tarball": []byte("not gzip"),
	} {
		in, fe, _, work := setup(t, b)
		p, _ := Parse(renewParams())
		res, _, err := in.Run(context.Background(), p)
		if err == nil || res != nil {
			t.Errorf("%s: %+v %v", name, res, err)
		}
		if len(fe.calls) != 0 {
			t.Errorf("%s: something ran: %+v", name, fe.calls)
		}
		if ents, _ := os.ReadDir(work); len(ents) != 0 {
			t.Errorf("%s: the work directory was left behind", name)
		}
	}
	if err := func() error { _, err := os.Lstat("/etc/evil"); return err }(); err == nil {
		t.Error("an entry escaped")
	}
}

func TestABundleThatDoesNotMatchTheSignedChecksumRunsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(goodBundle(t, "root "+rootKeyHex+"\n"))
	}))
	defer srv.Close()
	in, fe, _, _ := setup(t, nil)
	in.Bundles = runtimeinstall.Stager{BaseURL: srv.URL, Dir: t.TempDir()}
	p, _ := Parse(renewParams()) // bundleSha256 is bbbb…, not the served bundle's
	res, _, err := in.Run(context.Background(), p)
	if err == nil || res != nil || !strings.Contains(err.Error(), "checksum") || len(fe.calls) != 0 {
		t.Fatalf("%+v %v %+v", res, err, fe.calls)
	}
	// and with the right checksum the same bundle is used
	rt := runtimeParams()
	rt["bundleSha256"] = sum(goodBundle(t, "root "+rootKeyHex+"\n"))
	m := renewParams()
	m["runtime"] = rt
	p, _ = Parse(m)
	if _, _, err := in.Run(context.Background(), p); err != nil || len(fe.calls) != 3 {
		t.Fatalf("%v %+v", err, fe.calls)
	}
}

func TestRootFingerprintIsTheSHA256OfTheRootKeysBytes(t *testing.T) {
	f := filepath.Join(t.TempDir(), "artifacts.pub")
	os.WriteFile(f, []byte("# keys\nsigner 00\nroot "+rootKeyHex+"\nroot ff\n"), 0o644)
	got, err := RootFingerprint(f)
	if err != nil || got != rootFP() {
		t.Errorf("%s %v", got, err)
	}
}

// The real runner keeps at most maxCaptured bytes of a program's output, however much it prints, and records how much there was.
func TestTheRealRunnerCapsWhatItKeepsOfTheOutput(t *testing.T) {
	o := cmdrec.Run(context.Background(), cmdrec.Spec{Argv: []string{"/bin/sh", "-c", "head -c 1500000 /dev/zero | tr '\\0' x; echo tail >&2; exit 4"}, Env: Env, MaxStdout: maxCaptured, Combined: true})
	if o.Exit != 4 || o.StdoutBytes != 1500005 {
		t.Fatalf("%d %d %v", o.Exit, o.StdoutBytes, o.Err)
	}
	if out := capOut(o.Stdout); len(out) != maxCaptured {
		t.Errorf("kept %d bytes, want %d", len(out), maxCaptured)
	}
}
