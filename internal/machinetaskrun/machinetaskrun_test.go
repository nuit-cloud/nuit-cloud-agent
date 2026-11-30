package machinetaskrun

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/client"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/cmdrec"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/machinetaskrun/mtfixture"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/machinetasks"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/taskverify"
)

const (
	machine = "machine-0001"
	name    = "container-management/runtime-diagnose"
)

var now = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func clock() time.Time { return now }

// fetcher is the platform's definition route: it serves the archives it holds by digest and counts the fetches.
type fetcher struct {
	mu       sync.Mutex
	archives map[string][]byte
	fetches  int
	fail     error
}

func (f *fetcher) fetch(_ context.Context, digest string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fetches++
	if f.fail != nil {
		return nil, f.fail
	}
	b, ok := f.archives[digest]
	if !ok {
		return nil, errors.New("the platform answered 404: no such definition")
	}
	return b, nil
}

func newAgent(t *testing.T, dir string, f *fetcher) *Agent {
	t.Helper()
	return &Agent{Dir: dir, MachineID: machine, Keys: func() []taskverify.Key { return []taskverify.Key{mtfixture.PlatformKey()} }, Fetch: f.fetch}
}

func delivery(d mtfixture.Definition, params map[string]any, nonce string) client.MachineTaskRun {
	return client.MachineTaskRun{RunEnvelope: mtfixture.Run(d, machine, params, nonce, now), DefinitionSignature: d.SignatureJSON()}
}

// screenAndRun is one check-in's worth: the trust file it carried, then the run screened and, if allowed, executed.
func screenAndRun(t *testing.T, a *Agent, trust json.RawMessage, d client.MachineTaskRun) client.RunReport {
	t.Helper()
	if len(trust) > 0 {
		if err := a.OfferTrust(trust); err != nil {
			t.Fatalf("trust: %v", err)
		}
	}
	job, refusal := a.Screen(d, trust, now)
	if refusal != nil {
		return *refusal
	}
	return a.Execute(context.Background(), job, clock)
}

func TestTheFixtureKeysAreTheVectorKeys(t *testing.T) {
	raw, err := os.ReadFile("../machinetasks/testdata/keys.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Keys map[string]struct{ PublicKey string } `json:"keys"`
	}
	_ = json.Unmarshal(raw, &v)
	for _, n := range []string{"platform", "container-release", "container-task", "stranger"} {
		if mtfixture.Public(mtfixture.Key(n)) != v.Keys[n].PublicKey {
			t.Errorf("%s differs from keys.json", n)
		}
	}
}

// An allowed run is fetched, checked and run: its entrypoint directly (no shell between), from a private work directory holding the
// definition's files, with the params as JSON on stdin and nothing but PATH and LC_ALL=C in its environment. The work directory is removed after.
func TestAnAllowedRunRunsItsProgramWithParamsOnStdinAndAFixedEnvironment(t *testing.T) {
	def := mtfixture.Script(name, "#!/bin/sh\necho \"argc=$# cwd=$(pwd)\"\ncat lib/data.txt\nprintf 'stdin='\ncat\necho\nls -ld . | cut -c1-10\n", nil)
	f := &fetcher{archives: map[string][]byte{def.Digest: def.Archive}}
	dir := t.TempDir()
	a := newAgent(t, dir, f)
	r := screenAndRun(t, a, mtfixture.Trust(3, mtfixture.Allowed{Name: name, Digest: def.Digest, IDs: []string{machine}}), delivery(def, map[string]any{"sandbox": "web-1"}, "nonce-0000000000000001"))
	if !r.OK || r.Exit == nil || *r.Exit != 0 || r.Refused != nil || r.Error != "" || r.Record == nil {
		t.Fatalf("%+v", r)
	}
	if r.Nonce != "nonce-0000000000000001" || r.Definition == nil || r.Definition.Name != name || r.Definition.Digest != def.Digest || !strings.HasPrefix(r.RunID, "sha256:") {
		t.Errorf("not named: %+v", r)
	}
	lines := strings.Split(r.Output, "\n")
	work := strings.TrimPrefix(strings.Fields(lines[0])[1], "cwd=")
	if lines[0] != "argc=0 cwd="+work || !strings.Contains(work, "/work/run-") { // macOS shows a temporary directory under /private
		t.Errorf("argv or cwd: %q", lines[0])
	}
	if lines[1] != "data" || lines[2] != `stdin={"sandbox":"web-1"}` || lines[3] != "drwx------" {
		t.Errorf("output: %q", r.Output)
	}
	if len(r.Record.Argv) != 1 || !strings.HasSuffix(r.Record.Argv[0], "/run") {
		t.Errorf("record: %+v", r.Record)
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, "work")); len(entries) != 0 {
		t.Errorf("the work directory was left: %v", entries)
	}
}

// What the program is given, exactly: the spec handed to the runner.
func TestTheProgramIsGivenExactlyItsEntrypointEnvironmentLimitsAndStdin(t *testing.T) {
	def := mtfixture.Script(name, "#!/bin/sh\n", func(d map[string]any) { d["timeoutSeconds"] = 7; d["outputMaxBytes"] = 5 })
	f := &fetcher{archives: map[string][]byte{def.Digest: def.Archive}}
	a := newAgent(t, t.TempDir(), f)
	var got cmdrec.Spec
	a.Exec = func(_ context.Context, s cmdrec.Spec) cmdrec.Output {
		got = s
		return cmdrec.Output{Stdout: []byte("abcdefgh"), StdoutBytes: 100, Exit: 3}
	}
	t.Setenv("AGENT_SECRET_FOR_TEST", "s3cret")
	r := screenAndRun(t, a, mtfixture.Trust(1, mtfixture.Allowed{Name: name, Digest: def.Digest}), delivery(def, map[string]any{"sandbox": "a-b"}, "nonce-0000000000000002"))
	if len(got.Argv) != 1 || got.Argv[0] != filepath.Join(got.Dir, "run") || strings.Join(got.Env, " ") != "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C" ||
		got.Timeout != 7*time.Second || got.MaxStdout != 5 || string(got.Stdin) != `{"sandbox":"a-b"}` || !got.KillGroup || got.Combined {
		t.Errorf("spec: %+v", got)
	}
	if r.OK || *r.Exit != 3 || r.Output != "abcde" || !r.OutputTruncated || r.Record.Exit != 3 || r.Record.StdoutBytes != 100 {
		t.Errorf("report: %+v", r)
	}
}

// A program past its definition's time limit is stopped and reported as such; what it prints beyond outputMaxBytes is cut.
func TestTheTimeLimitAndTheOutputCapHold(t *testing.T) {
	slow := mtfixture.Script(name, "#!/bin/sh\necho started\nsleep 30\n", func(d map[string]any) { d["timeoutSeconds"] = 1 })
	loud := mtfixture.Script("container-management/loud", "#!/bin/sh\nhead -c 100000 /dev/zero | tr '\\0' x\n", func(d map[string]any) { d["outputMaxBytes"] = 10 })
	f := &fetcher{archives: map[string][]byte{slow.Digest: slow.Archive, loud.Digest: loud.Archive}}
	a := newAgent(t, t.TempDir(), f)
	trust := mtfixture.Trust(1, mtfixture.Allowed{Name: name, Digest: slow.Digest}, mtfixture.Allowed{Name: loud.Name, Digest: loud.Digest})
	start := time.Now()
	r := screenAndRun(t, a, trust, delivery(slow, nil, "nonce-0000000000000003"))
	if r.OK || *r.Exit != -1 || !r.Record.TimedOut || time.Since(start) > 5*time.Second || r.Output != "started\n" {
		t.Errorf("slow: %+v after %v", r, time.Since(start))
	}
	r = screenAndRun(t, a, nil, delivery(loud, nil, "nonce-0000000000000004"))
	if !r.OK || r.Output != "xxxxxxxxxx" || !r.OutputTruncated || r.Record.StdoutBytes != 100000 {
		t.Errorf("loud: %+v", r)
	}
}

// Every refusal is reported with its code: one whose signature verified names its run; one that did not is named only by the payload's digest.
func TestARefusedRunIsReportedNeverDropped(t *testing.T) {
	def := mtfixture.Script(name, "#!/bin/sh\necho ran\n", nil)
	other := mtfixture.Script(name, "#!/bin/sh\necho other\n", func(d map[string]any) { d["version"] = "2.0.0" })
	f := &fetcher{archives: map[string][]byte{def.Digest: def.Archive, other.Digest: other.Archive}}
	a := newAgent(t, t.TempDir(), f)
	ran := false
	a.Exec = func(context.Context, cmdrec.Spec) cmdrec.Output { ran = true; return cmdrec.Output{} }
	trust := mtfixture.Trust(1, mtfixture.Allowed{Name: name, Digest: def.Digest})

	r := screenAndRun(t, a, trust, delivery(other, nil, "nonce-0000000000000005"))
	if r.Refused == nil || r.Refused.Code != machinetasks.NotAllowed || r.Nonce != "nonce-0000000000000005" || r.Definition.Digest != other.Digest || f.fetches != 0 {
		t.Errorf("not allowed: %+v (fetches %d)", r, f.fetches)
	}

	tampered := delivery(def, nil, "nonce-0000000000000006")
	var env map[string]string
	_ = json.Unmarshal(tampered.RunEnvelope, &env)
	env["signature"] = strings.Repeat("A", 86) // 64 bytes, canonically spelled, not the signature
	tampered.RunEnvelope, _ = json.Marshal(env)
	r = screenAndRun(t, a, nil, tampered)
	if r.Refused == nil || r.Refused.Code != machinetasks.RunSignature || r.Nonce != "" || r.Definition != nil || !strings.HasPrefix(r.RunID, "sha256:") {
		t.Errorf("bad signature: %+v", r)
	}

	r = screenAndRun(t, a, nil, client.MachineTaskRun{RunEnvelope: json.RawMessage(`"hello"`)})
	if r.Refused == nil || r.Refused.Code != machinetasks.RunMalformed || r.RunID != "" {
		t.Errorf("malformed: %+v", r)
	}

	// A hostile parameter is refused by the definition's schema after the fetch, and nothing runs.
	r = screenAndRun(t, a, nil, delivery(def, map[string]any{"sandbox": "web-1; reboot"}, "nonce-0000000000000007"))
	if r.Refused == nil || r.Refused.Code != machinetasks.ParamsInvalid || ran {
		t.Errorf("hostile params: %+v ran=%v", r, ran)
	}
	r = screenAndRun(t, a, nil, delivery(def, map[string]any{"command": "rm -rf /"}, "nonce-0000000000000008"))
	if r.Refused == nil || r.Refused.Code != machinetasks.ParamsInvalid || ran {
		t.Errorf("extra param: %+v ran=%v", r, ran)
	}

	// Without any trust file, nothing runs.
	b := newAgent(t, t.TempDir(), f)
	if r := screenAndRun(t, b, nil, delivery(def, nil, "nonce-0000000000000009")); r.Refused == nil || r.Refused.Code != machinetasks.TrustMalformed {
		t.Errorf("no trust: %+v", r)
	}
}

// A definition that names needs is refused: this agent stages none yet.
func TestADefinitionWithNeedsIsRefused(t *testing.T) {
	def := mtfixture.Script(name, "#!/bin/sh\n", func(d map[string]any) { d["needs"] = []string{"oci-saas-runtime"} })
	a := newAgent(t, t.TempDir(), &fetcher{archives: map[string][]byte{def.Digest: def.Archive}})
	a.Exec = func(context.Context, cmdrec.Spec) cmdrec.Output { t.Fatal("ran"); return cmdrec.Output{} }
	r := screenAndRun(t, a, mtfixture.Trust(1, mtfixture.Allowed{Name: name, Digest: def.Digest}), delivery(def, nil, "nonce-0000000000000010"))
	if r.Refused == nil || r.Refused.Code != NeedsUnsupported || r.Refused.Reason != "needs not supported by this agent yet: oci-saas-runtime" {
		t.Errorf("%+v", r)
	}
}

// The trust file kept only moves forward, across restarts: an older one is not kept, and a check-in that carries one has its runs refused.
func TestTheTrustFileNeverRollsBack(t *testing.T) {
	def := mtfixture.Script(name, "#!/bin/sh\n", nil)
	dir := t.TempDir()
	a := newAgent(t, dir, &fetcher{})
	if err := a.OfferTrust(mtfixture.Trust(5, mtfixture.Allowed{Name: name, Digest: def.Digest})); err != nil {
		t.Fatal(err)
	}
	restarted := newAgent(t, dir, &fetcher{})
	var refusal *machinetasks.Refusal
	if err := restarted.OfferTrust(mtfixture.Trust(4)); !errors.As(err, &refusal) || refusal.Code != machinetasks.TrustRollback {
		t.Fatalf("older: %v", err)
	}
	if restarted.TrustVersion() != 5 {
		t.Errorf("version %d", restarted.TrustVersion())
	}
	if _, r := restarted.Screen(delivery(def, nil, "nonce-0000000000000011"), mtfixture.Trust(4), now); r == nil || r.Refused.Code != machinetasks.TrustRollback {
		t.Errorf("a run with an older trust file: %+v", r)
	}
	// Without a trust file in the check-in, the kept one is used.
	if job, r := restarted.Screen(delivery(def, nil, "nonce-0000000000000011"), nil, now); job == nil {
		t.Errorf("the kept trust file is not used: %+v", r)
	}
	// One not signed by a trusted platform key is never kept.
	forged := mtfixture.Envelope(mtfixture.Key("stranger"), machinetasks.DomainTrust, []byte(`{}`))
	if err := restarted.OfferTrust(forged); !errors.As(err, &refusal) || refusal.Code != machinetasks.TrustUnknownKey {
		t.Errorf("forged: %v", err)
	}
	if err := restarted.OfferTrust(mtfixture.Trust(6)); err != nil || restarted.TrustVersion() != 6 {
		t.Errorf("newer: %v %d", err, restarted.TrustVersion())
	}
}

// A run that ran is never run again, even by an agent that has restarted since.
func TestANonceIsNeverAcceptedTwiceAcrossRestarts(t *testing.T) {
	def := mtfixture.Script(name, "#!/bin/sh\n", nil)
	f := &fetcher{archives: map[string][]byte{def.Digest: def.Archive}}
	dir := t.TempDir()
	a := newAgent(t, dir, f)
	runs := 0
	a.Exec = func(context.Context, cmdrec.Spec) cmdrec.Output { runs++; return cmdrec.Output{} }
	d := delivery(def, nil, "nonce-0000000000000012")
	if r := screenAndRun(t, a, mtfixture.Trust(1, mtfixture.Allowed{Name: name, Digest: def.Digest}), d); !r.OK {
		t.Fatalf("%+v", r)
	}
	restarted := newAgent(t, dir, f)
	restarted.Exec = a.Exec
	if r := screenAndRun(t, restarted, nil, d); r.Refused == nil || r.Refused.Code != machinetasks.RunReplayed || r.Nonce != "nonce-0000000000000012" {
		t.Errorf("replay: %+v", r)
	}
	if runs != 1 {
		t.Errorf("ran %d times", runs)
	}
	// A nonce store that cannot be read refuses every run as replayed.
	if err := os.WriteFile(filepath.Join(dir, noncesFile), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := screenAndRun(t, restarted, nil, delivery(def, nil, "nonce-0000000000000013")); r.Refused == nil || r.Refused.Code != machinetasks.RunReplayed {
		t.Errorf("damaged store: %+v", r)
	}
}

// A definition that cannot be fetched is reported as not run, and its nonce is not used, so the same run can still run when delivered again.
func TestAFetchFailureIsReportedAndLeavesTheRunUnused(t *testing.T) {
	def := mtfixture.Script(name, "#!/bin/sh\n", nil)
	f := &fetcher{archives: map[string][]byte{def.Digest: def.Archive}, fail: errors.New("connection refused")}
	a := newAgent(t, t.TempDir(), f)
	a.Exec = func(context.Context, cmdrec.Spec) cmdrec.Output { return cmdrec.Output{} }
	d := delivery(def, nil, "nonce-0000000000000014")
	r := screenAndRun(t, a, mtfixture.Trust(1, mtfixture.Allowed{Name: name, Digest: def.Digest}), d)
	if r.OK || r.Refused != nil || !strings.Contains(r.Error, "could not fetch the definition "+def.Digest+": connection refused") || r.Nonce == "" || r.Exit != nil {
		t.Fatalf("%+v", r)
	}
	f.fail = nil
	if r := screenAndRun(t, a, nil, d); !r.OK {
		t.Errorf("delivered again: %+v", r)
	}
	// An archive that is not the digest is refused, whoever served it.
	f.archives[def.Digest] = append(append([]byte(nil), def.Archive...), 0)
	b := newAgent(t, t.TempDir(), f)
	if r := screenAndRun(t, b, mtfixture.Trust(1, mtfixture.Allowed{Name: name, Digest: def.Digest}), delivery(def, nil, "nonce-0000000000000015")); r.Refused == nil || r.Refused.Code != machinetasks.DigestMismatch {
		t.Errorf("tampered archive: %+v", r)
	}
}

// A verified archive is kept by digest and used again without a fetch; a cached file that no longer has its digest is fetched again.
func TestAVerifiedArchiveIsCachedByDigest(t *testing.T) {
	def := mtfixture.Script(name, "#!/bin/sh\n", nil)
	f := &fetcher{archives: map[string][]byte{def.Digest: def.Archive}}
	dir := t.TempDir()
	a := newAgent(t, dir, f)
	a.Exec = func(context.Context, cmdrec.Spec) cmdrec.Output { return cmdrec.Output{} }
	trust := mtfixture.Trust(1, mtfixture.Allowed{Name: name, Digest: def.Digest})
	for i, nonce := range []string{"nonce-0000000000000016", "nonce-0000000000000017"} {
		if r := screenAndRun(t, a, trust, delivery(def, nil, nonce)); !r.OK {
			t.Fatalf("run %d: %+v", i, r)
		}
	}
	if f.fetches != 1 {
		t.Errorf("fetched %d times", f.fetches)
	}
	path := filepath.Join(dir, cacheDir, strings.TrimPrefix(def.Digest, "sha256:"))
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("cache file: %v %v", info, err)
	}
	_ = os.WriteFile(path, []byte("changed"), 0o600)
	if r := screenAndRun(t, a, nil, delivery(def, nil, "nonce-0000000000000018")); !r.OK || f.fetches != 2 {
		t.Errorf("after the cache changed: %+v, %d fetches", r, f.fetches)
	}
}

// The cache stays within its size, removing the least recently used archives first.
func TestTheCacheStaysWithinItsSize(t *testing.T) {
	a := &Agent{Dir: t.TempDir(), CacheMaxBytes: 5000}
	var digests []string
	for i := 0; i < 3; i++ {
		d := mtfixture.Script(name, "#!/bin/sh\n"+strings.Repeat("#", i)+"\n", nil)
		digests = append(digests, d.Digest)
		if err := a.cache(d.Digest, d.Archive); err != nil { // each is 2560 bytes: two fit
			t.Fatal(err)
		}
		old := now.Add(time.Duration(i-10) * time.Minute)
		_ = os.Chtimes(filepath.Join(a.Dir, cacheDir, strings.TrimPrefix(d.Digest, "sha256:")), old, old)
	}
	if _, ok := a.cached(digests[0], now); ok {
		t.Error("the oldest was kept")
	}
	if _, ok := a.cached(digests[2], now); !ok {
		t.Error("the newest was removed")
	}
	if err := a.cache(digests[0], []byte("not it")); err == nil {
		t.Error("cached bytes that are not their digest")
	}
}

// The version the check-in sends is the highest accepted: 0 before any, and it stays after an older one is refused.
func TestTrustVersionIsTheHighestAccepted(t *testing.T) {
	a := newAgent(t, t.TempDir(), &fetcher{})
	if a.TrustVersion() != 0 {
		t.Fatalf("before any: %d", a.TrustVersion())
	}
	_ = a.OfferTrust(mtfixture.Trust(9))
	_ = a.OfferTrust(mtfixture.Trust(8))
	if a.TrustVersion() != 9 {
		t.Errorf("%d", a.TrustVersion())
	}
}
