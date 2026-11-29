package observe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// What oci-saas v0.1.3's `guest-artifacts trust status --json` prints (crates/guest-artifacts/src/main.rs, trust_status), for a node whose
// release certificate was renewed by the root (scripts/ops/test-renew-certificates.sh).
const artifactsStatusJSON = `{
  "now": 1764374400,
  "keys": [
    {"fingerprint": "5f1c0e7a9b2d4c6e8f0a1b3c5d7e9f1a2b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e", "role": "root", "not_after": null, "revoked": false}
  ],
  "revoked_keys": [],
  "revoked_versions": [],
  "certificates": [
    {"file": "/etc/oci-saas/artifacts/signer.json", "id": "release-2026-10", "purpose": "guest-artifacts",
     "key": "a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8", "not_before": 1759276800, "not_after": 1765670400,
     "issuers": ["5f1c0e7a9b2d4c6e8f0a1b3c5d7e9f1a2b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e"]}
  ]
}
`

const policyStatusJSON = `{
  "now": 1764374400,
  "keys": [
    {"fingerprint": "0e1d2c3b4a5f6e7d8c9b0a1f2e3d4c5b6a7f8e9d0c1b2a3f4e5d6c7b8a9f0e1d", "role": "root", "not_after": 1793000000, "revoked": false}
  ],
  "revoked_keys": [],
  "revoked_versions": [3],
  "certificates": [
    {"file": "/var/lib/oci-saas/policy/policy.json.cert", "id": "policy-2026-10", "purpose": "policy",
     "key": "1f2e3d4c5b6a7f8e9d0c1b2a3f4e5d6c7b8a9f0e1d2c3b4a5f6e7d8c9b0a1f2e", "not_before": 1759276800, "not_after": 1765670400,
     "issuers": []}
  ]
}
`

type trustCall struct {
	env  []string
	max  int
	name string
	args []string
}

type trustAnswer struct {
	stdout, stderr string
	exit           int
	err            error
}

// trustNode is a Collector for a machine with the runtime and guest-artifacts, answering each status read from answers (by keys file).
func trustNode(answers map[string]trustAnswer, calls *[]trustCall) Collector {
	c := poolNode("")
	c.FileExists = func(path string) bool { return path == GuestArtifactsBinary }
	c.Now = func() time.Time { return time.Unix(1764374401, 0) }
	c.TrustExec = func(ctx context.Context, env []string, max int, name string, args ...string) ([]byte, []byte, int, error) {
		if _, ok := ctx.Deadline(); !ok {
			return nil, nil, 0, errors.New("no time limit")
		}
		if calls != nil {
			*calls = append(*calls, trustCall{env, max, name, args})
		}
		a := answers[args[3]]
		return []byte(a.stdout), []byte(a.stderr), a.exit, a.err
	}
	return c
}

func goodAnswers() map[string]trustAnswer {
	return map[string]trustAnswer{TrustArtifactsKeys: {stdout: artifactsStatusJSON}, TrustPolicyKeys: {stdout: policyStatusJSON}}
}

func trustOf(t *testing.T, c Collector) (map[string]any, string) {
	t.Helper()
	_, v, m := runtimeFacts(t, c)
	tr, _ := m["trust"].(map[string]any)
	return tr, v
}

// The two reads are fixed commands: guest-artifacts by its full path, the keys and certificate files the runtime installs, --json, only
// PATH and LC_ALL=C, a time limit, and nothing that came from the platform.
func TestTrustIsReadWithTheFixedCommandsOnly(t *testing.T) {
	var calls []trustCall
	trustOf(t, trustNode(goodAnswers(), &calls))
	want := [][]string{
		{"trust", "status", "--keys", "/etc/oci-saas/artifacts.pub", "--cert", "/etc/oci-saas/artifacts/signer.json", "--cert-sig", "/etc/oci-saas/artifacts/signer.sig", "--json"},
		{"trust", "status", "--keys", "/etc/oci-saas/policy.pub", "--cert", "/var/lib/oci-saas/policy/policy.json.cert", "--cert-sig", "/var/lib/oci-saas/policy/policy.json.cert.sig", "--json"},
	}
	if len(calls) != 2 {
		t.Fatalf("calls: %v", calls)
	}
	for i, call := range calls {
		if call.name != "/usr/local/bin/guest-artifacts" || strings.Join(call.args, " ") != strings.Join(want[i], " ") {
			t.Errorf("call %d: %s %v", i, call.name, call.args)
		}
		if len(call.env) != 2 || !strings.HasPrefix(call.env[0], "PATH=") || call.env[1] != "LC_ALL=C" {
			t.Errorf("call %d env: %v", i, call.env)
		}
		if call.max != 32<<10 {
			t.Errorf("call %d keeps %d bytes", i, call.max)
		}
	}
}

func TestTrustCarriesBothStatusDocumentsAsGuestArtifactsPrintedThem(t *testing.T) {
	tr, _ := trustOf(t, trustNode(goodAnswers(), nil))
	if tr == nil {
		t.Fatal("no trust")
	}
	if tr["observedAt"] != float64(1764374401) {
		t.Errorf("observedAt: %v", tr["observedAt"])
	}
	if _, has := tr["errors"]; has {
		t.Errorf("errors on success: %v", tr["errors"])
	}
	for name, raw := range map[string]string{"artifacts": artifactsStatusJSON, "policy": policyStatusJSON} {
		var want any
		_ = json.Unmarshal([]byte(raw), &want)
		got, _ := json.Marshal(tr[name])
		wantB, _ := json.Marshal(want)
		if string(got) != string(wantB) {
			t.Errorf("%s: %s, want %s", name, got, wantB)
		}
	}
	a := tr["artifacts"].(map[string]any)["certificates"].([]any)[0].(map[string]any)
	if a["id"] != "release-2026-10" || a["not_after"] != float64(1765670400) {
		t.Errorf("artifacts certificate: %v", a)
	}
}

// A read that fails, prints something that is not a JSON object, or prints too much is left out with a short reason; the other is still sent.
func TestATrustReadThatCannotBeUsedIsAShortErrorAndTheOtherIsStillSent(t *testing.T) {
	long := strings.Repeat("x", 1000)
	cases := []struct {
		name   string
		answer trustAnswer
		want   string
	}{
		{"exit", trustAnswer{stdout: "{}", stderr: "reading keys\n/etc/oci-saas/policy.pub: No such file or directory (os error 2)\n", exit: 1},
			"guest-artifacts exited 1: /etc/oci-saas/policy.pub: No such file or directory (os error 2)"},
		{"not run", trustAnswer{err: errors.New("stopped after 10s")}, "could not run guest-artifacts: stopped after 10s"},
		{"text", trustAnswer{stdout: "keys (/etc/oci-saas/policy.pub):\n  root abc\n"}, "guest-artifacts did not print a JSON object"},
		{"truncated", trustAnswer{stdout: policyStatusJSON[:100]}, "guest-artifacts did not print a JSON object"},
		{"array", trustAnswer{stdout: "[1,2]"}, "guest-artifacts did not print a JSON object"},
		{"empty", trustAnswer{}, "guest-artifacts did not print a JSON object"},
		{"oversize", trustAnswer{stdout: `{"pad":"` + strings.Repeat("a", 32<<10) + `"}`}, fmt.Sprintf("guest-artifacts printed more than %d bytes", 32<<10)},
		{"long stderr", trustAnswer{stderr: long, exit: 2}, ("guest-artifacts exited 2: " + long)[:300]},
	}
	for _, tc := range cases {
		answers := goodAnswers()
		answers[TrustPolicyKeys] = tc.answer
		tr, _ := trustOf(t, trustNode(answers, nil))
		if tr == nil {
			t.Fatalf("%s: no trust", tc.name)
		}
		if _, has := tr["policy"]; has {
			t.Errorf("%s: policy sent: %v", tc.name, tr["policy"])
		}
		if tr["artifacts"] == nil {
			t.Errorf("%s: artifacts missing", tc.name)
		}
		errs, _ := tr["errors"].(map[string]any)
		if errs["policy"] != tc.want {
			t.Errorf("%s: error %q, want %q", tc.name, errs["policy"], tc.want)
		}
		if _, has := errs["artifacts"]; has || len(errs["policy"].(string)) > 300 {
			t.Errorf("%s: errors %v", tc.name, errs)
		}
	}
}

// A machine without guest-artifacts (no Nuit Container Service runtime) has no trust key at all and runs nothing; a machine without the
// runtime reports no runtime observation.
func TestAMachineWithoutTheRuntimeReportsNoTrust(t *testing.T) {
	var calls []trustCall
	c := trustNode(goodAnswers(), &calls)
	c.FileExists = func(string) bool { return false }
	if _, _, m := runtimeFacts(t, c); m["trust"] != nil {
		t.Errorf("trust without guest-artifacts: %v", m["trust"])
	}
	c = trustNode(goodAnswers(), &calls)
	c.Run = func(context.Context, string, ...string) (string, error) { return "", errors.New("no runtime") }
	if d, _, _ := c.Collect(context.Background(), Runtime); d != nil {
		t.Errorf("a machine without the runtime reported %v", d)
	}
	if len(calls) != 0 {
		t.Errorf("ran guest-artifacts: %v", calls)
	}
}

// The version moves when what the trust says moves, not with the time it was read (observedAt, and the documents' own now).
func TestTheRuntimeVersionMovesWithTheTrustNotWithTheTime(t *testing.T) {
	c := trustNode(goodAnswers(), nil)
	_, v0 := trustOf(t, c)
	later := goodAnswers()
	later[TrustArtifactsKeys] = trustAnswer{stdout: strings.Replace(artifactsStatusJSON, `"now": 1764374400`, `"now": 1764378000`, 1)}
	c2 := trustNode(later, nil)
	c2.Now = func() time.Time { return time.Unix(1764378001, 0) }
	if _, v := trustOf(t, c2); v != v0 {
		t.Errorf("version moved with the time: %s -> %s", v0, v)
	}
	renewed := goodAnswers()
	renewed[TrustArtifactsKeys] = trustAnswer{stdout: strings.Replace(artifactsStatusJSON, "1765670400", "1773446400", 1)}
	if _, v := trustOf(t, trustNode(renewed, nil)); v == v0 {
		t.Error("version did not move with a renewed certificate")
	}
	failed := goodAnswers()
	failed[TrustPolicyKeys] = trustAnswer{exit: 1}
	if _, v := trustOf(t, trustNode(failed, nil)); v == v0 {
		t.Error("version did not move when a read failed")
	}
	noTrust := poolNode("")
	if _, v, _ := runtimeFacts(t, noTrust); v == v0 {
		t.Error("version did not move without trust")
	}
}

// The real runner keeps at most max+1 bytes of stdout (enough to tell too much), stderr's tail, the exit code, and stops at the time limit.
func TestTheRealTrustRunnerBoundsWhatItKeeps(t *testing.T) {
	out, errOut, exit, err := realTrustExec(context.Background(), TrustEnv, 10, "/bin/sh", "-c", "printf '%050d' 0; echo first >&2; echo last >&2; exit 3")
	if err != nil || exit != 3 || len(out) != 11 || lastLine(errOut) != "last" {
		t.Errorf("got %q %q %d %v", out, errOut, exit, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, _, _, err := realTrustExec(ctx, TrustEnv, 10, "/bin/sh", "-c", "sleep 5"); err == nil {
		t.Error("a command past its time limit was not stopped")
	}
}
