package observe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// runtimeNode is a machine with the runtime binary whose `leftovers` answers with out and err.
func runtimeNode(out string, err error) Collector {
	c := trustNode(goodAnswers(), nil)
	c.Run = func(_ context.Context, name string, args ...string) (string, error) {
		if name != RuntimeBinary || strings.Join(args, " ") != "--root "+RuntimeRoot+" leftovers" {
			return "", errors.New("unexpected command")
		}
		return out, err
	}
	c.FileExists = func(path string) bool { return path == RuntimeBinary || path == GuestArtifactsBinary }
	c.ReadBundleRecord = func() (string, error) { return strings.Repeat("ab", 32), nil }
	return c
}

// A machine with the runtime binary whose leftovers cannot be read says why, sends no list (an unknown list is not an empty one), and still
// sends what does not depend on leftovers.
func TestARuntimeNodeWhoseLeftoversFailSaysWhyAndSendsTheRest(t *testing.T) {
	long := strings.Repeat("y", 400)
	cases := []struct {
		name, out string
		err       error
		want      string
	}{
		{"exit", "", &RunError{Exit: 2, Stderr: "starting\nError: cannot open /var/lib/oci-saas/state: Permission denied\n", Err: errors.New("exit status 2")},
			"exit 2: Error: cannot open /var/lib/oci-saas/state: Permission denied"},
		{"exit no stderr", "", &RunError{Exit: 1, Err: errors.New("exit status 1")}, "exit 1"},
		{"control chars", "", &RunError{Exit: 3, Stderr: "bad\tvalue\x1b[0m", Err: errors.New("exit status 3")}, "exit 3: bad value [0m"},
		{"could not run", "", &RunError{Exit: -1, Err: errors.New("fork/exec /usr/local/bin/oci-saas: exec format error")},
			"could not run: fork/exec /usr/local/bin/oci-saas: exec format error"},
		{"plain error", "", errors.New("context deadline exceeded"), "could not run: context deadline exceeded"},
		{"not json", "usage: oci-saas [--root DIR] <command>\n", nil, "output was not the expected JSON: usage: oci-saas [--root DIR] <command>"},
		{"no leftovers key", `{"supervisors":[]}`, nil, `output was not the expected JSON: {"supervisors":[]}`},
		{"long output", long, nil, "output was not the expected JSON: " + long[:200]},
		{"long stderr", "", &RunError{Exit: 1, Stderr: long, Err: errors.New("exit status 1")}, ("exit 1: " + long)[:300]},
	}
	for _, tc := range cases {
		d, v, err := runtimeNode(tc.out, tc.err).Collect(context.Background(), Runtime)
		if err != nil || d == nil || !versionOK.MatchString(v) {
			t.Fatalf("%s: %v %q %v", tc.name, d, v, err)
		}
		b, _ := json.Marshal(d)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		if m["leftoversError"] != tc.want {
			t.Errorf("%s: leftoversError %q, want %q", tc.name, m["leftoversError"], tc.want)
		}
		if _, has := m["leftoverSupervisors"]; has {
			t.Errorf("%s: sent a list: %s", tc.name, b)
		}
		if m["bundleSha256"] != strings.Repeat("ab", 32) || m["trust"] == nil {
			t.Errorf("%s: the rest was not sent: %s", tc.name, b)
		}
	}
}

// The error is in the version: the same error is sent once, a different one (or recovery) is sent again.
func TestTheRuntimeVersionMovesWithTheLeftoversError(t *testing.T) {
	ver := func(c Collector) string { _, v, _ := c.Collect(context.Background(), Runtime); return v }
	exit2 := &RunError{Exit: 2, Stderr: "Permission denied", Err: errors.New("exit status 2")}
	v0 := ver(runtimeNode("", exit2))
	if v := ver(runtimeNode("", exit2)); v != v0 {
		t.Error("the same error moved the version")
	}
	if v := ver(runtimeNode("", &RunError{Exit: 2, Stderr: "No such file", Err: errors.New("exit status 2")})); v == v0 {
		t.Error("a different error did not move the version")
	}
	if v := ver(runtimeNode(`{"leftovers":[]}`, nil)); v == v0 {
		t.Error("recovering did not move the version")
	}
}

// A machine without the runtime binary sends nothing, whatever leftovers did.
func TestAMachineWithoutTheRuntimeBinarySendsNoRuntimeObservation(t *testing.T) {
	for _, err := range []error{&RunError{Exit: -1, Err: errors.New("fork/exec /usr/local/bin/oci-saas: no such file or directory")}, errors.New("no runtime")} {
		c := runtimeNode("", err)
		c.FileExists = func(string) bool { return false }
		if d, _, _ := c.Collect(context.Background(), Runtime); d != nil {
			t.Errorf("sent %v", d)
		}
	}
}

// When leftovers answers, the observation has the list as before (empty when none), no leftoversError, the document leftovers printed and the
// record of the run.
func TestTheRuntimeObservationWhenLeftoversAnswers(t *testing.T) {
	c := Collector{Run: func(context.Context, string, ...string) (string, error) { return `{"leftovers":[]}`, nil }}
	d, _, _ := c.Collect(context.Background(), Runtime)
	b, _ := json.Marshal(d)
	want := `{"leftoversRaw":{"leftovers":[]},"commands":[{"argv":["/usr/local/bin/oci-saas","--root","/var/lib/oci-saas/state","leftovers"],"exit":0,"durationMs":0,"timedOut":false,"stdoutBytes":16,"stderrTail":""}],"leftoverSupervisors":[]}`
	if string(b) != want {
		t.Errorf("got %s", b)
	}
	c.Run = func(context.Context, string, ...string) (string, error) {
		return `{"leftovers":[{"pid":9},{"pid":4}]}`, nil
	}
	d, _, _ = c.Collect(context.Background(), Runtime)
	if f := d.(RuntimeFacts); fmt.Sprint(f.LeftoverSupervisors) != "[4 9]" || string(f.LeftoversRaw) != `{"leftovers":[{"pid":9},{"pid":4}]}` {
		t.Errorf("got %+v", f)
	}
}

// What leftovers printed is passed through whole (what oci-saas adds beside the list included), compacted; a document that is not a JSON
// object or is larger than 32 KiB is left out, and the list is still read from one that is only too large.
func TestLeftoversOutputIsPassedThroughWhole(t *testing.T) {
	raw := func(out string) RuntimeFacts {
		d, _, _ := runtimeNode(out, nil).Collect(context.Background(), Runtime)
		return d.(RuntimeFacts)
	}
	f := raw("{\n  \"leftovers\": [{\"pid\": 7}],\n  \"complete\": false,\n  \"errors\": [\"pid 12 is in uninterruptible sleep (D)\"]\n}\n")
	if string(f.LeftoversRaw) != `{"leftovers":[{"pid":7}],"complete":false,"errors":["pid 12 is in uninterruptible sleep (D)"]}` || fmt.Sprint(f.LeftoverSupervisors) != "[7]" {
		t.Errorf("got %s %v", f.LeftoversRaw, f.LeftoverSupervisors)
	}
	big := `{"leftovers":[{"pid":3}],"errors":["` + strings.Repeat("e", 32<<10) + `"]}`
	f = raw(big)
	if f.LeftoversRaw != nil || fmt.Sprint(f.LeftoverSupervisors) != "[3]" || f.Commands[0].StdoutBytes != int64(len(big)) {
		t.Errorf("a document over 32 KiB: raw %d bytes, list %v, record %+v", len(f.LeftoversRaw), f.LeftoverSupervisors, f.Commands[0])
	}
	// exactly the cap is kept
	edge := `{"leftovers":[],"pad":"` + strings.Repeat("p", 32<<10-len(`{"leftovers":[],"pad":""}`)) + `"}`
	if f = raw(edge); len(f.LeftoversRaw) != 32<<10 {
		t.Errorf("a document of exactly 32 KiB: %d bytes", len(f.LeftoversRaw))
	}
	for _, out := range []string{"usage: oci-saas", `[{"pid":1}]`, `{"leftovers":[`} {
		if f = raw(out); f.LeftoversRaw != nil {
			t.Errorf("%q passed through as %s", out, f.LeftoversRaw)
		}
	}
	// a document without the list is passed through (it says what the runtime did print) and is still an error
	if f = raw(`{"errors":["the scan failed: a panic"]}`); string(f.LeftoversRaw) != `{"errors":["the scan failed: a panic"]}` || f.LeftoversError == "" {
		t.Errorf("got %+v", f)
	}
}

// Each command the observation ran is recorded: leftovers, then the two trust reads, with how each ended.
func TestTheRuntimeObservationRecordsEachCommand(t *testing.T) {
	c := runtimeNode("", &RunError{Exit: 2, Stderr: "loading\nError: cannot open state\x1b[0m\n", Err: errors.New("exit status 2")})
	d, _, _ := c.Collect(context.Background(), Runtime)
	f := d.(RuntimeFacts)
	if len(f.Commands) != 3 {
		t.Fatalf("records: %+v", f.Commands)
	}
	l := f.Commands[0]
	if strings.Join(l.Argv, " ") != "/usr/local/bin/oci-saas --root /var/lib/oci-saas/state leftovers" || l.Exit != 2 || l.TimedOut || l.StderrTail != "loading\nError: cannot open state [0m\n" {
		t.Errorf("leftovers record %+v", l)
	}
	for i, keys := range []string{TrustArtifactsKeys, TrustPolicyKeys} {
		r := f.Commands[i+1]
		if r.Argv[0] != GuestArtifactsBinary || r.Argv[4] != keys || r.Exit != 0 || r.StdoutBytes == 0 {
			t.Errorf("trust record %d: %+v", i, r)
		}
	}
	c = runtimeNode("", &RunError{Exit: -1, TimedOut: true, Err: errors.New("stopped after 30s")})
	d, _, _ = c.Collect(context.Background(), Runtime)
	if r := d.(RuntimeFacts).Commands[0]; !r.TimedOut || r.Exit != -1 {
		t.Errorf("a leftovers that timed out: %+v", r)
	}
	// a machine without guest-artifacts records leftovers only
	c = runtimeNode(`{"leftovers":[]}`, nil)
	c.FileExists = func(path string) bool { return path == RuntimeBinary }
	d, _, _ = c.Collect(context.Background(), Runtime)
	if n := len(d.(RuntimeFacts).Commands); n != 1 {
		t.Errorf("%d records without guest-artifacts", n)
	}
}

// The version follows what the commands said and how they ended, not how long they took: an unchanged result is not resent every time.
func TestTheRuntimeVersionIgnoresHowLongTheCommandsTook(t *testing.T) {
	ver := func(c Collector) string { _, v, _ := c.Collect(context.Background(), Runtime); return v }
	tick := time.Unix(1764374401, 0)
	c := runtimeNode(`{"leftovers":[],"complete":true,"errors":[]}`, nil)
	c.Now = func() time.Time { tick = tick.Add(1234 * time.Millisecond); return tick }
	v0 := ver(c)
	if d, _, _ := c.Collect(context.Background(), Runtime); d.(RuntimeFacts).Commands[0].DurationMs != 1234 {
		t.Errorf("duration %+v", d.(RuntimeFacts).Commands[0])
	}
	if v := ver(c); v != v0 {
		t.Error("the time taken moved the version")
	}
	if v := ver(runtimeNode(`{"leftovers":[],"complete":false,"errors":["the scan of /proc did not finish within 20s"]}`, nil)); v == v0 {
		t.Error("what leftovers said beside the list did not move the version")
	}
	a := runtimeNode("", &RunError{Exit: 1, Stderr: "one\nlast", Err: errors.New("exit status 1")})
	b := runtimeNode("", &RunError{Exit: 1, Stderr: "two\nlast", Err: errors.New("exit status 1")})
	if ver(a) == ver(b) {
		t.Error("a different stderr did not move the version")
	}
}

// The real runner reports a failing command's exit code and the tail of its stderr, and -1 for one it could not start.
func TestTheRealRunReportsExitAndStderrTail(t *testing.T) {
	_, err := realRun(context.Background(), "/bin/sh", "-c", "head -c 10000 /dev/zero | tr '\\0' a >&2; echo >&2; echo last line >&2; exit 5")
	var re *RunError
	if !errors.As(err, &re) || re.Exit != 5 || len(re.Stderr) != maxRunStderr || lastLine([]byte(re.Stderr)) != "last line" {
		t.Fatalf("got %#v", err)
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		t.Error("the exec error is not wrapped")
	}
	_, err = realRun(context.Background(), "/nonexistent/oci-saas")
	if !errors.As(err, &re) || re.Exit != -1 {
		t.Errorf("got %#v", err)
	}
}
