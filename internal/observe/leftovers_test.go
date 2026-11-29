package observe

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"testing"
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

// When leftovers answers, the observation is as before: the list (empty when none), no leftoversError, and the same version as an agent
// before this change sent for the same facts.
func TestTheRuntimeObservationIsUnchangedWhenLeftoversAnswers(t *testing.T) {
	c := Collector{Run: func(context.Context, string, ...string) (string, error) { return `{"leftovers":[]}`, nil }}
	d, v, _ := c.Collect(context.Background(), Runtime)
	b, _ := json.Marshal(d)
	if string(b) != `{"leftoverSupervisors":[]}` {
		t.Errorf("got %s", b)
	}
	// the version an agent before leftoversError computed for no leftovers and no bundle: sha256("|")
	if v != "r"+"cbe5cfdf7c21" {
		t.Errorf("version %s", v)
	}
	c.Run = func(context.Context, string, ...string) (string, error) {
		return `{"leftovers":[{"pid":9},{"pid":4}]}`, nil
	}
	d, _, _ = c.Collect(context.Background(), Runtime)
	if b, _ := json.Marshal(d); string(b) != `{"leftoverSupervisors":[4,9]}` {
		t.Errorf("got %s", b)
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
