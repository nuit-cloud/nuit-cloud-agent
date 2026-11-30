package cmdrec

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// A failing command is recorded with its exit status, the size of what it printed and the cleaned end of its stderr; what is kept of stdout is capped.
func TestTheRealRunnerRecordsAFailingCommand(t *testing.T) {
	argv := []string{"/bin/sh", "-c", "head -c 100000 /dev/zero | tr '\\0' x; head -c 5000 /dev/zero | tr '\\0' e >&2; printf 'bad\\033[0m\\tend\\n' >&2; exit 3"}
	o := Run(context.Background(), Spec{Argv: argv, Env: []string{"PATH=/usr/bin:/bin"}, Dir: "/", MaxStdout: 10})
	var ee *exec.ExitError
	if o.Exit != 3 || !errors.As(o.Err, &ee) || o.TimedOut || len(o.Stdout) != 11 || o.StdoutBytes != 100000 {
		t.Fatalf("%+v", o)
	}
	r := Build(argv, o)
	if r.Exit != 3 || r.StdoutBytes != 100000 || len(r.StderrTail) != MaxStderrTail || !strings.HasSuffix(r.StderrTail, "bad [0m end\n") || strings.Join(r.Argv, " ") != strings.Join(argv, " ") {
		t.Errorf("%+v", r)
	}
}

// A command past its time limit is stopped and recorded as timed out with exit -1; one that cannot start is exit -1, not timed out.
func TestTheRealRunnerStopsAtTheTimeLimitAndRecordsIt(t *testing.T) {
	start := time.Now()
	o := Run(context.Background(), Spec{Argv: []string{"/bin/sh", "-c", "echo started; sleep 10"}, Timeout: 100 * time.Millisecond})
	if !o.TimedOut || o.Exit != -1 || o.Err == nil || !strings.Contains(o.Err.Error(), "stopped after 100ms") || time.Since(start) > 5*time.Second {
		t.Fatalf("%+v", o)
	}
	if r := Build([]string{"x"}, o); !r.TimedOut || r.Exit != -1 || r.DurationMs < 100 {
		t.Errorf("%+v", r)
	}
	o = Run(context.Background(), Spec{Argv: []string{"/nonexistent/program"}})
	if o.Exit != -1 || o.TimedOut || o.Err == nil {
		t.Errorf("%+v", o)
	}
}

// Combined keeps both streams in Stdout and still keeps stderr's tail on its own.
func TestCombinedKeepsBothStreams(t *testing.T) {
	o := Run(context.Background(), Spec{Argv: []string{"/bin/sh", "-c", "echo out; echo err >&2"}, Combined: true})
	if o.Exit != 0 || o.Err != nil || !strings.Contains(string(o.Stdout), "out") || !strings.Contains(string(o.Stdout), "err") || string(o.Stderr) != "err\n" {
		t.Errorf("%+v", o)
	}
}

// The environment is exactly what the caller names.
func TestTheEnvironmentIsExactlyTheCallers(t *testing.T) {
	t.Setenv("AGENT_SECRET_FOR_TEST", "s3cret")
	o := Run(context.Background(), Spec{Argv: []string{"/usr/bin/env"}, Env: []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}})
	if strings.Contains(string(o.Stdout), "s3cret") || !strings.Contains(string(o.Stdout), "LC_ALL=C") {
		t.Errorf("env: %s", o.Stdout)
	}
}

func TestHeadTailKeepsTheStartAndTheEndWithinTheLimit(t *testing.T) {
	if got := HeadTail([]byte("short"), 10); got != "short" {
		t.Errorf("%q", got)
	}
	b := []byte("START" + strings.Repeat("é", 50000) + "END")
	got := HeadTail(b, 1000)
	if len(got) > 1000 || !strings.HasPrefix(got, "START") || !strings.HasSuffix(got, "END") || !strings.Contains(got, "bytes left out") || !utf8.ValidString(got) {
		t.Errorf("%d %q", len(got), got[:40])
	}
}

func TestTheKeyLeavesOutTimeAndSize(t *testing.T) {
	a := Record{Argv: []string{"a"}, Exit: 1, DurationMs: 5, StdoutBytes: 10, StderrTail: "x"}
	b := a
	b.DurationMs, b.StdoutBytes = 900, 11
	if a.Key() != b.Key() {
		t.Error("duration or size moved the key")
	}
	b.Exit = 2
	if a.Key() == b.Key() {
		t.Error("exit did not move the key")
	}
	b = a
	b.StderrTail = "y"
	if a.Key() == b.Key() {
		t.Error("stderr did not move the key")
	}
}

// A line filter keeps only the lines it accepts, and of those the last ones within the limit, while counting everything printed.
func TestALineFilterKeepsTheLastMatchingLines(t *testing.T) {
	script := "i=0; while [ $i -lt 2000 ]; do echo \"line $i other\"; echo \"line $i abc123\"; i=$((i+1)); done; printf 'tail abc123'"
	o := Run(context.Background(), Spec{Argv: []string{"/bin/sh", "-c", script}, MaxStdout: 100, LineFilter: func(l []byte) bool { return strings.Contains(string(l), "abc123") }})
	if o.Exit != 0 || o.StdoutBytes < 30000 || len(o.Stdout) > 100 {
		t.Fatalf("%d %d %q", o.Exit, o.StdoutBytes, o.Stdout)
	}
	if strings.Contains(string(o.Stdout), "other") || !strings.HasSuffix(string(o.Stdout), "line 1999 abc123\ntail abc123\n") {
		t.Errorf("%q", o.Stdout)
	}
}

// Stdin is handed to the program; KillGroup stops what the program started too, so nothing outlives its time limit.
func TestStdinIsHandedOverAndKillGroupStopsChildren(t *testing.T) {
	o := Run(context.Background(), Spec{Argv: []string{"/bin/cat"}, Stdin: []byte(`{"a":1}`)})
	if o.Exit != 0 || string(o.Stdout) != `{"a":1}` {
		t.Fatalf("%+v", o)
	}
	o = Run(context.Background(), Spec{Argv: []string{"/bin/cat"}})
	if o.Exit != 0 || len(o.Stdout) != 0 {
		t.Fatalf("no stdin: %+v", o)
	}
	start := time.Now()
	// The child keeps stdout open; without the group it would hold the pipe until WaitDelay and keep running after.
	o = Run(context.Background(), Spec{Argv: []string{"/bin/sh", "-c", "sleep 30 & sleep 30"}, Timeout: 200 * time.Millisecond, KillGroup: true})
	if !o.TimedOut || o.Exit != -1 || time.Since(start) > waitDelay {
		t.Fatalf("%+v after %v", o, time.Since(start))
	}
}
