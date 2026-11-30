// Package cmdrec runs the agent's fixed commands and records each run (nuit-cloud/nuit-cloud#8, nuit-cloud/oci-saas#223), so a command that
// fails, hangs or prints nothing is never silent: what ran (program and arguments, never a secret), how it ended, how long it took, how much it
// printed and the end of what it said on stderr.
//
// Nothing here chooses what runs. Every caller passes a fixed argv it built itself; this package only runs it, with no shell, the environment
// and directory the caller names and a time limit, and keeps a bounded amount of what it printed.
package cmdrec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// MaxStderrTail bounds a record's stderrTail (its last bytes, control characters cleaned).
	MaxStderrTail = 2 << 10
	// rawStderr bounds the raw stderr tail kept in an Output.
	rawStderr = 4 << 10
	// defaultMaxStdout is what is kept of stdout when a Spec does not say.
	defaultMaxStdout = 1 << 20
	// waitDelay is how long a stopped program's pipes are waited on before they are closed (a child it left holding them must not hang the agent).
	waitDelay = 2 * time.Second
)

// Record is one command run, as it is sent to the platform.
type Record struct {
	// Argv is the program and its arguments, exactly as run.
	Argv []string `json:"argv"`
	// Exit is the exit status; -1 when the program never started or was stopped or killed.
	Exit       int   `json:"exit"`
	DurationMs int64 `json:"durationMs"`
	// TimedOut is true when the program was stopped at its time limit.
	TimedOut    bool  `json:"timedOut"`
	StdoutBytes int64 `json:"stdoutBytes"`
	// StderrTail is the last MaxStderrTail bytes of stderr, control characters other than newlines turned into spaces.
	StderrTail string `json:"stderrTail"`
}

// Key is what a record adds to an observation's version: what ran and how it ended, not when or for how long, so an unchanged result is not resent.
func (r Record) Key() string {
	return fmt.Sprintf("%q|%d|%t|%q", r.Argv, r.Exit, r.TimedOut, r.StderrTail)
}

// Spec is one command to run.
type Spec struct {
	// Argv is the program (a full path) and its arguments.
	Argv []string
	// Env is the whole environment; nil is the agent's own.
	Env []string
	// Dir is the working directory; "" is the agent's own.
	Dir string
	// Timeout bounds the run; 0 leaves only the caller's context.
	Timeout time.Duration
	// MaxStdout is how much of stdout is kept (MaxStdout+1 bytes, so a caller can tell there was more); 0 is 1 MiB.
	MaxStdout int
	// Combined keeps stderr in Stdout too, in the order it was written (stderr's tail is still kept on its own).
	Combined bool
	// LineFilter, when set, keeps in Stdout only the stdout lines it accepts, and of those the last MaxStdout bytes (whole lines), so a long
	// log can be searched without holding it. Not with Combined.
	LineFilter func(line []byte) bool
	// Stdin is what the program reads on its standard input; nil is nothing (end of input at once).
	Stdin []byte
	// KillGroup runs the program in a process group of its own and, when it is stopped, stops the whole group, so a program the agent did not
	// write cannot leave children running past its time limit (unix only; elsewhere only the program is stopped).
	KillGroup bool
}

// Output is what a run left.
type Output struct {
	// Stdout is the first MaxStdout+1 bytes of stdout (and of stderr, with Combined).
	Stdout []byte
	// StdoutBytes is how many bytes were printed in all; 0 means len(Stdout) (a stand-in may leave it out).
	StdoutBytes int64
	// Stderr is the raw last 4 KiB of stderr.
	Stderr []byte
	// Exit is the exit status, -1 when the program never started or did not exit on its own.
	Exit     int
	TimedOut bool
	Duration time.Duration
	// Err is nil only when the program exited 0: a non-zero exit is an *exec.ExitError, anything else says why it did not run or was stopped.
	Err error
}

// Exec runs a command; Run is the real one, and tests pass a stand-in.
type Exec func(ctx context.Context, s Spec) Output

// Build is the record of a run.
func Build(argv []string, o Output) Record {
	n := o.StdoutBytes
	if n == 0 {
		n = int64(len(o.Stdout))
	}
	return Record{Argv: append([]string(nil), argv...), Exit: o.Exit, DurationMs: o.Duration.Milliseconds(), TimedOut: o.TimedOut, StdoutBytes: n, StderrTail: Tail(o.Stderr)}
}

// Tail is the last MaxStderrTail bytes of b as valid UTF-8, control characters other than newlines turned into spaces.
func Tail(b []byte) string {
	if len(b) > MaxStderrTail {
		b = b[len(b)-MaxStderrTail:]
	}
	return Clean(string(b))
}

// Clean makes s valid UTF-8 and turns control characters other than newlines into spaces.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
}

// HeadTail is b when it is at most max bytes; otherwise its start and its end with a note of how much was left out between them, at most max
// bytes in all, as valid UTF-8.
func HeadTail(b []byte, max int) string {
	if len(b) <= max {
		return strings.ToValidUTF8(string(b), "�")
	}
	note := fmt.Sprintf("\n… (%d bytes left out) …\n", len(b)-max)
	room := max - len(note)
	if room < 2 {
		return strings.ToValidUTF8(string(b[:max]), "")
	}
	head, tail := b[:room/2], b[len(b)-(room-room/2):]
	for len(head) > 0 && !utf8.Valid(head) {
		head = head[:len(head)-1]
	}
	for len(tail) > 0 && !utf8.RuneStart(tail[0]) {
		tail = tail[1:]
	}
	return strings.ToValidUTF8(string(head), "") + note + strings.ToValidUTF8(string(tail), "")
}

// Func makes an Exec from a plain function returning combined output, exit status and an error for a program that could not run (an error
// means exit -1). For stand-ins in tests.
func Func(f func(ctx context.Context, env []string, name string, args ...string) (string, int, error)) Exec {
	return func(ctx context.Context, s Spec) Output {
		out, exit, err := f(ctx, s.Env, s.Argv[0], s.Argv[1:]...)
		if err != nil {
			return Output{Stdout: []byte(out), Exit: -1, Err: err}
		}
		o := Output{Stdout: []byte(out), Exit: exit}
		if exit != 0 {
			o.Err = fmt.Errorf("exit status %d", exit)
		}
		return o
	}
}

// Run runs a command as the agent's child: no shell, exactly s.Env, from s.Dir, stopped at s.Timeout.
func Run(ctx context.Context, s Spec) Output {
	if len(s.Argv) == 0 {
		return Output{Exit: -1, Err: errors.New("no program")}
	}
	if s.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.Timeout)
		defer cancel()
	}
	max := s.MaxStdout
	if max <= 0 {
		max = defaultMaxStdout
	}
	out := &headBuffer{limit: max + 1}
	errTail := &tailBuffer{limit: rawStderr}
	cmd := exec.CommandContext(ctx, s.Argv[0], s.Argv[1:]...)
	cmd.Env = s.Env
	cmd.Dir = s.Dir
	cmd.WaitDelay = waitDelay
	cmd.Stdout = out
	if s.Stdin != nil {
		cmd.Stdin = bytes.NewReader(s.Stdin)
	}
	if s.KillGroup {
		killGroup(cmd)
	}
	var lines *lineWriter
	if s.LineFilter != nil {
		lines = &lineWriter{keep: s.LineFilter, limit: max}
		cmd.Stdout = lines
	}
	if s.Combined && lines == nil {
		cmd.Stderr = &teeWriter{out, errTail}
	} else {
		cmd.Stderr = errTail
	}
	start := time.Now()
	err := cmd.Run()
	o := Output{Stdout: out.buf, StdoutBytes: out.seen, Stderr: errTail.buf, Duration: time.Since(start), Exit: -1, Err: err}
	if lines != nil {
		o.Stdout, o.StdoutBytes = lines.result(), lines.seen
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() >= 0 {
		o.Exit = ee.ExitCode()
	} else if err == nil {
		o.Exit = 0
	}
	if ctx.Err() != nil && o.Exit != 0 {
		o.TimedOut, o.Exit = true, -1
		if s.Timeout > 0 && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			o.Err = fmt.Errorf("stopped after %s", s.Timeout)
		} else {
			o.Err = fmt.Errorf("stopped: %w", ctx.Err())
		}
	}
	return o
}

// headBuffer keeps the first limit bytes written to it and counts them all; tailBuffer keeps the last limit bytes. Neither embeds bytes.Buffer:
// its ReadFrom would be promoted, os/exec's copy would use it, and the limit would never apply.
type headBuffer struct {
	mu    sync.Mutex // stdout and stderr are copied by two goroutines when Combined
	buf   []byte
	limit int
	seen  int64
}

func (b *headBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seen += int64(len(p))
	keep := p
	if room := b.limit - len(b.buf); len(keep) > room {
		keep = keep[:max(room, 0)]
	}
	b.buf = append(b.buf, keep...)
	return len(p), nil
}

type tailBuffer struct {
	buf   []byte
	limit int
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.limit {
		b.buf = append([]byte(nil), b.buf[len(b.buf)-b.limit:]...)
	}
	return len(p), nil
}

type teeWriter struct {
	a *headBuffer
	b *tailBuffer
}

func (t *teeWriter) Write(p []byte) (int, error) {
	t.a.Write(p)
	return t.b.Write(p)
}

// lineWriter keeps the last limit bytes of the whole lines keep accepts (a line longer than limit is cut to its first limit bytes).
type lineWriter struct {
	keep    func([]byte) bool
	limit   int
	seen    int64
	partial []byte
	kept    [][]byte
	size    int
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.seen += int64(len(p))
	data := p
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			if room := w.limit - len(w.partial); room > 0 {
				w.partial = append(w.partial, data[:min(room, len(data))]...)
			}
			break
		}
		if room := w.limit - len(w.partial); room > 0 {
			w.partial = append(w.partial, data[:min(room, i)]...)
		}
		w.line(w.partial)
		w.partial = w.partial[:0]
		data = data[i+1:]
	}
	return len(p), nil
}

func (w *lineWriter) line(l []byte) {
	if !w.keep(l) {
		return
	}
	c := append(append([]byte(nil), l...), '\n')
	w.kept = append(w.kept, c)
	w.size += len(c)
	for w.size > w.limit && len(w.kept) > 1 {
		w.size -= len(w.kept[0])
		w.kept = w.kept[1:]
	}
}

func (w *lineWriter) result() []byte {
	if len(w.partial) > 0 {
		w.line(w.partial)
		w.partial = nil
	}
	return bytes.Join(w.kept, nil)
}
