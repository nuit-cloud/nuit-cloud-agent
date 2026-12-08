// Package power is the reboot and shutdown tasks (nuit-cloud/nuit-cloud#252). The task itself only checks that the machine can act and arms the
// action; the loop carries it out (systemctl reboot or poweroff) after the task's result has been reported, so the platform hears of it before the
// network goes. The platform judges the outcome by the boot observation (a new boot id), not by this report.
package power

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"
)

// The two task names.
const (
	RebootName   = "reboot"
	ShutdownName = "shutdown"
)

// Action is what the loop does once the task has been reported.
type Action string

const (
	None     Action = ""
	Reboot   Action = "reboot"
	Poweroff Action = "poweroff"
)

// ActionFor is the action a task name arms (None for any other name).
func ActionFor(task string) Action {
	switch task {
	case RebootName:
		return Reboot
	case ShutdownName:
		return Poweroff
	}
	return None
}

// Armed is the task's output when it has armed the action.
func Armed(task string) string { return task + " armed" }

// ParseParams checks a reboot or shutdown task's parameters: there are none, so any key refuses it.
func ParseParams(task string, m map[string]any) error {
	for k := range m {
		if len(k) > 40 {
			k = k[:40] + "…"
		}
		return fmt.Errorf("%s takes no parameters, not %q", task, k)
	}
	return nil
}

// Request is the action a task has armed, kept until the loop takes it.
type Request struct{ v atomic.Value }

// Arm records the action to carry out after the report.
func (r *Request) Arm(a Action) { r.v.Store(a) }

// Take returns the armed action and clears it, so it is carried out once.
func (r *Request) Take() Action {
	if r == nil {
		return None
	}
	a, _ := r.v.Swap(None).(Action)
	return a
}

// Run runs a command and returns what it printed (no shell); an error that is an *exec.ExitError means it ran and exited non-zero.
type Run func(ctx context.Context, name string, args ...string) (string, error)

// Checker is the pre-flight check: systemctl is there and the machine is not already going down.
type Checker struct {
	// LookPath finds a program on PATH (exec.LookPath when nil).
	LookPath func(string) (string, error)
	// Run runs systemctl is-system-running (realRun when nil).
	Run Run
}

// checkTimeout bounds systemctl is-system-running.
const checkTimeout = 15 * time.Second

// Check says why the machine cannot act, or nil. `systemctl is-system-running` exits non-zero for every state but running (degraded is a
// machine that can still reboot), so what it prints is the answer; only a machine already `stopping` is refused, and one whose state cannot be
// read at all.
func (c Checker) Check(ctx context.Context) error {
	look := c.LookPath
	if look == nil {
		look = exec.LookPath
	}
	if _, err := look("systemctl"); err != nil {
		return errors.New("systemctl is not on this machine, so the agent cannot reboot or shut it down")
	}
	run := c.Run
	if run == nil {
		run = realRun
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	out, err := run(ctx, "systemctl", "is-system-running")
	state := strings.TrimSpace(out)
	if i := strings.IndexByte(state, '\n'); i >= 0 {
		state = state[:i]
	}
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		return fmt.Errorf("could not ask systemd the machine's state: %v", err)
	}
	if state == "" {
		return errors.New("systemd did not say what state the machine is in")
	}
	if state == "stopping" {
		return errors.New("the machine is already going down (systemd says stopping)")
	}
	return nil
}

// Perform carries out an action with systemctl: the real thing, used by the loop on a machine. It returns when systemd has taken the request.
func Perform(ctx context.Context, a Action) error { return PerformWith(ctx, a, realRun) }

// PerformWith carries out an action through run (tests give a stub).
func PerformWith(ctx context.Context, a Action, run Run) error {
	if a != Reboot && a != Poweroff {
		return fmt.Errorf("unknown power action %q", a)
	}
	out, err := run(ctx, "systemctl", string(a))
	if err != nil {
		if s := strings.TrimSpace(out); s != "" {
			return fmt.Errorf("systemctl %s: %v: %s", a, err, s)
		}
		return fmt.Errorf("systemctl %s: %v", a, err)
	}
	return nil
}

func realRun(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if len(out) > 4096 {
		out = out[len(out)-4096:]
	}
	return string(out), err
}
