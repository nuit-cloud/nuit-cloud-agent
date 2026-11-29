package runtimediag

import (
	"context"
	"fmt"
	"slices"
	"syscall"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/cmdrec"
)

// ForceStop runs runtime-force-stop for one sandbox:
//
//  1. the same reading as runtime-diagnose for it, kept in the result before anything changes;
//  2. a fresh walk of /proc for exactly its supervisor and its shim; more than one match for either (or a walk that did not finish) refuses,
//     and nothing is signalled or stopped;
//  3. the supervisor, then the shim: SIGTERM, up to 5 s to go, then SIGKILL and up to 5 s more; each is checked to be the same process
//     (its start time) before each signal;
//  4. crictl stopp for the sandbox (60 s);
//  5. the sandbox's state from crictl pods.
//
// OK is true when stopp exited 0 or the sandbox is no longer ready.
func (d Diagnoser) ForceStop(ctx context.Context, p ForceStopParams) *ForceStopResult {
	id := p.SandboxID
	res := &ForceStopResult{SandboxID: id, Signals: []SignalRecord{}}
	before := d.collect(ctx, "", id)
	before.fit(maxBeforeJSON)
	res.Before = before

	procs, _, complete := scan(d.procRoot(), d.now)
	if !complete {
		res.Error = "refused: the walk of /proc did not finish, so another process could match; nothing was signalled or stopped"
		return res
	}
	sup, shims := sandboxProcesses(procs, id)
	if len(sup) > 1 || len(shims) > 1 {
		res.Error = fmt.Sprintf("refused: %d processes match the sandbox's supervisor and %d its shim (at most one each); nothing was signalled or stopped",
			len(sup), len(shims))
		return res
	}
	for _, role := range []struct {
		name  string
		found []proc
		match func([]string) bool
	}{
		{"supervisor", sup, func(argv []string) bool { return isSupervisor(argv, id[:16]) }},
		{"shim", shims, func(argv []string) bool { return isShim(argv, id) }},
	} {
		if len(role.found) == 0 {
			res.Signals = append(res.Signals, SignalRecord{Role: role.name, Signals: []string{}, Outcome: "not running"})
			continue
		}
		res.Signals = append(res.Signals, d.end(ctx, role.name, role.found[0], role.match))
	}

	stopp, _ := d.run(ctx, "stopp", cmdrec.Spec{Argv: []string{Crictl, "stopp", id}, Timeout: stoppTimeout})
	res.Stopp = &stopp.Record
	pods, podsOut := d.run(ctx, "pods", crictl("pods", "-o", "json"))
	after := &After{State: "unknown", Record: &pods.Record}
	if pods, err := parsePods(podsOut); err == nil {
		after.State = "absent"
		for _, p := range pods {
			if p.ID == id {
				after.State = p.State
			}
		}
	}
	res.After = after
	res.OK = res.Stopp.Exit == 0 || (after.State != "unknown" && after.State != "SANDBOX_READY")
	if !res.OK {
		res.Error = fmt.Sprintf("crictl stopp exited %d and the sandbox is %s", res.Stopp.Exit, after.State)
	}
	return res
}

// end stops one process: SIGTERM, then SIGKILL if it is still there after termWait. Before each signal it must still be the same process
// (same start time) with the same command line.
func (d Diagnoser) end(ctx context.Context, role string, p proc, match func([]string) bool) (rec SignalRecord) {
	rec = SignalRecord{Role: role, PID: p.pid, Signals: []string{}}
	start := d.now()
	defer func() { rec.WaitedMs = d.now().Sub(start).Milliseconds() }()
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		if !d.same(p, match) {
			if len(rec.Signals) == 0 {
				rec.Outcome = "gone"
			} else {
				rec.Outcome = "exited"
			}
			return rec
		}
		if err := d.kill(p.pid, sig); err != nil {
			rec.Outcome = "signal failed: " + err.Error()
			return rec
		}
		rec.Signals = append(rec.Signals, signalName(sig))
		if d.waitGone(ctx, p) {
			rec.Outcome = map[syscall.Signal]string{syscall.SIGTERM: "exited", syscall.SIGKILL: "killed"}[sig]
			return rec
		}
	}
	rec.Outcome = "still running"
	return rec
}

func signalName(sig syscall.Signal) string {
	if sig == syscall.SIGKILL {
		return "SIGKILL"
	}
	return "SIGTERM"
}

// alive says whether the process is still there: the same pid with the same start time, and not a zombie.
func (d Diagnoser) alive(p proc) bool {
	now, ok := readStat(d.procRoot(), p.pid)
	return ok && now.startTicks == p.startTicks && now.state != "Z" && now.state != "X"
}

// same says whether the process is still there with a command line that still matches. A process now in uninterruptible sleep is not
// asked for its command line again (the read could block); the same pid with the same start time is the same process.
func (d Diagnoser) same(p proc, match func([]string) bool) bool {
	now, ok := readStat(d.procRoot(), p.pid)
	if !ok || now.startTicks != p.startTicks || now.state == "Z" || now.state == "X" {
		return false
	}
	if now.state == "D" {
		return true
	}
	argv := readCmdline(d.procRoot(), p.pid)
	return slices.Equal(argv, p.argv) && match(argv)
}

// waitGone waits up to termWait for the process to go.
func (d Diagnoser) waitGone(ctx context.Context, p proc) bool {
	deadline := d.now().Add(termWait)
	for {
		if !d.alive(p) {
			return true
		}
		if !d.now().Before(deadline) || ctx.Err() != nil {
			return false
		}
		d.sleep(ctx, pollEvery)
	}
}
