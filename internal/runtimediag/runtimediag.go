// Package runtimediag is two named tasks for a Nuit Container Service node whose runtime is in trouble (nuit-cloud/nuit-cloud#8,
// nuit-cloud/oci-saas#223), so a node fault is dealt with through the platform, audited, and never by someone logging in as root:
//
//   - runtime-diagnose reads: the runtime's leftovers, its trust, the pods and containers its containerd knows and, for one pod, that pod's
//     inspect, its containers, its processes and its containerd log lines.
//   - runtime-force-stop stops one sandbox that will not stop: it saves the same reading first, then ends exactly that sandbox's supervisor
//     and shim (SIGTERM, then SIGKILL), then asks containerd to stop the sandbox.
//
// Every command is fixed here (full paths, no shell, only PATH and LC_ALL=C, from /, each with a time limit). The only inputs are a pod name
// or sandbox id, checked against a strict pattern, and they reach a command line only as one whole argument; a process is signalled only
// when its command line is exactly that sandbox's supervisor or shim, never by a pid from the task.
package runtimediag

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/cmdrec"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/observe"
)

// Task names in the catalog.
const (
	DiagnoseName  = "runtime-diagnose"
	ForceStopName = "runtime-force-stop"
)

const (
	// Crictl is the runtime's crictl wrapper (it points crictl at the runtime's own containerd).
	Crictl = "/usr/local/bin/crictl-ocisaas"
	// RuntimeRoot is where the runtime keeps each sandbox's state (the shim's OCI_SAAS_ROOT).
	RuntimeRoot = observe.RuntimeRoot
	// ContainerdAddress is the runtime's own containerd, which its shims are started with.
	ContainerdAddress = "/run/oci-saas/containerd.sock"
	// JournalUnit is the runtime's containerd unit.
	JournalUnit = "containerd-ocisaas"

	// MaxSection bounds each section's output in a result.
	MaxSection = 64 << 10
	// maxResultJSON keeps a diagnose result well within what the platform takes (256 KiB); a force-stop's reading gets maxBeforeJSON.
	maxResultJSON = 200 << 10
	maxBeforeJSON = 184 << 10
	// maxContainers bounds how many of a pod's containers are inspected.
	maxContainers = 16
	// maxJournalLines is how many of the sandbox's last log lines are kept.
	maxJournalLines = 200
	// maxCaptured is what is read of a command's output before it is cut down for the result (the lists are parsed whole).
	maxCaptured = 8 << 20

	readTimeout  = 20 * time.Second
	stoppTimeout = 60 * time.Second
	// termWait is how long a process has after SIGTERM before SIGKILL, and after SIGKILL before it is reported still alive.
	termWait  = 5 * time.Second
	pollEvery = 100 * time.Millisecond
)

// Env is the whole environment every command gets.
var Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}

var (
	podName  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	idPrefix = regexp.MustCompile(`^[0-9a-f]{12,64}$`)
	fullID   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// DiagnoseParams are what runtime-diagnose carries: an optional pod name or sandbox id (or its prefix).
type DiagnoseParams struct{ Pod string }

// ParseDiagnose checks runtime-diagnose's params: nothing, or exactly pod, a pod name (^[a-z0-9][a-z0-9-]{0,62}$) or a sandbox id or its
// prefix (^[0-9a-f]{12,64}$).
func ParseDiagnose(m map[string]any) (DiagnoseParams, error) {
	for k := range m {
		if k != "pod" {
			return DiagnoseParams{}, fmt.Errorf("%s carries only pod, not %q", DiagnoseName, clip(k))
		}
	}
	v, ok := m["pod"]
	if !ok {
		return DiagnoseParams{}, nil
	}
	s, ok := v.(string)
	if !ok || !(podName.MatchString(s) || idPrefix.MatchString(s)) {
		return DiagnoseParams{}, errors.New("pod must be a pod name (lower-case letters, digits and hyphens, at most 63) or a sandbox id (12 to 64 hex digits)")
	}
	return DiagnoseParams{Pod: s}, nil
}

// ForceStopParams are what runtime-force-stop carries: the sandbox's full id.
type ForceStopParams struct{ SandboxID string }

// ParseForceStop checks runtime-force-stop's params: exactly sandboxId, 64 lower-case hex digits.
func ParseForceStop(m map[string]any) (ForceStopParams, error) {
	for k := range m {
		if k != "sandboxId" {
			return ForceStopParams{}, fmt.Errorf("%s carries only sandboxId, not %q", ForceStopName, clip(k))
		}
	}
	s, _ := m["sandboxId"].(string)
	if !fullID.MatchString(s) {
		return ForceStopParams{}, errors.New("sandboxId must be a sandbox's full id (64 lower-case hex digits)")
	}
	return ForceStopParams{SandboxID: s}, nil
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

// Section is one command's record and what it printed: JSON as printed (compacted) when it printed JSON that fits, otherwise text (its start
// and end when it was longer than the section's share).
type Section struct {
	Name   string          `json:"name"`
	Record cmdrec.Record   `json:"record"`
	Output *string         `json:"output,omitempty"`
	JSON   json.RawMessage `json:"json,omitempty"`
	// raw is everything kept of what it printed, cut down to fit when the result is finished.
	raw []byte
}

// DiagnoseResult is runtime-diagnose's result (and a force-stop's `before`).
type DiagnoseResult struct {
	// OK is false when the params were bad, the pod could not be resolved to one sandbox, or nothing could run.
	OK bool `json:"ok"`
	// Pod is the pod asked about, as the task named it.
	Pod string `json:"pod,omitempty"`
	// SandboxID is the sandbox the pod resolved to (or the force-stop's).
	SandboxID string `json:"sandboxId,omitempty"`
	// Error says why OK is false.
	Error    string    `json:"error,omitempty"`
	Sections []Section `json:"sections"`
	// Processes are the sandbox's supervisor and shim (present, perhaps empty, when a sandbox was looked at).
	Processes *[]Process `json:"processes,omitempty"`
	// UnreadablePIDs are processes in uninterruptible sleep, whose command lines were not read (any of them could be the sandbox's).
	UnreadablePIDs []int `json:"unreadablePids,omitempty"`
	// ProcScanIncomplete says the walk of /proc ran out of time.
	ProcScanIncomplete bool `json:"procScanIncomplete,omitempty"`
}

// SignalRecord is what was done to one process.
type SignalRecord struct {
	Role string `json:"role"`
	PID  int    `json:"pid,omitempty"`
	// Signals are the signals sent, in order (SIGTERM, then SIGKILL if it was still there).
	Signals []string `json:"signals"`
	// Outcome is "exited" (after SIGTERM), "killed" (after SIGKILL), "still running" (after SIGKILL), "not running" (none matched), "gone"
	// (it went before it was signalled) or "signal failed: …".
	Outcome  string `json:"outcome"`
	WaitedMs int64  `json:"waitedMs"`
}

// After is the sandbox's state once the force-stop is done: crictl's state (SANDBOX_READY, SANDBOX_NOTREADY), "absent" or "unknown".
type After struct {
	State  string         `json:"state"`
	Record *cmdrec.Record `json:"record,omitempty"`
}

// ForceStopResult is runtime-force-stop's result.
type ForceStopResult struct {
	OK        bool            `json:"ok"`
	SandboxID string          `json:"sandboxId"`
	Error     string          `json:"error,omitempty"`
	Before    *DiagnoseResult `json:"before"`
	Signals   []SignalRecord  `json:"signals"`
	Stopp     *cmdrec.Record  `json:"stopp,omitempty"`
	After     *After          `json:"after,omitempty"`
}

// Diagnoser runs both tasks. Its zero value works on the real machine; tests set every field.
type Diagnoser struct {
	// Exec runs each command (cmdrec.Run when nil).
	Exec cmdrec.Exec
	// ProcRoot is where /proc is ("" is /proc).
	ProcRoot string
	// Now and Sleep are the clock the force-stop waits by (time.Now and a context-aware sleep when nil).
	Now   func() time.Time
	Sleep func(ctx context.Context, d time.Duration)
	// Kill sends a signal to a process (syscall.Kill when nil).
	Kill func(pid int, sig syscall.Signal) error
}

func (d Diagnoser) exec() cmdrec.Exec {
	if d.Exec != nil {
		return d.Exec
	}
	return cmdrec.Run
}

func (d Diagnoser) procRoot() string {
	if d.ProcRoot != "" {
		return d.ProcRoot
	}
	return "/proc"
}

func (d Diagnoser) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d Diagnoser) sleep(ctx context.Context, t time.Duration) {
	if d.Sleep != nil {
		d.Sleep(ctx, t)
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(t):
	}
}

func (d Diagnoser) kill(pid int, sig syscall.Signal) error {
	if d.Kill != nil {
		return d.Kill(pid, sig)
	}
	return syscall.Kill(pid, sig)
}

// run runs one fixed command and returns its section and everything it printed (up to maxCaptured).
func (d Diagnoser) run(ctx context.Context, name string, spec cmdrec.Spec) (Section, cmdrec.Output) {
	if spec.Env == nil {
		spec.Env = Env
	}
	if spec.Dir == "" {
		spec.Dir = "/"
	}
	if spec.Timeout == 0 {
		spec.Timeout = readTimeout
	}
	if spec.MaxStdout == 0 {
		spec.MaxStdout = maxCaptured
	}
	o := d.exec()(ctx, spec)
	out := o.Stdout
	if len(out) > spec.MaxStdout {
		out = out[:spec.MaxStdout]
	}
	o.Stdout = out
	return Section{Name: name, Record: cmdrec.Build(spec.Argv, o), raw: out}, o
}

func crictl(args ...string) cmdrec.Spec {
	return cmdrec.Spec{Argv: append([]string{Crictl}, args...)}
}

// started says whether a command ran at all (it exited, or was stopped at its time limit).
func started(r cmdrec.Record) bool { return r.Exit >= 0 || r.TimedOut }

// pod is one sandbox in `crictl pods -o json`.
type pod struct {
	ID       string `json:"id"`
	State    string `json:"state"`
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
}

func parsePods(o cmdrec.Output) ([]pod, error) {
	if o.Exit != 0 {
		return nil, fmt.Errorf("crictl pods did not answer (exit %d)", o.Exit)
	}
	var doc struct {
		Items *[]pod `json:"items"`
	}
	if json.Unmarshal(o.Stdout, &doc) != nil || doc.Items == nil {
		return nil, errors.New("crictl pods did not print the expected JSON")
	}
	var out []pod
	for _, p := range *doc.Items {
		if fullID.MatchString(p.ID) {
			out = append(out, p)
		}
	}
	return out, nil
}

// resolve finds the one sandbox a pod name or id prefix names: an exact name, or an id that starts with it.
func resolve(pods []pod, q string) (string, error) {
	seen := map[string]bool{}
	var ids []string
	for _, p := range pods {
		if (p.Metadata.Name == q || (idPrefix.MatchString(q) && strings.HasPrefix(p.ID, q))) && !seen[p.ID] {
			seen[p.ID] = true
			ids = append(ids, p.ID)
		}
	}
	switch len(ids) {
	case 0:
		return "", fmt.Errorf("no sandbox is named %q or has an id starting with it", q)
	case 1:
		return ids[0], nil
	default:
		short := make([]string, len(ids))
		for i, id := range ids {
			short[i] = id[:12]
		}
		return "", fmt.Errorf("%d sandboxes match %q (%s): name one by its id", len(ids), q, strings.Join(short, ", "))
	}
}

// Diagnose runs runtime-diagnose. It never fails a command's failure: each is recorded; the result is not OK only when the pod could not
// be resolved to one sandbox or nothing could run.
func (d Diagnoser) Diagnose(ctx context.Context, p DiagnoseParams) *DiagnoseResult {
	res := d.collect(ctx, p.Pod, "")
	res.fit(maxResultJSON)
	return res
}

// collect makes the reading: the node's sections, then, for a pod (resolved from the pods list) or a sandbox id given outright, that
// sandbox's.
func (d Diagnoser) collect(ctx context.Context, podQuery, sandboxID string) *DiagnoseResult {
	res := &DiagnoseResult{Pod: podQuery, SandboxID: sandboxID, Sections: []Section{}}
	add := func(s Section) { res.Sections = append(res.Sections, s) }

	s, _ := d.run(ctx, "leftovers", cmdrec.Spec{Argv: observe.LeftoversArgv})
	add(s)
	for i, spec := range observe.TrustSpecs() {
		spec.Env, spec.Dir = Env, "/"
		s, _ = d.run(ctx, []string{"trust-artifacts", "trust-policy"}[i], spec)
		add(s)
	}
	s, podsOut := d.run(ctx, "pods", crictl("pods", "-o", "json"))
	add(s)
	s, _ = d.run(ctx, "containers", crictl("ps", "-a", "-o", "json"))
	add(s)

	if podQuery != "" {
		pods, err := parsePods(podsOut)
		if err == nil {
			sandboxID, err = resolve(pods, podQuery)
		}
		if err != nil {
			res.Error = "could not resolve the pod: " + err.Error()
		}
		res.SandboxID = sandboxID
	}
	if sandboxID != "" {
		d.collectSandbox(ctx, res, sandboxID)
	}
	ran := false
	for _, s := range res.Sections {
		ran = ran || started(s.Record)
	}
	if !ran && res.Error == "" {
		res.Error = "no command could run"
	}
	res.OK = res.Error == ""
	return res
}

func (d Diagnoser) collectSandbox(ctx context.Context, res *DiagnoseResult, id string) {
	add := func(s Section) { res.Sections = append(res.Sections, s) }
	s, _ := d.run(ctx, "inspectp", crictl("inspectp", id))
	add(s)
	s, psOut := d.run(ctx, "pod-containers", crictl("ps", "-a", "--pod", id, "-o", "json"))
	add(s)
	var doc struct {
		Containers []struct {
			ID string `json:"id"`
		} `json:"containers"`
	}
	if psOut.Exit == 0 && json.Unmarshal(psOut.Stdout, &doc) == nil {
		n := 0
		for _, c := range doc.Containers {
			if !idPrefix.MatchString(c.ID) || n == maxContainers {
				continue
			}
			n++
			s, _ = d.run(ctx, "inspect "+c.ID, crictl("inspect", c.ID))
			add(s)
			if s.Record.TimedOut {
				break // containerd is not answering: the rest would only wait as long each
			}
		}
	}

	root := d.procRoot()
	procs, unreadable, complete := scan(root, d.now)
	sup, shims := sandboxProcesses(procs, id)
	up := uptime(root)
	list := []Process{}
	for _, p := range sup {
		list = append(list, describe(p, "supervisor", up))
	}
	for _, p := range shims {
		list = append(list, describe(p, "shim", up))
	}
	res.Processes, res.UnreadablePIDs, res.ProcScanIncomplete = &list, unreadable, !complete

	s, journal := d.run(ctx, "journal", cmdrec.Spec{
		Argv:       []string{"journalctl", "-u", JournalUnit, "--since", "-2h", "--no-pager", "-o", "short-iso"},
		MaxStdout:  MaxSection,
		LineFilter: func(l []byte) bool { return strings.Contains(string(l), id) },
	})
	lines := strings.SplitAfter(string(journal.Stdout), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > maxJournalLines {
		lines = lines[len(lines)-maxJournalLines:]
	}
	s.raw = []byte(strings.Join(lines, ""))
	add(s)
}

// fit cuts the sections' output down so the whole result marshals to at most limit bytes: each section to at most MaxSection, then all of
// them to a shared smaller share until it fits. A JSON output that fits whole is kept as JSON; anything cut is text, its start and its end.
func (r *DiagnoseResult) fit(limit int) {
	for share := MaxSection; ; share = share * 3 / 4 {
		for i := range r.Sections {
			r.Sections[i].render(share)
		}
		b, err := json.Marshal(r)
		if err != nil || len(b) <= limit || share < 256 {
			return
		}
	}
}

func (s *Section) render(share int) {
	s.Output, s.JSON = nil, nil
	if len(s.raw) == 0 {
		return
	}
	if len(s.raw) <= share {
		if v := jsonValue(s.raw); v != nil {
			s.JSON = v
			return
		}
	}
	text := cmdrec.HeadTail(s.raw, share)
	s.Output = &text
}

// jsonValue is b compacted when it is one JSON object or array; nil otherwise.
func jsonValue(b []byte) json.RawMessage {
	t := bytes.TrimSpace(b)
	if len(t) == 0 || (t[0] != '{' && t[0] != '[') {
		return nil
	}
	var buf bytes.Buffer
	if json.Compact(&buf, t) != nil {
		return nil
	}
	return buf.Bytes()
}
