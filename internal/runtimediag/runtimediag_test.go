package runtimediag

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/cmdrec"
)

var (
	sbA   = strings.Repeat("a1", 32) // the sandbox asked about
	sbB   = strings.Repeat("b2", 32) // another sandbox
	sbA2  = "a1a1a1a1a1a1" + strings.Repeat("c3", 26)
	ctrA1 = strings.Repeat("d4", 32)
	ctrA2 = strings.Repeat("e5", 32)
)

// node is a stand-in machine: a scratch /proc, a fake clock, a runner answering by argv and a kill that does what each process is set to do.
type node struct {
	t       *testing.T
	proc    string
	clock   time.Time
	answers map[string]cmdrec.Output
	events  []string
	specs   []cmdrec.Spec
	// on is what a process does on a signal: "exit", "zombie", "ignore" or "replace" (its pid is taken by another process).
	on map[string]string
}

func newNode(t *testing.T) *node {
	n := &node{t: t, proc: t.TempDir(), clock: time.Unix(1764374400, 0), answers: map[string]cmdrec.Output{}, on: map[string]string{}}
	os.WriteFile(filepath.Join(n.proc, "uptime"), []byte("5000.25 9000.00\n"), 0o644)
	n.answers["pods"] = ok(podsJSON(pod1(sbA, "web", "SANDBOX_READY"), pod1(sbB, "db", "SANDBOX_READY")))
	n.answers["ps -a -o json"] = ok(`{"containers":[]}`)
	n.answers["ps --pod"] = ok(fmt.Sprintf(`{"containers":[{"id":%q},{"id":%q},{"id":"../../x"}]}`, ctrA1, ctrA2))
	return n
}

func ok(s string) cmdrec.Output { return cmdrec.Output{Stdout: []byte(s)} }

func pod1(id, name, state string) string {
	return fmt.Sprintf(`{"id":%q,"metadata":{"name":%q,"namespace":"t-1","attempt":0},"state":%q}`, id, name, state)
}

func podsJSON(items ...string) string { return `{"items":[` + strings.Join(items, ",") + `]}` }

// key names a command for answers: crictl's verb and the pod flag, journalctl, leftovers or a trust read.
func key(argv []string) string {
	switch {
	case argv[0] == Crictl && argv[1] == "pods":
		return "pods"
	case argv[0] == Crictl && argv[1] == "ps" && len(argv) > 3 && argv[3] == "--pod":
		return "ps --pod"
	case argv[0] == Crictl:
		return strings.Join(argv[1:], " ")
	case argv[0] == "journalctl":
		return "journal"
	case strings.HasSuffix(argv[0], "oci-saas"):
		return "leftovers"
	default:
		return "trust " + argv[4]
	}
}

func (n *node) exec(_ context.Context, s cmdrec.Spec) cmdrec.Output {
	n.specs = append(n.specs, s)
	n.events = append(n.events, "run "+strings.Join(s.Argv, " "))
	o, found := n.answers[key(s.Argv)]
	if !found {
		o = ok("{}")
	}
	if s.LineFilter != nil { // what the real runner does with a filter
		var kept []string
		for _, l := range strings.SplitAfter(string(o.Stdout), "\n") {
			if l != "" && s.LineFilter([]byte(strings.TrimSuffix(l, "\n"))) {
				kept = append(kept, strings.TrimSuffix(l, "\n")+"\n")
			}
		}
		o.StdoutBytes = int64(len(o.Stdout))
		o.Stdout = []byte(strings.Join(kept, ""))
	}
	return o
}

func (n *node) diag() Diagnoser {
	return Diagnoser{Exec: n.exec, ProcRoot: n.proc, Now: func() time.Time { return n.clock },
		Sleep: func(_ context.Context, d time.Duration) { n.clock = n.clock.Add(d) },
		Kill:  n.kill}
}

// process writes a process into the scratch /proc.
func (n *node) process(pid, ppid int, state string, start int, argv ...string) {
	dir := filepath.Join(n.proc, strconv.Itoa(pid))
	os.MkdirAll(dir, 0o755)
	// the command name may hold spaces and parentheses; only the last ')' ends it
	stat := fmt.Sprintf("%d (x) (y)) %s %d 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 1000 100\n", pid, state, ppid, start)
	os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644)
	os.WriteFile(filepath.Join(dir, "cmdline"), []byte(strings.Join(argv, "\x00")+"\x00"), 0o644)
}

func (n *node) kill(pid int, sig syscall.Signal) error {
	n.events = append(n.events, fmt.Sprintf("kill %d %s at %d", pid, signalName(sig), n.clock.Unix()))
	what := n.on[fmt.Sprintf("%d %s", pid, signalName(sig))]
	dir := filepath.Join(n.proc, strconv.Itoa(pid))
	switch what {
	case "exit":
		os.RemoveAll(dir)
	case "zombie": // dead, not yet reaped: same pid and start time, state Z, no command line
		p, _ := readStat(n.proc, pid)
		n.process(pid, p.ppid, "Z", int(p.startTicks))
		os.WriteFile(filepath.Join(dir, "cmdline"), nil, 0o644)
	case "replace":
		n.process(pid, 1, "S", 999999, "/usr/local/bin/oci-saas", "__supervise", "--id", sbA[:16], "--state-dir", RuntimeRoot+"/"+sbA[:16])
	}
	return nil
}

func supervisorArgv(id, root string) []string {
	return []string{"/usr/local/bin/oci-saas", "__supervise", "--id", id[:16], "--state-dir", root + "/" + id[:16], "--artifacts-dir", "/etc/oci-saas/artifacts",
		"--public-key", strings.Repeat("ab", 32), "--memory-mib", "512", "--vcpus", "1", "--slots", "2"}
}

func shimArgv(id, address string) []string {
	return []string{"/usr/local/bin/containerd-shim-ocisaas-v1", "-namespace", "k8s.io", "-id", id, "-address", address, "-socket", "unix:///run/containerd/s/x"}
}

// theSandbox writes sbA's supervisor (pid 100) and shim (pid 90), and decoys that must never match.
func (n *node) theSandbox() {
	n.process(90, 1, "S", 300000, shimArgv(sbA, ContainerdAddress)...)
	n.process(100, 90, "S", 300100, supervisorArgv(sbA, RuntimeRoot)...)
	n.decoys()
}

func (n *node) decoys() {
	n.process(200, 1, "S", 1, supervisorArgv(sbB, RuntimeRoot)...)                        // another sandbox
	n.process(201, 1, "S", 1, supervisorArgv(sbA, "/home/runner/work/oci-saas/state")...) // a CI runner's runtime, same id
	n.process(202, 1, "S", 1, supervisorArgv(sbA2, RuntimeRoot)...)                       // same first 12, not the same 16
	n.process(203, 1, "S", 1, "__supervise --id "+sbA[:16]+" --state-dir "+RuntimeRoot+"/"+sbA[:16])
	n.process(204, 1, "S", 1, "/bin/sh", "-c", "/usr/local/bin/oci-saas __supervise --id "+sbA[:16])
	n.process(205, 1, "S", 1, "/usr/local/bin/oci-saas-old", "__supervise", "--id", sbA[:16], "--state-dir", RuntimeRoot+"/"+sbA[:16])
	n.process(206, 1, "S", 1, "/usr/local/bin/oci-saas", "__supervise", "--id", sbA[:16], "--state-dir", RuntimeRoot+"/"+sbA[:16], "--state-dir", "/x")
	n.process(210, 1, "S", 1, shimArgv(sbB, ContainerdAddress)...)                 // another sandbox's shim
	n.process(211, 1, "S", 1, shimArgv(sbA, "/run/containerd/containerd.sock")...) // another containerd's
	n.process(212, 1, "S", 1, shimArgv(sbA[:16], ContainerdAddress)...)            // the short id
	n.process(213, 1, "S", 1, "/usr/bin/containerd-shim-runc-v2", "-namespace", "k8s.io", "-id", sbA, "-address", ContainerdAddress)
	n.process(214, 1, "S", 1, "/usr/bin/tail", "-f", "/var/log/"+sbA)
	n.process(220, 1, "D", 1, supervisorArgv(sbA, RuntimeRoot)...) // uninterruptible: not read
	n.process(221, 1, "Z", 1)                                      // a zombie
}

func roles(ps *[]Process) string {
	if ps == nil {
		return "nil"
	}
	var out []string
	for _, p := range *ps {
		out = append(out, fmt.Sprintf("%s:%d", p.Role, p.PID))
	}
	return strings.Join(out, ",")
}

func section(r *DiagnoseResult, name string) *Section {
	for i := range r.Sections {
		if r.Sections[i].Name == name {
			return &r.Sections[i]
		}
	}
	return nil
}

func TestDiagnoseParamsAreAPodNameOrASandboxIdAndNothingElse(t *testing.T) {
	for _, good := range []map[string]any{{}, {"pod": "web"}, {"pod": "web-1-7f9c"}, {"pod": "abc123def456"}, {"pod": sbA}, {"pod": strings.Repeat("a", 63)}} {
		if _, err := ParseDiagnose(good); err != nil {
			t.Errorf("%v refused: %v", good, err)
		}
	}
	for _, bad := range []map[string]any{
		{"pod": ""}, {"pod": "Web"}, {"pod": "-web"}, {"pod": "web_1"}, {"pod": "web 1"}, {"pod": "web;reboot"}, {"pod": "$(id)"}, {"pod": "../etc"},
		{"pod": "web\n"}, {"pod": strings.Repeat("a", 64) + "g"}, {"pod": strings.Repeat("a", 65)}, {"pod": 5}, {"pod": nil}, {"pod": []any{"web"}},
		{"pod": "web", "extra": true}, {"command": "crictl rmp -a"}, {"argv": []any{"sh"}}, {"pid": 1},
	} {
		if _, err := ParseDiagnose(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestForceStopTakesExactlyOneFullSandboxId(t *testing.T) {
	if p, err := ParseForceStop(map[string]any{"sandboxId": sbA}); err != nil || p.SandboxID != sbA {
		t.Errorf("%v %v", p, err)
	}
	for _, bad := range []map[string]any{
		{}, {"sandboxId": sbA[:63]}, {"sandboxId": sbA + "a"}, {"sandboxId": strings.ToUpper(sbA)}, {"sandboxId": sbA[:12]}, {"sandboxId": "web"},
		{"sandboxId": sbA, "pid": 100}, {"sandboxId": sbA, "signal": "KILL"}, {"pod": "web"}, {"sandboxId": 5}, {"sandboxId": " " + sbA[1:]},
	} {
		if _, err := ParseForceStop(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

// Without a pod, diagnose reads the node: leftovers, both trust reads, the pods and the containers, each a fixed command with only PATH and
// LC_ALL=C, from /, within 10 to 20 s.
func TestDiagnoseRunsTheFixedNodeCommands(t *testing.T) {
	n := newNode(t)
	n.answers["leftovers"] = ok(`{"leftovers":[{"pid":7}],"complete":true,"errors":[]}`)
	res := n.diag().Diagnose(context.Background(), DiagnoseParams{})
	want := []string{
		"/usr/local/bin/oci-saas --root /var/lib/oci-saas/state leftovers",
		"/usr/local/bin/guest-artifacts trust status --keys /etc/oci-saas/artifacts.pub --cert /etc/oci-saas/artifacts/signer.json --cert-sig /etc/oci-saas/artifacts/signer.sig --json",
		"/usr/local/bin/guest-artifacts trust status --keys /etc/oci-saas/policy.pub --cert /var/lib/oci-saas/policy/policy.json.cert --cert-sig /var/lib/oci-saas/policy/policy.json.cert.sig --json",
		"/usr/local/bin/crictl-ocisaas pods -o json",
		"/usr/local/bin/crictl-ocisaas ps -a -o json",
	}
	if len(n.specs) != len(want) {
		t.Fatalf("ran %v", n.events)
	}
	for i, s := range n.specs {
		if strings.Join(s.Argv, " ") != want[i] {
			t.Errorf("command %d: %q", i, s.Argv)
		}
		if strings.Join(s.Env, " ") != strings.Join(Env, " ") || len(s.Env) != 2 || s.Dir != "/" || s.Timeout < 10*time.Second || s.Timeout > 20*time.Second {
			t.Errorf("command %d: env %v dir %q timeout %s", i, s.Env, s.Dir, s.Timeout)
		}
	}
	if !res.OK || res.Processes != nil || res.SandboxID != "" || len(res.Sections) != 5 {
		t.Errorf("%+v", res)
	}
	if l := section(res, "leftovers"); string(l.JSON) != `{"leftovers":[{"pid":7}],"complete":true,"errors":[]}` || l.Record.Exit != 0 {
		t.Errorf("leftovers section %+v", l)
	}
}

// A command that fails is recorded in its section; the task is still OK. Only nothing running at all makes it not OK.
func TestAFailingCommandIsRecordedNotAFailure(t *testing.T) {
	n := newNode(t)
	n.answers["pods"] = cmdrec.Output{Exit: -1, TimedOut: true, Stderr: []byte("context deadline exceeded\n"), Err: errors.New("stopped after 20s")}
	n.answers["leftovers"] = cmdrec.Output{Exit: 2, Stderr: []byte("Error: cannot open state\n"), Err: errors.New("exit status 2")}
	res := n.diag().Diagnose(context.Background(), DiagnoseParams{})
	p := section(res, "pods")
	if !res.OK || !p.Record.TimedOut || p.Record.Exit != -1 || p.Record.StderrTail != "context deadline exceeded\n" || p.Output != nil || p.JSON != nil {
		t.Errorf("%+v %+v", res.OK, p)
	}
	if l := section(res, "leftovers"); l.Record.Exit != 2 || !strings.Contains(l.Record.StderrTail, "cannot open state") {
		t.Errorf("%+v", l)
	}
	dead := newNode(t)
	nothing := cmdrec.Output{Exit: -1, Err: errors.New("fork/exec: no such file or directory")}
	for _, k := range []string{"leftovers", "trust /etc/oci-saas/artifacts.pub", "trust /etc/oci-saas/policy.pub", "pods", "ps -a -o json"} {
		dead.answers[k] = nothing
	}
	if res := dead.diag().Diagnose(context.Background(), DiagnoseParams{}); res.OK || res.Error != "no command could run" {
		t.Errorf("%+v", res)
	}
}

// A pod is resolved from the pods list: an exact name or an id prefix, exactly one sandbox; none or several refuse with what was read so far.
func TestAPodResolvesToExactlyOneSandbox(t *testing.T) {
	for _, q := range []string{"web", sbA[:12], sbA} {
		n := newNode(t)
		res := n.diag().Diagnose(context.Background(), DiagnoseParams{Pod: q})
		if !res.OK || res.SandboxID != sbA || res.Pod != q {
			t.Errorf("%s: %+v", q, res)
		}
	}
	n := newNode(t)
	n.answers["pods"] = ok(podsJSON(pod1(sbA, "web", "SANDBOX_NOTREADY"), pod1(sbA2, "web", "SANDBOX_READY"), pod1(sbB, "db", "SANDBOX_READY")))
	for q, want := range map[string]string{"web": "2 sandboxes match", sbA[:12]: "2 sandboxes match", "cache": "no sandbox", sbB[:10] + "ff": "no sandbox"} {
		before := len(n.specs)
		res := n.diag().Diagnose(context.Background(), DiagnoseParams{Pod: q})
		if res.OK || !strings.Contains(res.Error, want) || res.SandboxID != "" || res.Processes != nil || len(res.Sections) != 5 {
			t.Errorf("%s: %+v", q, res)
		}
		for _, s := range n.specs[before:] {
			if len(s.Argv) > 1 && (s.Argv[1] == "inspectp" || s.Argv[0] == "journalctl") {
				t.Errorf("%s: ran %v for an unresolved pod", q, s.Argv)
			}
		}
	}
	// the longer prefix is one sandbox
	if res := n.diag().Diagnose(context.Background(), DiagnoseParams{Pod: sbA[:16]}); !res.OK || res.SandboxID != sbA {
		t.Errorf("%+v", res)
	}
	// a pods list that cannot be read cannot resolve
	n.answers["pods"] = cmdrec.Output{Exit: 1, Err: errors.New("exit status 1")}
	if res := n.diag().Diagnose(context.Background(), DiagnoseParams{Pod: "web"}); res.OK || !strings.Contains(res.Error, "crictl pods did not answer") {
		t.Errorf("%+v", res)
	}
}

// For a pod: its inspect, its containers and each one's inspect (ids checked), its processes from /proc (exactly its supervisor and shim)
// and its containerd log lines.
func TestDiagnoseForAPodReadsThatSandbox(t *testing.T) {
	n := newNode(t)
	n.theSandbox()
	var journal []string
	for i := 0; i < 300; i++ {
		journal = append(journal, fmt.Sprintf("2026-11-29T10:%02d:00+0000 node containerd[1]: line %d sandbox %s", i%60, i, sbA))
		journal = append(journal, fmt.Sprintf("2026-11-29T10:%02d:00+0000 node containerd[1]: line %d sandbox %s", i%60, i, sbB))
	}
	n.answers["journal"] = ok(strings.Join(journal, "\n") + "\n")
	res := n.diag().Diagnose(context.Background(), DiagnoseParams{Pod: "web"})
	var ran []string
	for _, s := range n.specs[5:] {
		ran = append(ran, strings.Join(s.Argv, " "))
	}
	want := []string{
		Crictl + " inspectp " + sbA,
		Crictl + " ps -a --pod " + sbA + " -o json",
		Crictl + " inspect " + ctrA1,
		Crictl + " inspect " + ctrA2,
		"journalctl -u containerd-ocisaas --since -2h --no-pager -o short-iso",
	}
	if strings.Join(ran, "\n") != strings.Join(want, "\n") {
		t.Errorf("ran:\n%s", strings.Join(ran, "\n"))
	}
	if roles(res.Processes) != "supervisor:100,shim:90" || fmt.Sprint(res.UnreadablePIDs) != "[220]" || res.ProcScanIncomplete {
		t.Errorf("processes %s unreadable %v", roles(res.Processes), res.UnreadablePIDs)
	}
	sup := (*res.Processes)[0]
	if sup.PPID != 90 || sup.State != "S" || sup.ElapsedSeconds != 5000-3001 || sup.Cmdline[1] != "__supervise" {
		t.Errorf("%+v", sup)
	}
	j := section(res, "journal")
	lines := strings.Split(strings.TrimSuffix(*j.Output, "\n"), "\n")
	if len(lines) != 200 || !strings.Contains(lines[0], "line 100 ") || !strings.Contains(lines[199], "line 299 ") || strings.Contains(*j.Output, sbB) {
		t.Errorf("journal: %d lines, first %q", len(lines), lines[0])
	}
}

// No sandbox processes is an empty list, not a missing one.
func TestASandboxWithNoProcessesSaysSo(t *testing.T) {
	n := newNode(t)
	n.decoys()
	res := n.diag().Diagnose(context.Background(), DiagnoseParams{Pod: "web"})
	if res.Processes == nil || len(*res.Processes) != 0 {
		t.Errorf("%s", roles(res.Processes))
	}
	b, _ := json.Marshal(res)
	if !strings.Contains(string(b), `"processes":[]`) {
		t.Errorf("%s", b)
	}
}

// Each section keeps at most 64 KiB (its start and end, as text, when it is cut), and the whole result stays well within the platform's
// 256 KiB however much the commands print.
func TestOutputIsCappedPerSectionAndInAll(t *testing.T) {
	n := newNode(t)
	big := `{"containers":[` + strings.Repeat(`{"id":"`+ctrA1+`","labels":{"a":"b"}},`, 3000) + `{"id":"x"}]}`
	n.answers["ps -a -o json"] = ok(big)
	res := n.diag().Diagnose(context.Background(), DiagnoseParams{})
	c := section(res, "containers")
	if c.JSON != nil || c.Output == nil || len(*c.Output) > MaxSection || !strings.HasPrefix(*c.Output, `{"containers":[`) || !strings.HasSuffix(*c.Output, `{"id":"x"}]}`) || c.Record.StdoutBytes != int64(len(big)) {
		t.Errorf("containers: json %d, output %d, record %+v", len(c.JSON), len(*c.Output), c.Record)
	}
	// a pod with many large inspects, every section at its cap
	n = newNode(t)
	var ids []string
	for i := 0; i < 20; i++ {
		id := fmt.Sprintf("%064x", i+1)
		ids = append(ids, fmt.Sprintf(`{"id":%q}`, id))
		n.answers["inspect "+id] = ok(`{"status":"` + strings.Repeat("\x01\"<", 40000) + `"}`)
	}
	n.answers["ps --pod"] = ok(`{"containers":[` + strings.Join(ids, ",") + `]}`)
	n.answers["leftovers"] = ok(strings.Repeat("x", 200000))
	res = n.diag().Diagnose(context.Background(), DiagnoseParams{Pod: "web"})
	b, _ := json.Marshal(res)
	inspects := 0
	for _, s := range res.Sections {
		if strings.HasPrefix(s.Name, "inspect ") {
			inspects++
		}
	}
	if len(b) > maxResultJSON || inspects != maxContainers || !res.OK {
		t.Errorf("result of %d bytes, %d inspects", len(b), inspects)
	}
}

// After an inspect times out, the rest are not tried (each would wait as long).
func TestInspectsStopAfterOneTimesOut(t *testing.T) {
	n := newNode(t)
	n.answers["inspect "+ctrA1] = cmdrec.Output{Exit: -1, TimedOut: true, Err: errors.New("stopped after 20s")}
	n.diag().Diagnose(context.Background(), DiagnoseParams{Pod: "web"})
	for _, s := range n.specs {
		if strings.Join(s.Argv, " ") == Crictl+" inspect "+ctrA2 {
			t.Error("inspected after a timeout")
		}
	}
}

func kills(events []string) []string {
	var out []string
	for _, e := range events {
		if strings.HasPrefix(e, "kill ") {
			out = append(out, e)
		}
	}
	return out
}

// The reading is made and kept before anything changes; then the supervisor, then the shim; then stopp; then the state after.
func TestForceStopSavesTheReadingThenStopsExactlyTheSandbox(t *testing.T) {
	n := newNode(t)
	n.theSandbox()
	n.on["100 SIGTERM"], n.on["90 SIGTERM"] = "exit", "zombie"
	n.answers["stopp "+sbA] = ok("Stopped sandbox " + sbA + "\n")
	res := n.diag().ForceStop(context.Background(), ForceStopParams{SandboxID: sbA})
	first := -1
	for i, e := range n.events {
		if strings.HasPrefix(e, "kill ") && first < 0 {
			first = i
		}
	}
	journalAt := -1
	for i, e := range n.events {
		if strings.HasPrefix(e, "run journalctl") {
			journalAt = i
		}
	}
	if first < 0 || journalAt > first || !strings.HasPrefix(n.events[first+2], "run "+Crictl+" stopp "+sbA) {
		t.Fatalf("order: %q", n.events)
	}
	if got := kills(n.events); fmt.Sprint(got) != fmt.Sprintf("[kill 100 SIGTERM at %d kill 90 SIGTERM at %d]", n.clock.Unix(), n.clock.Unix()) {
		t.Errorf("signals %v", got)
	}
	if !res.OK || res.Before == nil || roles(res.Before.Processes) != "supervisor:100,shim:90" || section(res.Before, "inspectp") == nil {
		t.Errorf("%+v", res)
	}
	if len(res.Signals) != 2 || res.Signals[0].Role != "supervisor" || res.Signals[0].PID != 100 || res.Signals[0].Outcome != "exited" ||
		res.Signals[1].Role != "shim" || res.Signals[1].Outcome != "exited" || fmt.Sprint(res.Signals[1].Signals) != "[SIGTERM]" {
		t.Errorf("%+v", res.Signals)
	}
	if res.Stopp == nil || res.Stopp.Exit != 0 || strings.Join(res.Stopp.Argv, " ") != Crictl+" stopp "+sbA {
		t.Errorf("%+v", res.Stopp)
	}
	for _, s := range n.specs {
		if s.Argv[0] == Crictl && s.Argv[1] == "stopp" && s.Timeout != 60*time.Second {
			t.Errorf("stopp timeout %s", s.Timeout)
		}
	}
	if res.After == nil || res.After.State != "SANDBOX_READY" {
		t.Errorf("after %+v", res.After)
	}
}

// A process that ignores SIGTERM gets SIGKILL only once 5 s have passed; one that ignores both is reported still running and stopp still runs.
func TestSIGKILLComesFiveSecondsAfterSIGTERM(t *testing.T) {
	n := newNode(t)
	n.theSandbox()
	t0 := n.clock.Unix()
	n.on["100 SIGTERM"], n.on["100 SIGKILL"] = "ignore", "exit"
	n.on["90 SIGTERM"], n.on["90 SIGKILL"] = "ignore", "ignore"
	n.answers["pods"] = ok(podsJSON(pod1(sbA, "web", "SANDBOX_READY")))
	res := n.diag().ForceStop(context.Background(), ForceStopParams{SandboxID: sbA})
	want := []string{
		fmt.Sprintf("kill 100 SIGTERM at %d", t0), fmt.Sprintf("kill 100 SIGKILL at %d", t0+5),
		fmt.Sprintf("kill 90 SIGTERM at %d", t0+5), fmt.Sprintf("kill 90 SIGKILL at %d", t0+10),
	}
	if got := kills(n.events); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("signals %v", got)
	}
	if res.Signals[0].Outcome != "killed" || fmt.Sprint(res.Signals[0].Signals) != "[SIGTERM SIGKILL]" || res.Signals[0].WaitedMs != 5000 {
		t.Errorf("%+v", res.Signals[0])
	}
	if res.Signals[1].Outcome != "still running" || res.Signals[1].WaitedMs != 10000 || res.Stopp == nil {
		t.Errorf("%+v %+v", res.Signals[1], res.Stopp)
	}
	// stopp exited 0: OK even though the shim would not go
	if !res.OK {
		t.Errorf("%+v", res)
	}
}

// More than one process matching the supervisor or the shim refuses: nothing is signalled and stopp does not run; the reading is still there.
func TestDuplicatesRefuseAndChangeNothing(t *testing.T) {
	for name, extra := range map[string][]string{
		"two supervisors": supervisorArgv(sbA, RuntimeRoot),
		"two shims":       shimArgv(sbA, ContainerdAddress),
	} {
		n := newNode(t)
		n.theSandbox()
		n.process(300, 1, "S", 5, extra...)
		n.on["100 SIGTERM"], n.on["90 SIGTERM"], n.on["300 SIGTERM"] = "exit", "exit", "exit"
		res := n.diag().ForceStop(context.Background(), ForceStopParams{SandboxID: sbA})
		if res.OK || !strings.HasPrefix(res.Error, "refused:") || res.Before == nil || res.Stopp != nil || len(res.Signals) != 0 {
			t.Errorf("%s: %+v", name, res)
		}
		if k := kills(n.events); len(k) != 0 {
			t.Errorf("%s: signalled %v", name, k)
		}
		for _, s := range n.specs {
			if s.Argv[0] == Crictl && s.Argv[1] == "stopp" {
				t.Errorf("%s: ran stopp", name)
			}
		}
	}
}

// Processes that only look like the sandbox's are never signalled; with neither found, stopp still runs.
func TestDecoysAreNeverSignalled(t *testing.T) {
	n := newNode(t)
	n.decoys()
	n.answers["pods"] = ok(podsJSON(pod1(sbB, "db", "SANDBOX_READY")))
	res := n.diag().ForceStop(context.Background(), ForceStopParams{SandboxID: sbA})
	if k := kills(n.events); len(k) != 0 {
		t.Errorf("signalled %v", k)
	}
	if len(res.Signals) != 2 || res.Signals[0].Outcome != "not running" || res.Signals[1].Outcome != "not running" || res.Stopp == nil {
		t.Errorf("%+v", res)
	}
	if res.After.State != "absent" || !res.OK {
		t.Errorf("%+v", res.After)
	}
}

// A pid taken by another process after SIGTERM (another start time) is not sent SIGKILL.
func TestAReusedPidIsNotSignalledAgain(t *testing.T) {
	n := newNode(t)
	n.theSandbox()
	n.on["100 SIGTERM"], n.on["90 SIGTERM"] = "replace", "exit"
	res := n.diag().ForceStop(context.Background(), ForceStopParams{SandboxID: sbA})
	if k := kills(n.events); len(k) != 2 || strings.Contains(strings.Join(k, " "), "SIGKILL") {
		t.Errorf("signals %v", k)
	}
	if res.Signals[0].Outcome != "exited" {
		t.Errorf("%+v", res.Signals[0])
	}
}

// OK is stopp exiting 0, or the sandbox no longer ready.
func TestForceStopIsOKWhenStoppWorkedOrTheSandboxIsNotReady(t *testing.T) {
	cases := []struct {
		stopp cmdrec.Output
		pods  cmdrec.Output
		state string
		ok    bool
	}{
		{ok("stopped"), ok(podsJSON(pod1(sbA, "web", "SANDBOX_READY"))), "SANDBOX_READY", true},
		{cmdrec.Output{Exit: 1, Err: errors.New("exit status 1")}, ok(podsJSON(pod1(sbA, "web", "SANDBOX_NOTREADY"))), "SANDBOX_NOTREADY", true},
		{cmdrec.Output{Exit: -1, TimedOut: true, Err: errors.New("stopped after 1m0s")}, ok(podsJSON()), "absent", true},
		{cmdrec.Output{Exit: 1, Err: errors.New("exit status 1")}, ok(podsJSON(pod1(sbA, "web", "SANDBOX_READY"))), "SANDBOX_READY", false},
		{cmdrec.Output{Exit: 1, Err: errors.New("exit status 1")}, cmdrec.Output{Exit: -1, TimedOut: true, Err: errors.New("stopped")}, "unknown", false},
	}
	for i, tc := range cases {
		n := newNode(t)
		n.answers["stopp "+sbA], n.answers["pods"] = tc.stopp, tc.pods
		res := n.diag().ForceStop(context.Background(), ForceStopParams{SandboxID: sbA})
		if res.OK != tc.ok || res.After.State != tc.state || (res.OK == (res.Error != "")) {
			t.Errorf("case %d: %+v %+v", i, res, res.After)
		}
	}
}

// The force-stop's reading is cut to leave room for the rest, so the whole result stays within what the platform takes.
func TestForceStopResultStaysWithinTheLimit(t *testing.T) {
	n := newNode(t)
	n.theSandbox()
	for _, k := range []string{"leftovers", "ps -a -o json", "inspectp " + sbA, "inspect " + ctrA1, "inspect " + ctrA2} {
		n.answers[k] = ok(strings.Repeat("\x02", 100000))
	}
	res := n.diag().ForceStop(context.Background(), ForceStopParams{SandboxID: sbA})
	b, _ := json.Marshal(res)
	if len(b) > 220<<10 {
		t.Errorf("result of %d bytes", len(b))
	}
}
