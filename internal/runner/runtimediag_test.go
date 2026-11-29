package runner

import (
	"context"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/cmdrec"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/runtimediag"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/taskverify"
)

// diagRunner has a runtime diagnoser that runs nothing real: every command answers from pods, and every run and signal is counted.
func diagRunner(t *testing.T, pods string) (Runner, *int, *int) {
	runs, kills := 0, 0
	r := newRunner()
	r.RuntimeDiag = runtimediag.Diagnoser{
		Exec: func(_ context.Context, s cmdrec.Spec) cmdrec.Output {
			runs++
			if s.Argv[0] == runtimediag.Crictl && s.Argv[1] == "pods" {
				return cmdrec.Output{Stdout: []byte(pods)}
			}
			return cmdrec.Output{Stdout: []byte("{}")}
		},
		ProcRoot: t.TempDir(),
		Now:      func() time.Time { return time.Unix(0, 0) },
		Sleep:    func(context.Context, time.Duration) {},
		Kill:     func(int, syscall.Signal) error { kills++; return nil },
	}
	return r, &runs, &kills
}

var diagSandbox = strings.Repeat("ab", 32)

func TestRuntimeDiagnoseAndForceStopAreInTheCatalog(t *testing.T) {
	found := map[string]bool{}
	for _, n := range newRunner().Names() {
		found[n] = true
	}
	if !found["runtime-diagnose"] || !found["runtime-force-stop"] {
		t.Errorf("catalog: %v", newRunner().Names())
	}
}

func TestRuntimeDiagnoseReportsWhatItRead(t *testing.T) {
	pods := `{"items":[{"id":"` + diagSandbox + `","metadata":{"name":"web"},"state":"SANDBOX_READY"}]}`
	r, runs, _ := diagRunner(t, pods)
	rep := r.Run(context.Background(), &taskverify.Task{Name: "runtime-diagnose", TimeoutSeconds: 300, Params: map[string]any{"pod": "web"}})
	res, _ := rep.Result.(*runtimediag.DiagnoseResult)
	if rep.Status != "done" || *rep.ExitCode != 0 || res == nil || !res.OK || res.SandboxID != diagSandbox || *runs == 0 || !strings.Contains(rep.Output, diagSandbox) {
		t.Fatalf("%+v", rep)
	}
	rep = r.Run(context.Background(), &taskverify.Task{Name: "runtime-diagnose", TimeoutSeconds: 300, Params: map[string]any{"pod": "cache"}})
	if rep.Status != "failed" || !strings.Contains(rep.Output, "no sandbox") || rep.Result == nil {
		t.Errorf("%+v", rep)
	}
}

func TestRuntimeForceStopReportsWhatItDid(t *testing.T) {
	r, _, _ := diagRunner(t, `{"items":[]}`)
	rep := r.Run(context.Background(), &taskverify.Task{Name: "runtime-force-stop", TimeoutSeconds: 900, Params: map[string]any{"sandboxId": diagSandbox}})
	res, _ := rep.Result.(*runtimediag.ForceStopResult)
	if rep.Status != "done" || res == nil || !res.OK || res.Before == nil || !strings.Contains(rep.Output, "supervisor: not running") || !strings.Contains(rep.Output, "sandbox absent") {
		t.Errorf("%+v", rep)
	}
}

// A hostile parameter runs nothing and signals nothing.
func TestHostileRuntimeDiagParamsRunNothing(t *testing.T) {
	r, runs, kills := diagRunner(t, `{"items":[]}`)
	for _, task := range []*taskverify.Task{
		{Name: "runtime-diagnose", Params: map[string]any{"pod": "web; reboot"}},
		{Name: "runtime-diagnose", Params: map[string]any{"pod": "--all"}},
		{Name: "runtime-diagnose", Params: map[string]any{"pod": "web", "command": "crictl rmp -a"}},
		{Name: "runtime-force-stop", Params: map[string]any{"sandboxId": diagSandbox[:12]}},
		{Name: "runtime-force-stop", Params: map[string]any{"sandboxId": diagSandbox, "pid": 1}},
		{Name: "runtime-force-stop", Params: map[string]any{"pod": "web"}},
		{Name: "runtime-force-stop", Params: map[string]any{"sandboxId": "../../" + diagSandbox[6:]}},
	} {
		task.TimeoutSeconds = 60
		if rep := r.Run(context.Background(), task); rep.Status != "failed" {
			t.Errorf("%v accepted: %+v", task.Params, rep)
		}
	}
	if *runs != 0 || *kills != 0 {
		t.Errorf("ran %d commands, sent %d signals", *runs, *kills)
	}
}
