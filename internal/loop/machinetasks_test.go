package loop

import (
	"context"
	"testing"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/client"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/cmdrec"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/machinetaskrun"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/machinetaskrun/mtfixture"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/machinetasks"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/taskverify"
)

const mtName = "container-management/runtime-diagnose"

var mtNow = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// setupMachineTasks is a loop whose state trusts the platform's test key and whose machine tasks run a stand-in program.
func setupMachineTasks(t *testing.T) (*Loop, *fakePlatform, mtfixture.Definition, chan struct{}) {
	t.Helper()
	l, p, _, _ := setup(t)
	l.State.MachineID = "machine-0001"
	l.State.TrustedKeys = []taskverify.Key{mtfixture.PlatformKey()}
	l.Now = func() time.Time { return mtNow }
	def := mtfixture.Script(mtName, "#!/bin/sh\n", nil)
	release := make(chan struct{})
	l.MachineTasks = &machinetaskrun.Agent{
		Dir: t.TempDir(), MachineID: l.State.MachineID, Keys: l.State.Keys,
		Fetch: func(context.Context, string) ([]byte, error) { return def.Archive, nil },
		Exec: func(context.Context, cmdrec.Spec) cmdrec.Output {
			<-release
			return cmdrec.Output{Stdout: []byte("done")}
		},
	}
	p.trust = mtfixture.Trust(1, mtfixture.Allowed{Name: mtName, Digest: def.Digest, IDs: []string{"machine-0001"}})
	return l, p, def, release
}

func runOf(def mtfixture.Definition, nonce string) client.MachineTaskRun {
	return client.MachineTaskRun{RunEnvelope: mtfixture.Run(def, "machine-0001", nil, nonce, mtNow), DefinitionSignature: def.SignatureJSON()}
}

// A run the platform delivers is run in the background and its result reported; the trust file it sent is kept.
func TestADeliveredRunIsRunAndReported(t *testing.T) {
	l, p, def, release := setupMachineTasks(t)
	p.runs = []client.MachineTaskRun{runOf(def, "nonce-0000000000000001")}
	close(release)
	if _, err := l.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	l.Wait()
	if len(p.runReports) != 1 || !p.runReports[0].OK || p.runReports[0].Output != "done" || p.runReports[0].Nonce != "nonce-0000000000000001" {
		t.Fatalf("%+v", p.runReports)
	}
	if l.MachineTasks.TrustVersion() != 1 {
		t.Errorf("trust version %d", l.MachineTasks.TrustVersion())
	}
}

// A refused run is reported at once; an allowed one waits for the slot when another task is running, and is not reported until it runs.
func TestARefusedRunIsReportedAndABusyAgentLeavesAnAllowedOne(t *testing.T) {
	l, p, def, release := setupMachineTasks(t)
	other := mtfixture.Script("container-management/other", "#!/bin/sh\n", nil)
	p.runs = []client.MachineTaskRun{runOf(def, "nonce-0000000000000002"), runOf(other, "nonce-0000000000000003"), runOf(def, "nonce-0000000000000004")}
	if _, err := l.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	reports := append([]client.RunReport(nil), p.runReports...)
	p.mu.Unlock()
	if len(reports) != 1 || reports[0].Refused == nil || reports[0].Refused.Code != machinetasks.NotAllowed || reports[0].Nonce != "nonce-0000000000000003" {
		t.Fatalf("while busy: %+v", reports)
	}
	close(release)
	l.Wait()
	if len(p.runReports) != 2 || !p.runReports[1].OK || p.runReports[1].Nonce != "nonce-0000000000000002" {
		t.Fatalf("after: %+v", p.runReports)
	}
	// The run left behind is delivered again and runs now.
	p.runs = p.runs[2:]
	if _, err := l.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	l.Wait()
	if len(p.runReports) != 3 || !p.runReports[2].OK || p.runReports[2].Nonce != "nonce-0000000000000004" {
		t.Errorf("delivered again: %+v", p.runReports)
	}
}

// The compiled-in tasks and the machine task runs share one slot: a run delivered while a task runs is left, unreported, and runs when
// delivered again after.
func TestCompiledTasksAndMachineTaskRunsRunOneAtATime(t *testing.T) {
	l, p, def, release := setupMachineTasks(t)
	close(release)
	r := l.Runner.(*fakeRunner)
	r.block = make(chan struct{})
	v := loadVectors(t)
	// The compiled-in task vectors are for their own machine id; the machine tasks keep machine-0001.
	l.State.MachineID = v.MachineID
	l.MachineTasks.MachineID = "machine-0001"
	l.State.TrustedKeys = append(append([]taskverify.Key(nil), v.TrustedKeys...), mtfixture.PlatformKey())
	l.Now = func() time.Time { return time.Date(2026, 10, 20, 12, 5, 0, 0, time.UTC) }
	p.offer = []taskverify.Envelope{v.Tasks["ping"]}
	p.runs = []client.MachineTaskRun{{RunEnvelope: mtfixture.Run(def, "machine-0001", nil, "nonce-0000000000000005", l.Now()), DefinitionSignature: def.SignatureJSON()}}
	if _, err := l.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	during := len(p.runReports)
	p.mu.Unlock()
	close(r.block)
	l.Wait()
	if during != 0 || len(p.runReports) != 0 || len(r.ran) != 1 {
		t.Fatalf("while the task ran: %d reports, after: %+v, ran %v", during, p.runReports, r.ran)
	}
	p.offer = nil
	if _, err := l.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	l.Wait()
	if len(p.runReports) != 1 || !p.runReports[0].OK {
		t.Errorf("delivered again: %+v", p.runReports)
	}
}
