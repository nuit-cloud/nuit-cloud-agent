package loop

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/client"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/power"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/taskverify"
)

// poweringRunner stands in for a runner whose task armed a reboot or poweroff (the real one does so for the reboot and shutdown tasks).
type poweringRunner struct {
	fakeRunner
	req     power.Request
	action  power.Action
	restart bool
}

func (r *poweringRunner) Run(ctx context.Context, task *taskverify.Task) client.Report {
	rep := r.fakeRunner.Run(ctx, task)
	r.req.Arm(r.action)
	return rep
}
func (r *poweringRunner) TakePowerAction() power.Action { return r.req.Take() }
func (r *poweringRunner) RestartRequested() bool        { return r.restart }

// orderedPlatform records every ReportTask call (made or failed) in one log with the power actions, so their order can be checked.
type orderedPlatform struct {
	*fakePlatform
	mu   *sync.Mutex
	log  *[]string
	fail error
}

func (p orderedPlatform) ReportTask(ctx context.Context, id string, r client.Report) error {
	p.mu.Lock()
	*p.log = append(*p.log, "report "+r.Status)
	p.mu.Unlock()
	if p.fail != nil && r.Status != "running" {
		return p.fail
	}
	return p.fakePlatform.ReportTask(ctx, id, r)
}

func powerSetup(t *testing.T, action power.Action, reportErr error) (*Loop, *poweringRunner, *[]string, *[]string) {
	t.Helper()
	l, p, _, v := setup(t)
	var mu sync.Mutex
	events := &[]string{}
	l.Platform = orderedPlatform{fakePlatform: p, mu: &mu, log: events, fail: reportErr}
	r := &poweringRunner{action: action}
	l.Runner = r
	var logged []string
	l.Log = func(format string, args ...any) {
		mu.Lock()
		logged = append(logged, format)
		mu.Unlock()
	}
	l.Power = func(_ context.Context, a power.Action) error {
		mu.Lock()
		*events = append(*events, "power "+string(a))
		mu.Unlock()
		return nil
	}
	p.offer = []taskverify.Envelope{v.Tasks["ping"]}
	return l, r, events, &logged
}

func TestAnArmedRebootIsCarriedOutOnlyAfterTheReportWasSent(t *testing.T) {
	for _, a := range []power.Action{power.Reboot, power.Poweroff} {
		l, _, events, _ := powerSetup(t, a, nil)
		_, _ = l.Once(context.Background())
		l.Wait()
		want := []string{"report running", "report done", "power " + string(a)}
		if len(*events) != len(want) {
			t.Fatalf("%s: %v", a, *events)
		}
		for i := range want {
			if (*events)[i] != want[i] {
				t.Errorf("%s: %v, want %v", a, *events, want)
			}
		}
	}
}

func TestAReportThatCannotBeSentStillLeadsToTheRebootAfterTheAttempts(t *testing.T) {
	l, _, events, _ := powerSetup(t, power.Reboot, errors.New("network down"))
	_, _ = l.Once(context.Background())
	l.Wait()
	got := *events
	if len(got) != 1+reportAttempts+1 || got[len(got)-1] != "power reboot" {
		t.Fatalf("%v", got)
	}
	for _, e := range got[1 : 1+reportAttempts] {
		if e != "report done" {
			t.Errorf("the attempts must all come before the reboot: %v", got)
		}
	}
}

func TestAPowerActionWinsOverARestartAndIsCarriedOutOnce(t *testing.T) {
	l, r, events, _ := powerSetup(t, power.Poweroff, nil)
	r.restart = true
	restarted := false
	l.Restart = func() { restarted = true }
	_, _ = l.Once(context.Background())
	l.Wait()
	if restarted {
		t.Error("a poweroff makes the restart needless")
	}
	if r.TakePowerAction() != power.None {
		t.Error("the action must be cleared once taken")
	}
	n := 0
	for _, e := range *events {
		if e == "power poweroff" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%v", *events)
	}
}

func TestAPlainTaskPowersNothingOff(t *testing.T) {
	l, _, events, _ := powerSetup(t, power.None, nil)
	_, _ = l.Once(context.Background())
	l.Wait()
	for _, e := range *events {
		if e != "report running" && e != "report done" {
			t.Errorf("%v", *events)
		}
	}
}

func TestAFailedRebootIsLogged(t *testing.T) {
	l, _, _, logged := powerSetup(t, power.Reboot, nil)
	l.Power = func(context.Context, power.Action) error { return errors.New("Failed to reboot") }
	_, _ = l.Once(context.Background())
	l.Wait()
	found := false
	for _, f := range *logged {
		if f == "could not %s the machine for %s (%s): %v" {
			found = true
		}
	}
	if !found {
		t.Errorf("not logged: %v", *logged)
	}
}
