package runner

import (
	"context"
	"errors"
	"testing"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/power"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/taskverify"
)

// powerRunner has a pre-flight check that asks no real systemd: it answers err and counts how often it was asked.
func powerRunner(err error) (Runner, *int) {
	checks := 0
	r := newRunner()
	r.Power = &power.Request{}
	r.PowerCheck = func(context.Context) error { checks++; return err }
	return r, &checks
}

func TestRebootAndShutdownAreInTheCatalog(t *testing.T) {
	found := map[string]bool{}
	for _, n := range newRunner().Names() {
		found[n] = true
	}
	if !found["reboot"] || !found["shutdown"] {
		t.Errorf("catalog: %v", newRunner().Names())
	}
}

func TestRebootAndShutdownReportArmedAndLeaveTheActionToTheLoop(t *testing.T) {
	for name, want := range map[string]power.Action{"reboot": power.Reboot, "shutdown": power.Poweroff} {
		r, checks := powerRunner(nil)
		rep := r.Run(context.Background(), &taskverify.Task{Name: name, TimeoutSeconds: 60, Params: map[string]any{}})
		if rep.Status != "done" || *rep.ExitCode != 0 || rep.Output != name+" armed" || *checks != 1 {
			t.Errorf("%s: %+v", name, rep)
		}
		if got := r.TakePowerAction(); got != want {
			t.Errorf("%s armed %q", name, got)
		}
		if got := r.TakePowerAction(); got != power.None {
			t.Errorf("%s: still armed after it was taken: %q", name, got)
		}
	}
}

func TestRebootAndShutdownTakeNoParameters(t *testing.T) {
	for _, name := range []string{"reboot", "shutdown"} {
		for _, params := range []map[string]any{
			{"reason": "maintenance"},
			{"command": "rm -rf /"},
			{"delay": 0},
			{"": nil},
		} {
			r, checks := powerRunner(nil)
			rep := r.Run(context.Background(), &taskverify.Task{Name: name, TimeoutSeconds: 60, Params: params})
			if rep.Status != "failed" || *rep.ExitCode == 0 || *checks != 0 || r.TakePowerAction() != power.None {
				t.Errorf("%s %v accepted: %+v", name, params, rep)
			}
		}
	}
}

func TestAMachineThatCannotActIsNotArmed(t *testing.T) {
	for _, name := range []string{"reboot", "shutdown"} {
		r, _ := powerRunner(errors.New("the machine is already going down (systemd says stopping)"))
		rep := r.Run(context.Background(), &taskverify.Task{Name: name, TimeoutSeconds: 60})
		if rep.Status != "failed" || *rep.ExitCode == 0 || rep.Output != "the machine is already going down (systemd says stopping)" {
			t.Errorf("%s: %+v", name, rep)
		}
		if a := r.TakePowerAction(); a != power.None {
			t.Errorf("%s armed %q", name, a)
		}
	}
	// an agent set up without a power request arms nothing either
	r := newRunner()
	if rep := r.Run(context.Background(), &taskverify.Task{Name: "reboot", TimeoutSeconds: 60}); rep.Status != "failed" || r.TakePowerAction() != power.None {
		t.Errorf("%+v", rep)
	}
}

func TestAnUnknownTaskIsStillRefused(t *testing.T) {
	r, checks := powerRunner(nil)
	for _, name := range []string{"poweroff", "halt", "reboot-now", "Reboot"} {
		rep := r.Run(context.Background(), &taskverify.Task{Name: name, TimeoutSeconds: 60})
		if rep.Status != "failed" || rep.Output != "unknown task "+name {
			t.Errorf("%s: %+v", name, rep)
		}
	}
	if *checks != 0 || r.TakePowerAction() != power.None {
		t.Error("an unknown task armed something")
	}
}
