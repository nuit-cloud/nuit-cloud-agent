package power

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

// exitError is a real *exec.ExitError (exit 1), made without running anything on the machine but `false`.
func exitError(t *testing.T) error {
	t.Helper()
	err := exec.Command("false").Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		t.Skipf("no false here: %v", err)
	}
	return err
}

func found(string) (string, error) { return "/usr/bin/systemctl", nil }

func TestTheCheckPassesARunningOrDegradedMachine(t *testing.T) {
	for state, err := range map[string]error{"running\n": nil, "degraded\n": exitError(t), "starting\n": exitError(t), "maintenance\n": exitError(t)} {
		var asked []string
		c := Checker{LookPath: found, Run: func(_ context.Context, name string, args ...string) (string, error) {
			asked = append([]string{name}, args...)
			return state, err
		}}
		if got := c.Check(context.Background()); got != nil {
			t.Errorf("%q refused: %v", state, got)
		}
		if strings.Join(asked, " ") != "systemctl is-system-running" {
			t.Errorf("asked %v", asked)
		}
	}
}

func TestTheCheckRefusesAMachineGoingDownOrOneItCannotRead(t *testing.T) {
	ran := false
	c := Checker{LookPath: func(string) (string, error) { return "", exec.ErrNotFound }, Run: func(context.Context, string, ...string) (string, error) {
		ran = true
		return "running\n", nil
	}}
	if err := c.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "systemctl is not on this machine") || ran {
		t.Errorf("no systemctl: %v (ran %v)", err, ran)
	}
	for _, tc := range []struct {
		out  string
		err  error
		want string
	}{
		{"stopping\n", exitError(t), "already going down"},
		{"", exitError(t), "did not say"},
		{"", errors.New("signal: killed"), "could not ask systemd"},
	} {
		c := Checker{LookPath: found, Run: func(context.Context, string, ...string) (string, error) { return tc.out, tc.err }}
		if err := c.Check(context.Background()); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q %v: %v", tc.out, tc.err, err)
		}
	}
}

func TestPerformRunsExactlySystemctlRebootOrPoweroff(t *testing.T) {
	for _, a := range []Action{Reboot, Poweroff} {
		var asked []string
		err := PerformWith(context.Background(), a, func(_ context.Context, name string, args ...string) (string, error) {
			asked = append([]string{name}, args...)
			return "", nil
		})
		if err != nil || strings.Join(asked, " ") != "systemctl "+string(a) {
			t.Errorf("%s: %v %v", a, asked, err)
		}
	}
	ran := false
	for _, a := range []Action{None, "halt", "reboot --force"} {
		if err := PerformWith(context.Background(), a, func(context.Context, string, ...string) (string, error) { ran = true; return "", nil }); err == nil {
			t.Errorf("%q was carried out", a)
		}
	}
	if ran {
		t.Error("an unknown action ran a command")
	}
	err := PerformWith(context.Background(), Reboot, func(context.Context, string, ...string) (string, error) {
		return "Failed to reboot: Access denied\n", exitError(t)
	})
	if err == nil || !strings.Contains(err.Error(), "Access denied") {
		t.Errorf("%v", err)
	}
}

func TestARequestIsCarriedOutOnce(t *testing.T) {
	var r Request
	if r.Take() != None {
		t.Error("nothing was armed")
	}
	r.Arm(Reboot)
	if r.Take() != Reboot || r.Take() != None {
		t.Error("a request must be taken once")
	}
	var nilReq *Request
	if nilReq.Take() != None {
		t.Error("a nil request arms nothing")
	}
	if ActionFor("reboot") != Reboot || ActionFor("shutdown") != Poweroff || ActionFor("poweroff") != None {
		t.Error("task names")
	}
}
