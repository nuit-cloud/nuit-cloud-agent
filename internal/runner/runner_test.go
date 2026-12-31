package runner

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/fwconfirm"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/hostname"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/lanscan"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/profiles"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/runtimeinstall"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/sshconfirm"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/survey"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/taskverify"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/update"
)

func newRunner() Runner {
	return Runner{
		Version: "9.9.9",
		Now:     func() time.Time { return time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC) },
		Survey:  func(context.Context) survey.Report { return survey.Report{Hostname: "box"} },
	}
}

func TestPingAnswers(t *testing.T) {
	r := newRunner().Run(context.Background(), &taskverify.Task{Name: "ping", TimeoutSeconds: 30})
	if r.Status != "done" || r.Output != "pong" || *r.ExitCode != 0 {
		t.Errorf("%+v", r)
	}
	res := r.Result.(map[string]any)
	if res["agentVersion"] != "9.9.9" || res["at"] != "2026-10-20T12:00:00Z" {
		t.Errorf("%+v", res)
	}
}

func TestSurveyReturnsTheReport(t *testing.T) {
	r := newRunner().Run(context.Background(), &taskverify.Task{Name: "survey", TimeoutSeconds: 120})
	if r.Status != "done" || r.Result.(survey.Report).Hostname != "box" {
		t.Errorf("%+v", r)
	}
}

type fakeProfiles struct {
	res   profiles.Result
	exit  int
	err   error
	calls []string
	env   []string
}

func (f *fakeProfiles) Run(_ context.Context, profile string, apply bool, env ...string) (profiles.Result, int, error) {
	f.env = env
	mode := "check"
	if apply {
		mode = "apply"
	}
	f.calls = append(f.calls, mode+" "+profile)
	r := f.res
	r.Profile, r.Mode = profile, mode
	return r, f.exit, f.err
}

func withProfiles(f *fakeProfiles) Runner {
	r := newRunner()
	r.Profiles = f
	return r
}

func profileTask(name string) *taskverify.Task {
	return &taskverify.Task{Name: name, TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-cloud-server"}}
}

func TestACheckThatFindsDriftIsDoneBecauseTheDriftIsTheAnswer(t *testing.T) {
	f := &fakeProfiles{exit: 1, res: profiles.Result{Features: []profiles.Feature{{Name: "user", Status: "ok"}, {Name: "ncs_ssh", Status: "drift"}}}}
	r := withProfiles(f).Run(context.Background(), profileTask("profile-check"))
	if r.Status != "done" || *r.ExitCode != 1 || r.Output != "check nuit-cloud-server: 1 of 2 features satisfied; still to do: ncs_ssh (drift)" {
		t.Errorf("%+v", r)
	}
	if len(f.calls) != 1 || f.calls[0] != "check nuit-cloud-server" {
		t.Errorf("a check must not apply: %v", f.calls)
	}
	if r.Result.(profiles.Result).Features[1].Status != "drift" {
		t.Error("the per-feature findings must be sent")
	}
}

func TestAnApplyIsFailedOnlyWhenAFeatureFailedNotWhenAPersonIsNeeded(t *testing.T) {
	good := &fakeProfiles{exit: 0, res: profiles.Result{Features: []profiles.Feature{{Name: "user", Status: "ok"}, {Name: "journal", Status: "applied"}}}}
	r := withProfiles(good).Run(context.Background(), profileTask("profile-apply"))
	if r.Status != "done" || *r.ExitCode != 0 || good.calls[0] != "apply nuit-cloud-server" {
		t.Errorf("%+v %v", r, good.calls)
	}

	// something is left for a person: the task did its job, so it is done, and says what is left
	needsPerson := &fakeProfiles{exit: 1, res: profiles.Result{RebootNeeded: true, Features: []profiles.Feature{{Name: "kvm", Status: "manual"}, {Name: "journal", Status: "applied"}}}}
	r = withProfiles(needsPerson).Run(context.Background(), profileTask("profile-apply"))
	if r.Status != "done" || *r.ExitCode != 1 || r.Output != "apply nuit-cloud-server: 1 of 2 features satisfied; still to do: kvm (manual); a reboot is needed" {
		t.Errorf("%+v", r)
	}
	if r.Result == nil {
		t.Error("the findings must still be sent")
	}

	// a feature that really failed is a failed apply
	broken := &fakeProfiles{exit: 1, res: profiles.Result{Features: []profiles.Feature{{Name: "ncs_packages", Status: "failed"}, {Name: "journal", Status: "applied"}}}}
	if r := withProfiles(broken).Run(context.Background(), profileTask("profile-apply")); r.Status != "failed" || r.Result == nil {
		t.Errorf("%+v", r)
	}

	// the scripts produced nothing at all and exited non-zero: failed
	empty := &fakeProfiles{exit: 2, res: profiles.Result{Features: []profiles.Feature{}}}
	if r := withProfiles(empty).Run(context.Background(), profileTask("profile-apply")); r.Status != "failed" {
		t.Errorf("%+v", r)
	}
}

func TestAProfileThatCannotRunFailsWithTheReason(t *testing.T) {
	for name, err := range map[string]error{"root": profiles.ErrNeedsRoot, "unknown": errors.New(`this agent does not carry a profile named "x"`)} {
		r := withProfiles(&fakeProfiles{err: err}).Run(context.Background(), profileTask("profile-apply"))
		if r.Status != "failed" || r.Output != err.Error() || r.Result != nil {
			t.Errorf("%s: %+v", name, r)
		}
	}
	rn := newRunner() // built without profiles
	if r := rn.Run(context.Background(), profileTask("profile-check")); r.Status != "failed" {
		t.Errorf("%+v", r)
	}
}

func TestAnUnknownTaskFailsAndNothingRuns(t *testing.T) {
	ran := false
	rn := newRunner()
	rn.Survey = func(context.Context) survey.Report { ran = true; return survey.Report{} }
	r := rn.Run(context.Background(), &taskverify.Task{Name: "rm-rf", TimeoutSeconds: 30})
	if r.Status != "failed" || ran {
		t.Errorf("%+v ran=%v", r, ran)
	}
}

// Reboot and shutdown are nuit-cloud-servers' signed task definitions (ADR 0007), run by the definition runner, never compiled-in tasks.
func TestRebootAndShutdownAreRefusedAsUnknownTasks(t *testing.T) {
	rn := newRunner()
	for _, name := range []string{"reboot", "shutdown"} {
		for _, n := range rn.Names() {
			if n == name {
				t.Errorf("%s is in the compiled catalog: %v", name, rn.Names())
			}
		}
		r := rn.Run(context.Background(), &taskverify.Task{Name: name, TimeoutSeconds: 30})
		if r.Status != "failed" || r.Output != "unknown task "+name {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestATaskThatPanicsIsAFailedTaskNotACrashedAgent(t *testing.T) {
	rn := newRunner()
	rn.Survey = func(context.Context) survey.Report { panic("boom") }
	r := rn.Run(context.Background(), &taskverify.Task{Name: "survey", TimeoutSeconds: 30})
	if r.Status != "failed" || r.Output != "the task panicked: boom" {
		t.Errorf("%+v", r)
	}
}

func TestTheTimeoutReachesTheTask(t *testing.T) {
	rn := newRunner()
	var deadline time.Time
	rn.Survey = func(ctx context.Context) survey.Report { deadline, _ = ctx.Deadline(); return survey.Report{} }
	start := time.Now()
	rn.Run(context.Background(), &taskverify.Task{Name: "survey", TimeoutSeconds: 120})
	if d := deadline.Sub(start); d < 119*time.Second || d > 121*time.Second {
		t.Errorf("deadline in %v, want ~120s", d)
	}
}

type fakeUpdater struct {
	out    update.Outcome
	err    error
	called []update.Params
}

func (f *fakeUpdater) Apply(_ context.Context, p update.Params) (update.Outcome, error) {
	f.called = append(f.called, p)
	return f.out, f.err
}

func updateTask(params map[string]any) *taskverify.Task {
	return &taskverify.Task{Name: "update-agent", TimeoutSeconds: 300, Params: params}
}

var goodUpdate = map[string]any{"version": "0.3.0", "sha256": map[string]any{"amd64": strings.Repeat("a", 64), "arm64": strings.Repeat("b", 64)}}

func TestUpdateAgentInstallsTheBuildAndAsksToRestartAfterReporting(t *testing.T) {
	f := &fakeUpdater{out: update.Outcome{From: "0.2.0", To: "0.3.0", Changed: true}}
	r := newRunner()
	r.Updater, r.Restart = f, &atomic.Bool{}
	report := r.Run(context.Background(), updateTask(goodUpdate))
	if report.Status != "done" || *report.ExitCode != 0 || report.Output != "updated from 0.2.0 to 0.3.0; restarting to start the new version" {
		t.Errorf("%+v", report)
	}
	if !r.RestartRequested() {
		t.Error("a replaced binary must ask to be restarted")
	}
	if len(f.called) != 1 || f.called[0].Version != "0.3.0" || f.called[0].SHA256["amd64"] == "" {
		t.Errorf("the signed parameters must reach the updater: %+v", f.called)
	}
}

func TestUpdateAgentToTheVersionAlreadyRunningIsDoneWithoutRestarting(t *testing.T) {
	r := newRunner()
	r.Updater, r.Restart = &fakeUpdater{out: update.Outcome{From: "0.3.0", To: "0.3.0"}}, &atomic.Bool{}
	report := r.Run(context.Background(), updateTask(goodUpdate))
	if report.Status != "done" || report.Output != "already at 0.3.0" || r.RestartRequested() {
		t.Errorf("%+v restart=%v", report, r.RestartRequested())
	}
}

func TestUpdateAgentFailsWithTheReasonAndNeverRestarts(t *testing.T) {
	for name, tc := range map[string]struct {
		updater *fakeUpdater
		params  map[string]any
		want    string
	}{
		"the updater refuses": {&fakeUpdater{err: errors.New("the download does not match the checksum the platform signed")}, goodUpdate, "does not match"},
		"bad parameters":      {&fakeUpdater{}, map[string]any{"version": "latest"}, "no usable version"},
	} {
		r := newRunner()
		r.Updater, r.Restart = tc.updater, &atomic.Bool{}
		report := r.Run(context.Background(), updateTask(tc.params))
		if report.Status != "failed" || !strings.Contains(report.Output, tc.want) || r.RestartRequested() {
			t.Errorf("%s: %+v", name, report)
		}
		if name == "bad parameters" && len(tc.updater.called) != 0 {
			t.Error("nothing may be tried with parameters that do not validate")
		}
	}
	r := newRunner() // built without an updater
	if report := r.Run(context.Background(), updateTask(goodUpdate)); report.Status != "failed" {
		t.Errorf("%+v", report)
	}
}

func TestTheCatalogIncludesUpdateAgent(t *testing.T) {
	found := false
	for _, n := range newRunner().Names() {
		found = found || n == "update-agent"
	}
	if !found {
		t.Error("the agent must carry update-agent in its catalog")
	}
}

type fakeStager struct {
	err     error
	staged  int
	cleaned int
}

func (f *fakeStager) Stage(_ context.Context, _ runtimeinstall.Params) ([]string, func(), error) {
	f.staged++
	if f.err != nil {
		return nil, nil, f.err
	}
	return []string{"NCS_RUNTIME_BUNDLE=/stage/bundle"}, func() { f.cleaned++ }, nil
}

func runtimeTask(name string) *taskverify.Task {
	hex := func(c string) string { return strings.Repeat(c, 64) }
	return &taskverify.Task{Name: name, TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-container-service", "runtime": map[string]any{
		"bundleVersion": "v4", "bundleSha256": hex("a"), "containerdVersion": "2.2.10", "containerdSha256": hex("b"), "crictlVersion": "1.37.0", "crictlSha256": hex("d"), "rootFingerprint": hex("c"),
	}}}
}

func TestAProfileApplyThatCarriesTheRuntimeStagesItAndHandsItToTheScripts(t *testing.T) {
	f := &fakeProfiles{res: profiles.Result{Features: []profiles.Feature{{Name: "oci_saas_runtime", Status: "applied"}}}}
	st := &fakeStager{}
	r := withProfiles(f)
	r.Runtime = st
	rep := r.Run(context.Background(), runtimeTask("profile-apply"))
	if rep.Status != "done" || st.staged != 1 || st.cleaned != 1 || strings.Join(f.env, "|") != "NCS_RUNTIME_BUNDLE=/stage/bundle|NCS_CONTAINERD_VERSION=2.2.10" {
		t.Errorf("%+v staged=%d cleaned=%d env=%v", rep, st.staged, st.cleaned, f.env)
	}
}

func TestAFailedStageStopsTheApplyBeforeAnythingRuns(t *testing.T) {
	f := &fakeProfiles{}
	r := withProfiles(f)
	r.Runtime = &fakeStager{err: errors.New("does not match the checksum")}
	rep := r.Run(context.Background(), runtimeTask("profile-apply"))
	if rep.Status != "failed" || len(f.calls) != 0 || !strings.Contains(rep.Output, "does not match") {
		t.Errorf("%+v calls=%v", rep, f.calls)
	}
}

func TestACheckNeedsNoDownloadButKnowsWhichBundleAndContainerdArePinned(t *testing.T) {
	f := &fakeProfiles{}
	st := &fakeStager{}
	r := withProfiles(f)
	r.Runtime = st
	r.Run(context.Background(), runtimeTask("profile-check"))
	if st.staged != 0 || strings.Join(f.env, "|") != "NCS_RUNTIME_BUNDLE_SHA256="+strings.Repeat("a", 64)+"|NCS_CONTAINERD_VERSION=2.2.10" {
		t.Errorf("staged=%d env=%v", st.staged, f.env)
	}
	// a containerd version that is not a plain version never reaches the scripts; the check still runs on the bundle alone
	f2 := &fakeProfiles{}
	task := runtimeTask("profile-check")
	task.Params["runtime"].(map[string]any)["containerdVersion"] = "2.2.10; reboot"
	withProfiles(f2).Run(context.Background(), task)
	if strings.Join(f2.env, "|") != "NCS_RUNTIME_BUNDLE_SHA256="+strings.Repeat("a", 64) {
		t.Errorf("env=%v", f2.env)
	}
}

func TestBadRuntimeParametersAreRefused(t *testing.T) {
	r := withProfiles(&fakeProfiles{})
	r.Runtime = &fakeStager{}
	task := runtimeTask("profile-apply")
	task.Params["runtime"].(map[string]any)["bundleSha256"] = "../../etc/passwd"
	if rep := r.Run(context.Background(), task); rep.Status != "failed" {
		t.Errorf("%+v", rep)
	}
}

func smokeTask(ns string) *taskverify.Task {
	return &taskverify.Task{Name: "runtime-smoke", TimeoutSeconds: 30, Params: map[string]any{"namespace": ns}}
}

func TestTheSmokeTestPassesOnlyWhenItSaysSoAndExitsZero(t *testing.T) {
	r := newRunner()
	r.Smoke = func(_ context.Context, ns, _ string) (string, int, error) {
		return "pod up in " + ns + "\nSMOKE OK\n", 0, nil
	}
	if rep := r.Run(context.Background(), smokeTask("nuit-cloud-platform")); rep.Status != "done" || rep.Result.(map[string]any)["passed"] != true {
		t.Errorf("%+v", rep)
	}
	r.Smoke = func(context.Context, string, string) (string, int, error) {
		return "GET http://10.89.0.2/ -> 000\nSMOKE FAILED\n", 1, nil
	}
	if rep := r.Run(context.Background(), smokeTask("nuit-cloud-platform")); rep.Status != "failed" || !strings.Contains(rep.Output, "SMOKE FAILED") {
		t.Errorf("%+v", rep)
	}
	r.Smoke = func(context.Context, string, string) (string, int, error) {
		return "SMOKE OK but the script died\n", 2, nil
	}
	if rep := r.Run(context.Background(), smokeTask("x")); rep.Status != "failed" {
		t.Errorf("an exit status of 2 passed: %+v", rep)
	}
}

func TestTheSmokeTestRefusesAnOddNamespaceAndReportsAMissingScript(t *testing.T) {
	r := newRunner()
	called := false
	r.Smoke = func(context.Context, string, string) (string, int, error) { called = true; return "", 0, nil }
	if rep := r.Run(context.Background(), smokeTask("../etc; rm -rf /")); rep.Status != "failed" || called {
		t.Errorf("%+v called=%v", rep, called)
	}
	r.Smoke = func(context.Context, string, string) (string, int, error) {
		return "", 0, errors.New("the runtime's smoke test is not on this machine")
	}
	if rep := r.Run(context.Background(), smokeTask("nuit-cloud-platform")); rep.Status != "failed" || !strings.Contains(rep.Output, "not on this machine") {
		t.Errorf("%+v", rep)
	}
}

func smokeTaskAt(ns string, addr any) *taskverify.Task {
	t := smokeTask(ns)
	t.Params["tenantAddress"] = addr
	return t
}

func TestTheSmokeTestIsGivenTheTenantAddressWhenTheScriptTakesIt(t *testing.T) {
	r := newRunner()
	var got []string
	r.SmokeKnowsTenantAddress = func(context.Context) bool { return true }
	r.Smoke = func(_ context.Context, ns, addr string) (string, int, error) {
		got = append(got, addr)
		return "published port: 10.20.255.3:40123 answered\nSMOKE OK\n", 0, nil
	}
	rep := r.Run(context.Background(), smokeTaskAt("nuit-cloud-platform", "10.20.255.3"))
	res, _ := rep.Result.(map[string]any)
	if rep.Status != "done" || len(got) != 1 || got[0] != "10.20.255.3" || res["tenantAddress"] != "10.20.255.3" || res["tenantAddressSkipped"] != nil {
		t.Errorf("%+v got=%v", rep, got)
	}
	// without the parameter, nothing is passed and the script is not asked
	asked := false
	r.SmokeKnowsTenantAddress = func(context.Context) bool { asked = true; return true }
	got = nil
	if rep := r.Run(context.Background(), smokeTask("nuit-cloud-platform")); rep.Status != "done" || len(got) != 1 || got[0] != "" || asked {
		t.Errorf("%+v got=%v asked=%v", rep, got, asked)
	}
}

func TestAnOlderSmokeScriptRunsWithoutTheTenantAddressAndTheResultSaysSo(t *testing.T) {
	r := newRunner()
	var got []string
	r.SmokeKnowsTenantAddress = func(context.Context) bool { return false }
	r.Smoke = func(_ context.Context, ns, addr string) (string, int, error) {
		got = append(got, addr)
		return "SMOKE OK\n", 0, nil
	}
	rep := r.Run(context.Background(), smokeTaskAt("nuit-cloud-platform", "10.20.255.3"))
	res, _ := rep.Result.(map[string]any)
	if rep.Status != "done" || len(got) != 1 || got[0] != "" || res["tenantAddress"] != nil ||
		!strings.Contains(res["tenantAddressSkipped"].(string), "does not take --tenant-address") || !strings.Contains(rep.Output, "no published port was proved on 10.20.255.3") {
		t.Errorf("%+v got=%v", rep, got)
	}
}

func TestTheSmokeTestRefusesATenantAddressThatIsNotAnIPv4Address(t *testing.T) {
	r := newRunner()
	called := false
	r.SmokeKnowsTenantAddress = func(context.Context) bool { return true }
	r.Smoke = func(context.Context, string, string) (string, int, error) { called = true; return "SMOKE OK\n", 0, nil }
	for _, bad := range []any{"10.20.255.3 --x", "--tenant-address", "10.20.255", "999.1.1.1", "::1", "", 42, []any{"10.0.0.1"}} {
		if rep := r.Run(context.Background(), smokeTaskAt("nuit-cloud-platform", bad)); rep.Status != "failed" || called {
			t.Errorf("%#v: %+v called=%v", bad, rep, called)
		}
	}
}

func TestTheManagementAddressReachesTheScriptsAsEnvironment(t *testing.T) {
	f := &fakeProfiles{res: profiles.Result{Features: []profiles.Feature{{Name: "ncs_address", Status: "applied"}}}}
	r := withProfiles(f)
	r.PlatformURL = "https://agent.example"
	task := &taskverify.Task{Name: "profile-apply", TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-cloud-address", "network": map[string]any{"managementAddress": "10.10.10.162"}}}
	if rep := r.Run(context.Background(), task); rep.Status != "done" || len(f.env) != 2 || f.env[0] != "NCS_MANAGEMENT_ADDRESS=10.10.10.162" || f.env[1] != "NCS_PLATFORM_URL=https://agent.example" {
		t.Errorf("%+v env=%v", rep, f.env)
	}
	for _, bad := range []string{"", "10.10.10.999", "10.10.10.1; reboot", "fe80::1", "$(id)"} {
		f2 := &fakeProfiles{}
		r2 := withProfiles(f2)
		task.Params["network"] = map[string]any{"managementAddress": bad}
		if rep := r2.Run(context.Background(), task); rep.Status != "failed" || len(f2.calls) != 0 {
			t.Errorf("%q: %+v calls=%v", bad, rep, f2.calls)
		}
	}
}

// Moving the management address onto a tagged VLAN (nuit-cloud/nuit-cloud#197): the VLAN, prefix and gateway reach the scripts, and a
// combination that does not make sense never reaches them.
func TestAManagementVLANReachesTheScriptsAndABadCombinationIsRefused(t *testing.T) {
	good := func() map[string]any {
		return map[string]any{"managementAddress": "10.31.0.18", "vlanId": float64(31), "prefix": float64(24), "gateway": "10.31.0.1"}
	}
	f := &fakeProfiles{res: profiles.Result{Features: []profiles.Feature{{Name: "ncs_address", Status: "applied"}}}}
	r := withProfiles(f)
	r.PlatformURL = "https://agent.example"
	task := &taskverify.Task{Name: "profile-apply", TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-cloud-address", "network": good()}}
	if rep := r.Run(context.Background(), task); rep.Status != "done" || strings.Join(f.env, "|") != "NCS_MANAGEMENT_ADDRESS=10.31.0.18|NCS_PLATFORM_URL=https://agent.example|NCS_MANAGEMENT_VLAN=31|NCS_MANAGEMENT_PREFIX=24|NCS_MANAGEMENT_GATEWAY=10.31.0.1" {
		t.Errorf("%+v env=%v", rep, f.env)
	}
	// the edges of what is allowed
	for name, mutate := range map[string]func(map[string]any){
		"vlan 1":    func(m map[string]any) { m["vlanId"] = float64(1) },
		"vlan 4094": func(m map[string]any) { m["vlanId"] = float64(4094) },
		"/16":       func(m map[string]any) { m["prefix"] = float64(16); m["gateway"] = "10.31.255.254" },
		"/30":       func(m map[string]any) { m["managementAddress"] = "10.31.0.2"; m["prefix"] = float64(30) },
	} {
		v := good()
		mutate(v)
		f2 := &fakeProfiles{}
		task.Params["network"] = v
		if rep := withProfiles(f2).Run(context.Background(), task); rep.Status != "done" || len(f2.calls) != 1 || len(f2.env) != 5 {
			t.Errorf("%s: %+v env=%v", name, rep, f2.env)
		}
	}
	for name, mutate := range map[string]func(map[string]any){
		"vlan without prefix":    func(m map[string]any) { delete(m, "prefix") },
		"vlan without gateway":   func(m map[string]any) { delete(m, "gateway") },
		"prefix without vlan":    func(m map[string]any) { delete(m, "vlanId"); delete(m, "gateway") },
		"gateway without vlan":   func(m map[string]any) { delete(m, "vlanId"); delete(m, "prefix") },
		"vlan 0":                 func(m map[string]any) { m["vlanId"] = float64(0) },
		"vlan 4095":              func(m map[string]any) { m["vlanId"] = float64(4095) },
		"vlan not whole":         func(m map[string]any) { m["vlanId"] = 31.5 },
		"vlan as text":           func(m map[string]any) { m["vlanId"] = "31" },
		"vlan null":              func(m map[string]any) { m["vlanId"] = nil },
		"vlan hostile":           func(m map[string]any) { m["vlanId"] = "31; reboot" },
		"prefix 15":              func(m map[string]any) { m["prefix"] = float64(15) },
		"prefix 31":              func(m map[string]any) { m["prefix"] = float64(31) },
		"prefix as text":         func(m map[string]any) { m["prefix"] = "24" },
		"gateway outside subnet": func(m map[string]any) { m["gateway"] = "10.10.10.1" },
		"gateway is the address": func(m map[string]any) { m["gateway"] = "10.31.0.18" },
		"gateway is the network": func(m map[string]any) { m["gateway"] = "10.31.0.0" },
		"gateway is broadcast":   func(m map[string]any) { m["gateway"] = "10.31.0.255" },
		"address is broadcast":   func(m map[string]any) { m["managementAddress"] = "10.31.0.255" },
		"gateway not IPv4":       func(m map[string]any) { m["gateway"] = "fe80::1" },
		"gateway hostile":        func(m map[string]any) { m["gateway"] = "10.31.0.1; reboot" },
		"gateway command":        func(m map[string]any) { m["gateway"] = "$(id)" },
		"gateway leading zero":   func(m map[string]any) { m["gateway"] = "10.31.0.01" },
		"gateway outside a /30": func(m map[string]any) {
			m["managementAddress"] = "10.31.0.2"
			m["prefix"] = float64(30)
			m["gateway"] = "10.31.0.5"
		},
		"address hostile": func(m map[string]any) { m["managementAddress"] = "10.31.0.18\nNCS_MANAGEMENT_VLAN=5" },
	} {
		v := good()
		mutate(v)
		f2 := &fakeProfiles{}
		task.Params["network"] = v
		if rep := withProfiles(f2).Run(context.Background(), task); rep.Status != "failed" || len(f2.calls) != 0 {
			t.Errorf("%s: %+v calls=%v", name, rep, f2.calls)
		}
	}
}

func TestAnAddressScanReportsWhatAnswered(t *testing.T) {
	r := newRunner()
	r.Scan = func(_ context.Context, first, last string) (lanscan.Result, error) {
		if first != "10.10.10.161" || last != "10.10.10.199" {
			t.Errorf("scanned %s-%s", first, last)
		}
		return lanscan.Result{From: "eth0", Method: "arping", Scanned: 38, Answered: []lanscan.Answer{{Address: "10.10.10.170", MAC: "aa:bb"}}}, nil
	}
	task := &taskverify.Task{Name: "address-scan", TimeoutSeconds: 30, Params: map[string]any{"first": "10.10.10.161", "last": "10.10.10.199"}}
	rep := r.Run(context.Background(), task)
	if rep.Status != "done" || rep.Output != "scanned 38 addresses from eth0 (arping): 1 answered" {
		t.Errorf("%+v", rep)
	}
	r.Scan = func(context.Context, string, string) (lanscan.Result, error) {
		return lanscan.Result{}, errors.New("a scan only looks at private addresses")
	}
	if rep := r.Run(context.Background(), task); rep.Status != "failed" || !strings.Contains(rep.Output, "private") {
		t.Errorf("%+v", rep)
	}
}

func TestTheVLANSliceReachesTheScriptsAsEnvironmentAndBadPartsAreRefused(t *testing.T) {
	good := func() map[string]any {
		return map[string]any{"id": float64(5), "address": "10.20.0.18", "prefix": float64(24), "gateway": "10.20.0.1", "tenantAddresses": []any{"10.20.0.19", "10.20.0.20"}}
	}
	f := &fakeProfiles{res: profiles.Result{Features: []profiles.Feature{{Name: "ncs_vlan", Status: "applied"}}}}
	r := withProfiles(f)
	r.PlatformURL = "https://agent.example"
	task := &taskverify.Task{Name: "profile-apply", TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-cloud-vlan", "vlan": good()}}
	if rep := r.Run(context.Background(), task); rep.Status != "done" || strings.Join(f.env, "|") != "NCS_VLAN_ID=5|NCS_VLAN_PREFIX=24|NCS_VLAN_ADDRESS=10.20.0.18|NCS_VLAN_GATEWAY=10.20.0.1|NCS_VLAN_TENANT_ADDRESSES=10.20.0.19 10.20.0.20|NCS_PLATFORM_URL=https://agent.example" {
		t.Errorf("%+v env=%v", rep, f.env)
	}
	for name, mutate := range map[string]func(map[string]any){
		"id":              func(m map[string]any) { m["id"] = float64(5000) },
		"prefix":          func(m map[string]any) { m["prefix"] = float64(8) },
		"address":         func(m map[string]any) { m["address"] = "10.20.0.18; reboot" },
		"gateway":         func(m map[string]any) { m["gateway"] = "fe80::1" },
		"bad tenant":      func(m map[string]any) { m["tenantAddresses"] = []any{"10.20.0.19", "$(id)"} },
		"spaced tenant":   func(m map[string]any) { m["tenantAddresses"] = []any{"10.20.0.19 10.20.0.20"} },
		"tenant not list": func(m map[string]any) { m["tenantAddresses"] = "10.20.0.19" },
		"null tenants":    func(m map[string]any) { m["tenantAddresses"] = nil },
		// one network (nuit-cloud/nuit-cloud#197)
		"gateway outside":        func(m map[string]any) { m["gateway"] = "10.21.0.1" },
		"gateway is own":         func(m map[string]any) { m["gateway"] = "10.20.0.18" },
		"tenant outside":         func(m map[string]any) { m["tenantAddresses"] = []any{"10.20.1.19"} },
		"tenant is own":          func(m map[string]any) { m["tenantAddresses"] = []any{"10.20.0.19", "10.20.0.18"} },
		"tenant is gateway":      func(m map[string]any) { m["tenantAddresses"] = []any{"10.20.0.1"} },
		"tenant is broadcast":    func(m map[string]any) { m["tenantAddresses"] = []any{"10.20.0.255"} },
		"own is network address": func(m map[string]any) { m["address"] = "10.20.0.0" },
		"own outside at /16":     func(m map[string]any) { m["address"] = "10.21.255.18"; m["prefix"] = float64(16) },
		"too many tenants": func(m map[string]any) {
			l := make([]any, 33)
			for i := range l {
				l[i] = "10.20.0." + strconv.Itoa(19+i)
			}
			m["tenantAddresses"] = l
		},
	} {
		v := good()
		mutate(v)
		f2 := &fakeProfiles{}
		task.Params["vlan"] = v
		if rep := withProfiles(f2).Run(context.Background(), task); rep.Status != "failed" || len(f2.calls) != 0 {
			t.Errorf("%s: %+v calls=%v", name, rep, f2.calls)
		}
	}
}

// The tenant VLAN renumbered (nuit-cloud/nuit-cloud#197): the network is /16, the node's own address is in 10.20.255.0/24, and the
// Ingress Service machine carries 10.20.0.34 (its old own address) as one of its tenant addresses.
func TestTheRenumberedVLANSliceReachesTheScripts(t *testing.T) {
	v := map[string]any{"id": float64(5), "address": "10.20.255.34", "prefix": float64(16), "gateway": "10.20.0.1", "tenantAddresses": []any{"10.20.0.34", "10.20.0.3"}}
	f := &fakeProfiles{res: profiles.Result{Features: []profiles.Feature{{Name: "ncs_vlan", Status: "applied"}}}}
	r := withProfiles(f)
	r.PlatformURL = "https://agent.example"
	task := &taskverify.Task{Name: "profile-apply", TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-cloud-vlan", "vlan": v}}
	if rep := r.Run(context.Background(), task); rep.Status != "done" || strings.Join(f.env, "|") != "NCS_VLAN_ID=5|NCS_VLAN_PREFIX=16|NCS_VLAN_ADDRESS=10.20.255.34|NCS_VLAN_GATEWAY=10.20.0.1|NCS_VLAN_TENANT_ADDRESSES=10.20.0.34 10.20.0.3|NCS_PLATFORM_URL=https://agent.example" {
		t.Errorf("%+v env=%v", rep, f.env)
	}
}

// Tenant addresses are leases the tenant-address task moves (nuit-cloud/nuit-cloud#189): a slice with none, given as an empty list or not
// at all, reaches the scripts as an empty list.
func TestAVLANSliceWithNoTenantAddressesReachesTheScriptsAsAnEmptyList(t *testing.T) {
	for name, tenants := range map[string]any{"empty": []any{}, "absent": nil} {
		v := map[string]any{"id": float64(5), "address": "10.20.0.18", "prefix": float64(24), "gateway": "10.20.0.1"}
		if tenants != nil {
			v["tenantAddresses"] = tenants
		}
		f := &fakeProfiles{res: profiles.Result{Features: []profiles.Feature{{Name: "ncs_vlan", Status: "applied"}}}}
		r := withProfiles(f)
		r.PlatformURL = "https://agent.example"
		task := &taskverify.Task{Name: "profile-apply", TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-cloud-vlan", "vlan": v}}
		if rep := r.Run(context.Background(), task); rep.Status != "done" || strings.Join(f.env, "|") != "NCS_VLAN_ID=5|NCS_VLAN_PREFIX=24|NCS_VLAN_ADDRESS=10.20.0.18|NCS_VLAN_GATEWAY=10.20.0.1|NCS_VLAN_TENANT_ADDRESSES=|NCS_PLATFORM_URL=https://agent.example" {
			t.Errorf("%s: %+v env=%v", name, rep, f.env)
		}
	}
}

// The platform services network (nuit-cloud/nuit-cloud#251): 10.32.0.0/24 on VLAN 32, the tower at 10.32.0.12. The four values reach the
// scripts as NCS_PSN_*, checked as the tenant VLAN's slice is, and the profile runs only with them.
func TestThePlatformNetworkReachesTheScriptsAndBadPartsAreRefused(t *testing.T) {
	good := func() map[string]any {
		return map[string]any{"id": float64(32), "address": "10.32.0.12", "prefix": float64(24), "gateway": "10.32.0.1"}
	}
	for _, name := range []string{"profile-apply", "profile-check"} {
		f := &fakeProfiles{res: profiles.Result{Features: []profiles.Feature{{Name: "ncs_platform_vlan", Status: "applied"}}}}
		r := withProfiles(f)
		r.PlatformURL = "https://agent.example"
		task := &taskverify.Task{Name: name, TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-cloud-platform-network", "platformNetwork": good()}}
		if rep := r.Run(context.Background(), task); rep.Status != "done" || strings.Join(f.env, "|") != "NCS_PSN_ID=32|NCS_PSN_ADDRESS=10.32.0.12|NCS_PSN_PREFIX=24|NCS_PSN_GATEWAY=10.32.0.1|NCS_PLATFORM_URL=https://agent.example" {
			t.Errorf("%s: %+v env=%v", name, rep, f.env)
		}
	}
	for name, mutate := range map[string]func(map[string]any){
		"id 1":                func(m map[string]any) { m["id"] = float64(1) },
		"id 0":                func(m map[string]any) { m["id"] = float64(0) },
		"id 4095":             func(m map[string]any) { m["id"] = float64(4095) },
		"id not whole":        func(m map[string]any) { m["id"] = 32.5 },
		"id as text":          func(m map[string]any) { m["id"] = "32" },
		"id missing":          func(m map[string]any) { delete(m, "id") },
		"prefix 8":            func(m map[string]any) { m["prefix"] = float64(8) },
		"prefix 31":           func(m map[string]any) { m["prefix"] = float64(31) },
		"prefix missing":      func(m map[string]any) { delete(m, "prefix") },
		"address hostile":     func(m map[string]any) { m["address"] = "10.32.0.12; reboot" },
		"address newline":     func(m map[string]any) { m["address"] = "10.32.0.12\nNCS_PSN_ID=5" },
		"address public":      func(m map[string]any) { m["address"] = "8.8.8.12"; m["gateway"] = "8.8.8.1" },
		"address 172.32":      func(m map[string]any) { m["address"] = "172.32.0.12"; m["gateway"] = "172.32.0.1" },
		"address IPv6":        func(m map[string]any) { m["address"] = "fd00::12" },
		"address network":     func(m map[string]any) { m["address"] = "10.32.0.0" },
		"address broadcast":   func(m map[string]any) { m["address"] = "10.32.0.255" },
		"address missing":     func(m map[string]any) { delete(m, "address") },
		"gateway outside":     func(m map[string]any) { m["gateway"] = "10.33.0.1" },
		"gateway is address":  func(m map[string]any) { m["gateway"] = "10.32.0.12" },
		"gateway broadcast":   func(m map[string]any) { m["gateway"] = "10.32.0.255" },
		"gateway not an IP":   func(m map[string]any) { m["gateway"] = "router" },
		"gateway missing":     func(m map[string]any) { delete(m, "gateway") },
		"another key":         func(m map[string]any) { m["tenantAddresses"] = []any{"10.32.0.20"} },
		"address outside /24": func(m map[string]any) { m["gateway"] = "10.32.1.1" },
	} {
		v := good()
		mutate(v)
		f := &fakeProfiles{}
		task := &taskverify.Task{Name: "profile-apply", TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-cloud-platform-network", "platformNetwork": v}}
		if rep := withProfiles(f).Run(context.Background(), task); rep.Status != "failed" || len(f.calls) != 0 {
			t.Errorf("%s: %+v calls=%v", name, rep, f.calls)
		}
	}
	// the profile does not run without the network, or with it as anything but an object; and the network goes with that profile only
	for name, params := range map[string]map[string]any{
		"absent":          {"profile": "nuit-cloud-platform-network"},
		"null":            {"profile": "nuit-cloud-platform-network", "platformNetwork": nil},
		"a list":          {"profile": "nuit-cloud-platform-network", "platformNetwork": []any{good()}},
		"another profile": {"profile": "nuit-cloud-vlan", "platformNetwork": good()},
	} {
		f := &fakeProfiles{}
		task := &taskverify.Task{Name: "profile-check", TimeoutSeconds: 30, Params: params}
		if rep := withProfiles(f).Run(context.Background(), task); rep.Status != "failed" || len(f.calls) != 0 {
			t.Errorf("%s: %+v calls=%v", name, rep, f.calls)
		}
	}
}

// Docker for Nuit Platform Services (nuit-cloud/nuit-cloud#251): the memory cap of the platform's containers reaches the scripts as
// NCS_PLATFORM_DOCKER_MEMORY_MAX, a systemd size of at least 256M; the profile runs only with it, and it goes with that profile only.
func TestThePlatformDockerSettingsReachTheScriptsAndBadOnesAreRefused(t *testing.T) {
	for _, size := range []string{"6G", "256M", "262144K", "268435456", "1T"} {
		for _, name := range []string{"profile-apply", "profile-check"} {
			f := &fakeProfiles{res: profiles.Result{Features: []profiles.Feature{{Name: "ncs_platform_docker", Status: "applied"}}}}
			task := &taskverify.Task{Name: name, TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-platform-services", "platformDocker": map[string]any{"memoryMax": size}}}
			if rep := withProfiles(f).Run(context.Background(), task); rep.Status != "done" || strings.Join(f.env, "|") != "NCS_PLATFORM_DOCKER_MEMORY_MAX="+size {
				t.Errorf("%s %s: %+v env=%v", name, size, rep, f.env)
			}
		}
	}
	for name, v := range map[string]any{
		"no unit too small":   "6",
		"255M":                "255M",
		"lower case":          "6g",
		"a fraction":          "1.5G",
		"a percentage":        "50%",
		"infinity":            "infinity",
		"a space":             "6 G",
		"a leading zero":      "06G",
		"zero":                "0",
		"hostile":             "6G; reboot",
		"a newline":           "6G\nNCS_X=1",
		"too large":           "999999999999999T",
		"a number":            float64(6442450944),
		"empty":               "",
		"bytes with a suffix": "6GB",
	} {
		f := &fakeProfiles{}
		task := &taskverify.Task{Name: "profile-apply", TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-platform-services", "platformDocker": map[string]any{"memoryMax": v}}}
		if rep := withProfiles(f).Run(context.Background(), task); rep.Status != "failed" || len(f.calls) != 0 {
			t.Errorf("%s: %+v calls=%v", name, rep, f.calls)
		}
	}
	for name, params := range map[string]map[string]any{
		"absent":          {"profile": "nuit-platform-services"},
		"null":            {"profile": "nuit-platform-services", "platformDocker": nil},
		"a list":          {"profile": "nuit-platform-services", "platformDocker": []any{map[string]any{"memoryMax": "6G"}}},
		"no memoryMax":    {"profile": "nuit-platform-services", "platformDocker": map[string]any{}},
		"another key":     {"profile": "nuit-platform-services", "platformDocker": map[string]any{"memoryMax": "6G", "user": "root"}},
		"another profile": {"profile": "nuit-container-service", "platformDocker": map[string]any{"memoryMax": "6G"}},
	} {
		f := &fakeProfiles{}
		task := &taskverify.Task{Name: "profile-check", TimeoutSeconds: 30, Params: params}
		if rep := withProfiles(f).Run(context.Background(), task); rep.Status != "failed" || len(f.calls) != 0 {
			t.Errorf("%s: %+v calls=%v", name, rep, f.calls)
		}
	}
}

func TestTheKeysThePlatformNamesReachTheScriptsAndBadOnesAreRefused(t *testing.T) {
	fp := "SHA256:" + strings.Repeat("A", 43)
	f := &fakeProfiles{}
	r := withProfiles(f)
	task := &taskverify.Task{Name: "profile-apply", TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-cloud-ssh", "ssh": map[string]any{"requireFingerprints": []any{fp, "SHA256:" + strings.Repeat("b", 43)}}}}
	if rep := r.Run(context.Background(), task); rep.Status != "done" || len(f.env) != 1 || f.env[0] != "NCS_SSH_REQUIRE_FINGERPRINTS="+fp+" SHA256:"+strings.Repeat("b", 43) {
		t.Errorf("%+v env=%v", rep, f.env)
	}
	for _, bad := range []any{[]any{}, []any{"nope"}, []any{fp + "; reboot"}, "SHA256:x"} {
		f2 := &fakeProfiles{}
		task.Params["ssh"] = map[string]any{"requireFingerprints": bad}
		if rep := withProfiles(f2).Run(context.Background(), task); rep.Status != "failed" || len(f2.calls) != 0 {
			t.Errorf("%v: %+v calls=%v", bad, rep, f2.calls)
		}
	}
}

func TestSSHConfirmReportsWhatTheConfirmerSaid(t *testing.T) {
	r := newRunner()
	r.SSHConfirm = func(context.Context) (sshconfirm.Result, error) {
		return sshconfirm.Result{Armed: true, Confirmed: true, Note: "SSH is hardened and the rollback is cancelled"}, nil
	}
	if rep := r.Run(context.Background(), &taskverify.Task{Name: "ssh-confirm", TimeoutSeconds: 30}); rep.Status != "done" || rep.Output != "SSH is hardened and the rollback is cancelled" {
		t.Errorf("%+v", rep)
	}
	r.SSHConfirm = func(context.Context) (sshconfirm.Result, error) {
		return sshconfirm.Result{Armed: true}, errors.New("sshd does not use the hardened settings")
	}
	if rep := r.Run(context.Background(), &taskverify.Task{Name: "ssh-confirm", TimeoutSeconds: 30}); rep.Status != "failed" {
		t.Errorf("%+v", rep)
	}
}

func TestFirewallParametersBecomeTheScriptsSettingsAndAreCheckedAgain(t *testing.T) {
	env, err := firewallEnvironment(map[string]any{"tcp": []any{float64(80), float64(443)}, "sshFrom": []any{"10.10.10.0/24"}})
	if err != nil || strings.Join(env, "|") != "NCS_FIREWALL_TCP=80,443|NCS_FIREWALL_SSH_FROM=10.10.10.0/24" {
		t.Fatalf("%v %v", env, err)
	}
	for _, bad := range []map[string]any{
		{"tcp": []any{float64(0)}}, {"tcp": []any{float64(70000)}}, {"tcp": []any{"80"}}, {"tcp": []any{80.5}},
		{"sshFrom": []any{"10.0.0.0"}}, {"sshFrom": []any{"300.0.0.0/8"}}, {"sshFrom": []any{"10.0.0.0/33"}}, {"sshFrom": []any{"$(id)/8"}},
	} {
		if _, err := firewallEnvironment(bad); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
}

// The pod rules (nuit-cloud/nuit-cloud#91) reach the script only in the contract's shape: anything else refuses the task with a plain error.
func TestFirewallPodRulesBecomeTheScriptsSettingsAndAnythingElseIsRefused(t *testing.T) {
	pods := func() map[string]any {
		return map[string]any{
			"mode":  "observe",
			"allow": []any{"10.10.10.161:5335", "10.20.0.0/24", "10.10.10.140", "10.10.10.0/24:9000"},
			"admin": map[string]any{
				"targets": []any{"10.20.0.3", "10.20.0.4"},
				"ports":   []any{float64(5380), float64(53443)},
				"from":    []any{"10.10.10.140", "10.10.10.0/24"},
			},
		}
	}
	env, err := firewallEnvironment(map[string]any{"tcp": []any{float64(443)}, "pods": pods()})
	want := "NCS_FIREWALL_TCP=443|NCS_FIREWALL_SSH_FROM=|NCS_FIREWALL_POD_MODE=observe|NCS_FIREWALL_POD_ALLOW=10.10.10.161:5335,10.20.0.0/24,10.10.10.140,10.10.10.0/24:9000" +
		"|NCS_FIREWALL_ADMIN_TARGETS=10.20.0.3,10.20.0.4|NCS_FIREWALL_ADMIN_PORTS=5380,53443|NCS_FIREWALL_ADMIN_FROM=10.10.10.140,10.10.10.0/24"
	if err != nil || strings.Join(env, "|") != want {
		t.Fatalf("%v %v", env, err)
	}
	// enforce, nothing allowed, no admin rules: only the mode and an empty allow list
	env, err = firewallEnvironment(map[string]any{"pods": map[string]any{"mode": "enforce", "allow": []any{}}})
	if err != nil || strings.Join(env, "|") != "NCS_FIREWALL_TCP=|NCS_FIREWALL_SSH_FROM=|NCS_FIREWALL_POD_MODE=enforce|NCS_FIREWALL_POD_ALLOW=" {
		t.Fatalf("%v %v", env, err)
	}
	// without pod rules nothing about pods is set, so the ruleset stays exactly what it was
	env, _ = firewallEnvironment(map[string]any{"tcp": []any{float64(443)}})
	if strings.Contains(strings.Join(env, "|"), "POD") || strings.Contains(strings.Join(env, "|"), "ADMIN") {
		t.Errorf("%v", env)
	}
	many := func(n int, f func(i int) any) []any {
		out := []any{}
		for i := 0; i < n; i++ {
			out = append(out, f(i))
		}
		return out
	}
	addr := func(i int) any { return "10.0." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250+1) }
	for name, change := range map[string]func(p map[string]any){
		"no mode":              func(p map[string]any) { delete(p, "mode") },
		"another mode":         func(p map[string]any) { p["mode"] = "permissive" },
		"an unknown key":       func(p map[string]any) { p["deny"] = []any{"10.0.0.1"} },
		"no allow list":        func(p map[string]any) { delete(p, "allow") },
		"33 allowed":           func(p map[string]any) { p["allow"] = many(33, addr) },
		"a port of 0":          func(p map[string]any) { p["allow"] = []any{"10.0.0.1:0"} },
		"a port too high":      func(p map[string]any) { p["allow"] = []any{"10.0.0.1:65536"} },
		"a range too wide":     func(p map[string]any) { p["allow"] = []any{"10.0.0.0/33"} },
		"an octet over 255":    func(p map[string]any) { p["allow"] = []any{"10.0.0.256"} },
		"a leading zero":       func(p map[string]any) { p["allow"] = []any{"010.0.0.1"} },
		"IPv6":                 func(p map[string]any) { p["allow"] = []any{"fd00::1"} },
		"a name":               func(p map[string]any) { p["allow"] = []any{"example.com"} },
		"a shell word":         func(p map[string]any) { p["allow"] = []any{"10.0.0.1;reboot"} },
		"a second rule":        func(p map[string]any) { p["allow"] = []any{"10.0.0.1 accept\nflush ruleset"} },
		"a list in one":        func(p map[string]any) { p["allow"] = []any{"10.0.0.1,10.0.0.2"} },
		"a glob":               func(p map[string]any) { p["allow"] = []any{"*"} },
		"a number":             func(p map[string]any) { p["allow"] = []any{float64(10)} },
		"a port with a sign":   func(p map[string]any) { p["allow"] = []any{"10.0.0.1:+53"} },
		"a port range":         func(p map[string]any) { p["allow"] = []any{"10.0.0.1:53-54"} },
		"admin not an object":  func(p map[string]any) { p["admin"] = "all" },
		"admin unknown key":    func(p map[string]any) { p["admin"].(map[string]any)["proto"] = "tcp" },
		"admin without from":   func(p map[string]any) { delete(p["admin"].(map[string]any), "from") },
		"admin no targets":     func(p map[string]any) { p["admin"].(map[string]any)["targets"] = []any{} },
		"admin 17 targets":     func(p map[string]any) { p["admin"].(map[string]any)["targets"] = many(17, addr) },
		"admin target a range": func(p map[string]any) { p["admin"].(map[string]any)["targets"] = []any{"10.20.0.0/24"} },
		"admin 9 ports": func(p map[string]any) {
			p["admin"].(map[string]any)["ports"] = many(9, func(i int) any { return float64(5380 + i) })
		},
		"admin port as text":  func(p map[string]any) { p["admin"].(map[string]any)["ports"] = []any{"5380"} },
		"admin port fraction": func(p map[string]any) { p["admin"].(map[string]any)["ports"] = []any{5380.5} },
		"admin 17 sources":    func(p map[string]any) { p["admin"].(map[string]any)["from"] = many(17, addr) },
		"admin source bad":    func(p map[string]any) { p["admin"].(map[string]any)["from"] = []any{"10.0.0.0/8 accept"} },
	} {
		p := pods()
		change(p)
		if env, err := firewallEnvironment(map[string]any{"pods": p}); err == nil {
			t.Errorf("%s was accepted: %v", name, env)
		}
	}
	if _, err := firewallEnvironment(map[string]any{"pods": "observe"}); err == nil {
		t.Error("pod rules that are not an object were accepted")
	}
}

func TestFirewallConfirmReportsWhatTheConfirmerSaid(t *testing.T) {
	r := Runner{}
	r.FirewallConfirm = func(context.Context) (fwconfirm.Result, error) {
		return fwconfirm.Result{Armed: true, Confirmed: true, Note: "ok"}, nil
	}
	if rep := r.firewallConfirm(context.Background()); rep.Status != "done" {
		t.Errorf("%+v", rep)
	}
	r.FirewallConfirm = func(context.Context) (fwconfirm.Result, error) {
		return fwconfirm.Result{Armed: true}, errors.New("the table is not loaded")
	}
	if rep := r.firewallConfirm(context.Background()); rep.Status != "failed" {
		t.Errorf("%+v", rep)
	}
}

func repairTask(action any) *taskverify.Task {
	return &taskverify.Task{Name: "runtime-repair", TimeoutSeconds: 30, Params: map[string]any{"action": action}}
}

func TestRuntimeRepairOnlyAsksTheRuntimeToListOrEnd(t *testing.T) {
	r := newRunner()
	var asked []string
	r.Repair = func(_ context.Context, action string) (string, int, error) {
		asked = append(asked, action)
		return `{"leftovers":[{"pid":3023962}]}`, 0, nil
	}
	rep := r.Run(context.Background(), repairTask("list"))
	if rep.Status != "done" || rep.Result.(map[string]any)["runtime"].(map[string]any)["leftovers"] == nil {
		t.Errorf("%+v", rep)
	}
	for _, bad := range []any{"kill", "end; rm -rf /", "", nil, 3} {
		if rep := r.Run(context.Background(), repairTask(bad)); rep.Status != "failed" {
			t.Errorf("%v was accepted: %+v", bad, rep)
		}
	}
	if len(asked) != 1 {
		t.Errorf("the runtime was asked %v", asked)
	}
	r.Repair = func(context.Context, string) (string, int, error) {
		return "", 0, errors.New("the container runtime is not on this machine")
	}
	if rep := r.Run(context.Background(), repairTask("end")); rep.Status != "failed" || !strings.Contains(rep.Output, "not on this machine") {
		t.Errorf("%+v", rep)
	}
}

func TestSetHostnameValidatesAgainAndOnlyThenChangesAnything(t *testing.T) {
	r := newRunner()
	var asked []string
	r.SetHostname = func(_ context.Context, name, address string) (hostname.Result, error) {
		asked = append(asked, name+"@"+address)
		return hostname.Result{Previous: "old", Hostname: name, Outcome: "changed", Method: "hostnamectl", Address: address, HostsLine: "address"}, nil
	}
	task := func(p map[string]any) *taskverify.Task {
		return &taskverify.Task{Name: "set-hostname", TimeoutSeconds: 60, Params: p}
	}
	rep := r.Run(context.Background(), task(map[string]any{"hostname": " Box-2 "}))
	res, _ := rep.Result.(map[string]any)
	if rep.Status != "done" || res["hostname"] != "box-2" || res["previous"] != "old" || res["outcome"] != "changed" || res["method"] != "hostnamectl" {
		t.Errorf("%+v", rep)
	}
	rep = r.Run(context.Background(), task(map[string]any{"hostname": "box-3", "address": "10.10.10.170"}))
	res, _ = rep.Result.(map[string]any)
	if rep.Status != "done" || res["address"] != "10.10.10.170" || res["hostsLine"] != "address" {
		t.Errorf("%+v", rep)
	}
	for _, bad := range []map[string]any{{}, {"hostname": "a.b"}, {"hostname": "-a"}, {"hostname": "a", "x": 1}, {"hostname": 3},
		{"hostname": "a", "address": "127.0.0.1"}, {"hostname": "a", "address": "10.0.0.1; rm"}, {"hostname": "a", "address": 5}} {
		if rep := r.Run(context.Background(), task(bad)); rep.Status != "failed" {
			t.Errorf("%v was accepted: %+v", bad, rep)
		}
	}
	if len(asked) != 2 || asked[0] != "box-2@" || asked[1] != "box-3@10.10.10.170" {
		t.Errorf("the machine was asked to change to %v", asked)
	}
	r.SetHostname = func(context.Context, string, string) (hostname.Result, error) {
		return hostname.Result{}, errors.New("no")
	}
	if rep := r.Run(context.Background(), task(map[string]any{"hostname": "box"})); rep.Status != "failed" {
		t.Errorf("%+v", rep)
	}
	found := false
	for _, n := range r.Names() {
		found = found || n == "set-hostname"
	}
	if !found {
		t.Error("set-hostname is not in the catalog")
	}
}

func TestTheResolversReachTheScriptsAsEnvironmentAndOnlyAsAddresses(t *testing.T) {
	f := &fakeProfiles{res: profiles.Result{Features: []profiles.Feature{{Name: "ncs_resolvers", Status: "applied"}}}}
	r := withProfiles(f)
	task := &taskverify.Task{Name: "profile-apply", TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-cloud-resolvers", "dns": map[string]any{"servers": []any{"10.20.0.22", "10.20.0.67"}}}}
	if rep := r.Run(context.Background(), task); rep.Status != "done" || len(f.env) != 1 || f.env[0] != "NCS_DNS_SERVERS=10.20.0.22 10.20.0.67" {
		t.Errorf("%+v env=%v", rep, f.env)
	}
	for _, bad := range []any{nil, []any{}, []any{"dns.example.com"}, []any{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"}, []any{"10.0.0.1; rm"}, []any{"999.1.1.1"}} {
		f.env = nil
		task := &taskverify.Task{Name: "profile-apply", TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-cloud-resolvers", "dns": map[string]any{"servers": bad}}}
		if rep := r.Run(context.Background(), task); rep.Status != "failed" || len(f.env) != 0 {
			t.Errorf("%v was accepted: %+v env=%v", bad, rep, f.env)
		}
	}
}

// Closing the login's ways to root cannot be undone, so it never runs without the address the machine must already have for good
// (nuit-cloud/nuit-cloud#134).
func TestTheNoRootProfileRunsOnlyWithTheManagementNetwork(t *testing.T) {
	f := &fakeProfiles{res: profiles.Result{Features: []profiles.Feature{{Name: "ncs_no_root", Status: "applied"}}}}
	r := withProfiles(f)
	r.PlatformURL = "https://agent.example"
	for _, kind := range []string{"profile-check", "profile-apply"} {
		for _, network := range []any{nil, "10.30.0.11", map[string]any{}, map[string]any{"managementAddress": "10.30.0.11; rm"}, map[string]any{"managementAddress": "10.30.0.11", "vlanId": float64(30)}} {
			f.env = nil
			params := map[string]any{"profile": "nuit-cloud-no-root"}
			if network != nil {
				params["network"] = network
			}
			if rep := r.Run(context.Background(), &taskverify.Task{Name: kind, TimeoutSeconds: 30, Params: params}); rep.Status != "failed" || f.env != nil {
				t.Errorf("%s with network %v was accepted: %+v env=%v", kind, network, rep, f.env)
			}
		}
	}
	full := map[string]any{"managementAddress": "10.30.0.11", "vlanId": float64(30), "prefix": float64(24), "gateway": "10.30.0.1"}
	rep := r.Run(context.Background(), &taskverify.Task{Name: "profile-check", TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-cloud-no-root", "network": full}})
	if got := strings.Join(f.env, "|"); rep.Status != "done" || got != "NCS_MANAGEMENT_ADDRESS=10.30.0.11|NCS_PLATFORM_URL=https://agent.example|NCS_MANAGEMENT_VLAN=30|NCS_MANAGEMENT_PREFIX=24|NCS_MANAGEMENT_GATEWAY=10.30.0.1" {
		t.Errorf("%+v env=%v", rep, f.env)
	}
}

// The network features' proofs reach the platform the way the agent does (nuit-cloud/nuit-cloud#260): the routes are asked for just before an
// apply that proves itself, checked again, and only routes for the platform's own host, in a closed character set, reach the script.
func TestTheRoutesToThePlatformReachANetworkApplyAndNothingElse(t *testing.T) {
	asked := 0
	routes := []string{
		"resolve=agent.example:443:10.32.0.254",
		"connect-to=agent.example:443:10.10.10.140:8443",
		"connect-to=other.example:443:10.10.10.141:8443",      // another host: dropped
		"resolve=agent.example:443:10.32.0.254;reboot",        // shell characters: dropped
		"connect-to=agent.example:443:10.10.10.140:8443 name", // two in one: dropped
		"name",
	}
	f := &fakeProfiles{res: profiles.Result{Features: []profiles.Feature{{Name: "ncs_address", Status: "applied"}}}}
	r := withProfiles(f)
	r.PlatformURL = "https://agent.example"
	r.PlatformRoutes = func(context.Context) []string { asked++; return routes }
	task := &taskverify.Task{Name: "profile-apply", TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-cloud-address", "network": map[string]any{"managementAddress": "10.10.10.162"}}}
	if rep := r.Run(context.Background(), task); rep.Status != "done" || strings.Join(f.env, "|") != "NCS_MANAGEMENT_ADDRESS=10.10.10.162|NCS_PLATFORM_URL=https://agent.example|NCS_PLATFORM_ROUTES=resolve=agent.example:443:10.32.0.254 connect-to=agent.example:443:10.10.10.140:8443 name" {
		t.Errorf("%+v env=%v", rep, f.env)
	}
	// no route works now: the variable is there and empty, so the script proves nothing by the machine's own resolvers
	routes = []string{}
	if rep := r.Run(context.Background(), task); rep.Status != "done" || f.env[len(f.env)-1] != "NCS_PLATFORM_ROUTES=" {
		t.Errorf("%+v env=%v", rep, f.env)
	}
	// a check, and an apply that proves nothing, ask for no routes
	asked = 0
	check := &taskverify.Task{Name: "profile-check", TimeoutSeconds: 30, Params: task.Params}
	if rep := r.Run(context.Background(), check); rep.Status != "done" || asked != 0 || strings.Contains(strings.Join(f.env, "|"), "NCS_PLATFORM_ROUTES") {
		t.Errorf("check: %+v asked=%d env=%v", rep, asked, f.env)
	}
	plain := &taskverify.Task{Name: "profile-apply", TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-cloud-server"}}
	if rep := r.Run(context.Background(), plain); asked != 0 || strings.Contains(strings.Join(f.env, "|"), "NCS_PLATFORM_ROUTES") {
		t.Errorf("plain apply: %+v asked=%d env=%v", rep, asked, f.env)
	}
	// the wireless switch-off proves itself too
	wired := &taskverify.Task{Name: "profile-apply", TimeoutSeconds: 30, Params: map[string]any{"profile": "nuit-cloud-wired"}}
	routes = []string{"name"}
	if rep := r.Run(context.Background(), wired); asked != 1 || strings.Join(f.env, "|") != "NCS_PLATFORM_URL=https://agent.example|NCS_PLATFORM_ROUTES=name" {
		t.Errorf("wired: %+v asked=%d env=%v", rep, asked, f.env)
	}
}
