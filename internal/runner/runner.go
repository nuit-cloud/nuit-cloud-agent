// Package runner is the agent's catalog: the only things it will ever do. Each is a named task from the platform; anything
// else is refused before it gets here. (The platform has its own copy of this list: adding a task means a release of both.)
package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/client"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/connectivity"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/controlplane"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/fwconfirm"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/grubpassword"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/hostname"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/ingress"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/lanscan"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/ocisaascerts"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/profiles"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/rootconsole"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/runtimediag"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/runtimeinstall"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/servicelog"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/sshconfirm"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/sshkeyremove"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/survey"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/taskverify"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/tenantaddress"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/update"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/volume"
)

// ProfileRunner checks or applies a profile (profiles.Runner; injectable so tests touch no real system).
type ProfileRunner interface {
	Run(ctx context.Context, profile string, apply bool, env ...string) (profiles.Result, int, error)
}

// SelfUpdater replaces the running agent with a newer build (update.Updater; injectable so tests touch no real binary).
type SelfUpdater interface {
	Apply(ctx context.Context, p update.Params) (update.Outcome, error)
}

// KeyStore is where the agent keeps the task-signing keys it trusts (state.State; injectable for tests).
type KeyStore interface {
	KeyIDs() []string
	TrustKey(k taskverify.Key) (bool, error)
	RetireKey(id, signedBy string) (bool, error)
}

// Runner performs verified tasks.
type Runner struct {
	// Version is the agent's own version, reported by ping.
	Version string
	// Survey reads the machine; injectable so tests need no real machine.
	Survey   func(ctx context.Context) survey.Report
	Profiles ProfileRunner
	// PlatformURL is the platform's address, handed to the network feature as the thing it must still reach from the new address.
	PlatformURL string
	// PlatformRoutes says, just before a network change is applied, how the platform can be reached the way the agent reaches it (through the
	// control plane resolver, then the fallback addresses: client.ProofRoutes), handed to the feature with PlatformURL as NCS_PLATFORM_ROUTES so
	// its proof does not depend on the machine's own resolvers (nuit-cloud/nuit-cloud#260). Nil: the proof looks the name up as before.
	PlatformRoutes func(ctx context.Context) []string
	// Runtime stages the Nuit Container Service runtime's files for a profile-apply that carries them; injectable for tests.
	Runtime RuntimeStager
	// ControlPlane gives the nuit-cloud-control-plane profile the secrets it needs (never through the task).
	ControlPlane ControlPlaneProvisioner
	// Ingress gives the nuit-cloud-ingress profile the site files and certificates it writes (never through the task).
	Ingress IngressProvisioner
	Updater SelfUpdater
	// SSHConfirm completes the SSH hardening: re-checks what sshd uses and cancels the rollback timer; injectable for tests.
	SSHConfirm func(ctx context.Context) (sshconfirm.Result, error)
	// FirewallConfirm completes the baseline firewall: checks the table is loaded and cancels the rollback timer; injectable for tests.
	FirewallConfirm func(ctx context.Context) (fwconfirm.Result, error)
	// Scan asks which addresses of a private range answer on the machine's network; injectable for tests.
	Scan func(ctx context.Context, first, last string) (lanscan.Result, error)
	// Smoke runs the runtime's smoke test in a namespace (with the node's tenant address when tenantAddress is not empty) and returns
	// what it printed and its exit status; injectable for tests.
	Smoke func(ctx context.Context, namespace, tenantAddress string) (string, int, error)
	// SmokeKnowsTenantAddress says whether the installed smoke test takes --tenant-address (bundles before oci-saas b7d141a do not);
	// injectable for tests.
	SmokeKnowsTenantAddress func(ctx context.Context) bool
	// Repair asks the container runtime about, or ends, supervisors that serve no container (action "list" or "end"); injectable for tests.
	Repair func(ctx context.Context, action string) (string, int, error)
	// SetHostname changes the machine's hostname (hostname.Setter; injectable so tests touch no real machine).
	SetHostname func(ctx context.Context, name, address string) (hostname.Result, error)
	// Connectivity checks which endpoints this machine can reach; injectable so tests dial nothing.
	Connectivity func(ctx context.Context, targets []connectivity.Target, version string) []connectivity.Result
	// JournalExec runs journalctl for service-log (no shell); injectable so tests read no real journal.
	JournalExec servicelog.Exec
	// Keys holds the trusted task-signing keys, changed by trust-key and retire-key.
	Keys KeyStore
	// Volumes copies, writes and removes the Nuit Container Service's persistent volume images (volume-export, volume-import,
	// volume-remove): its Root is the volumes root (empty: volume.DefaultRoot, /var/lib/oci-saas/volumes) and its Platform the agent's client.
	Volumes volume.Mover
	// TenantAddresses moves a tenant address on the tenant VLAN onto or off this machine (tenant-address): its zero value works on the real
	// machine (`ip`, /etc/network/interfaces.d, a packet socket for ARP); tests give it a scratch root and fakes.
	TenantAddresses tenantaddress.Mover
	// RootConsole sets or locks root's console password (root-console): its zero value works on the real machine (chpasswd, usermod,
	// /etc/shadow); tests give it a scratch root and a stub.
	RootConsole rootconsole.Console
	// Grub sets or removes the GRUB password (grub-password): its zero value works on the real machine (/etc/grub.d, update-grub,
	// /boot/grub/grub.cfg); tests give it a scratch root and a stand-in update-grub.
	Grub grubpassword.Grub
	// SSHKeys removes unknown keys from the login account's authorized_keys (ssh-key-remove): its zero value works on the real machine
	// (/etc/passwd, a transient systemd unit for the write); tests give it a scratch root and a stub writer.
	SSHKeys sshkeyremove.Remover
	// OCISaaSCertificates puts renewed signing certificates or a root rotation's keys files in place on a Nuit Container Service node with the
	// pinned bundle's own installer (oci-saas-certificates): it needs the bundle stager and a work directory; tests give it fakes.
	OCISaaSCertificates ocisaascerts.Installer
	// RuntimeDiag reads a Nuit Container Service node's runtime (runtime-diagnose) and stops one sandbox that will not stop
	// (runtime-force-stop): its zero value works on the real machine; tests give it a stand-in runner, a scratch /proc and a fake clock.
	RuntimeDiag runtimediag.Diagnoser
	// Restart is set when a task has changed the agent itself (an update), so the loop restarts it after reporting.
	Restart *atomic.Bool
	Now     func() time.Time
}

// RestartRequested reports whether the agent must restart to finish what a task did.
func (r Runner) RestartRequested() bool { return r.Restart != nil && r.Restart.Load() }

// Names is the catalog: what this agent can do.
func (r Runner) Names() []string {
	return []string{"ping", "survey", "profile-check", "profile-apply", "update-agent", "runtime-smoke", "address-scan", "ssh-confirm", "firewall-confirm", "runtime-repair", "set-hostname", "connectivity-check", "service-log", "trust-key", "retire-key", "volume-export", "volume-import", "volume-remove", "tenant-address", "root-console", grubpassword.Name, "ssh-key-remove", ocisaascerts.Name, runtimediag.DiagnoseName, runtimediag.ForceStopName}
}

// Run performs one task, bounded by its timeout, and says how it went. It never panics the agent: a task that blows up is a
// failed task.
func (r Runner) Run(ctx context.Context, task *taskverify.Task) (report client.Report) {
	timeout := time.Duration(task.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	defer func() {
		if p := recover(); p != nil {
			one := 1
			report = client.Report{Status: "failed", ExitCode: &one, Output: fmt.Sprintf("the task panicked: %v", p)}
		}
	}()

	zero, one := 0, 1
	switch task.Name {
	case "ping":
		res := map[string]any{"pong": true, "agentVersion": r.Version, "at": r.now().UTC().Format(time.RFC3339)}
		if r.Keys != nil {
			res["trustedKeyIds"] = r.Keys.KeyIDs()
		}
		return client.Report{Status: "done", ExitCode: &zero, Output: "pong", Result: res}
	case "survey":
		return client.Report{Status: "done", ExitCode: &zero, Output: "surveyed", Result: r.Survey(ctx)}
	case "profile-check", "profile-apply":
		return r.profile(ctx, task)
	case "update-agent":
		return r.selfUpdate(ctx, task)
	case "runtime-smoke":
		return r.smoke(ctx, task)
	case "runtime-repair":
		return r.repair(ctx, task)
	case "set-hostname":
		return r.setHostname(ctx, task)
	case "connectivity-check":
		return r.connectivity(ctx, task)
	case "service-log":
		return r.serviceLog(ctx, task)
	case "address-scan":
		return r.scan(ctx, task)
	case "ssh-confirm":
		return r.sshConfirm(ctx)
	case "firewall-confirm":
		return r.firewallConfirm(ctx)
	case "trust-key":
		return r.trustKey(task)
	case "retire-key":
		return r.retireKey(task)
	case "volume-export", "volume-import", "volume-remove":
		return r.volume(ctx, task)
	case "tenant-address":
		return r.tenantAddress(ctx, task)
	case "root-console":
		return r.rootConsole(ctx, task)
	case grubpassword.Name:
		return r.grubPassword(ctx, task)
	case "ssh-key-remove":
		return r.sshKeyRemove(ctx, task)
	case ocisaascerts.Name:
		return r.ociSaaSCertificates(ctx, task)
	case runtimediag.DiagnoseName:
		return r.runtimeDiagnose(ctx, task)
	case runtimediag.ForceStopName:
		return r.runtimeForceStop(ctx, task)
	}
	return client.Report{Status: "failed", ExitCode: &one, Output: "unknown task " + task.Name}
}

func (r Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// profile checks or applies a profile. A check that finds drift has still done its job (the drift is the answer), so it is
// `done`. An apply is `failed` only if a feature actually failed; a feature that needs a person (a cable, SSH settings, the
// BIOS) is not a failure of the task, so the apply is `done` and the summary and the per-feature results say what is left.
func (r Runner) profile(ctx context.Context, task *taskverify.Task) client.Report {
	one := 1
	name, _ := task.Params["profile"].(string)
	if r.Profiles == nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: "this agent was built without profiles"}
	}
	apply := task.Name == "profile-apply"
	var env []string
	if _, ok := task.Params["network"].(map[string]any); !ok && name == noRootProfile {
		return client.Report{Status: "failed", ExitCode: &one, Output: "the " + noRootProfile + " profile needs network: the management address the machine must have for good"}
	}
	if raw, ok := task.Params["network"].(map[string]any); ok {
		netEnv, err := managementEnvironment(raw, r.PlatformURL)
		if err != nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
		}
		env = append(env, netEnv...)
	}
	if raw, ok := task.Params["firewall"].(map[string]any); ok {
		fwEnv, err := firewallEnvironment(raw)
		if err != nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
		}
		env = append(env, fwEnv...)
	}
	if name == "nuit-cloud-wired" {
		// the platform must still be reachable with the wireless interfaces down before the saved network is removed
		env = append(env, "NCS_PLATFORM_URL="+r.PlatformURL)
	}
	if raw, ok := task.Params["login"]; ok {
		loginEnv, err := loginEnvironment(raw)
		if err != nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
		}
		env = append(env, loginEnv...)
	}
	if raw, ok := task.Params["dns"].(map[string]any); ok {
		servers, err := dnsServers(raw)
		if err != nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
		}
		env = append(env, "NCS_DNS_SERVERS="+strings.Join(servers, " "))
	}
	if raw, ok := task.Params["ssh"].(map[string]any); ok {
		fingerprints, err := sshFingerprints(raw)
		if err != nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
		}
		env = append(env, "NCS_SSH_REQUIRE_FINGERPRINTS="+strings.Join(fingerprints, " "))
	}
	if raw, ok := task.Params["vlan"].(map[string]any); ok {
		vlanEnv, err := vlanEnvironment(raw, r.PlatformURL)
		if err != nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
		}
		env = append(env, vlanEnv...)
	}
	if raw, ok := task.Params["platformNetwork"]; ok || name == platformNetworkProfile {
		if name != platformNetworkProfile {
			return client.Report{Status: "failed", ExitCode: &one, Output: "platformNetwork belongs to the " + platformNetworkProfile + " profile only"}
		}
		m, _ := raw.(map[string]any)
		psnEnv, err := platformNetworkEnvironment(m, r.PlatformURL)
		if err != nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
		}
		env = append(env, psnEnv...)
	}
	if raw, ok := task.Params["platformDocker"]; ok || name == platformServicesProfile {
		if name != platformServicesProfile {
			return client.Report{Status: "failed", ExitCode: &one, Output: "platformDocker belongs to the " + platformServicesProfile + " profile only"}
		}
		m, _ := raw.(map[string]any)
		pdEnv, err := platformDockerEnvironment(m)
		if err != nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
		}
		env = append(env, pdEnv...)
	}
	if raw, ok := task.Params["runtime"].(map[string]any); ok && apply {
		if r.Runtime == nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: "this agent cannot install the runtime"}
		}
		params, err := runtimeinstall.ParseParams(raw)
		if err != nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
		}
		staged, cleanup, err := r.Runtime.Stage(ctx, params)
		if err != nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: "could not stage the runtime: " + err.Error()}
		}
		defer cleanup()
		env = append(env, staged...)
		// the runtime's containerd must be the pinned version (nuit-cloud/nuit-cloud#251)
		env = append(env, "NCS_CONTAINERD_VERSION="+params.ContainerdVersion)
	} else if ok {
		// a check needs no files: it only asks whether what is installed is healthy, from the pinned bundle and containerd version
		env = append(env, "NCS_RUNTIME_BUNDLE_SHA256="+stringParam(raw, "bundleSha256"))
		if params, err := runtimeinstall.ParseParams(raw); err == nil {
			env = append(env, "NCS_CONTAINERD_VERSION="+params.ContainerdVersion)
		}
	}
	scrub := func(s string) string { return s }
	if raw, ok := task.Params["controlPlane"]; ok || name == controlPlaneProfile {
		if name != controlPlaneProfile {
			return client.Report{Status: "failed", ExitCode: &one, Output: "controlPlane belongs to the " + controlPlaneProfile + " profile only"}
		}
		m, _ := raw.(map[string]any)
		params, err := controlplane.ParseParams(m)
		if err != nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
		}
		if r.ControlPlane == nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: "this agent was built without control-plane support"}
		}
		// The secrets are read here, with the agent's own credential, and written here; the scripts get only where they are.
		cpEnv, cpScrub, err := r.ControlPlane.Prepare(ctx, params, apply)
		if err != nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: cpScrub(err.Error())}
		}
		env, scrub = append(env, cpEnv...), cpScrub
	}
	if raw, ok := task.Params["ingress"]; ok || name == ingress.Profile {
		if name != ingress.Profile {
			return client.Report{Status: "failed", ExitCode: &one, Output: "ingress belongs to the " + ingress.Profile + " profile only"}
		}
		params, err := ingress.ParseParams(raw)
		if err != nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
		}
		if r.Ingress == nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: "this agent was built without ingress support"}
		}
		// The content (site files, certificates, keys) is read here, with the agent's own credential, checked against the signed revision
		// and staged; the scripts get only where it is.
		inEnv, inScrub, cleanup, err := r.Ingress.Prepare(ctx, params, apply)
		if err != nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: inScrub(err.Error())}
		}
		defer cleanup()
		env, scrub = append(env, inEnv...), inScrub
	}
	if apply {
		env = append(env, r.routesEnvironment(ctx, env)...)
	}
	res, exit, err := r.Profiles.Run(ctx, name, apply, env...)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: scrub(err.Error())}
	}
	res.Output = scrub(res.Output)
	for i := range res.Features {
		for j := range res.Features[i].Notes {
			res.Features[i].Notes[j] = scrub(res.Features[i].Notes[j])
		}
	}
	summary := summarise(res)
	for _, f := range res.Features {
		if apply && f.Status == "failed" {
			return client.Report{Status: "failed", ExitCode: &exit, Output: summary, Result: res}
		}
	}
	if apply && exit != 0 && len(res.Features) == 0 {
		return client.Report{Status: "failed", ExitCode: &exit, Output: summary + " (it produced no result)", Result: res}
	}
	return client.Report{Status: "done", ExitCode: &exit, Output: summary, Result: res}
}

func stringParam(m map[string]any, k string) string { s, _ := m[k].(string); return s }

const controlPlaneProfile = "nuit-cloud-control-plane"

// noRootProfile closes every way to root for the platform's login, the last set-up step of a Control Plane Server (nuit-cloud/nuit-cloud#134).
// It runs only with network, the address the machine must already use permanently: the change cannot be undone.
const noRootProfile = "nuit-cloud-no-root"

// platformNetworkProfile puts a machine on the platform services network (nuit-cloud/nuit-cloud#251); it runs only with platformNetwork.
const platformNetworkProfile = "nuit-cloud-platform-network"

// platformServicesProfile installs Docker for Nuit Platform Services beside the runtime (nuit-cloud/nuit-cloud#251); it runs only with
// platformDocker.
const platformServicesProfile = "nuit-platform-services"

// ControlPlaneProvisioner reads the platform's services configuration and, for an apply, writes it to root-only files
// (controlplane.Provisioner; injectable so tests touch no real machine). It returns the non-secret environment for the scripts and a
// function that removes any secret value from a text.
type ControlPlaneProvisioner interface {
	Prepare(ctx context.Context, p controlplane.Params, apply bool) (env []string, scrub func(string) string, err error)
}

// IngressProvisioner reads and stages the platform's rendered ingress configuration (ingress.Provisioner; injectable for tests). It returns the
// non-secret environment for the scripts, a function that removes any certificate or key from a text, and a cleanup that removes the stage.
type IngressProvisioner interface {
	Prepare(ctx context.Context, p ingress.Params, apply bool) (env []string, scrub func(string) string, cleanup func(), err error)
}

// RuntimeStager downloads and checks the runtime's files (runtimeinstall.Stager).
type RuntimeStager interface {
	Stage(ctx context.Context, p runtimeinstall.Params) (env []string, cleanup func(), err error)
}

// summarise says in a line or two how a profile run went.
func summarise(res profiles.Result) string {
	var satisfied int
	var need []string
	for _, f := range res.Features {
		if f.Status == "ok" || f.Status == "applied" {
			satisfied++
		} else {
			need = append(need, f.Name+" ("+f.Status+")")
		}
	}
	text := fmt.Sprintf("%s %s: %d of %d features satisfied", res.Mode, res.Profile, satisfied, len(res.Features))
	if len(need) > 0 {
		text += "; still to do: " + joinNames(need)
	}
	if res.RebootNeeded {
		text += "; a reboot is needed"
	}
	return text
}

func joinNames(names []string) string {
	out := ""
	for i, n := range names {
		if i > 0 {
			out += ", "
		}
		out += n
	}
	return out
}

// selfUpdate installs the build the (signed) task names. When it replaces the binary it asks to be restarted, which the loop
// does after the result has been reported, so the platform hears of it before the agent goes away.
func (r Runner) selfUpdate(ctx context.Context, task *taskverify.Task) client.Report {
	one, zero := 1, 0
	if r.Updater == nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: "this agent cannot update itself"}
	}
	params, err := update.ParseParams(task.Params)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	outcome, err := r.Updater.Apply(ctx, params)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	if !outcome.Changed {
		return client.Report{Status: "done", ExitCode: &zero, Output: fmt.Sprintf("already at %s", outcome.To), Result: outcome}
	}
	if r.Restart != nil {
		r.Restart.Store(true)
	}
	return client.Report{Status: "done", ExitCode: &zero, Output: fmt.Sprintf("updated from %s to %s; restarting to start the new version", outcome.From, outcome.To), Result: outcome}
}

var ipv4 = regexp.MustCompile(`^([0-9]{1,3}\.){3}[0-9]{1,3}$`)

var smokeNamespace = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// SmokePath is where the runtime feature keeps the bundle's smoke test (copied from the verified bundle when it is installed).
const SmokePath = "/usr/local/lib/nuit-cloud/oci-saas-smoke.sh"

// RunSmoke is the real smoke test: the script the runtime's install left on the machine, run as root. A tenant address (already
// checked) is passed as --tenant-address, so the script also proves a published port answering there. Fixed argv, never a shell.
func RunSmoke(ctx context.Context, namespace, tenantAddress string) (string, int, error) {
	if _, err := os.Stat(SmokePath); err != nil {
		return "", 0, fmt.Errorf("the runtime's smoke test is not on this machine (%s): apply the nuit-container-service profile first", SmokePath)
	}
	argv := []string{SmokePath, namespace}
	if tenantAddress != "" {
		argv = append(argv, "--tenant-address", tenantAddress)
	}
	out, err := exec.CommandContext(ctx, "bash", argv...).CombinedOutput()
	exit := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		exit, err = ee.ExitCode(), nil
	}
	return string(out), exit, err
}

// SmokeKnowsTenantAddress asks the installed smoke test whether it takes --tenant-address, the way features.sh asks a bundle's
// install.sh about --keep-policy: a fixed grep of the script, nothing run from it.
func SmokeKnowsTenantAddress(ctx context.Context) bool {
	return exec.CommandContext(ctx, "grep", "-q", "--", "--tenant-address", SmokePath).Run() == nil
}

// The runtime's own program and state root on a machine the Nuit Container Service runtime is installed on.
const (
	RuntimeBinary = "/usr/local/bin/oci-saas"
	RuntimeRoot   = "/var/lib/oci-saas/state"
)

// RunRepair is the real thing. The agent decides nothing about what is a leftover: that judgement is the runtime's own
// (`leftovers` lists the supervisors it finds serving no container, ending none; `reconcile` is its startup sweep, which ends
// those and nothing else that is alive), so the task can only ask the runtime to do what it already does by itself.
func RunRepair(ctx context.Context, action string) (string, int, error) {
	verb := map[string]string{"list": "leftovers", "end": "reconcile"}[action]
	if verb == "" {
		return "", 0, fmt.Errorf("unknown repair action %q", action)
	}
	if _, err := os.Stat(RuntimeBinary); err != nil {
		return "", 0, fmt.Errorf("the container runtime is not on this machine (%s)", RuntimeBinary)
	}
	out, err := exec.CommandContext(ctx, RuntimeBinary, "--root", RuntimeRoot, verb).CombinedOutput()
	exit := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		exit, err = ee.ExitCode(), nil
	}
	return string(out), exit, err
}

// repair lists, or ends, the supervisors the runtime finds serving no container (see RunRepair). The only parameter is the
// action; an end reports what the runtime says it ended.
func (r Runner) repair(ctx context.Context, task *taskverify.Task) client.Report {
	one := 1
	action, _ := task.Params["action"].(string)
	if action != "list" && action != "end" {
		return client.Report{Status: "failed", ExitCode: &one, Output: `the repair action must be "list" or "end"`}
	}
	run := r.Repair
	if run == nil {
		run = RunRepair
	}
	out, exit, err := run(ctx, action)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	status := "done"
	if exit != 0 {
		status = "failed"
	}
	res := map[string]any{"action": action}
	var parsed map[string]any
	if json.Unmarshal([]byte(out), &parsed) == nil {
		res["runtime"] = parsed
	}
	return client.Report{Status: status, ExitCode: &exit, Output: profiles.Truncate(out, 32*1024), Result: res}
}

// setHostname re-validates the platform's parameters (one DNS label, an optional unicast IPv4 address, nothing else) and
// changes the hostname.
func (r Runner) setHostname(ctx context.Context, task *taskverify.Task) client.Report {
	one := 1
	name, address, err := hostname.Validate(task.Params)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	set := r.SetHostname
	if set == nil {
		set = hostname.Setter{}.Set
	}
	res, err := set(ctx, name, address)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	zero := 0
	return client.Report{Status: "done", ExitCode: &zero, Output: fmt.Sprintf("hostname %s: %s (was %s, by %s)", res.Hostname, res.Outcome, res.Previous, res.Method),
		Result: map[string]any{"previous": res.Previous, "hostname": res.Hostname, "outcome": res.Outcome, "method": res.Method, "address": res.Address, "hostsLine": res.HostsLine}}
}

// connectivity answers which of the named endpoints this machine can reach. It is read-only; the params are validated again here.
func (r Runner) connectivity(ctx context.Context, task *taskverify.Task) client.Report {
	one := 1
	targets, err := connectivity.Validate(task.Params)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	run := r.Connectivity
	if run == nil {
		run = connectivity.Run
	}
	results := run(ctx, targets, r.Version)
	reached := 0
	for _, x := range results {
		if x.OK {
			reached++
		}
	}
	zero := 0
	return client.Report{Status: "done", ExitCode: &zero, Output: fmt.Sprintf("%d of %d reachable", reached, len(results)), Result: map[string]any{"results": results}}
}

// serviceLog returns journal lines of one of the Control Plane Server's own services. It is read-only; params are validated again here.
func (r Runner) serviceLog(ctx context.Context, task *taskverify.Task) client.Report {
	one := 1
	q, err := servicelog.Validate(task.Params, r.now())
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	run := r.JournalExec
	if run == nil {
		run = journalExec
	}
	res := servicelog.Run(ctx, run, q)
	zero := 0
	out := fmt.Sprintf("%d lines of %s", len(res.Lines), q.Key)
	if res.Note != "" {
		out = res.Note
	}
	return client.Report{Status: "done", ExitCode: &zero, Output: out, Result: res}
}

// journalExec runs the command with exec, never a shell.
func journalExec(ctx context.Context, argv []string) (string, string, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// smoke runs the runtime's smoke test. It passes only if the script says so (SMOKE OK) and exits 0. An optional tenantAddress (the
// node's own address on the tenant network, an IPv4 address and nothing else) is handed to the script as --tenant-address, so it also
// proves a published port answering there; a script too old to take it runs without it, and the result says so.
func (r Runner) smoke(ctx context.Context, task *taskverify.Task) client.Report {
	one := 1
	ns, _ := task.Params["namespace"].(string)
	if !smokeNamespace.MatchString(ns) {
		return client.Report{Status: "failed", ExitCode: &one, Output: "the smoke test needs a namespace name"}
	}
	addr := ""
	if v, ok := task.Params["tenantAddress"]; ok && v != nil {
		s, isString := v.(string)
		if !isString || !ipv4.MatchString(s) || net.ParseIP(s) == nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: "the smoke test's tenant address is not an IPv4 address"}
		}
		addr = s
	}
	skipped := ""
	if addr != "" {
		knows := r.SmokeKnowsTenantAddress
		if knows == nil {
			knows = SmokeKnowsTenantAddress
		}
		if !knows(ctx) {
			skipped = "the installed smoke test does not take --tenant-address (an older runtime bundle): ran without it, so no published port was proved on " + addr
			addr = ""
		}
	}
	run := r.Smoke
	if run == nil {
		run = RunSmoke
	}
	out, exit, err := run(ctx, ns, addr)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	if skipped != "" {
		out = skipped + "\n" + out
	}
	passed := exit == 0 && strings.Contains(out, "SMOKE OK")
	res := map[string]any{"namespace": ns, "passed": passed}
	if addr != "" {
		res["tenantAddress"] = addr
	}
	if skipped != "" {
		res["tenantAddressSkipped"] = skipped
	}
	status := "done"
	if !passed {
		status = "failed"
	}
	return client.Report{Status: status, ExitCode: &exit, Output: profiles.Truncate(out, 32*1024), Result: res}
}

// scan asks which addresses of the range answer. It changes nothing; an answer is a fact about the network, not a judgement.
func (r Runner) scan(ctx context.Context, task *taskverify.Task) client.Report {
	one, zero := 1, 0
	first, _ := task.Params["first"].(string)
	last, _ := task.Params["last"].(string)
	run := r.Scan
	if run == nil {
		run = lanscan.Real().Scan
	}
	res, err := run(ctx, first, last)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	return client.Report{Status: "done", ExitCode: &zero, Output: fmt.Sprintf("scanned %d addresses from %s (%s): %d answered", res.Scanned, res.From, res.Method, len(res.Answered)), Result: res}
}

// routeRe is one route a network feature's proof may take (client.ProofRoutes): by name, by the name at an address (curl --resolve), or by a
// fallback address (curl --connect-to). Only these characters reach the shell.
var routeRe = regexp.MustCompile(`^(name|resolve=([A-Za-z0-9.-]{1,253}):[0-9]{1,5}:[0-9]{1,3}(\.[0-9]{1,3}){3}|connect-to=([A-Za-z0-9.-]{1,253}):[0-9]{1,5}:[0-9]{1,3}(\.[0-9]{1,3}){3}:[0-9]{1,5})$`)

// maxRoutes bounds NCS_PLATFORM_ROUTES: a name route (or up to four addresses for it) and up to four fallbacks.
const maxRoutes = 8

// routesEnvironment is NCS_PLATFORM_ROUTES for a profile apply whose feature proves it can still reach the platform (one that is given
// NCS_PLATFORM_URL): the routes, space-separated, each checked again here, and only for the platform's own host. Nothing is added when the
// agent knows no routes (PlatformRoutes unset), so the feature looks the name up as before; an empty value means no route works now.
func (r Runner) routesEnvironment(ctx context.Context, env []string) []string {
	if r.PlatformRoutes == nil {
		return nil
	}
	proves := false
	for _, e := range env {
		proves = proves || strings.HasPrefix(e, "NCS_PLATFORM_URL=")
	}
	if !proves {
		return nil
	}
	host := ""
	if u, err := url.Parse(r.PlatformURL); err == nil {
		host = strings.ToLower(u.Hostname())
	}
	var kept []string
	for _, route := range r.PlatformRoutes(ctx) {
		m := routeRe.FindStringSubmatch(route)
		if m == nil || len(kept) >= maxRoutes {
			continue
		}
		if h := m[2] + m[4]; route != "name" && strings.ToLower(h) != host {
			continue
		}
		kept = append(kept, route)
	}
	return []string{"NCS_PLATFORM_ROUTES=" + strings.Join(kept, " ")}
}

// managementEnvironment turns the signed management network (`network` of the nuit-cloud-address and nuit-cloud-no-root profiles) into what the ncs_address
// feature reads. Without vlanId the address moves within the current subnet, as before, and prefix and gateway must be absent. With
// vlanId (1-4094) the address moves onto that tagged VLAN, and prefix (16-30) and gateway (an IPv4 address inside the address's subnet,
// neither the address itself nor the subnet's network or broadcast address) are required (nuit-cloud/nuit-cloud#197).
func managementEnvironment(raw map[string]any, platformURL string) ([]string, error) {
	addr, _ := raw["managementAddress"].(string)
	if !ipv4.MatchString(addr) || net.ParseIP(addr) == nil {
		return nil, errors.New("the task carries no usable management address")
	}
	env := []string{"NCS_MANAGEMENT_ADDRESS=" + addr, "NCS_PLATFORM_URL=" + platformURL}
	_, hasVLAN := raw["vlanId"]
	_, hasPrefix := raw["prefix"]
	_, hasGateway := raw["gateway"]
	if !hasVLAN {
		if hasPrefix || hasGateway {
			return nil, errors.New("a management prefix or gateway is only given with a management VLAN")
		}
		return env, nil
	}
	number := func(k string, lo, hi float64) (int, error) {
		f, ok := raw[k].(float64)
		if !ok || f != float64(int(f)) || f < lo || f > hi {
			return 0, fmt.Errorf("the management %s is not a whole number from %v to %v", k, lo, hi)
		}
		return int(f), nil
	}
	id, err := number("vlanId", 1, 4094)
	if err != nil {
		return nil, err
	}
	prefix, err := number("prefix", 16, 30)
	if err != nil {
		return nil, err
	}
	gw, _ := raw["gateway"].(string)
	if !ipv4.MatchString(gw) || net.ParseIP(gw) == nil {
		return nil, fmt.Errorf("the management gateway %q is not an IPv4 address", gw)
	}
	a, g := netip.MustParseAddr(addr), netip.MustParseAddr(gw)
	subnet := netip.PrefixFrom(a, prefix).Masked()
	b := subnet.Addr().As4()
	for i := prefix; i < 32; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	broadcast := netip.AddrFrom4(b)
	if a == subnet.Addr() || a == broadcast {
		return nil, fmt.Errorf("the management address %s is the network or broadcast address of %s", addr, subnet)
	}
	if !subnet.Contains(g) || g == subnet.Addr() || g == broadcast {
		return nil, fmt.Errorf("the management gateway %s is not a host in %s", gw, subnet)
	}
	if g == a {
		return nil, errors.New("the management gateway is the management address itself")
	}
	return append(env, "NCS_MANAGEMENT_VLAN="+strconv.Itoa(id), "NCS_MANAGEMENT_PREFIX="+strconv.Itoa(prefix), "NCS_MANAGEMENT_GATEWAY="+gw), nil
}

// lastOf is the last (broadcast) address of an IPv4 prefix.
func lastOf(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	v := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) | (uint32(1)<<(32-p.Bits()) - 1)
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// vlanEnvironment turns the signed VLAN slice into what the profile scripts read, after checking every part is what it should be.
func vlanEnvironment(raw map[string]any, platformURL string) ([]string, error) {
	number := func(k string, lo, hi float64) (string, error) {
		f, ok := raw[k].(float64)
		if !ok || f != float64(int(f)) || f < lo || f > hi {
			return "", fmt.Errorf("the VLAN %s is not a whole number from %v to %v", k, lo, hi)
		}
		return fmt.Sprintf("%d", int(f)), nil
	}
	address := func(v any) (string, error) {
		s, _ := v.(string)
		if !ipv4.MatchString(s) || net.ParseIP(s) == nil {
			return "", fmt.Errorf("%q is not an IPv4 address", s)
		}
		return s, nil
	}
	id, err := number("id", 1, 4094)
	if err != nil {
		return nil, err
	}
	prefix, err := number("prefix", 16, 30)
	if err != nil {
		return nil, err
	}
	addr, err := address(raw["address"])
	if err != nil {
		return nil, fmt.Errorf("the VLAN address: %w", err)
	}
	gateway, err := address(raw["gateway"])
	if err != nil {
		return nil, fmt.Errorf("the VLAN gateway: %w", err)
	}
	// Tenant addresses are leases the tenant-address task moves between machines (nuit-cloud/nuit-cloud#189): the slice may name none.
	// Absent or a list of 0 to 32; anything else (null, a string, a number) is refused, never read as none.
	var list []any
	if v, given := raw["tenantAddresses"]; given {
		l, ok := v.([]any)
		if !ok {
			return nil, errors.New("the VLAN's tenant addresses are not a list")
		}
		list = l
	}
	if len(list) > 32 {
		return nil, errors.New("the VLAN carries at most 32 tenant addresses")
	}
	var tenants []string
	for _, v := range list {
		a, err := address(v)
		if err != nil {
			return nil, fmt.Errorf("a tenant address: %w", err)
		}
		tenants = append(tenants, a)
	}
	// One network (nuit-cloud/nuit-cloud#197, where it grows to /16 and the node's own address moves to 10.20.255.x): the gateway and
	// every tenant address are inside the node's address/prefix, none is the network or broadcast address, and the node's own address is
	// neither the gateway nor a tenant address (the scripts add the tenant addresses beside it and take away what they replace).
	pl, _ := strconv.Atoi(prefix)
	own, err := netip.ParseAddr(addr)
	if err != nil || !own.Is4() {
		return nil, fmt.Errorf("the VLAN address %q is not an IPv4 address", addr)
	}
	block := netip.PrefixFrom(own, pl).Masked()
	inside := func(what, s string) error {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() {
			return fmt.Errorf("%s %q is not an IPv4 address", what, s)
		}
		if !block.Contains(a) {
			return fmt.Errorf("%s %s is not in the VLAN's network %s", what, s, block)
		}
		if a == block.Addr() || a == lastOf(block) {
			return fmt.Errorf("%s %s is the network or broadcast address of %s", what, s, block)
		}
		return nil
	}
	if err := inside("the VLAN address", addr); err != nil {
		return nil, err
	}
	if err := inside("the VLAN gateway", gateway); err != nil {
		return nil, err
	}
	if gateway == addr {
		return nil, errors.New("the VLAN address is the gateway's")
	}
	for _, a := range tenants {
		if err := inside("the tenant address", a); err != nil {
			return nil, err
		}
		if a == addr || a == gateway {
			return nil, fmt.Errorf("the tenant address %s is the VLAN's own address or its gateway", a)
		}
	}
	return []string{"NCS_VLAN_ID=" + id, "NCS_VLAN_PREFIX=" + prefix, "NCS_VLAN_ADDRESS=" + addr, "NCS_VLAN_GATEWAY=" + gateway, "NCS_VLAN_TENANT_ADDRESSES=" + strings.Join(tenants, " "), "NCS_PLATFORM_URL=" + platformURL}, nil
}

// platformNetworkEnvironment turns the signed platform services network (`platformNetwork` of the nuit-cloud-platform-network profile,
// nuit-cloud/nuit-cloud#251) into what the ncs_platform_vlan feature reads, checked as the tenant VLAN's slice is: exactly {id, address,
// prefix, gateway}; id a whole number from 2 to 4094, prefix from 16 to 30; address a private IPv4 address (10/8, 172.16/12, 192.168/16)
// that is a host of its network; gateway another host of that network.
func platformNetworkEnvironment(raw map[string]any, platformURL string) ([]string, error) {
	if raw == nil {
		return nil, errors.New("the " + platformNetworkProfile + " profile needs platformNetwork: {id, address, prefix, gateway}")
	}
	for k := range raw {
		switch k {
		case "id", "address", "prefix", "gateway":
		default:
			return nil, fmt.Errorf("platformNetwork has a key it should not (%q)", k)
		}
	}
	number := func(k string, lo, hi float64) (int, error) {
		f, ok := raw[k].(float64)
		if !ok || f != float64(int(f)) || f < lo || f > hi {
			return 0, fmt.Errorf("the platform services network's %s is not a whole number from %v to %v", k, lo, hi)
		}
		return int(f), nil
	}
	address := func(what string, v any) (netip.Addr, error) {
		s, _ := v.(string)
		a, err := netip.ParseAddr(s)
		if !ipv4.MatchString(s) || err != nil || !a.Is4() {
			return netip.Addr{}, fmt.Errorf("the platform services network's %s %q is not an IPv4 address", what, s)
		}
		return a, nil
	}
	id, err := number("id", 2, 4094)
	if err != nil {
		return nil, err
	}
	prefix, err := number("prefix", 16, 30)
	if err != nil {
		return nil, err
	}
	addr, err := address("address", raw["address"])
	if err != nil {
		return nil, err
	}
	gateway, err := address("gateway", raw["gateway"])
	if err != nil {
		return nil, err
	}
	if !addr.IsPrivate() {
		return nil, fmt.Errorf("the platform services network's address %s is not a private address", addr)
	}
	network := netip.PrefixFrom(addr, prefix).Masked()
	host := func(what string, a netip.Addr) error {
		if !network.Contains(a) {
			return fmt.Errorf("the platform services network's %s %s is not in its network %s", what, a, network)
		}
		if a == network.Addr() || a == lastOf(network) {
			return fmt.Errorf("the platform services network's %s %s is the network or broadcast address of %s", what, a, network)
		}
		return nil
	}
	if err := host("address", addr); err != nil {
		return nil, err
	}
	if err := host("gateway", gateway); err != nil {
		return nil, err
	}
	if gateway == addr {
		return nil, errors.New("the platform services network's address is its gateway's")
	}
	return []string{"NCS_PSN_ID=" + strconv.Itoa(id), "NCS_PSN_ADDRESS=" + addr.String(), "NCS_PSN_PREFIX=" + strconv.Itoa(prefix),
		"NCS_PSN_GATEWAY=" + gateway.String(), "NCS_PLATFORM_URL=" + platformURL}, nil
}

// memorySize is a systemd size as the ncs_platform_docker feature takes it: a whole number of bytes, or of K, M, G or T (powers of 1024).
var memorySize = regexp.MustCompile(`^([1-9][0-9]{0,14})([KMGT]?)$`)

// minPlatformDockerMemory is the smallest cap the platform's containers may be given together (a typo such as "6" would starve them).
const minPlatformDockerMemory = 256 << 20

// platformDockerEnvironment turns the signed Docker settings of the nuit-platform-services profile (`platformDocker`,
// nuit-cloud/nuit-cloud#251) into what the ncs_platform_docker feature reads: exactly {memoryMax}, a systemd size of at least 256M (the
// MemoryMax of nuit-platform-services.slice, which every platform container runs under).
func platformDockerEnvironment(raw map[string]any) ([]string, error) {
	if raw == nil {
		return nil, errors.New("the " + platformServicesProfile + " profile needs platformDocker: {memoryMax}")
	}
	for k := range raw {
		if k != "memoryMax" {
			return nil, fmt.Errorf("platformDocker has a key it should not (%q)", k)
		}
	}
	s, _ := raw["memoryMax"].(string)
	m := memorySize.FindStringSubmatch(s)
	if m == nil {
		return nil, fmt.Errorf("platformDocker's memoryMax %q is not a size such as 6G (a whole number, then K, M, G or T)", s)
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	shift := map[string]uint{"": 0, "K": 10, "M": 20, "G": 30, "T": 40}[m[2]]
	if err != nil || n > (1<<62)>>shift {
		return nil, fmt.Errorf("platformDocker's memoryMax %q is too large", s)
	}
	if n<<shift < minPlatformDockerMemory {
		return nil, fmt.Errorf("platformDocker's memoryMax %q is less than 256M", s)
	}
	return []string{"NCS_PLATFORM_DOCKER_MEMORY_MAX=" + s}, nil
}

var sshFingerprint = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

// sshFingerprints reads the keys the platform says must still be able to log in, refusing anything that is not a fingerprint.
// firewallEnvironment turns the signed firewall parameters into the scripts' settings: the TCP ports to open to anyone and the ranges
// SSH may come from. Both are validated again here; the platform's own check is not the only one.
var firewallCIDR = regexp.MustCompile(`^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/(\d{1,2})$`)

func firewallEnvironment(raw map[string]any) ([]string, error) {
	var ports, from []string
	if list, ok := raw["tcp"].([]any); ok {
		if len(list) > 16 {
			return nil, errors.New("the firewall task opens at most 16 TCP ports")
		}
		for _, v := range list {
			n, ok := v.(float64)
			if !ok || n != float64(int(n)) || n < 1 || n > 65535 {
				return nil, fmt.Errorf("%v is not a TCP port", v)
			}
			ports = append(ports, strconv.Itoa(int(n)))
		}
	}
	if list, ok := raw["sshFrom"].([]any); ok {
		if len(list) > 8 {
			return nil, errors.New("the firewall task names at most 8 ranges")
		}
		for _, v := range list {
			c, _ := v.(string)
			m := firewallCIDR.FindStringSubmatch(c)
			if m == nil {
				return nil, fmt.Errorf("%q is not a range such as 10.0.0.0/8", c)
			}
			for _, o := range m[1:5] {
				if n, _ := strconv.Atoi(o); n > 255 {
					return nil, fmt.Errorf("%q is not a range such as 10.0.0.0/8", c)
				}
			}
			if n, _ := strconv.Atoi(m[5]); n > 32 {
				return nil, fmt.Errorf("%q is not a range such as 10.0.0.0/8", c)
			}
			from = append(from, c)
		}
	}
	env := []string{"NCS_FIREWALL_TCP=" + strings.Join(ports, ","), "NCS_FIREWALL_SSH_FROM=" + strings.Join(from, ",")}
	if p, ok := raw["pods"]; ok {
		podEnv, err := podFirewallEnvironment(p)
		if err != nil {
			return nil, fmt.Errorf("the firewall's pod rules: %w", err)
		}
		env = append(env, podEnv...)
	}
	return env, nil
}

// podFirewallEnvironment turns the signed pod rules (nuit-cloud/nuit-cloud#91) into the scripts' settings: the mode (observe counts and logs,
// enforce drops), the destinations pods may reach beyond their own range, and who may reach the platform services' admin ports. Every entry
// is checked here for shape, count and character set before it reaches the script (which checks again); anything the contract does not
// name is refused, so a key the agent does not understand cannot be silently ignored.
func podFirewallEnvironment(v any) ([]string, error) {
	raw, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("they are not an object")
	}
	for k := range raw {
		if k != "mode" && k != "allow" && k != "admin" {
			return nil, fmt.Errorf("%q is not something the agent knows", k)
		}
	}
	mode, _ := raw["mode"].(string)
	if mode != "observe" && mode != "enforce" {
		return nil, errors.New("the mode is observe or enforce")
	}
	list, ok := raw["allow"].([]any)
	if !ok || len(list) > 32 {
		return nil, errors.New("they allow a list of 0 to 32 destinations")
	}
	allow := make([]string, 0, len(list))
	for _, e := range list {
		s, _ := e.(string)
		if !podDestination(s) {
			return nil, fmt.Errorf("%q is not a destination such as 10.20.0.0/24 or 10.10.10.140:5432", s)
		}
		allow = append(allow, s)
	}
	env := []string{"NCS_FIREWALL_POD_MODE=" + mode, "NCS_FIREWALL_POD_ALLOW=" + strings.Join(allow, ",")}
	a, ok := raw["admin"]
	if !ok {
		return env, nil
	}
	admin, ok := a.(map[string]any)
	if !ok {
		return nil, errors.New("the admin rules are not an object")
	}
	for k := range admin {
		if k != "targets" && k != "ports" && k != "from" {
			return nil, fmt.Errorf("the admin rules: %q is not something the agent knows", k)
		}
	}
	targets, err := podList(admin["targets"], 16, "targets", "an IPv4 address", podAddress)
	if err != nil {
		return nil, err
	}
	from, err := podList(admin["from"], 16, "sources", "an IPv4 address or range", podNetwork)
	if err != nil {
		return nil, err
	}
	pl, ok := admin["ports"].([]any)
	if !ok || len(pl) < 1 || len(pl) > 8 {
		return nil, errors.New("the admin rules name 1 to 8 ports")
	}
	adminPorts := make([]string, 0, len(pl))
	for _, e := range pl {
		n, ok := e.(float64)
		if !ok || n != float64(int(n)) || n < 1 || n > 65535 {
			return nil, fmt.Errorf("%v is not a port", e)
		}
		adminPorts = append(adminPorts, strconv.Itoa(int(n)))
	}
	return append(env, "NCS_FIREWALL_ADMIN_TARGETS="+strings.Join(targets, ","), "NCS_FIREWALL_ADMIN_PORTS="+strings.Join(adminPorts, ","),
		"NCS_FIREWALL_ADMIN_FROM="+strings.Join(from, ",")), nil
}

// podList is a list of 1 to max strings, each accepted by ok.
func podList(v any, max int, plural, what string, ok func(string) bool) ([]string, error) {
	list, isList := v.([]any)
	if !isList || len(list) < 1 || len(list) > max {
		return nil, fmt.Errorf("the admin rules name 1 to %d %s", max, plural)
	}
	out := make([]string, 0, len(list))
	for _, e := range list {
		s, _ := e.(string)
		if !ok(s) {
			return nil, fmt.Errorf("%q is not %s", s, what)
		}
		out = append(out, s)
	}
	return out, nil
}

// podAddress is an IPv4 address written plainly (no leading zeros, nothing around it).
func podAddress(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4() && a.String() == s
}

// podNetwork is an IPv4 address or an IPv4 range such as 10.0.0.0/8.
func podNetwork(s string) bool {
	addr, bits, cut := strings.Cut(s, "/")
	if !cut {
		return podAddress(s)
	}
	n, err := strconv.Atoi(bits)
	return podAddress(addr) && err == nil && strconv.Itoa(n) == bits && n >= 0 && n <= 32
}

// podDestination is a podNetwork, optionally with :port (1-65535).
func podDestination(s string) bool {
	host, port, cut := strings.Cut(s, ":")
	if !cut {
		return podNetwork(s)
	}
	n, err := strconv.Atoi(port)
	return podNetwork(host) && err == nil && strconv.Itoa(n) == port && n >= 1 && n <= 65535
}

// dnsServers is the platform's list of resolvers for the machine: one to three IPv4 addresses, nothing else (it goes into a file the machine
// resolves every name through).
func dnsServers(raw map[string]any) ([]string, error) {
	list, _ := raw["servers"].([]any)
	if len(list) < 1 || len(list) > 3 {
		return nil, fmt.Errorf("the task carries no usable resolver list (one to three IPv4 addresses)")
	}
	out := make([]string, 0, len(list))
	for _, v := range list {
		s, _ := v.(string)
		if !ipv4.MatchString(s) || net.ParseIP(s) == nil {
			return nil, fmt.Errorf("the task carries no usable resolver list (one to three IPv4 addresses)")
		}
		out = append(out, s)
	}
	return out, nil
}

// loginKey is one ssh-ed25519 public key line with an optional comment: nothing that could carry options or a second line.
var loginKey = regexp.MustCompile(`^ssh-ed25519 [A-Za-z0-9+/]{68}( [A-Za-z0-9@._-]{1,64})?$`)

func sshFingerprints(raw map[string]any) ([]string, error) {
	list, _ := raw["requireFingerprints"].([]any)
	if len(list) < 1 || len(list) > 10 {
		return nil, errors.New("the SSH task names 1 to 10 keys that must still be able to log in")
	}
	var out []string
	for _, v := range list {
		f, _ := v.(string)
		if !sshFingerprint.MatchString(f) {
			return nil, fmt.Errorf("%q is not a key fingerprint", f)
		}
		out = append(out, f)
	}
	return out, nil
}

// trustKey adds a task-signing key (the first half of a rollover). It reaches here only as a verified task, so only a key the agent already
// trusts can add another; the key is checked again (shape, and that its id is derived from it). Adding a key already trusted changes nothing.
func (r Runner) trustKey(task *taskverify.Task) client.Report {
	one, zero := 1, 0
	if r.Keys == nil || task.SignedBy == "" {
		return client.Report{Status: "failed", ExitCode: &one, Output: "this agent cannot change the keys it trusts"}
	}
	key, err := taskverify.KeyFromParams(task.Params)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	changed, err := r.Keys.TrustKey(key)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error(), Result: r.keysResult(key.KeyID, false)}
	}
	out := "now trusts key " + key.KeyID
	if !changed {
		out = "already trusted key " + key.KeyID
	}
	return client.Report{Status: "done", ExitCode: &zero, Output: out, Result: r.keysResult(key.KeyID, changed)}
}

// retireKey stops trusting a key (the second half of a rollover), never the one that signed this task and never the last one.
func (r Runner) retireKey(task *taskverify.Task) client.Report {
	one, zero := 1, 0
	if r.Keys == nil || task.SignedBy == "" {
		return client.Report{Status: "failed", ExitCode: &one, Output: "this agent cannot change the keys it trusts"}
	}
	for k := range task.Params {
		if k != "keyId" {
			return client.Report{Status: "failed", ExitCode: &one, Output: fmt.Sprintf("retire-key carries only keyId, not %q", k)}
		}
	}
	id, _ := task.Params["keyId"].(string)
	if !taskverify.ValidKeyID(id) {
		return client.Report{Status: "failed", ExitCode: &one, Output: "the key id must be 16 lower-case hex characters"}
	}
	changed, err := r.Keys.RetireKey(id, task.SignedBy)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error(), Result: r.keysResult(id, false)}
	}
	out := "no longer trusts key " + id
	if !changed {
		out = "key " + id + " was not trusted"
	}
	return client.Report{Status: "done", ExitCode: &zero, Output: out, Result: r.keysResult(id, changed)}
}

func (r Runner) keysResult(id string, changed bool) map[string]any {
	return map[string]any{"keyId": id, "changed": changed, "trustedKeyIds": r.Keys.KeyIDs()}
}

// volume runs one of the three tasks that copy a tenant's persistent volume between machines (nuit-cloud/nuit-cloud#186). Every parameter
// is checked again here (exactly the keys the task carries; the volume a path of the shape t-<tenant uuid>/<name>.img below the volumes
// root, nothing else); a parameter that does not pass changes nothing.
func (r Runner) volume(ctx context.Context, task *taskverify.Task) client.Report {
	one, zero := 1, 0
	fail := func(err error) client.Report {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	switch task.Name {
	case "volume-export":
		p, err := volume.ParseExport(task.Params)
		if err != nil {
			return fail(err)
		}
		res, err := r.Volumes.Export(ctx, p)
		if err != nil {
			return fail(err)
		}
		return client.Report{Status: "done", ExitCode: &zero, Result: res,
			Output: fmt.Sprintf("sent %s: %d bytes as %d chunks (%d bytes compressed), SHA-256 %s", p.Volume, res.Size, res.Chunks, res.CompressedBytes, res.SHA256)}
	case "volume-import":
		p, err := volume.ParseImport(task.Params)
		if err != nil {
			return fail(err)
		}
		res, err := r.Volumes.Import(ctx, p)
		if err != nil {
			return fail(err)
		}
		out := fmt.Sprintf("wrote %s: %d bytes, SHA-256 %s", p.Volume, res.Size, res.SHA256)
		if res.Already {
			out = fmt.Sprintf("%s was already here, the same copy (%d bytes, SHA-256 %s)", p.Volume, res.Size, res.SHA256)
		}
		return client.Report{Status: "done", ExitCode: &zero, Output: out, Result: res}
	default: // volume-remove
		p, err := volume.ParseRemove(task.Params)
		if err != nil {
			return fail(err)
		}
		res, err := r.Volumes.Remove(ctx, p)
		if err != nil {
			return fail(err)
		}
		out := "removed " + p.Volume
		if !res.Removed {
			out = "no volume " + p.Volume + " on this machine: nothing to remove"
		}
		return client.Report{Status: "done", ExitCode: &zero, Output: out, Result: res}
	}
}

// tenantAddress moves a tenant address on the tenant VLAN onto (take) or off (release) this machine, live and in the VLAN configuration
// (nuit-cloud/nuit-cloud#187). Every parameter is checked again here (exactly action, address, prefix and vlanId; a private IPv4 address);
// a parameter that does not pass changes nothing.
func (r Runner) tenantAddress(ctx context.Context, task *taskverify.Task) client.Report {
	one, zero := 1, 0
	p, err := tenantaddress.Parse(task.Params)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	if p.Action == "release" {
		res, err := r.TenantAddresses.Release(ctx, p)
		if err != nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
		}
		out := "released " + res.Address
		if !res.WasPresent {
			out = res.Address + " was not on this machine"
		}
		if res.FileChanged {
			out += "; removed from the VLAN configuration"
		} else {
			out += "; not in the VLAN configuration"
		}
		return client.Report{Status: "done", ExitCode: &zero, Output: out, Result: res}
	}
	res, err := r.TenantAddresses.Take(ctx, p)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	out := "took " + res.Address
	if res.AlreadyHere {
		out = res.Address + " was already on this machine"
	}
	if res.PrefixChanged {
		out += fmt.Sprintf("; moved to /%d", p.Prefix)
	}
	if res.FileChanged {
		out += "; added to the VLAN configuration"
	}
	out += fmt.Sprintf("; announced %d times", res.Announcements)
	return client.Report{Status: "done", ExitCode: &zero, Output: out, Result: res}
}

// rootConsole sets or locks root's console password (nuit-cloud/nuit-cloud#194). The params are checked again here (exactly {action: set,
// hash} with a SHA-512 crypt or yescrypt hash, or exactly {action: lock}); anything else changes nothing. The hash is never in the report.
// SSH is not touched: root still cannot log in over SSH (PermitRootLogin no).
func (r Runner) rootConsole(ctx context.Context, task *taskverify.Task) client.Report {
	one, zero := 1, 0
	p, err := rootconsole.Parse(task.Params)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	if p.Action == "lock" {
		res, err := r.RootConsole.Lock(ctx)
		if err != nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
		}
		return client.Report{Status: "done", ExitCode: &zero, Output: "root's console password is locked", Result: res}
	}
	res, err := r.RootConsole.Set(ctx, p)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	return client.Report{Status: "done", ExitCode: &zero, Output: "root's console password is set (" + res.Scheme + ")", Result: res}
}

// grubPassword sets or removes the GRUB password (nuit-cloud/nuit-cloud#195). The params are checked again here (exactly {action: set,
// hash} with a GRUB PBKDF2-SHA512 hash, or exactly {action: remove}); anything else changes nothing. The hash is never in the report, only
// its fingerprint. A set that would leave the default entry asking for the password is put back as it was and fails.
func (r Runner) grubPassword(ctx context.Context, task *taskverify.Task) client.Report {
	one, zero := 1, 0
	p, err := grubpassword.Parse(task.Params)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	if p.Action == "remove" {
		res, err := r.Grub.Remove(ctx)
		if err != nil {
			return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
		}
		return client.Report{Status: "done", ExitCode: &zero, Output: "the platform's GRUB password is removed (GRUB password: " + res.State + ")", Result: res}
	}
	res, err := r.Grub.Set(ctx, p)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	return client.Report{Status: "done", ExitCode: &zero, Output: fmt.Sprintf("the GRUB password is set (user %s, %s): the default entry %q boots without it; %d Linux entries boot without it, %d need it", res.Superuser, res.Fingerprint, res.DefaultEntry, res.Unrestricted, res.Guarded), Result: res}
}

// sshKeyRemove takes keys the registry does not know out of the login account's authorized_keys, by fingerprint
// (nuit-cloud/nuit-cloud#200). The params are checked again here (exactly fingerprints, keep and requireOneOf, each a list of unique
// SHA256 fingerprints, none to remove also kept or required); anything else changes nothing. Only unmarked lines are removed, never
// one holding a keep key, and never so that no administrator or break-glass key is left. Only fingerprints are reported.
func (r Runner) sshKeyRemove(ctx context.Context, task *taskverify.Task) client.Report {
	one, zero := 1, 0
	p, err := sshkeyremove.Parse(task.Params)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	res, err := r.SSHKeys.Remove(ctx, p)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	return client.Report{Status: "done", ExitCode: &zero, Output: res.Summary(), Result: res}
}

// ociSaaSCertificates runs the pinned oci-saas bundle's installer with one fixed option (--renew-certificates or --trust-keys) and the public
// files the task carries, then reads the node's trust status (nuit-cloud/nuit-cloud#8). The params are checked again here (exactly action,
// files and runtime; the action's file names and no others, each 1 byte to 64 KiB); anything else changes nothing. A refusal by the installer
// is a failed task with the installer's output and the trust status, never a crash.
func (r Runner) ociSaaSCertificates(ctx context.Context, task *taskverify.Task) client.Report {
	one, zero := 1, 0
	p, err := ocisaascerts.Parse(task.Params)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	res, exit, err := r.OCISaaSCertificates.Run(ctx, p)
	if res == nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error(), Result: res}
	}
	if res.Refused {
		out := fmt.Sprintf("the bundle's installer refused --%s (exit %d); it changes nothing when it refuses", p.Action, exit)
		if last := lastLine(res.InstallerOutput); last != "" {
			out += ": " + profiles.Truncate(last, 512)
		}
		return client.Report{Status: "failed", ExitCode: &exit, Output: out, Result: res}
	}
	return client.Report{Status: "done", ExitCode: &zero, Output: fmt.Sprintf("the bundle's installer took the files (--%s)", p.Action), Result: res}
}

// runtimeDiagnose reads the node's runtime and, for one pod, that pod (runtimediag.Diagnose): fixed commands only, the pod checked again
// here. A command that fails is recorded in its section, not a failure of the task; the task fails only when the params are bad, the pod is
// not exactly one sandbox, or nothing could run.
func (r Runner) runtimeDiagnose(ctx context.Context, task *taskverify.Task) client.Report {
	one, zero := 1, 0
	p, err := runtimediag.ParseDiagnose(task.Params)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error(), Result: &runtimediag.DiagnoseResult{Error: err.Error(), Sections: []runtimediag.Section{}}}
	}
	res := r.RuntimeDiag.Diagnose(ctx, p)
	failing := 0
	for _, s := range res.Sections {
		if s.Record.Exit != 0 {
			failing++
		}
	}
	summary := fmt.Sprintf("ran %d commands, %d of them did not exit 0", len(res.Sections), failing)
	if res.SandboxID != "" {
		summary += "; sandbox " + res.SandboxID
	}
	if !res.OK {
		return client.Report{Status: "failed", ExitCode: &one, Output: res.Error + " (" + summary + ")", Result: res}
	}
	return client.Report{Status: "done", ExitCode: &zero, Output: summary, Result: res}
}

// runtimeForceStop stops one sandbox that will not stop (runtimediag.ForceStop): the reading first, then exactly its supervisor and shim,
// then crictl stopp. The sandbox id is checked again here; nothing else is taken.
func (r Runner) runtimeForceStop(ctx context.Context, task *taskverify.Task) client.Report {
	one, zero := 1, 0
	p, err := runtimediag.ParseForceStop(task.Params)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error()}
	}
	res := r.RuntimeDiag.ForceStop(ctx, p)
	var parts []string
	for _, s := range res.Signals {
		parts = append(parts, s.Role+": "+s.Outcome)
	}
	summary := strings.Join(parts, ", ")
	if res.Stopp != nil {
		summary += fmt.Sprintf("; crictl stopp exited %d", res.Stopp.Exit)
	}
	if res.After != nil {
		summary += "; sandbox " + res.After.State
	}
	if !res.OK {
		return client.Report{Status: "failed", ExitCode: &one, Output: strings.TrimPrefix(res.Error+" ("+summary+")", " "), Result: res}
	}
	return client.Report{Status: "done", ExitCode: &zero, Output: summary, Result: res}
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// firewallConfirm completes the baseline firewall once the platform has tested from outside.
func (r Runner) firewallConfirm(ctx context.Context) client.Report {
	one, zero := 1, 0
	run := r.FirewallConfirm
	if run == nil {
		run = fwconfirm.Confirmer{Run: func(ctx context.Context, name string, args ...string) (string, error) {
			out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
			return string(out), err
		}}.Confirm
	}
	res, err := run(ctx)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error(), Result: res}
	}
	return client.Report{Status: "done", ExitCode: &zero, Output: res.Note, Result: res}
}

// sshConfirm completes the SSH hardening once the platform has tested sshd from outside.
func (r Runner) sshConfirm(ctx context.Context) client.Report {
	one, zero := 1, 0
	run := r.SSHConfirm
	if run == nil {
		run = sshconfirm.Confirmer{Run: func(ctx context.Context, name string, args ...string) (string, error) {
			out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
			return string(out), err
		}}.Confirm
	}
	res, err := run(ctx)
	if err != nil {
		return client.Report{Status: "failed", ExitCode: &one, Output: err.Error(), Result: res}
	}
	return client.Report{Status: "done", ExitCode: &zero, Output: res.Note, Result: res}
}
