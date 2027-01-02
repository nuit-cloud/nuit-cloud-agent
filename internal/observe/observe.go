// Package observe collects the small read-only facts the platform asks the agent to attach to its check-in (ADR 0001, amendment: observations).
//
// It is deliberately not a collector: nothing runs between check-ins, nothing is sent that the platform did not ask for, and the kinds are a closed list
// compiled in here. A read is made just before a call and is passive: the interface list and the neighbour table, never a probe. The one exception
// is `dns`, which asks the machine's own resolvers two questions (the platform's name and a public one) because whether a name resolves can only be
// found out by asking; it sends nothing but those queries, and only when the platform lists the kind.
package observe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/cmdrec"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/state"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/volume"
)

// Kind names.
const (
	Network = "network"
	// Clock is how far this machine's clock is ahead of the platform's.
	Clock = "clock"
	// Runtime is what the container runtime on this machine has left behind: supervisors that serve no container (and so hold disks locked),
	// and the persistent volume images it keeps (VolumeDisks).
	Runtime = "runtime"
	// DNS is which resolvers this machine uses and whether each one answers for the platform's own name and for a public one.
	DNS = "dns"
	// TaskKeys is which task-signing keys this agent trusts (their ids), so the platform can see an agent left trusting only a retired key.
	TaskKeys = "task-keys"
	// Firewall is the pod rules of the machine's firewall (nuit-cloud/nuit-cloud#91): their mode, their counters and what they recently
	// counted (destination, port and protocol only), so the platform can see what enforcing them would stop before it does.
	Firewall = "firewall"
	// Ingress is what the Ingress Service last applied (nuit-cloud/nuit-cloud#184): the revision, whether its nginx container runs, how many
	// of the platform's site files are in its directory and whether nginx accepts the configuration. Sent only by a machine the
	// nuit-cloud-ingress profile has been applied to.
	Ingress = "ingress"
)

// maxTaskKeys bounds the task-keys observation (an agent trusts at most four; the platform enforces its own limit again).
const maxTaskKeys = 8

var taskKeyID = regexp.MustCompile(`^[0-9a-f]{16}$`)

// publicTestName is a public name every Debian machine needs to reach today (its package mirror); a resolver that cannot answer it cannot install anything.
const publicTestName = "deb.debian.org"

// RuntimeBinary and RuntimeRoot are where the container runtime and its state are on a machine it is installed on.
const (
	RuntimeBinary = "/usr/local/bin/oci-saas"
	RuntimeRoot   = "/var/lib/oci-saas/state"
	// RuntimeBundleRecord holds the SHA-256 of the installed runtime bundle (or the word `unknown`), written by the oci_saas_runtime profile feature.
	RuntimeBundleRecord = "/etc/oci-saas/installed-bundle"
)

var bundleSum = regexp.MustCompile(`^[0-9a-f]{64}$`)

// FileSecretsDir is where container-management writes a container's file-mounted secrets just before it creates the container, and the
// kubelet dir the runtime's containerd is told (OCI_SAAS_KUBELET_DIR): the ncs_file_secrets profile feature makes both (nuit-cloud/nuit-cloud#222).
// The runtime observation says the machine supports file secrets only when the running containerd has exactly this value.
const FileSecretsDir = "/run/nuit-cloud/kubelet"

// kubeletDirVar is the variable the runtime's shim reads its kubelet dir from (oci-saas crates/shim/src/kubelet.rs).
const kubeletDirVar = "OCI_SAAS_KUBELET_DIR"

// Limits (the platform enforces the same ones again).
const (
	maxInterfaces = 32
	maxAddresses  = 16
	maxNeighbours = 512
)

// Interface is one network interface of this machine.
type Interface struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac,omitempty"`
	Addresses []string `json:"addresses"`
}

// Neighbour is an address this machine has recently heard from, as its neighbour (ARP) table says.
type Neighbour struct {
	Address   string `json:"address"`
	MAC       string `json:"mac"`
	Interface string `json:"interface,omitempty"`
	State     string `json:"state,omitempty"`
}

// ClockFacts is the `clock` observation: how many seconds this machine's clock is ahead of the platform's (negative: behind).
type ClockFacts struct {
	AheadSeconds int64 `json:"aheadSeconds"`
}

// RuntimeFacts is the `runtime` observation: the processes (supervisors) the runtime's own `leftovers` command finds serving no container.
type RuntimeFacts struct {
	// LeftoverSupervisors is sent (an empty list when there are none) unless LeftoversError is set; then it is left out (see MarshalJSON).
	LeftoverSupervisors []int `json:"leftoverSupervisors"`
	// LeftoversError says why `leftovers` could not be read on a machine that has the runtime binary.
	LeftoversError string `json:"leftoversError,omitempty"`
	// BundleSHA256 is the installed runtime bundle's checksum; empty (and left out) when unrecorded, unreadable or not a checksum.
	BundleSHA256 string `json:"bundleSha256,omitempty"`
	// FileSecrets says the runtime takes file-mounted secrets from FileSecretsDir (its running containerd has that kubelet dir, and the
	// directory is there); left out otherwise, which means not supported.
	FileSecrets bool `json:"fileSecrets,omitempty"`
	// FileSecretsDir is that directory, sent only with FileSecrets.
	FileSecretsDir string `json:"fileSecretsDir,omitempty"`
	// VolumeDisks is the persistent volume images on this node (volumeDisks: at most MaxVolumeDisks, in name order), so the platform can
	// find images no record names (nuit-cloud/nuit-cloud#225). Left out when not read or when the volumes directory cannot be listed;
	// an empty list is a node with none.
	VolumeDisks *[]VolumeDisk `json:"volumeDisks,omitempty"`
	// VolumeDisksCapped says there were more than MaxVolumeDisks and only the first were listed.
	VolumeDisksCapped bool `json:"volumeDisksCapped,omitempty"`
	// VolumeGrowths is the recent grows of persistent volumes the runtime's events journal records, each with what the guest said of its
	// filesystem (volumeGrowths: at most MaxVolumeGrowths, in volume order; nuit-cloud/nuit-cloud#237). Left out when not read or when the
	// journal cannot be read; an empty list is a node with no grow in the end of its journal (or no journal yet).
	VolumeGrowths *[]VolumeGrowth `json:"volumeGrowths,omitempty"`
	// Trust is what guest-artifacts says about the node's artifact and policy keys and certificates (nuit-cloud/nuit-cloud#8); left out
	// on a machine without guest-artifacts.
	Trust *TrustFacts `json:"trust,omitempty"`
	// LeftoversRaw is the whole JSON object `leftovers` printed, as it printed it (compacted), so what the runtime says beyond the list (its
	// `complete` and `errors`) reaches the platform (nuit-cloud/oci-saas#223). Left out when it printed no JSON object or more than
	// MaxLeftoversJSON bytes (its record's stdoutBytes says how much).
	LeftoversRaw json.RawMessage `json:"leftoversRaw,omitempty"`
	// Commands records each command this observation ran (leftovers, then the two trust reads): argv, exit, duration, whether it timed
	// out, how much it printed and the end of its stderr, so a command that fails or hangs is never silent.
	Commands []cmdrec.Record `json:"commands,omitempty"`
}

// MaxLeftoversJSON bounds leftoversRaw; a larger document is left out (the supervisor list is still read from it).
const MaxLeftoversJSON = 32 << 10

// leftoversTimeout bounds `oci-saas leftovers` (its own scan of /proc stops after 20 s and still answers).
const leftoversTimeout = 30 * time.Second

// MarshalJSON leaves leftoverSupervisors out when leftovers could not be read (an unknown list is not an empty one), and sends an empty
// list, not null, when there are none.
func (f RuntimeFacts) MarshalJSON() ([]byte, error) {
	type plain RuntimeFacts
	var pids *[]int
	if f.LeftoversError == "" {
		p := f.LeftoverSupervisors
		if p == nil {
			p = []int{}
		}
		pids = &p
	}
	return json.Marshal(struct {
		plain
		LeftoverSupervisors *[]int `json:"leftoverSupervisors,omitempty"`
	}{plain(f), pids})
}

// DNSAnswer is one resolver's answer for one name: whether it returned an address.
type DNSAnswer struct {
	Resolver string `json:"resolver"`
	OK       bool   `json:"ok"`
}

// DNSTest is one name asked of every resolver.
type DNSTest struct {
	Name    string      `json:"name"`
	Answers []DNSAnswer `json:"answers"`
}

// DNSFacts is the `dns` observation: the resolvers /etc/resolv.conf lists (at most three are used) and what each answered.
type DNSFacts struct {
	Resolvers []string  `json:"resolvers"`
	Search    string    `json:"search,omitempty"`
	Tests     []DNSTest `json:"tests"`
}

// TaskKeysFacts is the `task-keys` observation: the ids of the task-signing keys this agent trusts, sorted.
type TaskKeysFacts struct {
	KeyIDs []string `json:"keyIds"`
}

// NetworkFacts is the `network` observation.
type NetworkFacts struct {
	Interfaces []Interface `json:"interfaces"`
	Neighbours []Neighbour `json:"neighbours"`
}

// Collector reads the facts; every part can be replaced in tests.
type Collector struct {
	// Run runs a command and returns what it printed; a non-nil error means it failed.
	Run func(ctx context.Context, name string, args ...string) (string, error)
	// Interfaces lists this machine's interfaces.
	Interfaces func() []Interface
	// PlatformHost is the name the agent calls the platform by; asked of every resolver, since a machine that cannot resolve it cannot find the platform by name.
	PlatformHost string
	// ReadResolvConf returns /etc/resolv.conf's text.
	ReadResolvConf func() (string, error)
	// Lookup asks one resolver (an IPv4 address) for the addresses of a name.
	Lookup func(ctx context.Context, resolver, name string) bool
	// Clock is the platform's time minus this machine's, once measured (the client does that at each check-in).
	Clock func() (time.Duration, bool)
	// ReadBundleRecord returns the text of the installed-bundle record; nil means no record is read.
	ReadBundleRecord func() (string, error)
	// TrustedKeyIDs returns the ids of the task-signing keys the agent trusts (state.State.KeyIDs).
	TrustedKeyIDs func() []string
	// AddressRecord returns what the agent remembers of the addresses tasks gave this machine (state.State.AddressRecord).
	AddressRecord func() ([]state.TakenAddress, []state.LetGoAddress, []state.UnclearAddress)
	// ReadFirewallRules returns the text of the firewall's rules file (FirewallRules); nil means the mode is not read (it is reported off).
	ReadFirewallRules func() (string, error)
	// ReadIngressState returns the text of a file the ingress profile records (`settings` or `revision` in ingress.StateDir); nil means
	// this machine is not looked at as an Ingress Service.
	ReadIngressState func(name string) (string, error)
	// ListDir lists the names of the regular files in a directory (the ingress observation counts the platform's site files).
	ListDir func(dir string) ([]string, error)
	// RuntimeKubeletDir returns the kubelet dir the runtime's running containerd has (its OCI_SAAS_KUBELET_DIR), and only when that is an
	// existing directory; "" otherwise. nil means it is not read (file secrets are not reported).
	RuntimeKubeletDir func(ctx context.Context) string
	// VolumesRoot is where the runtime keeps persistent volume images (volume.DefaultRoot); "" means they are not listed.
	VolumesRoot string
	// EventsJournal is the runtime's node event journal (EventsJournal); "" means volume growths are not read.
	EventsJournal string
	// TrustExec runs guest-artifacts for the runtime observation's trust (cmdrec.Run); nil means trust is not read.
	TrustExec cmdrec.Exec
	// FileExists says whether a regular file is there (GuestArtifactsBinary decides whether trust is read).
	FileExists func(path string) bool
	// Now is the time trust is observed at; nil is time.Now.
	Now func() time.Time
	// ProcRoot is where /proc is (the boot observation reads sys/kernel/random/boot_id and stat under it); "" means the boot is not read.
	ProcRoot string
}

// RunError is a command that failed: its exit code (-1 when it did not exit on its own or could not be started), the tail of its stderr
// (at most maxRunStderr bytes), whether it was stopped at its time limit and the underlying error.
type RunError struct {
	Exit     int
	Stderr   string
	TimedOut bool
	Err      error
}

func (e *RunError) Error() string { return e.Err.Error() }
func (e *RunError) Unwrap() error { return e.Err }

// maxRunStderr bounds what is kept of a command's stderr (its tail).
const maxRunStderr = 4 << 10

// maxRunStdout bounds what realRun keeps of a command's stdout.
const maxRunStdout = 4 << 20

// realRun runs a command with cmdrec.Run (no shell, the agent's environment).
func realRun(ctx context.Context, name string, args ...string) (string, error) {
	o := cmdrec.Run(ctx, cmdrec.Spec{Argv: append([]string{name}, args...), MaxStdout: maxRunStdout})
	out := o.Stdout
	if len(out) > maxRunStdout {
		out = out[:maxRunStdout]
	}
	if o.Err != nil {
		return string(out), &RunError{Exit: o.Exit, Stderr: string(o.Stderr), TimedOut: o.TimedOut, Err: o.Err}
	}
	return string(out), nil
}

// Real is a Collector on this machine.
func Real() Collector {
	return Collector{Run: realRun, Interfaces: realInterfaces, ReadBundleRecord: func() (string, error) {
		b, err := os.ReadFile(RuntimeBundleRecord)
		return string(b), err
	}, ReadFirewallRules: func() (string, error) {
		b, err := os.ReadFile(FirewallRules)
		return string(b), err
	}, ReadIngressState: readIngressState, ListDir: listFiles, RuntimeKubeletDir: realRuntimeKubeletDir, VolumesRoot: volume.DefaultRoot,
		EventsJournal: EventsJournal, TrustExec: cmdrec.Run, FileExists: fileExists, ProcRoot: "/proc"}
}

// realRuntimeKubeletDir reads the environment of the runtime's running containerd (systemd's main process of containerd-ocisaas): the
// value it was started with, which is what the shims it starts get, not what a drop-in says it will have after a restart.
func realRuntimeKubeletDir(ctx context.Context) string {
	out, err := realRun(ctx, "systemctl", "show", "-p", "MainPID", "--value", "containerd-ocisaas")
	if err != nil {
		return ""
	}
	pid, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || pid <= 0 {
		return ""
	}
	env, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ")
	if err != nil {
		return ""
	}
	dir := KubeletDirFromEnviron(env)
	if dir == "" {
		return ""
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return ""
	}
	return dir
}

// KubeletDirFromEnviron finds OCI_SAAS_KUBELET_DIR in a process's environment (/proc/<pid>/environ: NUL-separated); "" when it is not there.
func KubeletDirFromEnviron(environ []byte) string {
	for _, kv := range bytes.Split(environ, []byte{0}) {
		if v, ok := bytes.CutPrefix(kv, []byte(kubeletDirVar+"=")); ok {
			return string(v)
		}
	}
	return ""
}

func realInterfaces() []Interface {
	var out []Interface
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		var addrs []string
		list, _ := ifc.Addrs()
		for _, a := range list {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				addrs = append(addrs, ipn.IP.String())
			}
		}
		out = append(out, Interface{Name: ifc.Name, MAC: strings.ToLower(ifc.HardwareAddr.String()), Addresses: addrs})
	}
	return out
}

// Known says whether this agent can collect a kind. A kind the platform asks for that is not here is simply not sent.
func (c Collector) Known(kind string) bool {
	return kind == Network || kind == Clock || kind == Runtime || kind == DNS || kind == TaskKeys || kind == Firewall || kind == Ingress || kind == Boot || kind == Power || kind == Addresses
}

// Collect reads one kind: what is sent as the observation's `data`, and its version. The version is a digest of what the fact *is*, so a fact that has
// not changed has the same version and the agent can leave it unsent; it leaves out what changes without the fact changing (a neighbour's state flips between
// REACHABLE and STALE all the time).
func (c Collector) Collect(ctx context.Context, kind string) (any, string, error) {
	if kind == Clock {
		if c.Clock == nil {
			return nil, "", nil
		}
		d, ok := c.Clock()
		if !ok {
			return nil, "", nil
		}
		ahead := int64(math.Round(-d.Seconds()))
		// The version moves in steps of ten seconds, so ordinary drift costs nothing to report.
		return ClockFacts{AheadSeconds: ahead}, "c" + strconv.FormatInt(int64(math.Round(float64(ahead)/10)), 10), nil
	}
	if kind == Runtime {
		return c.runtime(ctx)
	}
	if kind == DNS {
		return c.dns(ctx)
	}
	if kind == TaskKeys {
		return c.taskKeys()
	}
	if kind == Firewall {
		facts := c.firewall(ctx)
		return facts, facts.version(), nil
	}
	if kind == Ingress {
		facts, ok := c.ingress(ctx)
		if !ok {
			return nil, "", nil
		}
		return facts, facts.version(), nil
	}
	if kind == Boot {
		return c.boot()
	}
	if kind == Power {
		return c.power(ctx)
	}
	if kind == Addresses {
		return c.addresses()
	}
	if kind != Network {
		return nil, "", nil
	}
	facts := c.network(ctx)
	return facts, facts.Version(), nil
}

// runtime asks the runtime what it has left behind. A machine without the runtime binary reports nothing at all, which is not the same as
// reporting none. A machine with it whose `leftovers` fails or prints something else still reports, with leftoversError saying why and no
// list, and the facts that do not depend on leftovers.
func (c Collector) runtime(ctx context.Context) (any, string, error) {
	pids, leftoversErr, raw, leftoversRec := c.leftovers(ctx)
	if leftoversErr != "" && (c.FileExists == nil || !c.FileExists(RuntimeBinary)) {
		return nil, "", nil
	}
	parts := make([]string, len(pids))
	for i, p := range pids {
		parts[i] = strconv.Itoa(p)
	}
	leftoversKey := strings.Join(parts, ",")
	if leftoversErr != "" {
		leftoversKey = "err=" + leftoversErr
	}
	bundle := ""
	if c.ReadBundleRecord != nil {
		if text, err := c.ReadBundleRecord(); err == nil && bundleSum.MatchString(strings.TrimSpace(text)) {
			bundle = strings.TrimSpace(text)
		}
	}
	facts := RuntimeFacts{LeftoverSupervisors: pids, LeftoversError: leftoversErr, BundleSHA256: bundle, LeftoversRaw: raw,
		Commands: []cmdrec.Record{leftoversRec}}
	key := leftoversKey + "|" + bundle
	// only the exact directory the profile makes counts: any other value (a kubelet's, or one set by hand) is not where the platform writes
	if c.RuntimeKubeletDir != nil && c.RuntimeKubeletDir(ctx) == FileSecretsDir {
		facts.FileSecrets, facts.FileSecretsDir = true, FileSecretsDir
		key += "|files=" + FileSecretsDir
	}
	// only a machine with the runtime gets here (leftovers answered, or the binary is there), so a pool node's volumes are listed and no other machine's
	if c.VolumesRoot != "" {
		if disks, capped, ok := volumeDisks(c.VolumesRoot); ok {
			facts.VolumeDisks, facts.VolumeDisksCapped = &disks, capped
			key += volumeDisksKey(disks, capped)
		}
	}
	// the end of the events journal only, read defensively: a journal that cannot be read leaves the growths out, never the observation
	if c.EventsJournal != "" {
		if growths, ok := volumeGrowths(c.EventsJournal); ok {
			facts.VolumeGrowths = &growths
			key += volumeGrowthsKey(growths)
		}
	}
	// only a machine with the runtime gets here, and of those only one with guest-artifacts reports its trust
	if trust, recs := c.trust(ctx); trust != nil {
		facts.Trust = trust
		facts.Commands = append(facts.Commands, recs...)
		key += trust.key()
	}
	// what leftovers printed in full, and how each command ended (not when or for how long), so an unchanged result is not resent
	key += "|raw=" + string(raw)
	for _, r := range facts.Commands {
		key += "|cmd=" + r.Key()
	}
	sum := sha256.Sum256([]byte(key))
	version := "r" + hex.EncodeToString(sum[:])[:12]
	return facts, version, nil
}

// LeftoversArgv is the fixed command the runtime observation (and runtime-diagnose) asks the runtime's leftovers with.
var LeftoversArgv = []string{RuntimeBinary, "--root", RuntimeRoot, "leftovers"}

// leftovers runs the runtime's `leftovers`: the supervisor pids (sorted, at most 16), or a short message saying why they could not be read;
// the JSON object it printed (compacted, at most MaxLeftoversJSON bytes) when it printed one; and the record of the run.
func (c Collector) leftovers(ctx context.Context) ([]int, string, json.RawMessage, cmdrec.Record) {
	ctx, cancel := context.WithTimeout(ctx, leftoversTimeout)
	defer cancel()
	start := c.now()
	out, err := c.Run(ctx, LeftoversArgv[0], LeftoversArgv[1:]...)
	o := cmdrec.Output{Stdout: []byte(out), Duration: c.now().Sub(start)}
	var re *RunError
	switch {
	case err == nil:
	case errors.As(err, &re):
		o.Exit, o.Stderr, o.TimedOut = re.Exit, []byte(re.Stderr), re.TimedOut
	default:
		o.Exit = -1
	}
	if err != nil && ctx.Err() != nil {
		o.TimedOut, o.Exit = true, -1
	}
	rec := cmdrec.Build(LeftoversArgv, o)
	raw := jsonObject([]byte(out), MaxLeftoversJSON)
	if err != nil {
		if re != nil && re.Exit >= 0 {
			msg := "exit " + strconv.Itoa(re.Exit)
			if line := lastLine([]byte(re.Stderr)); line != "" {
				msg += ": " + line
			}
			return nil, capMessage(msg), raw, rec
		}
		return nil, capMessage("could not run: " + err.Error()), raw, rec
	}
	var parsed struct {
		Leftovers *[]struct {
			PID int `json:"pid"`
		} `json:"leftovers"`
	}
	if json.Unmarshal([]byte(out), &parsed) != nil || parsed.Leftovers == nil {
		first := strings.TrimSpace(out)
		if len(first) > 200 {
			first = strings.ToValidUTF8(first[:200], "")
		}
		return nil, capMessage("output was not the expected JSON: " + first), raw, rec
	}
	pids := []int{}
	for _, l := range *parsed.Leftovers {
		pids = append(pids, l.PID)
	}
	sort.Ints(pids)
	if len(pids) > 16 {
		pids = pids[:16]
	}
	return pids, "", raw, rec
}

// jsonObject is b compacted when it is one JSON object of at most max bytes as printed; nil otherwise.
func jsonObject(b []byte, max int) json.RawMessage {
	if len(b) > max {
		return nil
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}
	var compact bytes.Buffer
	if json.Compact(&compact, trimmed) != nil {
		return nil
	}
	return compact.Bytes()
}

func (c Collector) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// taskKeys reads the ids of the keys the agent trusts from its own state: nothing on the machine is asked. An agent that trusts no key
// (it cannot be sent a task) reports nothing.
func (c Collector) taskKeys() (any, string, error) {
	if c.TrustedKeyIDs == nil {
		return nil, "", nil
	}
	ids := []string{}
	for _, id := range c.TrustedKeyIDs() {
		if taskKeyID.MatchString(id) && len(ids) < maxTaskKeys {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, "", nil
	}
	sort.Strings(ids)
	sum := sha256.Sum256([]byte(strings.Join(ids, ",")))
	return TaskKeysFacts{KeyIDs: ids}, "k" + hex.EncodeToString(sum[:])[:12], nil
}

var resolverLine = regexp.MustCompile(`^nameserver\s+(\d{1,3}(?:\.\d{1,3}){3})\s*$`)
var ipv4Name = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}$`)

// dns reads the resolvers the machine uses and asks each of them for a platform name and a public one, two seconds apiece. Nothing is
// changed; what is learned is whether the machine can find the platform and its package source by name, and through which resolver.
func (c Collector) dns(ctx context.Context) (any, string, error) {
	read := c.ReadResolvConf
	if read == nil {
		read = func() (string, error) { b, err := os.ReadFile("/etc/resolv.conf"); return string(b), err }
	}
	text, err := read()
	if err != nil {
		return nil, "", nil
	}
	facts := DNSFacts{Resolvers: []string{}, Tests: []DNSTest{}}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if m := resolverLine.FindStringSubmatch(line); m != nil && len(facts.Resolvers) < 3 {
			facts.Resolvers = append(facts.Resolvers, m[1])
		} else if (strings.HasPrefix(line, "search ") || strings.HasPrefix(line, "domain ")) && facts.Search == "" {
			facts.Search = strings.TrimSpace(line[strings.Index(line, " ")+1:])
		}
	}
	names := []string{}
	if c.PlatformHost != "" && !ipv4Name.MatchString(c.PlatformHost) {
		names = append(names, c.PlatformHost)
	}
	names = append(names, publicTestName)
	lookup := c.Lookup
	if lookup == nil {
		lookup = realLookup
	}
	for _, name := range names {
		test := DNSTest{Name: name, Answers: []DNSAnswer{}}
		for _, r := range facts.Resolvers {
			test.Answers = append(test.Answers, DNSAnswer{Resolver: r, OK: lookup(ctx, r, name)})
		}
		facts.Tests = append(facts.Tests, test)
	}
	return facts, facts.version(), nil
}

// version is a digest of what the resolvers are and whether each answered, so a machine whose resolution does not change sends nothing.
func (f DNSFacts) version() string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s", strings.Join(f.Resolvers, ","), f.Search)
	for _, t := range f.Tests {
		fmt.Fprintf(h, "|%s", t.Name)
		for _, a := range t.Answers {
			fmt.Fprintf(h, ",%s=%t", a.Resolver, a.OK)
		}
	}
	return "d" + hex.EncodeToString(h.Sum(nil))[:12]
}

// realLookup asks one resolver directly (not the machine's own configuration) for a name's addresses.
func realLookup(ctx context.Context, resolver, name string) bool {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "udp", net.JoinHostPort(resolver, "53"))
	}}
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	addrs, err := r.LookupHost(ctx, name)
	return err == nil && len(addrs) > 0
}

// Version is a short digest of the interfaces and the neighbours (address, hardware address, interface), in a fixed order and without the neighbours' state.
func (f NetworkFacts) Version() string {
	var b strings.Builder
	ifs := append([]Interface(nil), f.Interfaces...)
	sort.SliceStable(ifs, func(i, j int) bool { return ifs[i].Name < ifs[j].Name })
	for _, i := range ifs {
		addrs := append([]string(nil), i.Addresses...)
		sort.Strings(addrs)
		b.WriteString("i|" + i.Name + "|" + i.MAC + "|" + strings.Join(addrs, ",") + "\n")
	}
	ns := append([]Neighbour(nil), f.Neighbours...)
	sort.SliceStable(ns, func(i, j int) bool { return ns[i].Address < ns[j].Address })
	for _, n := range ns {
		b.WriteString("n|" + n.Address + "|" + n.MAC + "|" + n.Interface + "\n")
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])[:16]
}

func (c Collector) network(ctx context.Context) NetworkFacts {
	facts := NetworkFacts{Interfaces: []Interface{}, Neighbours: []Neighbour{}}
	if c.Interfaces != nil {
		for _, ifc := range c.Interfaces() {
			if len(facts.Interfaces) >= maxInterfaces {
				break
			}
			if len(ifc.Addresses) > maxAddresses {
				ifc.Addresses = ifc.Addresses[:maxAddresses]
			}
			if ifc.Addresses == nil {
				ifc.Addresses = []string{}
			}
			facts.Interfaces = append(facts.Interfaces, ifc)
		}
	}
	if c.Run != nil {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		// A machine without `ip` still reports its interfaces; its neighbours are simply not known.
		if out, err := c.Run(ctx, "ip", "-4", "neigh", "show"); err == nil {
			facts.Neighbours = ParseNeighbours(out)
		}
	}
	return facts
}

var macRe = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)

// ParseNeighbours reads `ip -4 neigh show`: `10.10.10.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE`. An entry with no hardware address, or one that
// failed or is incomplete, is a neighbour that did not answer and is left out.
func ParseNeighbours(output string) []Neighbour {
	out := []Neighbour{}
	for _, line := range strings.Split(output, "\n") {
		w := strings.Fields(line)
		if len(w) < 1 {
			continue
		}
		ip := net.ParseIP(w[0])
		if ip == nil || ip.To4() == nil {
			continue
		}
		n := Neighbour{Address: ip.To4().String()}
		for i := 0; i+1 < len(w); i++ {
			switch w[i] {
			case "dev":
				n.Interface = w[i+1]
			case "lladdr":
				n.MAC = strings.ToLower(w[i+1])
			}
		}
		if !macRe.MatchString(n.MAC) {
			continue
		}
		if last := w[len(w)-1]; last == strings.ToUpper(last) && last != "" && !strings.ContainsAny(last, ":.0123456789") {
			n.State = last
		}
		if n.State == "FAILED" || n.State == "INCOMPLETE" {
			continue
		}
		out = append(out, n)
		if len(out) >= maxNeighbours {
			break
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out
}
