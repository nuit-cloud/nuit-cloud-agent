// nuit-cloud-agent is the program a Nuit Cloud Server runs so the platform can commission and look after it.
//
// It only ever calls out to the platform; it listens on nothing. It does only what the platform signs and its own catalog
// allows (see ADR 0001 in the nuit-cloud repository), with one exception: after a boot it may by itself let go of an address a signed task
// gave this machine, when another machine answers for it (package bootlook, ADR 0007).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/bootlook"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/client"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/controlplane"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/ingress"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/loop"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/machinetaskrun"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/machinetasks"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/observe"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/ocisaascerts"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/profiles"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/runner"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/runtimeinstall"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/state"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/survey"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/tenantaddress"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/update"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/volume"
)

// version is set at build time: -ldflags "-X main.version=1.2.3".
var version = "dev"

const defaultStateDir = "/var/lib/nuit-cloud-agent"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "enroll":
		err = enroll(args)
	case "run":
		err = run(args)
	case "status":
		err = status(args)
	case "survey":
		err = surveyCmd()
	case "profile-check":
		err = profileCheck(args)
	case "selftest":
		err = selftest(args)
	case "version":
		fmt.Println(version)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "nuit-cloud-agent:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `nuit-cloud-agent `+version+`

  enroll --url https://platform --code nce_... [--resolver a.b.c.d:port]... [--fallback a.b.c.d:port]... [--hostname name] [--state-dir dir] [--insecure-http]
        Join the platform with an enrollment code from the admin portal. Run once, as root. --resolver: the control plane resolver, which the
        platform's name is looked up through instead of this machine's resolvers; --fallback: an address of the platform to use when its
        name does not work. Both are kept until the platform names its own.
  run [--state-dir dir] [--insecure-http]
        Call the platform every 30 seconds and perform the tasks it signs. This is what the service runs.
  status [--state-dir dir]
        Show who this machine is on the platform (never the credential).
  survey
        Read this machine and print what the platform would be told. Changes nothing.
  profile-check <profile>
        Compare this machine with a profile and print the result as JSON. Changes nothing.
  selftest [--state-dir dir] [--insecure-http]
        Load this machine's identity and make one real check-in, then print ok. Used before an update replaces the agent.
  version
`)
}

// insecureFlag is --insecure-http, which can also be set for the whole service with NUIT_CLOUD_AGENT_INSECURE_HTTP=1 (so a
// unit file for a trusted test network needs no edit to its command).
func insecureFlag(fs *flag.FlagSet) *bool {
	return fs.Bool("insecure-http", os.Getenv("NUIT_CLOUD_AGENT_INSECURE_HTTP") == "1", "allow a plain http:// platform address (a trusted test network only)")
}

func stateDirFlag(fs *flag.FlagSet) *string {
	def := os.Getenv("NUIT_CLOUD_AGENT_STATE_DIR")
	if def == "" {
		def = defaultStateDir
	}
	return fs.String("state-dir", def, "where the agent keeps its identity (readable by root only)")
}

// enrollOptions is what `enroll` was given.
type enrollOptions struct {
	url, code, hostname, dir string
	insecure                 bool
	// resolvers and fallbacks are the control plane resolver's and the platform's fixed addresses given at enrolment, each `a.b.c.d:port`.
	resolvers, fallbacks []string
}

// addressFlag is a flag that may be given more than once, each time one address.
type addressFlag []string

func (a *addressFlag) String() string     { return strings.Join(*a, ",") }
func (a *addressFlag) Set(v string) error { *a = append(*a, v); return nil }

// addressList checks the addresses given with a flag (or, when the flag was not given, in the environment variable's comma- or space-separated
// list): each must be valid, at most four, and the same address twice counts once. With defaultPort set, an address without a port takes it.
func addressList(what, example string, given []string, env, defaultPort string, valid func(string) bool) ([]string, error) {
	if len(given) == 0 {
		given = strings.FieldsFunc(env, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
	}
	var out []string
	for _, a := range given {
		a = strings.TrimSpace(a)
		if defaultPort != "" && !strings.Contains(a, ":") {
			a += ":" + defaultPort
		}
		if !valid(a) {
			return nil, fmt.Errorf("%s %q is not a private IPv4 address and port (like %s)", what, a, example)
		}
		dup := false
		for _, have := range out {
			dup = dup || have == a
		}
		if !dup {
			out = append(out, a)
		}
	}
	if len(out) > client.MaxResolvers {
		return nil, fmt.Errorf("at most %d %s addresses", client.MaxResolvers, what)
	}
	return out, nil
}

func parseEnroll(args []string, getenv func(string) string) (enrollOptions, error) {
	var o enrollOptions
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	url := fs.String("url", getenv("NUIT_CLOUD_PLATFORM_URL"), "the platform's address, https://...")
	code := fs.String("code", getenv("NUIT_CLOUD_ENROLLMENT_CODE"), "an enrollment code from the admin portal")
	hostname := fs.String("hostname", "", "the name to enrol under (default: this machine's hostname)")
	var resolvers, fallbacks addressFlag
	fs.Var(&resolvers, "resolver", "the control plane resolver, `a.b.c.d:port` (port 53 if left out), to look the platform's name up through instead of this machine's resolvers; repeat for each (default: NUIT_CLOUD_CONTROL_PLANE_RESOLVERS)")
	fs.Var(&fallbacks, "fallback", "an address of the platform, `a.b.c.d:port`, to connect to when its name does not work; repeat for each (default: NUIT_CLOUD_FALLBACK_ADDRESSES)")
	insecure := fs.Bool("insecure-http", getenv("NUIT_CLOUD_AGENT_INSECURE_HTTP") == "1", "allow a plain http:// platform address (a trusted test network only)")
	defDir := getenv("NUIT_CLOUD_AGENT_STATE_DIR")
	if defDir == "" {
		defDir = defaultStateDir
	}
	dir := fs.String("state-dir", defDir, "where the agent keeps its identity (readable by root only)")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("unexpected %q", fs.Arg(0))
	}
	o.url, o.code, o.hostname, o.dir, o.insecure = *url, *code, *hostname, *dir, *insecure
	if o.url == "" || o.code == "" {
		return o, fmt.Errorf("--url and --code are needed")
	}
	var err error
	if o.resolvers, err = addressList("control plane resolver", "10.10.10.140:53", resolvers, getenv("NUIT_CLOUD_CONTROL_PLANE_RESOLVERS"), "53", client.ValidResolver); err != nil {
		return o, err
	}
	if o.fallbacks, err = addressList("fallback", "10.10.10.140:8443", fallbacks, getenv("NUIT_CLOUD_FALLBACK_ADDRESSES"), "", client.ValidFallback); err != nil {
		return o, err
	}
	return o, nil
}

func enroll(args []string) error {
	o, err := parseEnroll(args, os.Getenv)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := state.Load(o.dir); err == nil {
		return fmt.Errorf("this machine is already enrolled (state in %s); remove that directory first to enrol again", o.dir)
	}
	name := o.hostname
	if name == "" {
		h, err := os.Hostname()
		if err != nil {
			return err
		}
		name = strings.ToLower(h)
	}
	c, err := client.New(o.url, version, o.insecure)
	if err != nil {
		return err
	}
	// the enrolment itself already looks the platform's name up through the control plane resolver, and falls back to the given addresses
	c.SetResolvers(o.resolvers)
	c.SetFallbacks(o.fallbacks)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := c.Enroll(ctx, o.code, name)
	if err != nil {
		return err
	}
	st := state.New(o.dir)
	st.PlatformURL, st.MachineID, st.Name, st.Credential = c.BaseURL, res.MachineID, res.Name, res.Credential
	st.TrustedKeys, st.EnrolledAt = res.TaskSigning.Keys, time.Now().UTC()
	st.Fallbacks, st.Resolvers = enrolledRoutes(c, o, res)
	if err := st.Save(); err != nil {
		return fmt.Errorf("enrolled, but could not save the identity (the code is now used up): %w", err)
	}
	fmt.Printf("enrolled as %s (machine %s); it will check in every %d seconds\n", res.Name, res.MachineID, res.PollIntervalSeconds)
	return nil
}

// enrolledRoutes is what an enrolment keeps: the platform's own lists when its answer names them, otherwise what was given to enroll (an
// older platform names no control plane resolver; one with none configured names no fallback). The first check-in can still change both.
func enrolledRoutes(c *client.Client, o enrollOptions, res *client.EnrollResponse) (fallbacks, resolvers []string) {
	fallbacks, resolvers = o.fallbacks, o.resolvers
	if len(res.FallbackAddresses) > 0 || len(o.fallbacks) == 0 {
		fallbacks = c.SetFallbacks(res.FallbackAddresses)
	}
	if len(res.ControlPlaneResolvers) > 0 {
		resolvers = c.SetResolvers(res.ControlPlaneResolvers)
	}
	return fallbacks, resolvers
}

func run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	insecure := insecureFlag(fs)
	dir := stateDirFlag(fs)
	_ = fs.Parse(args)
	st, err := state.Load(*dir)
	if err != nil {
		return err
	}
	c, err := client.New(st.PlatformURL, version, *insecure)
	if err != nil {
		return err
	}
	c.Credential = st.Credential
	c.SetFallbacks(st.Fallbacks)
	c.SetResolvers(st.ResolverList())
	facts := observe.Real()
	facts.Clock = c.ClockOffset
	if u, err := url.Parse(c.BaseURL); err == nil {
		facts.PlatformHost = u.Hostname()
	}
	facts.TrustedKeyIDs = st.KeyIDs
	facts.AddressRecord = st.AddressRecord
	c.Observer = facts
	machineTasks := &machinetaskrun.Agent{
		Dir:       filepath.Join(*dir, "machine-tasks"),
		MachineID: st.MachineID,
		Keys:      st.Keys,
		Fetch: func(ctx context.Context, digest string) ([]byte, error) {
			return c.GetBytes(ctx, machinetaskrun.DefinitionPath(digest), machinetasks.DefaultArchiveMaxBytes)
		},
	}
	c.TrustVersion = machineTasks.TrustVersion
	logger := log.New(os.Stderr, "", log.LstdFlags|log.LUTC)
	machineTasks.Log = logger.Printf
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Updating itself: the running binary, and a guard that confirms a freshly installed version or puts the old one back.
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	restart := &atomic.Bool{}
	bootID := observe.BootID("/proc")
	addresses := tenantaddress.Mover{
		Taken: func(a netip.Addr, vlanID int) {
			if err := st.RecordTake(a.String(), vlanID, bootID); err != nil {
				logger.Printf("could not save that %s was given to this machine: %v", a, err)
			}
		},
		Released: func(a netip.Addr, vlanID int) {
			if err := st.RecordRelease(a.String(), vlanID); err != nil {
				logger.Printf("could not save that %s was released: %v", a, err)
			}
		},
	}
	look := bootlook.Looker{
		State: st, Network: addresses, BootID: bootID, Log: logger.Printf,
		Uptime:  func() (time.Duration, error) { return bootlook.Uptime("/proc") },
		Changed: func() { c.SendAgain(observe.Network); c.SendAgain(observe.Addresses) },
	}
	if _, letGo, _ := st.AddressRecord(); len(letGo) > 0 {
		c.SendAgain(observe.Network) // the platform may not have heard yet: the agent may have been restarted before it could say so
	}
	l := &loop.Loop{
		State:    st,
		Platform: c,
		FallbackSink: func(list []string) {
			if err := st.SetFallbacks(c.SetFallbacks(list)); err != nil {
				logger.Printf("could not save the platform's fallback addresses: %v", err)
			}
		},
		ResolverSink: func(list []string) {
			if err := st.SetResolvers(c.SetResolvers(list)); err != nil {
				logger.Printf("could not save the control plane resolver's addresses: %v", err)
			}
		},
		Route:        c.Route,
		ClockOffset:  c.ClockOffset,
		MachineTasks: machineTasks,
		AfterStart:   look.Run,
		Runner: runner.Runner{
			Version:             version,
			Survey:              func(ctx context.Context) survey.Report { return survey.Collect(ctx, survey.Real()) },
			Profiles:            profiles.Runner{},
			PlatformURL:         c.BaseURL,
			PlatformRoutes:      c.ProofRoutes,
			Runtime:             runtimeinstall.Stager{BaseURL: c.BaseURL, HTTP: c, Dir: filepath.Join(*dir, "stage")},
			ControlPlane:        controlplane.Provisioner{Source: c, Fetcher: runtimeinstall.Stager{BaseURL: c.BaseURL, HTTP: c, Dir: filepath.Join(*dir, "stage")}, StageDir: filepath.Join(*dir, "stage"), PlatformURL: c.BaseURL},
			Ingress:             ingress.Provisioner{Source: c},
			Updater:             update.Updater{BaseURL: c.BaseURL, HTTP: c, ExePath: exe, StateDir: *dir, Version: version, Arch: runtime.GOARCH, State: st},
			Keys:                st,
			Volumes:             volume.Mover{Platform: c},
			OCISaaSCertificates: ocisaascerts.Installer{Bundles: runtimeinstall.Stager{BaseURL: c.BaseURL, HTTP: c, Dir: filepath.Join(*dir, "stage")}, WorkDir: filepath.Join(*dir, "stage")},
			TenantAddresses:     addresses,
			Restart:             restart,
		},
		Guard:   update.Guard{ExePath: exe, Version: version, State: st},
		Restart: stop, // the service manager starts the agent again; the new binary is what runs
		Log:     logger.Printf,
	}
	logger.Printf("nuit-cloud-agent %s: %s (%s) calling %s", version, st.Name, st.MachineID, st.PlatformURL)
	l.Run(ctx)
	logger.Printf("stopping")
	return nil
}

func status(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	dir := stateDirFlag(fs)
	_ = fs.Parse(args)
	st, err := state.Load(*dir)
	if err != nil {
		return err
	}
	keys := st.KeyIDs()
	fmt.Printf("name:        %s\nmachine id:  %s\nplatform:    %s\nenrolled at: %s\ntrusted keys: %s\nagent:       %s\n", st.Name, st.MachineID, st.PlatformURL, st.EnrolledAt.Format(time.RFC3339), strings.Join(keys, ", "), version)
	if r := st.ResolverList(); len(r) > 0 {
		fmt.Printf("control plane resolvers: %s\n", strings.Join(r, ", "))
	}
	if len(st.Fallbacks) > 0 {
		fmt.Printf("fallback addresses: %s\n", strings.Join(st.Fallbacks, ", "))
	}
	return nil
}

func surveyCmd() error {
	out, err := json.MarshalIndent(survey.Collect(context.Background(), survey.Real()), "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

func profileCheck(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: nuit-cloud-agent profile-check <profile> (this agent carries: %s)", strings.Join(profiles.Runner{}.Names(), ", "))
	}
	res, _, err := profiles.Runner{}.Run(context.Background(), args[0], false)
	if err != nil {
		return err
	}
	out, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

// selftest proves this build can start on this machine: it loads the identity, reaches the platform and is accepted. An update
// runs it on the new build before replacing the running one. The check-in it makes is a normal one (tasks it is handed are
// not run or reported, so the platform offers them again).
func selftest(args []string) error {
	fs := flag.NewFlagSet("selftest", flag.ExitOnError)
	insecure := insecureFlag(fs)
	dir := stateDirFlag(fs)
	_ = fs.Parse(args)
	st, err := state.Load(*dir)
	if err != nil {
		return err
	}
	c, err := client.New(st.PlatformURL, version, *insecure)
	if err != nil {
		return err
	}
	c.Credential = st.Credential
	c.SetFallbacks(st.Fallbacks)
	c.SetResolvers(st.ResolverList())
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := c.CheckIn(ctx); err != nil {
		return err
	}
	fmt.Println("ok")
	return nil
}
