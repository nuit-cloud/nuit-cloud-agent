// Package machinetaskrun runs signed task definitions (platform ADR 0007, nuit-cloud/nuit-cloud#229): the platform sends a trust file and runs
// with the check-in, and for each run the agent checks every rule of internal/machinetasks, fetches the definition's archive by digest (or takes
// it from its cache), checks again with the archive, and runs the definition's program.
//
// What a run may do is fixed by the definition it names, which a capability released and signed and the platform owner allowed by exact digest;
// nothing in a run reaches a command line. The program runs from a private work directory, directly (no shell), as root, with the run's params
// as JSON on its stdin, an environment of exactly PATH and LC_ALL=C, its definition's time limit (its whole process group is stopped at it) and
// output cap, and is recorded like every other command the agent runs (internal/cmdrec). Every run gets a report, refusals included.
package machinetaskrun

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/client"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/cmdrec"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/machinetasks"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/taskverify"
)

// DefinitionPath is where a definition's archive is fetched from: GET, with the agent's credential; the answer is the archive's bytes.
func DefinitionPath(digest string) string { return "/api/agent/v1/task-definitions/" + digest }

// Env is the whole environment a definition's program runs with.
var Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}

// The agent's own refusal codes, beside the shared ones (machinetasks.Refusals): for a run every shared rule allows but this agent cannot run.
const (
	// NeedsUnsupported: the definition names needs (things the agent stages for it); this agent stages none yet.
	NeedsUnsupported = "needs-unsupported"
)

// Agent runs task definitions for one machine.
type Agent struct {
	// Dir is where the trust file, the nonces, the archive cache and the work directories are kept (created 0700).
	Dir       string
	MachineID string
	// Keys are the platform's agent task-signing keys this machine trusts (state.State.Keys): the same keys that sign its compiled-in tasks
	// sign the trust file.
	Keys func() []taskverify.Key
	// Fetch gets a definition's archive by digest from the platform (at most machinetasks.DefaultArchiveMaxBytes).
	Fetch func(ctx context.Context, digest string) ([]byte, error)
	// Exec runs the program; nil is cmdrec.Run. Tests pass a stand-in.
	Exec cmdrec.Exec
	// CacheMaxBytes bounds the archive cache; 0 is DefaultCacheMaxBytes.
	CacheMaxBytes int64
	Log           func(format string, args ...any)

	mu sync.Mutex // the nonce store
}

func (a *Agent) logf(format string, args ...any) {
	if a.Log != nil {
		a.Log(format, args...)
	}
}

func (a *Agent) platformKeys() []machinetasks.TrustedKey {
	var out []machinetasks.TrustedKey
	if a.Keys != nil {
		for _, k := range a.Keys() {
			out = append(out, machinetasks.TrustedKey{KeyID: k.KeyID, PublicKey: k.PublicKey})
		}
	}
	return out
}

// parse reads a raw JSON value as the format reads one; a value that is not JSON is nil (and is refused as malformed).
func parse(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	v, ok := machinetasks.ParseJSON(raw)
	if !ok {
		return nil
	}
	return v
}

// OfferTrust keeps a trust file the platform sent if it verifies with a trusted platform key, is a valid trust file and is no older than the
// newest kept. An error says why it was not kept; the trust file kept before stays.
func (a *Agent) OfferTrust(raw json.RawMessage) error {
	stored, err := a.loadTrust()
	if err != nil {
		return err
	}
	var last *int64
	if stored.Version > 0 {
		last = &stored.Version
	}
	t, refusal := machinetasks.CheckTrust(parse(raw), a.platformKeys(), last)
	if refusal != nil {
		return refusal
	}
	if t.Version == stored.Version && bytes.Equal(stored.Envelope, raw) {
		return nil
	}
	return a.saveTrust(storedTrust{Version: t.Version, Envelope: append(json.RawMessage(nil), raw...)})
}

// TrustVersion is the highest trust file version this machine has accepted (0: none).
func (a *Agent) TrustVersion() int64 {
	s, _ := a.loadTrust()
	return s.Version
}

// Job is a run whose envelope every rule allows, waiting to be fetched, checked again and run.
type Job struct {
	trust     any
	last      *int64
	envelope  any
	signature string
	runID     string
	run       *machinetasks.RunPayload
}

// Name says which run a job is, for the log.
func (j *Job) Name() string { return j.run.DefinitionName + " (" + j.run.Nonce + ")" }

// Screen checks a delivered run against every rule that needs no archive (machinetasks.CheckRunEnvelope), with the trust file sent with this
// check-in (trustSent) or, when none was, the one kept, and the highest version accepted before. A run it refuses comes back as its report
// (never dropped); one it allows as a Job.
func (a *Agent) Screen(d client.MachineTaskRun, trustSent json.RawMessage, now time.Time) (*Job, *client.RunReport) {
	envelope := parse(d.RunEnvelope)
	runID := runIDOf(envelope)
	stored, err := a.loadTrust()
	if err != nil {
		return nil, &client.RunReport{RunID: runID, Error: err.Error()}
	}
	var last *int64
	if stored.Version > 0 {
		last = &stored.Version
	}
	trust := parse(stored.Envelope)
	if len(trustSent) > 0 {
		trust = parse(trustSent)
	}
	signature, _ := parse(d.DefinitionSignature).(string)
	in := machinetasks.EnvelopeInput{
		Trust: trust, TrustPlatformKeys: a.platformKeys(), LastTrustVersion: last, Envelope: envelope,
		Machine: machinetasks.Machine{ID: a.MachineID}, SeenNonce: a.seenNonce, Now: now,
	}
	accepted, refusal := machinetasks.CheckRunEnvelope(in)
	if refusal != nil {
		return nil, refused(runID, refusal)
	}
	return &Job{trust: trust, last: last, envelope: envelope, signature: signature, runID: runID, run: accepted.Run}, nil
}

// runIDOf is sha256 of the envelope's payload text as received, when it has one.
func runIDOf(envelope any) string {
	m, _ := envelope.(map[string]any)
	p, ok := m["payload"].(string)
	if !ok {
		return ""
	}
	sum := sha256.Sum256([]byte(p))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func named(runID string, run *machinetasks.RunPayload) client.RunReport {
	r := client.RunReport{RunID: runID}
	if run != nil {
		r.Nonce, r.Definition = run.Nonce, &client.RunDefinition{Name: run.DefinitionName, Digest: run.DefinitionDigest}
	}
	return r
}

func refused(runID string, refusal *machinetasks.Refusal) *client.RunReport {
	r := named(runID, refusal.Run)
	r.Refused = &client.RunRefusal{Code: refusal.Code, Reason: refusal.Reason}
	return &r
}

// Execute fetches the job's definition (or takes it from the cache), checks every rule again with the archive (machinetasks.CheckRun), records
// the nonce, runs the program and says how it went. now is the platform's time as this machine knows it.
func (a *Agent) Execute(ctx context.Context, job *Job, now func() time.Time) client.RunReport {
	run := job.run
	archive, fromCache := a.cached(run.DefinitionDigest, now())
	if !fromCache {
		if a.Fetch == nil {
			r := named(job.runID, run)
			r.Error = "this agent cannot fetch task definitions"
			return r
		}
		b, err := a.Fetch(ctx, run.DefinitionDigest)
		if err != nil {
			r := named(job.runID, run)
			r.Error = "could not fetch the definition " + run.DefinitionDigest + ": " + err.Error()
			return r
		}
		archive = b
	}
	accepted, refusal := machinetasks.CheckRun(machinetasks.RunInput{
		EnvelopeInput: machinetasks.EnvelopeInput{
			Trust: job.trust, TrustPlatformKeys: a.platformKeys(), LastTrustVersion: job.last, Envelope: job.envelope,
			Machine: machinetasks.Machine{ID: a.MachineID}, SeenNonce: a.seenNonce, Now: now(),
		},
		Archive: archive, DefinitionSignature: job.signature,
	})
	if refusal != nil {
		return *refused(job.runID, refusal)
	}
	def := accepted.Definition
	if !fromCache {
		if err := a.cache(run.DefinitionDigest, archive); err != nil {
			a.logf("machine tasks: could not cache %s: %v", run.DefinitionDigest, err)
		}
	}
	if len(def.Needs) > 0 {
		r := named(job.runID, run)
		r.Refused = &client.RunRefusal{Code: NeedsUnsupported, Reason: "needs not supported by this agent yet: " + strings.Join(def.Needs, ", ")}
		return r
	}
	expires, _ := machinetasks.ParseTime(run.ExpiresAt)
	if err := a.markNonce(run.Nonce, expires, now()); err != nil {
		r := named(job.runID, run)
		r.Error = "could not record the run's nonce, so it was not run: " + err.Error()
		return r
	}
	return a.runProgram(ctx, job.runID, run, def, accepted.Files)
}

// runProgram unpacks the definition into a fresh private work directory, runs its entrypoint and removes the directory.
func (a *Agent) runProgram(ctx context.Context, runID string, run *machinetasks.RunPayload, def *machinetasks.TaskDefinition, files []machinetasks.ArchiveFile) client.RunReport {
	r := named(runID, run)
	root := filepath.Join(a.Dir, workDir)
	_ = os.RemoveAll(root) // what a run interrupted by a crash left; one run at a time, so nothing else is in it
	if err := os.MkdirAll(root, 0o700); err != nil {
		r.Error = "could not make the work directory: " + err.Error()
		return r
	}
	work, err := os.MkdirTemp(root, "run-")
	if err != nil {
		r.Error = "could not make the work directory: " + err.Error()
		return r
	}
	defer os.RemoveAll(work)
	if err := unpack(work, files); err != nil {
		r.Error = "could not unpack the definition: " + err.Error()
		return r
	}
	stdin, err := paramsJSON(run.Params)
	if err != nil {
		r.Error = "could not write the params: " + err.Error()
		return r
	}
	exec := a.Exec
	if exec == nil {
		exec = cmdrec.Run
	}
	argv := []string{filepath.Join(work, filepath.FromSlash(def.Entrypoint))}
	out := exec(ctx, cmdrec.Spec{
		Argv: argv, Env: append([]string(nil), Env...), Dir: work, Timeout: time.Duration(def.TimeoutSeconds) * time.Second,
		MaxStdout: def.OutputMaxBytes, Stdin: stdin, KillGroup: true,
	})
	record := cmdrec.Build(argv, out)
	stdout := out.Stdout
	if len(stdout) > def.OutputMaxBytes {
		stdout = stdout[:def.OutputMaxBytes]
	}
	exit := out.Exit
	r.Exit, r.Record = &exit, &record
	r.Output = strings.ToValidUTF8(string(stdout), "�")
	r.OutputTruncated = record.StdoutBytes > int64(len(stdout))
	r.OK = out.Exit == 0 && !out.TimedOut
	return r
}

// unpack writes the archive's files under dir: directories 0700, each file 0755 or 0644 as the archive says. Paths are already safe
// (machinetasks.IsSafePath: relative, no `.` or `..`), and files are created exclusively, so nothing is written outside dir or through a link.
func unpack(dir string, files []machinetasks.ArchiveFile) error {
	for _, f := range files {
		if !machinetasks.IsSafePath(f.Path) {
			return fmt.Errorf("an unsafe path %q", f.Path)
		}
		path := filepath.Join(dir, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if f.Executable {
			mode = 0o755
		}
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		_, werr := file.Write(f.Data)
		cerr := file.Chmod(mode) // the umask must not take the execute bit away
		if err := file.Close(); err != nil {
			return err
		}
		if werr != nil {
			return werr
		}
		if cerr != nil {
			return cerr
		}
	}
	return nil
}

// paramsJSON is the params as the program reads them on stdin: compact JSON, keys sorted, nothing HTML-escaped, no trailing newline.
func paramsJSON(params map[string]any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(params); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
