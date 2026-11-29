package observe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// The node's oci-saas trust (nuit-cloud/nuit-cloud#8, nuit-cloud/oci-saas#222): what the runtime's own guest-artifacts says about the keys
// it trusts and the signing certificates installed under them, so the platform can see a certificate nearing its end, or one no listed root
// issued, before the node refuses an artifact or a policy. The commands are fixed here; nothing the platform sends reaches them.
const (
	// GuestArtifactsBinary is the runtime's artifact tool; a machine without it has no Nuit Container Service runtime and reports no trust.
	GuestArtifactsBinary = "/usr/local/bin/guest-artifacts"

	TrustArtifactsKeys    = "/etc/oci-saas/artifacts.pub"
	TrustArtifactsCert    = "/etc/oci-saas/artifacts/signer.json"
	TrustArtifactsCertSig = "/etc/oci-saas/artifacts/signer.sig"
	TrustPolicyKeys       = "/etc/oci-saas/policy.pub"
	TrustPolicyCert       = "/var/lib/oci-saas/policy/policy.json.cert"
	TrustPolicyCertSig    = "/var/lib/oci-saas/policy/policy.json.cert.sig"

	// MaxTrustJSON bounds each status document; a larger one is reported as an error, not sent.
	MaxTrustJSON = 32 << 10
	// trustTimeout bounds each command.
	trustTimeout = 10 * time.Second
	// maxTrustError bounds each error message.
	maxTrustError = 300
	// maxTrustStderr bounds what is kept of a command's stderr (its tail).
	maxTrustStderr = 4 << 10
)

// TrustEnv is the whole environment guest-artifacts gets.
var TrustEnv = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}

// TrustFacts is the runtime observation's `trust`: guest-artifacts' `trust status --json` for the artifact keys and for the policy keys,
// each as it printed it, and a short message in place of one that could not be read.
type TrustFacts struct {
	// ObservedAt is when the commands ran (Unix seconds). It is not part of the observation's version.
	ObservedAt int64           `json:"observedAt"`
	Artifacts  json.RawMessage `json:"artifacts,omitempty"`
	Policy     json.RawMessage `json:"policy,omitempty"`
	Errors     *TrustErrors    `json:"errors,omitempty"`
}

// TrustErrors says why a status document is missing.
type TrustErrors struct {
	Artifacts string `json:"artifacts,omitempty"`
	Policy    string `json:"policy,omitempty"`
}

// TrustExec runs a program with exactly env and no shell; stdout is kept up to max+1 bytes, stderr's tail up to maxTrustStderr. A
// non-zero exit is exit with a nil error; err is for a program that could not be run or was stopped.
type TrustExec func(ctx context.Context, env []string, max int, name string, args ...string) (stdout, stderr []byte, exit int, err error)

// trustArgs is the fixed argv of one status read.
func trustArgs(keys, cert, sig string) []string {
	return []string{"trust", "status", "--keys", keys, "--cert", cert, "--cert-sig", sig, "--json"}
}

// trust reads both status documents, or returns nil on a machine without guest-artifacts (or when it is not looked at).
func (c Collector) trust(ctx context.Context) *TrustFacts {
	if c.TrustExec == nil || c.FileExists == nil || !c.FileExists(GuestArtifactsBinary) {
		return nil
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	facts := &TrustFacts{ObservedAt: now().Unix()}
	errs := TrustErrors{}
	facts.Artifacts, errs.Artifacts = c.trustStatus(ctx, TrustArtifactsKeys, TrustArtifactsCert, TrustArtifactsCertSig)
	facts.Policy, errs.Policy = c.trustStatus(ctx, TrustPolicyKeys, TrustPolicyCert, TrustPolicyCertSig)
	if errs != (TrustErrors{}) {
		facts.Errors = &errs
	}
	return facts
}

// trustStatus runs one read: its JSON object, or a short message saying why there is none.
func (c Collector) trustStatus(ctx context.Context, keys, cert, sig string) (json.RawMessage, string) {
	ctx, cancel := context.WithTimeout(ctx, trustTimeout)
	defer cancel()
	stdout, stderr, exit, err := c.TrustExec(ctx, TrustEnv, MaxTrustJSON, GuestArtifactsBinary, trustArgs(keys, cert, sig)...)
	if err != nil {
		return nil, capMessage("could not run guest-artifacts: " + err.Error())
	}
	if exit != 0 {
		msg := fmt.Sprintf("guest-artifacts exited %d", exit)
		if line := lastLine(stderr); line != "" {
			msg += ": " + line
		}
		return nil, capMessage(msg)
	}
	if len(stdout) > MaxTrustJSON {
		return nil, fmt.Sprintf("guest-artifacts printed more than %d bytes", MaxTrustJSON)
	}
	trimmed := bytes.TrimSpace(stdout)
	var obj map[string]json.RawMessage
	if len(trimmed) == 0 || trimmed[0] != '{' || json.Unmarshal(trimmed, &obj) != nil {
		return nil, "guest-artifacts did not print a JSON object"
	}
	var compact bytes.Buffer
	if json.Compact(&compact, trimmed) != nil {
		return nil, "guest-artifacts did not print a JSON object"
	}
	return compact.Bytes(), ""
}

// key is what the trust adds to the runtime observation's version: both documents without their `now` (which moves at every read) and the
// errors. observedAt is left out for the same reason, so an unchanged trust is not resent.
func (f *TrustFacts) key() string {
	if f == nil {
		return ""
	}
	h := sha256.New()
	for _, doc := range []json.RawMessage{f.Artifacts, f.Policy} {
		var obj map[string]any
		if doc != nil && json.Unmarshal(doc, &obj) == nil {
			delete(obj, "now")
			b, _ := json.Marshal(obj) // map keys are sorted
			h.Write(b)
		}
		h.Write([]byte{0})
	}
	if f.Errors != nil {
		h.Write([]byte(f.Errors.Artifacts + "\x00" + f.Errors.Policy))
	}
	return "|trust=" + hex.EncodeToString(h.Sum(nil))[:16]
}

func lastLine(b []byte) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

func capMessage(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > maxTrustError {
		s = strings.ToValidUTF8(s[:maxTrustError], "")
	}
	return s
}

// headBuffer keeps the first limit bytes written to it and drops the rest; tailBuffer keeps the last limit bytes. Neither embeds
// bytes.Buffer: its ReadFrom would be promoted, and os/exec's copy would use it and bypass the limit.
type headBuffer struct {
	buf   []byte
	limit int
}

func (b *headBuffer) Write(p []byte) (int, error) {
	keep := p
	if room := b.limit - len(b.buf); len(keep) > room {
		keep = keep[:max(room, 0)]
	}
	b.buf = append(b.buf, keep...)
	return len(p), nil
}

type tailBuffer struct {
	buf   []byte
	limit int
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.limit {
		b.buf = append([]byte(nil), b.buf[len(b.buf)-b.limit:]...)
	}
	return len(p), nil
}

// realTrustExec runs the program as the agent's child with exactly env, from /.
func realTrustExec(ctx context.Context, env []string, max int, name string, args ...string) ([]byte, []byte, int, error) {
	out := &headBuffer{limit: max + 1}
	errOut := &tailBuffer{limit: maxTrustStderr}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	cmd.Dir = "/"
	cmd.Stdout, cmd.Stderr = out, errOut
	err := cmd.Run()
	if ctx.Err() != nil {
		return nil, nil, 0, fmt.Errorf("stopped after %s", trustTimeout)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.buf, errOut.buf, ee.ExitCode(), nil
	}
	if err != nil {
		return nil, nil, 0, err
	}
	return out.buf, errOut.buf, 0, nil
}

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}
