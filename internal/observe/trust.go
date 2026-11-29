package observe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/cmdrec"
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

// trustArgs is the fixed argv of one status read.
func trustArgs(keys, cert, sig string) []string {
	return []string{"trust", "status", "--keys", keys, "--cert", cert, "--cert-sig", sig, "--json"}
}

// TrustSpecs are the two fixed status reads (artifacts, then policy), exactly as the observation and runtime-diagnose run them.
func TrustSpecs() []cmdrec.Spec {
	spec := func(keys, cert, sig string) cmdrec.Spec {
		return cmdrec.Spec{Argv: append([]string{GuestArtifactsBinary}, trustArgs(keys, cert, sig)...), Env: TrustEnv, Dir: "/", Timeout: trustTimeout, MaxStdout: MaxTrustJSON}
	}
	return []cmdrec.Spec{spec(TrustArtifactsKeys, TrustArtifactsCert, TrustArtifactsCertSig), spec(TrustPolicyKeys, TrustPolicyCert, TrustPolicyCertSig)}
}

// trust reads both status documents, or returns nil on a machine without guest-artifacts (or when it is not looked at); with the records
// of the two reads.
func (c Collector) trust(ctx context.Context) (*TrustFacts, []cmdrec.Record) {
	if c.TrustExec == nil || c.FileExists == nil || !c.FileExists(GuestArtifactsBinary) {
		return nil, nil
	}
	facts := &TrustFacts{ObservedAt: c.now().Unix()}
	errs := TrustErrors{}
	specs := TrustSpecs()
	var recs []cmdrec.Record
	var rec cmdrec.Record
	facts.Artifacts, errs.Artifacts, rec = c.trustStatus(ctx, specs[0])
	recs = append(recs, rec)
	facts.Policy, errs.Policy, rec = c.trustStatus(ctx, specs[1])
	recs = append(recs, rec)
	if errs != (TrustErrors{}) {
		facts.Errors = &errs
	}
	return facts, recs
}

// trustStatus runs one read: its JSON object, or a short message saying why there is none; and its record.
func (c Collector) trustStatus(ctx context.Context, spec cmdrec.Spec) (json.RawMessage, string, cmdrec.Record) {
	ctx, cancel := context.WithTimeout(ctx, trustTimeout)
	defer cancel()
	o := c.TrustExec(ctx, spec)
	rec := cmdrec.Build(spec.Argv, o)
	doc, msg := TrustDocument(o)
	return doc, msg, rec
}

// TrustDocument is one status read's JSON object (compacted), or a short message saying why there is none.
func TrustDocument(o cmdrec.Output) (json.RawMessage, string) {
	stdout, stderr, exit := o.Stdout, o.Stderr, o.Exit
	if o.Err != nil && exit < 0 {
		return nil, capMessage("could not run guest-artifacts: " + o.Err.Error())
	}
	if exit != 0 {
		msg := fmt.Sprintf("guest-artifacts exited %d", exit)
		if line := lastLine(stderr); line != "" {
			msg += ": " + line
		}
		return nil, capMessage(msg)
	}
	if len(stdout) > MaxTrustJSON || o.StdoutBytes > MaxTrustJSON {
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

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}
