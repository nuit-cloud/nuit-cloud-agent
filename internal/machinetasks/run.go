package machinetasks

import (
	"regexp"
	"strings"
)

// Runs (run.ts). A run is one execution of a definition on one machine, made by the owning capability and delivered by nuit-cloud-servers:
// JSON bytes in an envelope signed by the capability's task key over DomainRun + those exact bytes.

// RunPayload is a run whose shape holds.
type RunPayload struct {
	DefinitionName   string
	DefinitionDigest string
	MachineID        string
	Params           map[string]any
	IssuedAt         string
	ExpiresAt        string
	Nonce            string
}

// The clock rules of a run, in milliseconds.
const (
	// RunMaxLifetimeMs is the longest a run may be valid for: 30 minutes.
	RunMaxLifetimeMs = 30 * 60 * 1000
	// ClockSkewMs is how far a run's issuedAt may be ahead of the machine's clock: 5 minutes.
	ClockSkewMs = 5 * 60 * 1000
)

var (
	nonceShape = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	runKeys    = []string{"format", "definition", "machineId", "params", "issuedAt", "expiresAt", "nonce"}
)

// IsNonce reports whether v is 16 to 128 base64url characters.
func IsNonce(v any) bool {
	s, ok := v.(string)
	return ok && nonceShape.MatchString(s)
}

// RunProblems checks a parsed run payload's shape (not its times against a clock: CheckRunEnvelope does that).
func RunProblems(v any) []string {
	m, ok := v.(map[string]any)
	if !ok {
		return []string{"the run must be a JSON object"}
	}
	var p []string
	if extra := unknownKeys(m, runKeys...); len(extra) > 0 {
		p = append(p, "unknown fields: "+strings.Join(extra, ", "))
	}
	if f, ok := m["format"].(float64); !ok || f != 1 {
		p = append(p, "format must be 1")
	}
	d, ok := m["definition"].(map[string]any)
	if !ok || len(unknownKeys(d, "name", "digest")) > 0 || !IsTaskName(d["name"]) || !IsDigest(d["digest"]) {
		p = append(p, "definition must be { name: <capability>/<task>, digest: sha256:<hex> }")
	}
	if id, ok := m["machineId"].(string); !ok || id == "" || utf16Len(id) > 128 {
		p = append(p, "machineId must be a non-empty string")
	}
	if _, ok := m["params"].(map[string]any); !ok {
		p = append(p, "params must be a JSON object")
	}
	issued, okIssued := ParseTime(m["issuedAt"])
	expires, okExpires := ParseTime(m["expiresAt"])
	if !okIssued {
		p = append(p, "issuedAt must be an RFC 3339 time in UTC")
	}
	if !okExpires {
		p = append(p, "expiresAt must be an RFC 3339 time in UTC")
	}
	if okIssued && okExpires && (expires <= issued || expires-issued > RunMaxLifetimeMs) {
		p = append(p, "expiresAt must be after issuedAt, by at most 30 minutes")
	}
	if !IsNonce(m["nonce"]) {
		p = append(p, "nonce must be 16 to 128 base64url characters")
	}
	return p
}

// ParseRun parses run bytes: the payload when its shape holds, else the reason.
func ParseRun(b []byte) (*RunPayload, string) {
	v, ok := ParseJSON(b)
	if !ok {
		return nil, "the run is not UTF-8 JSON"
	}
	if p := RunProblems(v); len(p) > 0 {
		return nil, strings.Join(p, "; ")
	}
	m := v.(map[string]any)
	d := m["definition"].(map[string]any)
	return &RunPayload{
		DefinitionName: d["name"].(string), DefinitionDigest: d["digest"].(string), MachineID: m["machineId"].(string),
		Params: m["params"].(map[string]any), IssuedAt: m["issuedAt"].(string), ExpiresAt: m["expiresAt"].(string), Nonce: m["nonce"].(string),
	}, ""
}
