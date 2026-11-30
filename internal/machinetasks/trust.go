package machinetasks

import (
	"fmt"
	"regexp"
	"strings"
)

// The trust file (trust.ts). What a machine trusts, from nuit-cloud-servers: the signers (each capability's release and task keys, and the task
// names it may publish), and the platform owner's approvals (which definitions, by exact digest, may run on which machines). JSON bytes in an
// envelope signed with the platform's agent task-signing key over DomainTrust + those bytes. Its version only ever increases.

// TrustSigner is one capability that may sign definitions and runs.
type TrustSigner struct {
	ID         string
	ReleaseKey string
	TaskKey    string
	Scope      []string
}

// MachineSelector says which machines an approval covers: every machine, a group, or machines by id.
type MachineSelector struct {
	All   bool
	Group string
	IDs   []string
}

// AllowedDefinition is one of the platform owner's approvals.
type AllowedDefinition struct {
	Name     string
	Digest   string
	Machines MachineSelector
}

// TrustFile is a trust file whose shape holds.
type TrustFile struct {
	Version  int64
	IssuedAt string
	Signers  []TrustSigner
	Allowed  []AllowedDefinition
}

// Machine is the machine a run is checked for. Groups are the groups it is known to be in; the agent knows none (the platform sends explicit
// machine ids), so an approval for a group never covers it.
type Machine struct {
	ID     string   `json:"id"`
	Groups []string `json:"groups"`
}

var (
	signerID     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	groupShape   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	capWildcard  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*/\*$`)
	trustKeys    = []string{"format", "version", "issuedAt", "signers", "allowed"}
	signerFields = []string{"id", "releaseKey", "taskKey", "scope"}
)

// IsScopePattern reports whether p is an exact task name or `<capability>/*`.
func IsScopePattern(v any) bool {
	s, ok := v.(string)
	return ok && (IsTaskName(s) || capWildcard.MatchString(s))
}

// ScopeAllows reports whether a scope lets its signer publish a task of this name: an exact match, or `<capability>/*` and the name is
// `<capability>/…`.
func ScopeAllows(scope []string, name string) bool {
	if !IsTaskName(name) {
		return false
	}
	for _, p := range scope {
		if p == name || (strings.HasSuffix(p, "/*") && IsScopePattern(p) && strings.HasPrefix(name, p[:len(p)-1])) {
			return true
		}
	}
	return false
}

// MachineAllowed reports whether an approval covers the machine: every machine, a group it is in, or its id listed.
func MachineAllowed(sel MachineSelector, m Machine) bool {
	switch {
	case sel.All:
		return true
	case sel.Group != "":
		return contains(m.Groups, sel.Group)
	default:
		return contains(sel.IDs, m.ID)
	}
}

// ParseSelector reads a parsed machines value: "all", { group } or { ids: [...] }; ok is false when it is none of them.
func ParseSelector(v any) (MachineSelector, bool) {
	if v == "all" {
		return MachineSelector{All: true}, true
	}
	m, ok := v.(map[string]any)
	if !ok || len(m) != 1 {
		return MachineSelector{}, false
	}
	if g, present := m["group"]; present {
		s, ok := g.(string)
		return MachineSelector{Group: s}, ok && groupShape.MatchString(s)
	}
	if raw, present := m["ids"]; present {
		ids, ok := stringList(raw)
		if !ok || len(ids) == 0 || !distinct(ids) {
			return MachineSelector{}, false
		}
		for _, id := range ids {
			if id == "" || utf16Len(id) > 128 {
				return MachineSelector{}, false
			}
		}
		return MachineSelector{IDs: ids}, true
	}
	return MachineSelector{}, false
}

// TrustProblems checks a parsed trust file's shape; the problems when it does not hold.
func TrustProblems(v any) []string {
	m, ok := v.(map[string]any)
	if !ok {
		return []string{"the trust file must be a JSON object"}
	}
	var p []string
	if extra := unknownKeys(m, trustKeys...); len(extra) > 0 {
		p = append(p, "unknown fields: "+strings.Join(extra, ", "))
	}
	if f, ok := m["format"].(float64); !ok || f != 1 {
		p = append(p, "format must be 1")
	}
	if !(isSafeInteger(m["version"]) && m["version"].(float64) >= 1) {
		p = append(p, "version must be a whole number, 1 or more")
	}
	if _, ok := ParseTime(m["issuedAt"]); !ok {
		p = append(p, "issuedAt must be an RFC 3339 time in UTC")
	}
	if signers, ok := m["signers"].([]any); !ok {
		p = append(p, "signers must be a list")
	} else {
		ids, taskKeys := map[string]bool{}, map[string]bool{}
		for i, x := range signers {
			s, ok := x.(map[string]any)
			if !ok || len(unknownKeys(s, signerFields...)) > 0 {
				p = append(p, fmt.Sprintf("signers[%d] must be { id, releaseKey, taskKey, scope }", i))
				continue
			}
			if id, ok := s["id"].(string); !ok || !signerID.MatchString(id) {
				p = append(p, fmt.Sprintf("signers[%d].id must be lower-case letters, digits and hyphens", i))
			} else if ids[id] {
				p = append(p, fmt.Sprintf("signers[%d].id %s is listed twice", i, id))
			} else {
				ids[id] = true
			}
			if k, ok := s["releaseKey"].(string); !ok || !IsPublicKey(k) {
				p = append(p, fmt.Sprintf("signers[%d].releaseKey must be a raw Ed25519 public key, base64url", i))
			}
			if k, ok := s["taskKey"].(string); !ok || !IsPublicKey(k) {
				p = append(p, fmt.Sprintf("signers[%d].taskKey must be a raw Ed25519 public key, base64url", i))
			} else {
				id := KeyIDOfPublicKey(k)
				if taskKeys[id] {
					p = append(p, fmt.Sprintf("signers[%d].taskKey is another signer's task key", i))
				}
				taskKeys[id] = true
			}
			scope, ok := s["scope"].([]any)
			for _, sp := range scope {
				ok = ok && IsScopePattern(sp)
			}
			if !ok {
				p = append(p, fmt.Sprintf("signers[%d].scope must be a list of task names or <capability>/*", i))
			}
		}
	}
	if allowed, ok := m["allowed"].([]any); !ok {
		p = append(p, "allowed must be a list")
	} else {
		for i, x := range allowed {
			a, ok := x.(map[string]any)
			okSel := false
			if ok {
				_, okSel = ParseSelector(a["machines"])
			}
			if !ok || len(unknownKeys(a, "name", "digest", "machines")) > 0 || !IsTaskName(a["name"]) || !IsDigest(a["digest"]) || !okSel {
				p = append(p, fmt.Sprintf("allowed[%d] must be { name, digest: sha256:<hex>, machines: \"all\" | { group } | { ids: [...] } }", i))
			}
		}
	}
	return p
}

// ParseTrust parses trust bytes: the trust file when its shape holds, else the reason.
func ParseTrust(b []byte) (*TrustFile, string) {
	v, ok := ParseJSON(b)
	if !ok {
		return nil, "the trust file is not UTF-8 JSON"
	}
	if p := TrustProblems(v); len(p) > 0 {
		return nil, strings.Join(p, "; ")
	}
	m := v.(map[string]any)
	t := &TrustFile{Version: int64(m["version"].(float64)), IssuedAt: m["issuedAt"].(string)}
	for _, x := range m["signers"].([]any) {
		s := x.(map[string]any)
		scope, _ := stringList(s["scope"])
		t.Signers = append(t.Signers, TrustSigner{ID: s["id"].(string), ReleaseKey: s["releaseKey"].(string), TaskKey: s["taskKey"].(string), Scope: scope})
	}
	for _, x := range m["allowed"].([]any) {
		a := x.(map[string]any)
		sel, _ := ParseSelector(a["machines"])
		t.Allowed = append(t.Allowed, AllowedDefinition{Name: a["name"].(string), Digest: a["digest"].(string), Machines: sel})
	}
	return t, ""
}
