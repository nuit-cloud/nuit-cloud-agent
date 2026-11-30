package machinetasks

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Task definitions (definition.ts). A definition is released by the capability that owns it: an archive holding definition.json and the
// program's files, named by its digest and signed by the capability's release key over DomainDefinition + the digest string.

// DefinitionFile is the definition's own file in its archive.
const DefinitionFile = "definition.json"

// The limits of a definition.
const (
	SummaryMaxLength  = 500
	TimeoutSecondsMax = 3600
	OutputMaxBytesMax = 16 << 20
	NeedsMax          = 16
)

// Privileges are the privileges a definition may ask for.
var Privileges = []string{"root"}

// TaskDefinition is a valid definition.json.
type TaskDefinition struct {
	Name    string
	Version string
	Summary string
	// Entrypoint is a file in the archive with mode 0755, run directly (no shell) with the params as JSON on stdin.
	Entrypoint string
	// Params is the params' schema: an object schema inside the subset.
	Params         map[string]any
	Privileges     []string
	TimeoutSeconds int
	OutputMaxBytes int
	// Needs are named things the agent stages and passes in as paths (e.g. `oci-saas-runtime`).
	Needs []string
}

var (
	taskNameShape  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*/[a-z0-9][a-z0-9-]*$`)
	versionShape   = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?$`)
	needShape      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	definitionKeys = []string{"format", "name", "version", "summary", "entrypoint", "params", "privileges", "timeoutSeconds", "outputMaxBytes", "needs"}
)

// IsTaskName reports whether v is `<capability>/<task>`: two parts of lower-case letters, digits and hyphens, each starting with a letter or digit.
func IsTaskName(v any) bool {
	s, ok := v.(string)
	return ok && len(s) <= 128 && taskNameShape.MatchString(s)
}

func inRange(v any, max float64) bool {
	return isSafeInteger(v) && v.(float64) >= 1 && v.(float64) <= max
}

// jsWhitespace is what JavaScript's String.prototype.trim removes: WhiteSpace and LineTerminator.
func jsWhitespace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// ValidateDefinition checks a parsed definition.json against the format; the problems, in field order, when it does not hold.
func ValidateDefinition(v any) (*TaskDefinition, []string) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, []string{"definition.json must be a JSON object"}
	}
	var p []string
	if extra := unknownKeys(m, definitionKeys...); len(extra) > 0 {
		p = append(p, "unknown fields: "+strings.Join(extra, ", "))
	}
	if f, ok := m["format"].(float64); !ok || f != 1 {
		p = append(p, "format must be 1")
	}
	if !IsTaskName(m["name"]) {
		p = append(p, "name must be <capability>/<task> (lower-case letters, digits and hyphens)")
	}
	if s, ok := m["version"].(string); !ok || !versionShape.MatchString(s) {
		p = append(p, "version must be x.y.z")
	}
	if s, ok := m["summary"].(string); !ok || strings.TrimFunc(s, jsWhitespace) == "" || utf8.RuneCountInString(s) > SummaryMaxLength {
		p = append(p, fmt.Sprintf("summary must be a non-empty string of at most %d characters", SummaryMaxLength))
	}
	if s, ok := m["entrypoint"].(string); !ok || !IsSafePath(s) || s == DefinitionFile {
		p = append(p, "entrypoint must be the path of a program file in the archive")
	}
	if ps, ok := m["params"].(map[string]any); ok && ps["type"] != "object" {
		p = append(p, "params must be an object schema")
	} else {
		p = append(p, SchemaProblems(m["params"])...)
	}
	privs, ok := stringList(m["privileges"])
	if ok {
		for _, x := range privs {
			ok = ok && contains(Privileges, x)
		}
		ok = ok && distinct(privs)
	}
	if !ok {
		p = append(p, "privileges must be a list of distinct values from: "+strings.Join(Privileges, ", "))
	}
	if !inRange(m["timeoutSeconds"], TimeoutSecondsMax) {
		p = append(p, fmt.Sprintf("timeoutSeconds must be a whole number from 1 to %d", TimeoutSecondsMax))
	}
	if !inRange(m["outputMaxBytes"], OutputMaxBytesMax) {
		p = append(p, fmt.Sprintf("outputMaxBytes must be a whole number from 1 to %d", OutputMaxBytesMax))
	}
	needs, ok := stringList(m["needs"])
	if ok {
		ok = len(needs) <= NeedsMax && distinct(needs)
		for _, n := range needs {
			ok = ok && needShape.MatchString(n)
		}
	}
	if !ok {
		p = append(p, fmt.Sprintf("needs must be a list of at most %d distinct names (lower-case letters, digits and hyphens)", NeedsMax))
	}
	if len(p) > 0 {
		return nil, p
	}
	return &TaskDefinition{
		Name: m["name"].(string), Version: m["version"].(string), Summary: m["summary"].(string), Entrypoint: m["entrypoint"].(string),
		Params: m["params"].(map[string]any), Privileges: privs, TimeoutSeconds: int(m["timeoutSeconds"].(float64)),
		OutputMaxBytes: int(m["outputMaxBytes"].(float64)), Needs: needs,
	}, nil
}

// The refusal codes OpenDefinitionArchive gives.
const (
	CodeArchiveInvalid    = "archive-invalid"
	CodeDefinitionInvalid = "definition-invalid"
)

// OpenDefinitionArchive reads a definition archive: a canonical archive (ReadArchive), holding definition.json (mode 0644, valid UTF-8 JSON, a
// valid definition) and its entrypoint with mode 0755. On failure it gives a code (archive-invalid or definition-invalid) and a reason.
func OpenDefinitionArchive(b []byte, limits ArchiveLimits) (def *TaskDefinition, files []ArchiveFile, code, reason string) {
	files, err := ReadArchive(b, limits)
	if err != nil {
		ae := err.(*ArchiveError)
		return nil, nil, CodeArchiveInvalid, ae.Code + ": " + ae.Message
	}
	var file *ArchiveFile
	for i := range files {
		if files[i].Path == DefinitionFile {
			file = &files[i]
		}
	}
	if file == nil {
		return nil, nil, CodeDefinitionInvalid, "the archive has no " + DefinitionFile
	}
	if file.Executable {
		return nil, nil, CodeDefinitionInvalid, DefinitionFile + " must have mode 0644"
	}
	parsed, ok := ParseJSON(file.Data)
	if !ok {
		return nil, nil, CodeDefinitionInvalid, DefinitionFile + " is not UTF-8 JSON"
	}
	d, problems := ValidateDefinition(parsed)
	if d == nil {
		return nil, nil, CodeDefinitionInvalid, strings.Join(problems, "; ")
	}
	var entry *ArchiveFile
	for i := range files {
		if files[i].Path == d.Entrypoint {
			entry = &files[i]
		}
	}
	if entry == nil {
		return nil, nil, CodeDefinitionInvalid, "the entrypoint " + d.Entrypoint + " is not in the archive"
	}
	if !entry.Executable {
		return nil, nil, CodeDefinitionInvalid, "the entrypoint " + d.Entrypoint + " must have mode 0755"
	}
	return d, files, "", ""
}

// VerifyDefinition reports whether signature is the release key's signature of the digest (Ed25519 over DomainDefinition + the digest string).
func VerifyDefinition(releaseKey, digest, signature string) bool {
	return VerifyBytes(releaseKey, DomainDefinition, []byte(digest), signature)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
