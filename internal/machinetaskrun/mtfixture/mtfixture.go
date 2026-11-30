// Package mtfixture builds signed machine-task trust files, definitions and runs for tests, with the test keys of the shared vectors
// (internal/machinetasks/testdata/keys.json: each seed is sha256 of "nuit-cloud machine-tasks test key: <name>"). Never used outside tests.
package mtfixture

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/machinetasks"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/taskverify"
)

// Key is the test key of this name ("platform", "container-release", "container-task", "stranger", ...).
func Key(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("nuit-cloud machine-tasks test key: " + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

// Public is a key's raw public key, base64url.
func Public(k ed25519.PrivateKey) string {
	return machinetasks.EncodeBase64url(k.Public().(ed25519.PublicKey))
}

// PlatformKey is the platform's test task-signing key as the agent trusts it.
func PlatformKey() taskverify.Key {
	pub := Key("platform").Public().(ed25519.PublicKey)
	return taskverify.Key{KeyID: machinetasks.KeyIDOf(pub), PublicKey: Public(Key("platform"))}
}

// Envelope seals bytes with a key in a domain.
func Envelope(k ed25519.PrivateKey, domain string, b []byte) json.RawMessage {
	pub := k.Public().(ed25519.PublicKey)
	raw, _ := json.Marshal(map[string]string{"payload": machinetasks.EncodeBase64url(b), "keyId": machinetasks.KeyIDOf(pub), "signature": machinetasks.SignBytes(k, domain, b)})
	return raw
}

// Allowed is one approval: a definition by name and digest, for these machine ids (none: every machine).
type Allowed struct {
	Name, Digest string
	IDs          []string
}

// Trust is a trust file of this version, signed by the platform key: container-management may publish container-management/*, with the
// approvals given.
func Trust(version int, allowed ...Allowed) json.RawMessage {
	list := []any{}
	for _, a := range allowed {
		var machines any = "all"
		if len(a.IDs) > 0 {
			machines = map[string]any{"ids": a.IDs}
		}
		list = append(list, map[string]any{"name": a.Name, "digest": a.Digest, "machines": machines})
	}
	b, _ := json.Marshal(map[string]any{
		"format": 1, "version": version, "issuedAt": "2026-11-30T11:00:00Z",
		"signers": []any{map[string]any{"id": "container-management", "releaseKey": Public(Key("container-release")), "taskKey": Public(Key("container-task")), "scope": []string{"container-management/*"}}},
		"allowed": list,
	})
	return Envelope(Key("platform"), machinetasks.DomainTrust, b)
}

// Definition is a released definition: its archive, digest and the release key's signature.
type Definition struct {
	Name      string
	Archive   []byte
	Digest    string
	Signature string
}

// Script is a definition named name whose entrypoint `run` is the shell script given, with no params but an optional string `sandbox`
// (^[a-z0-9-]{1,20}$); change edits definition.json's fields before it is written.
func Script(name, script string, change func(def map[string]any)) Definition {
	def := map[string]any{
		"format": 1, "name": name, "version": "1.0.0", "summary": "A test task.", "entrypoint": "run",
		"params": map[string]any{"type": "object", "properties": map[string]any{
			"sandbox": map[string]any{"type": "string", "pattern": "^[a-z0-9-]{1,20}$"},
		}, "additionalProperties": false},
		"privileges": []string{"root"}, "timeoutSeconds": 30, "outputMaxBytes": 4096, "needs": []string{},
	}
	if change != nil {
		change(def)
	}
	defJSON, _ := json.MarshalIndent(def, "", "  ")
	archive, err := machinetasks.WriteArchive([]machinetasks.ArchiveFile{
		{Path: machinetasks.DefinitionFile, Data: append(defJSON, '\n')},
		{Path: "run", Data: []byte(script), Executable: true},
		{Path: "lib/data.txt", Data: []byte("data\n")},
	})
	if err != nil {
		panic(err)
	}
	digest := machinetasks.DigestOf(archive)
	return Definition{Name: name, Archive: archive, Digest: digest, Signature: machinetasks.SignBytes(Key("container-release"), machinetasks.DomainDefinition, []byte(digest))}
}

// Run is a run of a definition on a machine, issued at now and valid for ten minutes, signed by the container-management task key.
func Run(d Definition, machineID string, params map[string]any, nonce string, now time.Time) json.RawMessage {
	if params == nil {
		params = map[string]any{}
	}
	b, _ := json.Marshal(map[string]any{
		"format": 1, "definition": map[string]any{"name": d.Name, "digest": d.Digest}, "machineId": machineID, "params": params,
		"issuedAt": now.UTC().Format("2006-01-02T15:04:05Z"), "expiresAt": now.Add(10 * time.Minute).UTC().Format("2006-01-02T15:04:05Z"), "nonce": nonce,
	})
	return Envelope(Key("container-task"), machinetasks.DomainRun, b)
}

// SignatureJSON is the definition signature as delivered: a JSON string.
func (d Definition) SignatureJSON() json.RawMessage {
	raw, _ := json.Marshal(d.Signature)
	return raw
}
