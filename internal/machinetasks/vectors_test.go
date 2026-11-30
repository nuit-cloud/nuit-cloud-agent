package machinetasks

// testdata/*.json are the vectors of @nuit-cloud/machine-tasks 0.3.6 (nuit-cloud/packages, machine-tasks/vectors), copied unchanged. Every case
// in every file must give the verdict the TypeScript gives: a change to the format is made there, the vectors are regenerated and copied here.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"sort"
	"testing"
	"time"
)

func load(t *testing.T, name string, v any) {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// parsed reads a raw JSON value the way the agent reads one it receives.
func parsed(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	if len(raw) == 0 {
		return nil
	}
	v, ok := ParseJSON(raw)
	if !ok {
		t.Fatalf("not JSON: %s", raw)
	}
	return v
}

func std(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type vectorKey struct {
	Seed      string `json:"seed"`
	PublicKey string `json:"publicKey"`
	KeyID     string `json:"keyId"`
}

func loadKeys(t *testing.T) map[string]vectorKey {
	var v struct {
		Domains map[string]string    `json:"domains"`
		Keys    map[string]vectorKey `json:"keys"`
	}
	load(t, "keys.json", &v)
	if v.Domains["definition"] != DomainDefinition || v.Domains["run"] != DomainRun || v.Domains["trust"] != DomainTrust {
		t.Fatalf("domains: %v", v.Domains)
	}
	return v.Keys
}

func TestKeysEachSeedGivesItsPublicKeyAndKeyID(t *testing.T) {
	keys := loadKeys(t)
	if len(keys) == 0 {
		t.Fatal("no keys")
	}
	for name, k := range keys {
		seed, ok := DecodeBase64url(k.Seed)
		if !ok || len(seed) != ed25519.SeedSize {
			t.Fatalf("%s: seed", name)
		}
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		if EncodeBase64url(pub) != k.PublicKey || KeyIDOf(pub) != k.KeyID || KeyIDOfPublicKey(k.PublicKey) != k.KeyID {
			t.Errorf("%s: %s %s", name, EncodeBase64url(pub), KeyIDOf(pub))
		}
	}
}

type vectorFile struct {
	Path       string `json:"path"`
	Data       string `json:"data"`
	Executable bool   `json:"executable"`
}

func TestArchiveWritesGiveTheExactBytesAndReadBack(t *testing.T) {
	var v struct {
		Writes []struct {
			Name    string       `json:"name"`
			Files   []vectorFile `json:"files"`
			Archive string       `json:"archive"`
		} `json:"writes"`
		Definition struct {
			Archive             string `json:"archive"`
			Digest              string `json:"digest"`
			SignedBy            string `json:"signedBy"`
			DefinitionSignature string `json:"definitionSignature"`
			DefinitionJSON      string `json:"definitionJson"`
		} `json:"definition"`
	}
	load(t, "archive.json", &v)
	if len(v.Writes) == 0 {
		t.Fatal("no writes")
	}
	for _, w := range v.Writes {
		var files []ArchiveFile
		for _, f := range w.Files {
			files = append(files, ArchiveFile{Path: f.Path, Data: std(t, f.Data), Executable: f.Executable})
		}
		got, err := WriteArchive(files)
		if err != nil || base64.StdEncoding.EncodeToString(got) != w.Archive {
			t.Errorf("%s: the written archive differs (%v)", w.Name, err)
		}
		back, err := ReadArchive(std(t, w.Archive), ArchiveLimits{})
		if err != nil {
			t.Fatalf("%s: %v", w.Name, err)
		}
		want := append([]vectorFile(nil), w.Files...)
		sort.Slice(want, func(i, j int) bool { return want[i].Path < want[j].Path })
		if len(back) != len(want) {
			t.Fatalf("%s: %d files back", w.Name, len(back))
		}
		for i := range back {
			if back[i].Path != want[i].Path || !bytes.Equal(back[i].Data, std(t, want[i].Data)) || back[i].Executable != want[i].Executable {
				t.Errorf("%s: file %d is %+v", w.Name, i, back[i])
			}
		}
	}
	d := v.Definition
	archive := std(t, d.Archive)
	if DigestOf(archive) != d.Digest {
		t.Errorf("digest %s", DigestOf(archive))
	}
	keys := loadKeys(t)
	if !VerifyDefinition(keys[d.SignedBy].PublicKey, d.Digest, d.DefinitionSignature) {
		t.Error("the definition's signature does not verify")
	}
	def, files, code, reason := OpenDefinitionArchive(archive, ArchiveLimits{})
	if def == nil || len(files) == 0 {
		t.Fatalf("the definition archive does not open: %s %s", code, reason)
	}
}

func TestArchiveRefusalsEachGiveTheirCode(t *testing.T) {
	var v struct {
		Cases []struct {
			Name    string `json:"name"`
			Archive string `json:"archive"`
			Code    string `json:"code"`
			Limits  *struct {
				MaxBytes int `json:"maxBytes"`
				MaxFiles int `json:"maxFiles"`
			} `json:"limits"`
		} `json:"cases"`
	}
	load(t, "archive-refusals.json", &v)
	if len(v.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range v.Cases {
		var limits ArchiveLimits
		if c.Limits != nil {
			limits = ArchiveLimits{MaxBytes: c.Limits.MaxBytes, MaxFiles: c.Limits.MaxFiles}
		}
		_, err := ReadArchive(std(t, c.Archive), limits)
		ae, ok := err.(*ArchiveError)
		if !ok || ae.Code != c.Code {
			t.Errorf("%s: got %v, want %s", c.Name, err, c.Code)
		}
	}
}

func TestSchemaSubsetAndValues(t *testing.T) {
	var v struct {
		Schemas []struct {
			Name   string          `json:"name"`
			Schema json.RawMessage `json:"schema"`
			OK     bool            `json:"ok"`
		} `json:"schemas"`
		Values []struct {
			Name   string          `json:"name"`
			Schema string          `json:"schema"`
			Value  json.RawMessage `json:"value"`
			OK     bool            `json:"ok"`
		} `json:"values"`
		NamedSchemas map[string]json.RawMessage `json:"namedSchemas"`
	}
	load(t, "schema.json", &v)
	if len(v.Schemas) == 0 || len(v.Values) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range v.Schemas {
		problems := SchemaProblems(parsed(t, c.Schema))
		if (len(problems) == 0) != c.OK {
			t.Errorf("%s: %v", c.Name, problems)
		}
	}
	for _, c := range v.Values {
		schema := parsed(t, v.NamedSchemas[c.Schema]).(map[string]any)
		if p := SchemaProblems(schema); len(p) > 0 {
			t.Fatalf("%s: %v", c.Schema, p)
		}
		problems := ParamProblems(schema, parsed(t, c.Value))
		if (len(problems) == 0) != c.OK {
			t.Errorf("%s: %v", c.Name, problems)
		}
	}
}

func TestDefinitionsWhichAreValid(t *testing.T) {
	var v struct {
		Cases []struct {
			Name       string          `json:"name"`
			Definition json.RawMessage `json:"definition"`
			OK         bool            `json:"ok"`
		} `json:"cases"`
	}
	load(t, "definitions.json", &v)
	if len(v.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range v.Cases {
		d, problems := ValidateDefinition(parsed(t, c.Definition))
		if (d != nil) != c.OK {
			t.Errorf("%s: %v", c.Name, problems)
		}
	}
}

func TestScopesAndMachineSelectors(t *testing.T) {
	var v struct {
		Scope []struct {
			Scope []string `json:"scope"`
			Name  string   `json:"name"`
			OK    bool     `json:"ok"`
		} `json:"scope"`
		Machine  Machine `json:"machine"`
		Machines []struct {
			Machines json.RawMessage `json:"machines"`
			OK       bool            `json:"ok"`
		} `json:"machines"`
	}
	load(t, "scope.json", &v)
	if len(v.Scope) == 0 || len(v.Machines) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range v.Scope {
		if ScopeAllows(c.Scope, c.Name) != c.OK {
			t.Errorf("%v %s: want %v", c.Scope, c.Name, c.OK)
		}
	}
	for _, c := range v.Machines {
		sel, ok := ParseSelector(parsed(t, c.Machines))
		if !ok {
			t.Fatalf("%s is not a selector", c.Machines)
		}
		if MachineAllowed(sel, v.Machine) != c.OK {
			t.Errorf("%s: want %v", c.Machines, c.OK)
		}
	}
}

type runCase struct {
	Name                string          `json:"name"`
	Trust               json.RawMessage `json:"trust"`
	LastTrustVersion    *int64          `json:"lastTrustVersion"`
	Envelope            json.RawMessage `json:"envelope"`
	Machine             *Machine        `json:"machine"`
	SeenNonces          []string        `json:"seenNonces"`
	Now                 string          `json:"now"`
	Archive             string          `json:"archive"`
	DefinitionSignature *string         `json:"definitionSignature"`
	Expect              struct {
		OK   bool   `json:"ok"`
		Code string `json:"code"`
	} `json:"expect"`
}

// merged is the base input with the case's fields replacing it ({...base, ...case}); lastTrustVersion null in the base is none.
func merged(base, c map[string]json.RawMessage) runCase {
	all := map[string]json.RawMessage{}
	for k, v := range base {
		all[k] = v
	}
	for k, v := range c {
		all[k] = v
	}
	raw, _ := json.Marshal(all)
	var rc runCase
	_ = json.Unmarshal(raw, &rc)
	return rc
}

type runVectors struct {
	RefusalOrder      []string                     `json:"refusalOrder"`
	TrustPlatformKeys []TrustedKey                 `json:"trustPlatformKeys"`
	Archives          map[string]string            `json:"archives"`
	Base              map[string]json.RawMessage   `json:"base"`
	Cases             []map[string]json.RawMessage `json:"cases"`
}

func TestRunsEachCaseGetsItsVerdictAndEveryRefusalIsCovered(t *testing.T) {
	var v runVectors
	load(t, "runs.json", &v)
	if len(v.Cases) < 50 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	if len(v.RefusalOrder) != len(Refusals) {
		t.Fatalf("refusal order %v", v.RefusalOrder)
	}
	for i := range Refusals {
		if v.RefusalOrder[i] != Refusals[i] {
			t.Errorf("refusal %d is %s here and %s in the vectors", i, Refusals[i], v.RefusalOrder[i])
		}
	}
	seen := map[string]bool{}
	for _, raw := range v.Cases {
		c := merged(v.Base, raw)
		now, err := time.Parse(time.RFC3339Nano, c.Now)
		if err != nil {
			t.Fatal(err)
		}
		nonces := map[string]bool{}
		for _, n := range c.SeenNonces {
			nonces[n] = true
		}
		sig := ""
		if c.DefinitionSignature != nil {
			sig = *c.DefinitionSignature
		}
		archive, ok := v.Archives[c.Archive]
		if !ok {
			t.Fatalf("%s: no archive %s", c.Name, c.Archive)
		}
		accepted, refusal := CheckRun(RunInput{
			EnvelopeInput: EnvelopeInput{
				Trust: parsed(t, c.Trust), TrustPlatformKeys: v.TrustPlatformKeys, LastTrustVersion: c.LastTrustVersion,
				Envelope: parsed(t, c.Envelope), Machine: *c.Machine, SeenNonce: func(n string) bool { return nonces[n] }, Now: now,
			},
			Archive: std(t, archive), DefinitionSignature: sig,
		})
		switch {
		case c.Expect.OK && refusal != nil:
			t.Errorf("%s: refused %v", c.Name, refusal)
		case !c.Expect.OK && refusal == nil:
			t.Errorf("%s: accepted, want %s", c.Name, c.Expect.Code)
		case !c.Expect.OK && refusal.Code != c.Expect.Code:
			t.Errorf("%s: refused %v, want %s", c.Name, refusal, c.Expect.Code)
		case c.Expect.OK && (accepted.Definition == nil || accepted.Run == nil):
			t.Errorf("%s: accepted without its definition", c.Name)
		}
		if refusal != nil {
			seen[refusal.Code] = true
			// The run is named only once its signature verified, and never for another machine.
			authentic := refusal.Code != TrustMalformed && refusal.Code != TrustUnknownKey && refusal.Code != TrustSignature && refusal.Code != TrustInvalid &&
				refusal.Code != TrustRollback && refusal.Code != RunMalformed && refusal.Code != RunUnknownSigner && refusal.Code != RunSignature &&
				refusal.Code != RunInvalid && refusal.Code != RunWrongMachine
			if (refusal.Run != nil) != authentic {
				t.Errorf("%s: %s with run %v", c.Name, refusal.Code, refusal.Run)
			}
		}
	}
	for _, code := range Refusals {
		if !seen[code] {
			t.Errorf("no case gives %s", code)
		}
	}
}
