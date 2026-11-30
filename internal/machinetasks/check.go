package machinetasks

import (
	"fmt"
	"strings"
	"time"
)

// Whether a machine may run a run (check.ts): the rules of ADR 0007 in the order the TypeScript checks them. The first rule that fails is the
// refusal; its code is the contract, its reason is for people.

// The refusal codes, in the order the rules are checked (Refusals lists them).
const (
	TrustMalformed         = "trust-malformed"          // the trust envelope is not { payload, keyId, signature } of base64url
	TrustUnknownKey        = "trust-unknown-key"        // signed by a key that is not the platform's agent task-signing key
	TrustSignature         = "trust-signature"          // the signature does not verify
	TrustInvalid           = "trust-invalid"            // the trust file's bytes are not a valid trust file
	TrustRollback          = "trust-rollback"           // its version is lower than the last one this machine accepted
	RunMalformed           = "run-malformed"            // the run envelope is not { payload, keyId, signature } of base64url
	RunUnknownSigner       = "run-unknown-signer"       // the run's key id is no signer's task key
	RunSignature           = "run-signature"            // the run's signature does not verify with that task key
	RunInvalid             = "run-invalid"              // the run's bytes are not a valid run
	RunNotYetValid         = "run-not-yet-valid"        // issuedAt is more than the clock skew ahead of now
	RunExpired             = "run-expired"              // now is at or after expiresAt
	RunWrongMachine        = "run-wrong-machine"        // the run is for another machine
	RunReplayed            = "run-replayed"             // its nonce has been seen before
	OutOfScope             = "out-of-scope"             // the definition's name is outside the signer's scope
	NotAllowed             = "not-allowed"              // (name, digest) is not allowed by the platform owner for this machine
	DigestMismatch         = "digest-mismatch"          // the archive's sha256 is not the run's digest
	DefinitionSignature    = "definition-signature"     // the definition's signature does not verify with the signer's release key
	ArchiveInvalid         = CodeArchiveInvalid         // the archive is not a canonical archive of regular files at safe paths within the limits
	DefinitionInvalid      = CodeDefinitionInvalid      // definition.json is missing or invalid, its entrypoint is missing or not 0755
	DefinitionNameMismatch = "definition-name-mismatch" // definition.json's name is not the run's
	ParamsInvalid          = "params-invalid"           // the run's params do not validate against the definition's schema
)

// Refusals is every refusal, in the order the rules are checked.
var Refusals = []string{
	TrustMalformed, TrustUnknownKey, TrustSignature, TrustInvalid, TrustRollback, RunMalformed, RunUnknownSigner, RunSignature, RunInvalid,
	RunNotYetValid, RunExpired, RunWrongMachine, RunReplayed, OutOfScope, NotAllowed, DigestMismatch, DefinitionSignature, ArchiveInvalid,
	DefinitionInvalid, DefinitionNameMismatch, ParamsInvalid,
}

// Refusal says why a run must not be run. Run is set when the run's signature verified (so the refusal can be reported against the run),
// except when it is for another machine.
type Refusal struct {
	Code   string
	Reason string
	Run    *RunPayload
}

func (r *Refusal) Error() string { return r.Code + ": " + r.Reason }

func refuse(code, reason string, run *RunPayload) *Refusal {
	return &Refusal{Code: code, Reason: reason, Run: run}
}

// EnvelopeInput is what CheckRunEnvelope needs.
type EnvelopeInput struct {
	// Trust is the trust file's envelope as received (a parsed JSON value; nil when there is none).
	Trust any
	// TrustPlatformKeys are the platform's agent task-signing keys this machine trusts (more than one during a rollover).
	TrustPlatformKeys []TrustedKey
	// LastTrustVersion is the version of the last trust file this machine accepted, if any.
	LastTrustVersion *int64
	// Envelope is the run's envelope as received (a parsed JSON value).
	Envelope any
	Machine  Machine
	// SeenNonce reports whether this nonce has been seen before.
	SeenNonce func(nonce string) bool
	Now       time.Time
}

// RunInput is what CheckRun needs: the envelope's input, and the archive fetched by the run's digest with its signature.
type RunInput struct {
	EnvelopeInput
	Archive []byte
	// DefinitionSignature is the definition's signature (`<digest>.sig`), base64url.
	DefinitionSignature string
	ArchiveLimits       ArchiveLimits
}

// EnvelopeAccepted is a run whose envelope rules all hold.
type EnvelopeAccepted struct {
	Trust  *TrustFile
	Signer TrustSigner
	Run    *RunPayload
}

// RunAccepted is a run every rule allows, with its definition and files.
type RunAccepted struct {
	EnvelopeAccepted
	Definition *TaskDefinition
	Files      []ArchiveFile
}

// CheckTrust is the trust file's rules: its envelope, signature, shape and version. The agent uses it alone to decide whether to keep a trust
// file it is sent.
func CheckTrust(trust any, keys []TrustedKey, last *int64) (*TrustFile, *Refusal) {
	b, _, reason := openEnvelope(trust, DomainTrust, keys)
	switch reason {
	case openMalformed:
		return nil, refuse(TrustMalformed, "the trust file envelope is malformed", nil)
	case openUnknownKey:
		return nil, refuse(TrustUnknownKey, "the trust file is signed by a key this machine does not trust", nil)
	case openSignature:
		return nil, refuse(TrustSignature, "the trust file signature does not verify", nil)
	}
	t, why := ParseTrust(b)
	if t == nil {
		return nil, refuse(TrustInvalid, "the trust file is not valid: "+why, nil)
	}
	if last != nil && t.Version < *last {
		return nil, refuse(TrustRollback, fmt.Sprintf("the trust file is version %d, older than version %d already accepted", t.Version, *last), nil)
	}
	return t, nil
}

// CheckRunEnvelope is the rules that need no archive (so the agent fetches nothing for a run it would refuse anyway): the trust file, the
// run's signer and signature, its times, machine and nonce, the signer's scope and the owner's approval.
func CheckRunEnvelope(in EnvelopeInput) (*EnvelopeAccepted, *Refusal) {
	trust, r := CheckTrust(in.Trust, in.TrustPlatformKeys, in.LastTrustVersion)
	if r != nil {
		return nil, r
	}
	var keyID any
	if m, ok := in.Envelope.(map[string]any); ok {
		keyID = m["keyId"]
	}
	keys := make([]TrustedKey, len(trust.Signers))
	for i, s := range trust.Signers {
		keys[i] = TrustedKey{KeyID: KeyIDOfPublicKey(s.TaskKey), PublicKey: s.TaskKey}
	}
	b, key, reason := openEnvelope(in.Envelope, DomainRun, keys)
	switch reason {
	case openMalformed:
		return nil, refuse(RunMalformed, "the run envelope is malformed", nil)
	case openUnknownKey:
		shown := "undefined"
		if keyID != nil {
			shown = fmt.Sprint(keyID)
		}
		return nil, refuse(RunUnknownSigner, "the run is signed by a key no trusted signer holds ("+shown+")", nil)
	case openSignature:
		return nil, refuse(RunSignature, "the run signature does not verify", nil)
	}
	var signer TrustSigner
	for i := range keys {
		if keys[i].KeyID == key.KeyID {
			signer = trust.Signers[i]
			break
		}
	}
	run, why := ParseRun(b)
	if run == nil {
		return nil, refuse(RunInvalid, "the run is not valid: "+why, nil)
	}
	// From here the run is authentic, so a refusal can say which run it was about.
	now := in.Now.UnixMilli()
	issued, _ := ParseTime(run.IssuedAt)
	expires, _ := ParseTime(run.ExpiresAt)
	if issued > now+ClockSkewMs {
		return nil, refuse(RunNotYetValid, "the run was issued at "+run.IssuedAt+", ahead of this machine's clock", run)
	}
	if now >= expires {
		return nil, refuse(RunExpired, "the run expired at "+run.ExpiresAt, run)
	}
	if run.MachineID != in.Machine.ID {
		return nil, refuse(RunWrongMachine, "the run is for another machine", nil) // not ours to report on
	}
	if in.SeenNonce != nil && in.SeenNonce(run.Nonce) {
		return nil, refuse(RunReplayed, "the run was already received (its nonce has been seen)", run)
	}
	name := run.DefinitionName
	if !ScopeAllows(signer.Scope, name) {
		return nil, refuse(OutOfScope, signer.ID+" may not publish "+name, run)
	}
	allowed := false
	for _, a := range trust.Allowed {
		allowed = allowed || (a.Name == name && a.Digest == run.DefinitionDigest && MachineAllowed(a.Machines, in.Machine))
	}
	if !allowed {
		return nil, refuse(NotAllowed, name+" at "+run.DefinitionDigest+" is not allowed on this machine", run)
	}
	return &EnvelopeAccepted{Trust: trust, Signer: signer, Run: run}, nil
}

// CheckRun is every rule, in order: CheckRunEnvelope's, then the archive's digest, the definition's signature, the definition itself and the params.
func CheckRun(in RunInput) (*RunAccepted, *Refusal) {
	first, r := CheckRunEnvelope(in.EnvelopeInput)
	if r != nil {
		return nil, r
	}
	run, signer := first.Run, first.Signer
	digest := DigestOf(in.Archive)
	if digest != run.DefinitionDigest {
		return nil, refuse(DigestMismatch, "the archive is "+digest+", not "+run.DefinitionDigest, run)
	}
	if !VerifyDefinition(signer.ReleaseKey, digest, in.DefinitionSignature) {
		return nil, refuse(DefinitionSignature, "the definition's signature does not verify with "+signer.ID+"'s release key", run)
	}
	def, files, code, reason := OpenDefinitionArchive(in.Archive, in.ArchiveLimits)
	if def == nil {
		return nil, refuse(code, reason, run)
	}
	if def.Name != run.DefinitionName {
		return nil, refuse(DefinitionNameMismatch, "the archive defines "+def.Name+", not "+run.DefinitionName, run)
	}
	if problems := ParamProblems(def.Params, run.Params); len(problems) > 0 {
		return nil, refuse(ParamsInvalid, strings.Join(problems, "; "), run)
	}
	return &RunAccepted{EnvelopeAccepted: *first, Definition: def, Files: files}, nil
}
