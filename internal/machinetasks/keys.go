// Package machinetasks is the agent's copy of the shared format of machine tasks (platform ADR 0007, nuit-cloud/nuit-cloud#229): definition
// archives and their digests and signatures, signed runs, the signed trust file, the params schema subset, and CheckRun, the rules the agent
// checks before it runs anything.
//
// It is a faithful port of the published TypeScript package @nuit-cloud/machine-tasks (nuit-cloud/packages, machine-tasks/src): the same
// rules, the same refusal codes in the same order. testdata/ holds that package's vectors, copied unchanged, and vectors_test.go passes every
// case. A change to the format is made there first, the vectors are regenerated, copied here, and this package follows.
//
// JSON values are read the way JavaScript reads them (JSON.parse): numbers are float64, objects map[string]any, lists []any. Where the two
// languages could differ (UTF-8, a byte-order mark, numbers out of range, string lengths, regular expressions) this package does what the
// TypeScript does, or refuses more, never less.
package machinetasks

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The domain prefixes. Each is followed by the bytes signed, so a signature made for one use can never pass for another.
const (
	DomainDefinition = "nuit-cloud machine-task definition v1\n"
	DomainRun        = "nuit-cloud machine-task run v1\n"
	DomainTrust      = "nuit-cloud machine-task trust v1\n"
)

var base64urlAlphabet = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)

// DecodeBase64url decodes base64url without padding, strictly: only the alphabet (no padding, no newlines, which Go's decoder would skip),
// and the canonical encoding (unused trailing bits zero), so one value has one spelling. ok is false when it is not that.
func DecodeBase64url(s string) ([]byte, bool) {
	if !base64urlAlphabet.MatchString(s) || len(s)%4 == 1 {
		return nil, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, false
	}
	return b, true
}

// EncodeBase64url is base64url without padding.
func EncodeBase64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// KeyIDOf is the platform's name for a key: the first 16 hex characters of the SHA-256 of the raw 32-byte key.
func KeyIDOf(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])[:16]
}

// IsPublicKey reports whether s is a raw Ed25519 public key in base64url: 43 characters that decode to 32 bytes.
func IsPublicKey(s string) bool {
	if len(s) != 43 {
		return false
	}
	b, ok := DecodeBase64url(s)
	return ok && len(b) == ed25519.PublicKeySize
}

// KeyIDOfPublicKey is the key id of a public key written as base64url; "" when it is not a raw Ed25519 key.
func KeyIDOfPublicKey(publicKey string) string {
	if !IsPublicKey(publicKey) {
		return ""
	}
	raw, _ := DecodeBase64url(publicKey)
	return KeyIDOf(raw)
}

// VerifyBytes verifies an Ed25519 signature (base64url, 64 bytes) over domain + bytes with a raw public key (base64url).
func VerifyBytes(publicKey, domain string, msg []byte, signature string) bool {
	if !IsPublicKey(publicKey) {
		return false
	}
	raw, _ := DecodeBase64url(publicKey)
	sig, ok := DecodeBase64url(signature)
	if !ok || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(raw), append([]byte(domain), msg...), sig)
}

// SignBytes signs domain + bytes; the signature in base64url. Used by tests (the agent never signs).
func SignBytes(key ed25519.PrivateKey, domain string, msg []byte) string {
	return EncodeBase64url(ed25519.Sign(key, append([]byte(domain), msg...)))
}

// TrustedKey is a public key a verifier trusts, named by its key id (the agent's taskverify.Key).
type TrustedKey struct {
	KeyID     string `json:"keyId"`
	PublicKey string `json:"publicKey"`
}

// The reasons an envelope does not open.
const (
	openMalformed  = "malformed"
	openUnknownKey = "unknown-key"
	openSignature  = "signature"
)

// openEnvelope opens an envelope (a parsed JSON value): it must be an object whose payload, keyId and signature are strings, its key id must
// name one of the keys given (only that key is tried, and its id must be the one derived from it), and the signature must verify over domain +
// the payload bytes. reason is "" when it opened.
func openEnvelope(envelope any, domain string, keys []TrustedKey) (payload []byte, key TrustedKey, reason string) {
	m, ok := envelope.(map[string]any)
	if !ok {
		return nil, TrustedKey{}, openMalformed
	}
	p, ok1 := m["payload"].(string)
	id, ok2 := m["keyId"].(string)
	sig, ok3 := m["signature"].(string)
	if !ok1 || !ok2 || !ok3 {
		return nil, TrustedKey{}, openMalformed
	}
	found := -1
	for i, k := range keys {
		if id != "" && k.KeyID == id && KeyIDOfPublicKey(k.PublicKey) == k.KeyID {
			found = i
			break
		}
	}
	if found < 0 {
		return nil, TrustedKey{}, openUnknownKey
	}
	b, ok := DecodeBase64url(p)
	if !ok {
		return nil, TrustedKey{}, openMalformed
	}
	if !VerifyBytes(keys[found].PublicKey, domain, b, sig) {
		return nil, TrustedKey{}, openSignature
	}
	return b, keys[found], ""
}

// ParseJSON parses UTF-8 JSON bytes the way JavaScript's TextDecoder (fatal) and JSON.parse do: invalid UTF-8 is refused, a leading byte-order
// mark is skipped, numbers are float64 (out of range: ±Inf, as JavaScript reads them), and nothing but whitespace may follow the value. ok is
// false when they are not that.
//
// JSON.parse keeps a lone surrogate escape (\uD800 with no partner) as that code unit, where Go's decoder would put U+FFFD in its place. Here
// it is kept as its WTF-8 bytes (ED A0 80 for D800), which no valid UTF-8 holds, so the rules can see it (hasLoneSurrogate) and count it as one
// code point and one code unit, as JavaScript does.
func ParseJSON(b []byte) (any, bool) {
	if !utf8.Valid(b) {
		return nil, false
	}
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	lone := loneSurrogateEscapes(b)
	if len(lone) > 0 {
		// Each is written as the marker U+FDD0 and its four hex digits, decoded, then turned into its WTF-8 bytes. An input that already holds
		// the marker is refused rather than misread (a noncharacter beside a lone surrogate in one document).
		if bytes.Contains(b, []byte("\xef\xb7\x90")) || bytes.Contains(bytes.ToLower(b), []byte(`\ufdd0`)) {
			return nil, false
		}
		var out []byte
		last := 0
		for _, at := range lone {
			out = append(append(append(out, b[last:at]...), `\ufdd0`...), b[at+2:at+6]...)
			last = at + 6
		}
		b = append(out, b[last:]...)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	v = numbersToFloat(v)
	if len(lone) > 0 {
		v = restoreSurrogates(v)
	}
	return v, true
}

// loneSurrogateEscapes is where, inside the JSON strings of b, a \uXXXX escape names a surrogate with no partner: a high one not followed at
// once by an escaped low one, or a low one on its own. Each is the offset of its backslash.
func loneSurrogateEscapes(b []byte) []int {
	var out []int
	hex4 := func(k int) (int, bool) {
		if k+4 > len(b) {
			return 0, false
		}
		v, err := strconv.ParseUint(string(b[k:k+4]), 16, 16)
		return int(v), err == nil
	}
	inString := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if !inString {
			inString = c == '"'
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			if i+1 < len(b) && b[i+1] == 'u' {
				v, ok := hex4(i + 2)
				if !ok {
					i++
					continue
				}
				switch {
				case v >= 0xd800 && v <= 0xdbff:
					if i+7 < len(b) && b[i+6] == '\\' && b[i+7] == 'u' {
						if w, ok := hex4(i + 8); ok && w >= 0xdc00 && w <= 0xdfff {
							i += 11
							continue
						}
					}
					out = append(out, i)
				case v >= 0xdc00 && v <= 0xdfff:
					out = append(out, i)
				}
				i += 5
				continue
			}
			i++
		}
	}
	return out
}

const surrogateMarker = "\ufdd0"

// wtf8 is the WTF-8 bytes of a surrogate code unit.
func wtf8(v int) string {
	return string([]byte{0xe0 | byte(v>>12), 0x80 | byte(v>>6&0x3f), 0x80 | byte(v&0x3f)})
}

func restoreString(s string) string {
	if !strings.Contains(s, surrogateMarker) {
		return s
	}
	var out strings.Builder
	for {
		k := strings.Index(s, surrogateMarker)
		if k < 0 || k+len(surrogateMarker)+4 > len(s) {
			out.WriteString(s)
			return out.String()
		}
		out.WriteString(s[:k])
		h := s[k+len(surrogateMarker) : k+len(surrogateMarker)+4]
		v, _ := strconv.ParseUint(h, 16, 16)
		out.WriteString(wtf8(int(v)))
		s = s[k+len(surrogateMarker)+4:]
	}
}

func restoreSurrogates(v any) any {
	switch t := v.(type) {
	case string:
		return restoreString(t)
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, x := range t {
			m[restoreString(k)] = restoreSurrogates(x)
		}
		return m
	case []any:
		for i, x := range t {
			t[i] = restoreSurrogates(x)
		}
		return t
	}
	return v
}

// jsRunes is s as JavaScript sees its characters: each code point, and a lone surrogate (kept as WTF-8 by ParseJSON) as that code unit.
func jsRunes(s string) []rune {
	var out []rune
	for i := 0; i < len(s); {
		if i+2 < len(s) && s[i] == 0xed && s[i+1] >= 0xa0 && s[i+1] <= 0xbf && s[i+2] >= 0x80 && s[i+2] <= 0xbf {
			out = append(out, rune(0xd000|int(s[i+1]&0x3f)<<6|int(s[i+2]&0x3f)))
			i += 3
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		out = append(out, r)
		i += n
	}
	return out
}

// hasLoneSurrogate reports whether s holds a lone surrogate.
func hasLoneSurrogate(s string) bool {
	for _, r := range jsRunes(s) {
		if r >= 0xd800 && r <= 0xdfff {
			return true
		}
	}
	return false
}

// codePoints is the length of [...s] in JavaScript.
func codePoints(s string) int { return len(jsRunes(s)) }

func numbersToFloat(v any) any {
	switch t := v.(type) {
	case json.Number:
		f, err := strconv.ParseFloat(string(t), 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) {
			return math.NaN() // the decoder only hands over valid numbers; never reached
		}
		return f
	case map[string]any:
		for k, x := range t {
			t[k] = numbersToFloat(x)
		}
		return t
	case []any:
		for i, x := range t {
			t[i] = numbersToFloat(x)
		}
		return t
	}
	return v
}

// maxSafeInteger is JavaScript's Number.MAX_SAFE_INTEGER.
const maxSafeInteger = 1<<53 - 1

// isSafeInteger is Number.isSafeInteger: a JSON number with no fraction within ±(2^53 - 1).
func isSafeInteger(v any) bool {
	f, ok := v.(float64)
	return ok && !math.IsInf(f, 0) && f == math.Trunc(f) && math.Abs(f) <= maxSafeInteger
}

// isCount is a safe integer, 0 or more.
func isCount(v any) bool { return isSafeInteger(v) && v.(float64) >= 0 }

// utf16Len is JavaScript's string length (UTF-16 code units).
func utf16Len(s string) int {
	n := 0
	for _, r := range jsRunes(s) {
		n++
		if r >= 0x10000 {
			n++
		}
	}
	return n
}

// unknownKeys is the keys of obj that are not in allowed, sorted.
func unknownKeys(obj map[string]any, allowed ...string) []string {
	var out []string
	for k := range obj {
		known := false
		for _, a := range allowed {
			known = known || k == a
		}
		if !known {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// has is Object.hasOwn.
func has(m map[string]any, k string) bool {
	_, ok := m[k]
	return ok
}

var timeShape = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$`)

// ParseTime reads an RFC 3339 time in UTC with at most millisecond precision (`2026-11-30T10:00:00Z`, `…00.250Z`), a real calendar time (no
// 30 February, no hour 24); its epoch milliseconds, and ok.
func ParseTime(v any) (int64, bool) {
	s, ok := v.(string)
	if !ok || !timeShape.MatchString(s) {
		return 0, false
	}
	t, err := time.Parse("2006-01-02T15:04:05.999Z", s)
	if err != nil {
		return 0, false
	}
	return t.UnixMilli(), true
}
