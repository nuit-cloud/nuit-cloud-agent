package machinetasks

// Where Go and JavaScript read the same input differently, this package must do what the TypeScript does, or refuse more.

import (
	"math"
	"strings"
	"testing"
)

func TestBase64urlIsStrictWhereGosDecoderIsNot(t *testing.T) {
	good := EncodeBase64url([]byte("hello world!"))
	if b, ok := DecodeBase64url(good); !ok || string(b) != "hello world!" {
		t.Fatal("a canonical value is refused")
	}
	for _, bad := range []string{
		good[:4] + "\n" + good[4:], // Go's decoder skips newlines
		good[:4] + "\r" + good[4:],
		good + "=",                         // padding
		"aGVsbG8=",                         // padded
		"aGVsbG9",                          // trailing bits not zero ("aGVsbG8" is canonical)
		"a",                                // length 1 mod 4
		strings.ReplaceAll(good, "d", "+"), // the standard alphabet
	} {
		if _, ok := DecodeBase64url(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestJSONIsReadAsJavaScriptReadsIt(t *testing.T) {
	if _, ok := ParseJSON([]byte("{\"a\":\"\xff\"}")); ok {
		t.Error("invalid UTF-8 accepted (Go's decoder would replace it)")
	}
	if v, ok := ParseJSON([]byte("\xef\xbb\xbf{\"a\":1}")); !ok || v.(map[string]any)["a"] != 1.0 {
		t.Error("a byte-order mark is not skipped (TextDecoder skips it)")
	}
	if v, ok := ParseJSON([]byte(`{"a":1e400,"b":-1e400}`)); !ok || !math.IsInf(v.(map[string]any)["a"].(float64), 1) || !math.IsInf(v.(map[string]any)["b"].(float64), -1) {
		t.Error("a number out of range is not ±Infinity")
	}
	for _, bad := range []string{`{"a":1} x`, `{"a":1}{}`, `{'a':1}`, `[1,]`, ``, `NaN`} {
		if _, ok := ParseJSON([]byte(bad)); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	if v, ok := ParseJSON([]byte(`{"a":1,"a":2}`)); !ok || v.(map[string]any)["a"] != 2.0 {
		t.Error("the last of two equal keys does not win")
	}
	if !isSafeInteger(1.0) || !isSafeInteger(float64(maxSafeInteger)) || isSafeInteger(float64(maxSafeInteger+1)) || isSafeInteger(1.5) || isSafeInteger(math.Inf(1)) || isSafeInteger("1") {
		t.Error("isSafeInteger")
	}
}

func TestTimesAreRealUTCTimesToTheMillisecond(t *testing.T) {
	for s, want := range map[string]int64{
		"2026-11-30T12:00:00Z":     1796040000000,
		"2026-11-30T12:00:00.5Z":   1796040000500,
		"2026-11-30T12:00:00.250Z": 1796040000250,
	} {
		if got, ok := ParseTime(s); !ok || got != want {
			t.Errorf("%s: %d %v", s, got, ok)
		}
	}
	for _, bad := range []string{"2026-02-30T12:00:00Z", "2026-11-30T24:00:00Z", "2026-11-30T12:00:60Z", "2026-11-30T12:00:00+00:00", "2026-11-30T12:00:00.1234Z", "2026-11-30 12:00:00Z", "２026-11-30T12:00:00Z"} {
		if _, ok := ParseTime(bad); ok {
			t.Errorf("%s accepted", bad)
		}
	}
	if _, ok := ParseTime(5); ok {
		t.Error("a number accepted")
	}
}

func TestPatternsMatchAsJavaScriptsDoOrAreRefused(t *testing.T) {
	schema := map[string]any{"type": "string", "pattern": "^a.b$"}
	for value, ok := range map[string]bool{"axb": true, "a\nb": false, "a\rb": false, "a b": false, "a b": false, "aéb": true} {
		if got := len(paramProblems(schema, value, "p")) == 0; got != ok {
			t.Errorf("%q: %v", value, got)
		}
	}
	for p, why := range map[string]string{
		`^\Aa$`: "not an escape", `^a\z$`: "not an escape", `^\pL$`: "property", `^\p{L}+$`: "property", `^[[:alpha:]]$`: "POSIX",
		`^\s$`: "white space", `^\u0041$`: `\u`, `^a{1001}$`: "1000", `^(a{100}){11}$`: "multiply", `^(?i)a$`: "(?…)", `^(a)\1$`: "backreference",
		`^a`: "anchored", `^a\$`: "anchored", `^[a-$`: "out of order", `^[a$`: "no closing ]", `^a**$`: "repeats a repeat", `^\b+$`: "assertion", `^[]a]$`: "empty class",
		`^a{,3}$`: "lone {", `^a}$`: "lone }", `^[a-b-c]$`: `\-`, `^[\w-a]$`: `starting at \d`, `^\x4$`: "two hex digits", `^\0$`: "octal",
	} {
		if got := PatternProblem(p); !strings.Contains(got, why) {
			t.Errorf("%s: %q, want %q", p, got, why)
		}
	}
	for _, p := range []string{`^[a-z0-9][a-z0-9-]{0,62}$`, `^[\w.-]+$`, `^\d{1,5}$`, `^(a{100}){10}$`, `^[^/]+$`, `^(a|b)*?$`, `^\x41\.[\-a]$`, `^[:a]$`} {
		if problem := PatternProblem(p); problem != "" {
			t.Errorf("%s: %s", p, problem)
		}
	}
}

// A lone surrogate, which Go's decoder would turn into U+FFFD, is kept so it can be refused: in a param value (params-invalid) and in a pattern.
func TestALoneSurrogateIsKeptAndRefused(t *testing.T) {
	v, ok := ParseJSON([]byte(`{"a":"x\ud800y","b":"\udc00","c":"\ud83d\ude00","d":"\ufffd"}`))
	if !ok {
		t.Fatal("not parsed")
	}
	m := v.(map[string]any)
	if !hasLoneSurrogate(m["a"].(string)) || !hasLoneSurrogate(m["b"].(string)) || hasLoneSurrogate(m["c"].(string)) || m["c"] != "😀" || m["d"] != "\ufffd" {
		t.Errorf("%q", m)
	}
	if codePoints(m["a"].(string)) != 3 || utf16Len(m["a"].(string)) != 3 || utf16Len(m["c"].(string)) != 2 {
		t.Error("a lone surrogate is not one code point and one code unit")
	}
	schema := map[string]any{"type": "string", "maxLength": 10.0}
	if p := ParamProblems(schema, m["a"]); len(p) != 1 || !strings.Contains(p[0], "lone surrogate") {
		t.Errorf("param: %v", p)
	}
	if p := ParamProblems(schema, m["d"]); len(p) != 0 {
		t.Errorf("U+FFFD itself is a character: %v", p)
	}
	pat, _ := ParseJSON([]byte(`"^a\ud800$"`))
	if !strings.Contains(PatternProblem(pat.(string)), "lone surrogate") {
		t.Error("a pattern with a lone surrogate is accepted")
	}
	// The marker the decoding uses is never confused with the input's own characters.
	if _, ok := ParseJSON([]byte(`{"a":"\ud800\ufdd0d800"}`)); ok {
		t.Error("the marker beside a lone surrogate is accepted")
	}
	if v, ok := ParseJSON([]byte(`"\ufdd0d800"`)); !ok || hasLoneSurrogate(v.(string)) {
		t.Error("the marker alone is misread")
	}
	// In a run's params, it is refused as params-invalid by CheckRun's last rule.
	if p := ParamProblems(map[string]any{"type": "object", "properties": map[string]any{"s": schema}, "additionalProperties": false}, map[string]any{"s": m["b"]}); len(p) != 1 {
		t.Errorf("%v", p)
	}
}

func TestStringLengthsCountCodePointsAndJavaScriptLengthsCountUnits(t *testing.T) {
	schema := map[string]any{"type": "string", "maxLength": 2.0}
	if len(paramProblems(schema, "😀😀", "p")) != 0 || len(paramProblems(schema, "abc", "p")) == 0 {
		t.Error("maxLength does not count code points")
	}
	if utf16Len("😀a") != 3 {
		t.Error("utf16Len")
	}
}

func TestANumericHeaderFieldIsReadAsNodeReadsIt(t *testing.T) {
	// Node's 'ascii' decoding unsets each byte's high bit, so 0xb6 reads as '6'; the archive is then refused as not canonical, as in TypeScript.
	h := make([]byte, block)
	copy(h[100:], []byte{'0', '0', '0', '0', 0xb6, 0xb4, 0xb4, 0})
	if n, ok := readOctal(h, 100, 8); !ok || n != 0o644 {
		t.Errorf("%o %v", n, ok)
	}
}

func TestASummaryOfOnlyJavaScriptWhitespaceIsEmpty(t *testing.T) {
	if strings.TrimFunc("\ufeff\u00a0\u2003\u3000", jsWhitespace) != "" {
		t.Error("JavaScript whitespace is not trimmed")
	}
	if strings.TrimFunc("\u0085", jsWhitespace) == "" {
		t.Error("U+0085 is not whitespace to JavaScript")
	}
}
