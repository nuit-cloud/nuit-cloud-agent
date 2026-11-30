package machinetasks

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// The params schema subset (schema.ts). A definition describes its parameters in a small subset of JSON Schema that the agent and the
// TypeScript package check the same way. Anything outside it is refused when a definition is validated, never ignored:
//
//	object   { type, properties, required?, additionalProperties: false }
//	string   { type, pattern?, minLength?, maxLength?, enum? }              (lengths count Unicode code points)
//	integer  { type, minimum?, maximum? }                                    (a JSON number with no fraction, within ±(2^53 - 1))
//	boolean  { type }
//	array    { type, items, maxItems }
//
// Any of them may carry a description. A pattern is anchored (^…$) and written in the syntax JavaScript (with the u flag) and Go's RE2 share.
// Schemas are kept as the parsed JSON (map[string]any).

// MaxSchemaDepth is how deep a schema may nest.
const MaxSchemaDepth = 8

var propertyName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

var keywords = map[string][]string{
	"object":  {"type", "properties", "required", "additionalProperties", "description"},
	"string":  {"type", "pattern", "minLength", "maxLength", "enum", "description"},
	"integer": {"type", "minimum", "maximum", "description"},
	"boolean": {"type", "description"},
	"array":   {"type", "items", "maxItems", "description"},
}

var (
	backreference = regexp.MustCompile(`\\[1-9k]`)
	// What RE2 reads and JavaScript (u flag) reads differently or not at all; refused here so the agent never accepts more than the platform.
	re2Only = regexp.MustCompile(`\\[AzQEC]|\\[pP][^{]|\[:\^?[A-Za-z]+:\]`)
)

// PatternProblem says why a pattern is not in the shared syntax ("" when it is).
func PatternProblem(pattern string) string {
	if utf16Len(pattern) > 512 {
		return "is longer than 512 characters"
	}
	if !strings.HasPrefix(pattern, "^") || !strings.HasSuffix(pattern, "$") || strings.HasSuffix(pattern, `\$`) {
		return "must be anchored: start with ^ and end with $"
	}
	if strings.Contains(pattern, "(?") {
		return "uses (?…), which JavaScript and Go do not read the same way (lookaround, named or flagged groups)"
	}
	if backreference.MatchString(pattern) {
		return "uses a backreference"
	}
	if re2Only.MatchString(pattern) {
		return "uses syntax only Go reads (\\A, \\z, \\Q…\\E, \\C, \\pX or [:class:])"
	}
	if _, err := compilePattern(pattern); err != nil {
		return "is not a valid regular expression"
	}
	return ""
}

var patterns sync.Map // pattern -> *regexp.Regexp

// compilePattern compiles a pattern so it matches what JavaScript's does: `.` matches no line terminator (\n, \r, U+2028, U+2029), as in
// JavaScript, where RE2's matches everything but \n.
func compilePattern(pattern string) (*regexp.Regexp, error) {
	if re, ok := patterns.Load(pattern); ok {
		return re.(*regexp.Regexp), nil
	}
	tree, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, err
	}
	jsDot(tree)
	re, err := regexp.Compile(tree.String())
	if err != nil {
		return nil, err
	}
	patterns.Store(pattern, re)
	return re, nil
}

func jsDot(re *syntax.Regexp) {
	if re.Op == syntax.OpAnyCharNotNL || re.Op == syntax.OpAnyChar {
		re.Op = syntax.OpCharClass
		re.Rune = []rune{0, '\n' - 1, '\n' + 1, '\r' - 1, '\r' + 1, 0x2027, 0x202a, utf8.MaxRune}
		re.Flags &^= syntax.FoldCase
	}
	for _, s := range re.Sub {
		jsDot(s)
	}
}

func typeName(v any) (string, bool) {
	s, ok := v.(string)
	if !ok {
		return "", false
	}
	_, known := keywords[s]
	return s, known
}

// SchemaProblems lists the problems with a schema (empty when it is inside the subset). Each starts with where it is (`params.port`).
func SchemaProblems(schema any) []string { return schemaProblems(schema, "params", 1) }

func schemaProblems(v any, at string, depth int) []string {
	if depth > MaxSchemaDepth {
		return []string{fmt.Sprintf("%s: nests deeper than %d", at, MaxSchemaDepth)}
	}
	schema, ok := v.(map[string]any)
	if !ok {
		return []string{at + ": a schema must be an object"}
	}
	typ, ok := typeName(schema["type"])
	if !ok {
		return []string{at + ": type must be one of object, string, integer, boolean, array"}
	}
	var out []string
	if extra := unknownKeys(schema, keywords[typ]...); len(extra) > 0 {
		verb := "are"
		if len(extra) == 1 {
			verb = "is"
		}
		out = append(out, fmt.Sprintf("%s: %s %s not allowed in a %s schema", at, strings.Join(extra, ", "), verb, typ))
	}
	if d, ok := schema["description"]; ok {
		if _, isString := d.(string); !isString {
			out = append(out, at+": description must be a string")
		}
	}
	switch typ {
	case "object":
		if b, ok := schema["additionalProperties"].(bool); !ok || b {
			out = append(out, at+": additionalProperties must be false")
		}
		props, ok := schema["properties"].(map[string]any)
		if !ok {
			out = append(out, at+": properties must be an object")
			break
		}
		names := make([]string, 0, len(props))
		for n := range props {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if !propertyName.MatchString(n) {
				out = append(out, fmt.Sprintf("%s: %s is not a property name (letters, digits and _, not starting with a digit)", at, strconv.Quote(n)))
			} else {
				out = append(out, schemaProblems(props[n], at+"."+n, depth+1)...)
			}
		}
		if req, present := schema["required"]; present {
			list, ok := stringList(req)
			if !ok {
				out = append(out, at+": required must be a list of property names")
			} else if !distinct(list) {
				out = append(out, at+": required names a property twice")
			} else {
				for _, r := range list {
					if !has(props, r) {
						out = append(out, fmt.Sprintf("%s: required names %s, which is not in properties", at, strconv.Quote(r)))
					}
				}
			}
		}
	case "string":
		for _, k := range []string{"minLength", "maxLength"} {
			if x, present := schema[k]; present && !isCount(x) {
				out = append(out, at+": "+k+" must be a whole number, 0 or more")
			}
		}
		if isCount(schema["minLength"]) && isCount(schema["maxLength"]) && schema["minLength"].(float64) > schema["maxLength"].(float64) {
			out = append(out, at+": minLength is more than maxLength")
		}
		if p, present := schema["pattern"]; present {
			if s, ok := p.(string); !ok {
				out = append(out, at+": pattern must be a string")
			} else if problem := PatternProblem(s); problem != "" {
				out = append(out, at+": the pattern "+problem)
			}
		}
		if e, present := schema["enum"]; present {
			list, ok := stringList(e)
			if !ok || len(list) == 0 {
				out = append(out, at+": enum must be a non-empty list of strings")
			} else if !distinct(list) {
				out = append(out, at+": enum lists a value twice")
			}
		}
	case "integer":
		for _, k := range []string{"minimum", "maximum"} {
			if x, present := schema[k]; present && !isSafeInteger(x) {
				out = append(out, at+": "+k+" must be a whole number")
			}
		}
		lo, ok1 := schema["minimum"].(float64)
		hi, ok2 := schema["maximum"].(float64)
		if ok1 && ok2 && lo > hi {
			out = append(out, at+": minimum is more than maximum")
		}
	case "array":
		if !isCount(schema["maxItems"]) {
			out = append(out, at+": maxItems must be written, a whole number, 0 or more")
		}
		if items, present := schema["items"]; !present {
			out = append(out, at+": items must be written")
		} else {
			out = append(out, schemaProblems(items, at+"[]", depth+1)...)
		}
	}
	return out
}

func stringList(v any) ([]string, bool) {
	list, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(list))
	for _, x := range list {
		s, ok := x.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func distinct(list []string) bool {
	seen := map[string]bool{}
	for _, s := range list {
		if seen[s] {
			return false
		}
		seen[s] = true
	}
	return true
}

func num(v any) string { return strconv.FormatFloat(v.(float64), 'f', -1, 64) }

// ParamProblems lists the ways a value fails a schema (empty when it validates), in a fixed order: an object's missing required properties
// (in the order required lists them), then its properties in byte order of their names. The schema must be inside the subset (SchemaProblems).
func ParamProblems(schema map[string]any, value any) []string {
	return paramProblems(schema, value, "params")
}

func paramProblems(schema map[string]any, value any, at string) []string {
	switch schema["type"] {
	case "object":
		obj, ok := value.(map[string]any)
		if !ok {
			return []string{at + ": must be an object"}
		}
		props, _ := schema["properties"].(map[string]any)
		var out []string
		req, _ := stringList(schema["required"])
		for _, r := range req {
			if !has(obj, r) {
				out = append(out, at+"."+r+": is required")
			}
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			sub, ok := props[k].(map[string]any)
			if !ok {
				out = append(out, at+"."+k+": is not allowed")
			} else {
				out = append(out, paramProblems(sub, obj[k], at+"."+k)...)
			}
		}
		return out
	case "string":
		s, ok := value.(string)
		if !ok {
			return []string{at + ": must be a string"}
		}
		n := float64(utf8.RuneCountInString(s))
		if lo, ok := schema["minLength"].(float64); ok && n < lo {
			return []string{fmt.Sprintf("%s: must be at least %s characters", at, num(lo))}
		}
		if hi, ok := schema["maxLength"].(float64); ok && n > hi {
			return []string{fmt.Sprintf("%s: must be at most %s characters", at, num(hi))}
		}
		if e, present := schema["enum"]; present {
			list, _ := stringList(e)
			found := false
			for _, x := range list {
				found = found || x == s
			}
			if !found {
				return []string{at + ": must be one of " + strings.Join(list, ", ")}
			}
		}
		if p, ok := schema["pattern"].(string); ok {
			re, err := compilePattern(p)
			if err != nil || !re.MatchString(s) {
				return []string{at + ": does not match " + p}
			}
		}
		return nil
	case "integer":
		if !isSafeInteger(value) {
			return []string{at + ": must be a whole number"}
		}
		f := value.(float64)
		if lo, ok := schema["minimum"].(float64); ok && f < lo {
			return []string{at + ": must be at least " + num(lo)}
		}
		if hi, ok := schema["maximum"].(float64); ok && f > hi {
			return []string{at + ": must be at most " + num(hi)}
		}
		return nil
	case "boolean":
		if _, ok := value.(bool); ok {
			return nil
		}
		return []string{at + ": must be true or false"}
	case "array":
		list, ok := value.([]any)
		if !ok {
			return []string{at + ": must be a list"}
		}
		if max, _ := schema["maxItems"].(float64); float64(len(list)) > max {
			return []string{fmt.Sprintf("%s: must have at most %s items", at, num(max))}
		}
		items, _ := schema["items"].(map[string]any)
		var out []string
		for i, x := range list {
			out = append(out, paramProblems(items, x, fmt.Sprintf("%s[%d]", at, i))...)
		}
		return out
	}
	return []string{at + ": the schema is not inside the subset"}
}
