package machinetasks

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// The pattern grammar (readPattern and repeatIsValid in schema.ts, ported exactly). A pattern must read the same in JavaScript (with the u flag)
// and Go's RE2 (syntax.Perl), so it is checked against an allowlist grammar: anything not in it is refused, never translated.
//
//	outside a class:  a literal character (anything but \ ^ $ . | ? * + ( ) [ ] { }), `.`, `^`, `$`, `|`, a capturing group ( … ),
//	                  a class [ … ], an escape below, and a quantifier (* + ? {n} {n,} {n,m}, each optionally lazy with ?) after
//	                  something that is not an assertion (^ $ \b \B) and not itself a quantifier
//	escapes:          \d \D \w \W \b \B (ASCII in both engines), \t \n \r \f \v, \xHH (exactly two hex digits), and \ before one of
//	                  ^ $ \ . * + ? ( ) [ ] { } | /  (and - inside a class)
//	inside a class:   [ or [^, not empty, then literal characters (anything but \ ] [), escapes as above except \b and \B, and ranges a-z
//	                  between two single characters; an unescaped - only first or last
//	counts:           at most 1000, and, as Go checks, nested counted repeats may not multiply past 1000

// MaxPatternRepeat is the largest count a pattern may use (Go's limit).
const MaxPatternRepeat = 1000

const syntaxCharacters = `^$\.*+?()[]{}|/`

var (
	controlEscapes = map[rune]int{'t': 9, 'n': 10, 'v': 11, 'f': 12, 'r': 13}
	countShape     = regexp.MustCompile(`^\{([0-9]+)(,([0-9]*))?\}`)
	hexPair        = regexp.MustCompile(`^[0-9A-Fa-f]{2}$`)
)

type patternNode struct {
	repeat *[2]int // min, max (-1: no max)
	subs   []*patternNode
}

// repeatIsValid is Go's (regexp/syntax): nested counted repeats may not multiply past n.
func repeatIsValid(node *patternNode, n int) bool {
	if node.repeat != nil {
		m := node.repeat[1]
		if m == 0 {
			return true
		}
		if m < 0 {
			m = node.repeat[0]
		}
		if m > n {
			return false
		}
		if m > 0 {
			n /= m
		}
	}
	for _, s := range node.subs {
		if !repeatIsValid(s, n) {
			return false
		}
	}
	return true
}

type patternRefused string

// count reads a decimal count as JavaScript's Number does for the comparisons that follow: anything too long to parse is far over the limit.
func count(digits string) int {
	n, err := strconv.Atoi(digits)
	if err != nil || n > 1<<30 {
		return 1 << 30
	}
	return n
}

// readPattern reads a pattern by the shared grammar; the reason when it leaves it, "" when it does not.
func readPattern(pattern string) (why string) {
	cs := []rune(pattern)
	i := 0
	var counted []*patternNode
	refuse := func(reason string) { panic(patternRefused(reason)) }
	defer func() {
		if r := recover(); r != nil {
			p, ok := r.(patternRefused)
			if !ok {
				panic(r)
			}
			why = string(p)
		}
	}()
	at := func(k int) (rune, bool) {
		if k < len(cs) {
			return cs[k], true
		}
		return 0, false
	}

	// escape reads the escape after the backslash at cs[i]: the code point for a single character, -1 for a class escape, -2 for an assertion.
	escape := func(inClass bool) int {
		c, ok := at(i + 1)
		if !ok {
			refuse(`ends with a lone \`)
		}
		i += 2
		switch {
		case strings.ContainsRune("dDwW", c):
			return -1
		case c == 'b' || c == 'B':
			if inClass {
				refuse(fmt.Sprintf(`uses \%c inside a class, which JavaScript reads as a backspace or refuses and Go refuses`, c))
			}
			return -2
		}
		if v, ok := controlEscapes[c]; ok {
			return v
		}
		switch {
		case c == 'x':
			h := string(cs[i:min(i+2, len(cs))])
			if !hexPair.MatchString(h) {
				refuse(`uses \x without exactly two hex digits after it`)
			}
			v, _ := strconv.ParseUint(h, 16, 8)
			i += 2
			return int(v)
		case strings.ContainsRune(syntaxCharacters, c) || (inClass && c == '-'):
			return int(c)
		case c == 's' || c == 'S':
			refuse(fmt.Sprintf(`uses \%c, which is Unicode white space in JavaScript and ASCII white space (without \v) in Go: list the characters, e.g. [ \t\n\r]`, c))
		case c == 'p' || c == 'P':
			refuse(fmt.Sprintf(`uses \%c, a Unicode property class: JavaScript and Go name properties differently and use different versions of Unicode`, c))
		case c == 'u':
			refuse(`uses \u, which Go does not read: write the character itself, or \xHH below U+0100`)
		case c >= '0' && c <= '9':
			refuse(fmt.Sprintf(`uses \%c (a backreference, NUL or octal escape), which JavaScript and Go read differently: write \xHH`, c))
		}
		refuse(fmt.Sprintf(`uses \%c, which is not an escape JavaScript and Go both read the same way`, c))
		return 0
	}

	const posix = `has an unescaped [ inside a class (Go reads [:name:] as a POSIX class): write \[`
	readClass := func() {
		i++ // [
		if c, _ := at(i); c == '^' {
			i++
		}
		if c, ok := at(i); ok && c == ']' {
			refuse("has an empty class ([] or [^]), which JavaScript and Go read differently")
		}
		first := i
		for {
			c, ok := at(i)
			if !ok {
				refuse("has a class with no closing ]")
			}
			if c == ']' {
				i++
				return
			}
			if c == '[' {
				refuse(posix)
			}
			if next, ok := at(i + 1); c == '-' && i != first && !(ok && next == ']') {
				refuse(`has a - inside a class that is not a range, first or last: write \-`)
			}
			var lo int
			if c == '\\' {
				lo = escape(true)
			} else {
				i++
				lo = int(c)
			}
			if d, ok := at(i); ok && d == '-' {
				if e, ok := at(i + 1); ok && e != ']' {
					if lo < 0 {
						refuse(`has a range starting at \d, \D, \w or \W`)
					}
					i++ // -
					d := cs[i]
					if d == '[' {
						refuse(posix)
					}
					var hi int
					if d == '\\' {
						hi = escape(true)
					} else {
						i++
						hi = int(d)
					}
					if hi < 0 {
						refuse(`has a range ending at \d, \D, \w or \W`)
					}
					if hi < lo {
						refuse("has a range out of order")
					}
				}
			}
		}
	}

	readCount := func() *[2]int {
		end := min(i+24, len(cs))
		m := countShape.FindStringSubmatch(string(cs[i:end]))
		if m == nil {
			return nil
		}
		i += len([]rune(m[0]))
		lo := count(m[1])
		hi := lo
		if m[2] != "" {
			if m[3] == "" {
				hi = -1
			} else {
				hi = count(m[3])
			}
		}
		if lo > MaxPatternRepeat || hi > MaxPatternRepeat {
			refuse(fmt.Sprintf("repeats more than %d times, Go's limit", MaxPatternRepeat))
		}
		if hi >= 0 && lo > hi {
			refuse("has a count {n,m} with n over m")
		}
		return &[2]int{lo, hi}
	}

	var readAlternation func(depth int) *patternNode
	readAlternation = func(depth int) *patternNode {
		node := &patternNode{}
		for {
			c, ok := at(i)
			if !ok {
				if depth > 0 {
					refuse("has a group with no closing )")
				}
				return node
			}
			if c == ')' {
				if depth == 0 {
					refuse("has a ) with no opening (")
				}
				i++
				return node
			}
			if c == '|' {
				i++
				continue
			}
			atom := &patternNode{}
			assertion := false
			switch {
			case c == '(':
				i++
				atom = readAlternation(depth + 1)
			case c == '[':
				readClass()
			case c == '\\':
				assertion = escape(false) == -2
			case c == '^' || c == '$':
				i++
				assertion = true
			case c == '*' || c == '+' || c == '?':
				refuse("has a quantifier with nothing before it to repeat")
			case c == '{' || c == '}' || c == ']':
				refuse(fmt.Sprintf(`has a lone %c: write \%c`, c, c))
			default:
				i++ // a literal character or .
			}
			// a quantifier, optionally lazy, and never a second one
			if q, ok := at(i); ok && (q == '*' || q == '+' || q == '?' || q == '{') {
				var repeat *[2]int
				if q == '{' {
					repeat = readCount()
					if repeat == nil {
						refuse(`has a lone {: write \{`)
					}
				} else {
					i++
				}
				if assertion {
					refuse(`repeats an assertion (^, $, \b or \B)`)
				}
				if c, _ := at(i); c == '?' {
					i++
				}
				if c, ok := at(i); ok && (c == '*' || c == '+' || c == '?' || (c == '{' && readCount() != nil)) {
					refuse("repeats a repeat")
				}
				if repeat != nil {
					atom = &patternNode{repeat: repeat, subs: []*patternNode{atom}}
					if repeat[0] >= 2 || repeat[1] >= 2 {
						counted = append(counted, atom)
					}
				}
			}
			node.subs = append(node.subs, atom)
		}
	}

	readAlternation(0)
	for _, n := range counted {
		if !repeatIsValid(n, MaxPatternRepeat) {
			refuse(fmt.Sprintf("repeats more than %d times, Go's limit (nested counts multiply)", MaxPatternRepeat))
		}
	}
	return ""
}
