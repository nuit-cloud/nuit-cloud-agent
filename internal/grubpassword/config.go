package grubpassword

import (
	"regexp"
	"strconv"
	"strings"
)

// Entry is one menuentry or submenu of a grub.cfg.
type Entry struct {
	Submenu      bool
	Title        string
	ID           string
	Classes      []string
	Unrestricted bool
	Parent       *Entry
	Children     []*Entry
}

// Linux is an entry Debian's 10_linux wrote.
func (e *Entry) Linux() bool {
	for _, c := range e.Classes {
		if c == "gnu-linux" {
			return true
		}
	}
	return false
}

// Recovery is a recovery-mode entry.
func (e *Entry) Recovery() bool {
	return strings.Contains(e.Title, "(recovery mode)") || strings.Contains(e.ID, "-recovery-")
}

// Open is whether the entry boots without the password: it and every submenu it is in are unrestricted.
func (e *Entry) Open() bool {
	for x := e; x != nil; x = x.Parent {
		if !x.Unrestricted {
			return false
		}
	}
	return true
}

// words splits a grub.cfg line as GRUB's shell-like syntax does: single quotes, double quotes and backslash escapes.
func words(line string) []string {
	var out []string
	var cur strings.Builder
	in := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\'':
			in = true
			j := strings.IndexByte(line[i+1:], '\'')
			if j < 0 {
				cur.WriteString(line[i+1:])
				i = len(line)
				continue
			}
			cur.WriteString(line[i+1 : i+1+j])
			i += j + 1
		case c == '"':
			in = true
			for i++; i < len(line) && line[i] != '"'; i++ {
				if line[i] == '\\' && i+1 < len(line) {
					i++
				}
				cur.WriteByte(line[i])
			}
		case c == '\\' && i+1 < len(line):
			in = true
			i++
			cur.WriteByte(line[i])
		case c == ' ' || c == '\t':
			if in {
				out = append(out, cur.String())
				cur.Reset()
				in = false
			}
		default:
			in = true
			cur.WriteByte(c)
		}
	}
	if in {
		out = append(out, cur.String())
	}
	return out
}

// ParseMenu reads the menu of a grub.cfg: its top-level entries, with submenus' entries under them. Blocks that are not entries (functions)
// are followed only to keep the nesting right.
func ParseMenu(cfg string) []*Entry {
	var top []*Entry
	type frame struct{ entry *Entry }
	var stack []frame
	parent := func() *Entry {
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i].entry != nil {
				return stack[i].entry
			}
		}
		return nil
	}
	for _, raw := range strings.Split(cfg, "\n") {
		line := strings.TrimSpace(raw)
		if line == "}" {
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		if !strings.HasSuffix(line, "{") {
			continue
		}
		w := words(strings.TrimSpace(strings.TrimSuffix(line, "{")))
		if len(w) < 2 || (w[0] != "menuentry" && w[0] != "submenu") {
			stack = append(stack, frame{})
			continue
		}
		e := &Entry{Submenu: w[0] == "submenu", Title: w[1], Parent: parent()}
		for i := 2; i < len(w); i++ {
			switch w[i] {
			case Unrestricted:
				e.Unrestricted = true
			case "--class":
				if i+1 < len(w) {
					e.Classes = append(e.Classes, w[i+1])
					i++
				}
			case "$menuentry_id_option", "--id":
				if i+1 < len(w) {
					e.ID = w[i+1]
					i++
				}
			}
		}
		if e.Parent != nil {
			e.Parent.Children = append(e.Parent.Children, e)
		} else {
			top = append(top, e)
		}
		stack = append(stack, frame{entry: e})
	}
	return top
}

var setDefault = regexp.MustCompile(`^set default="(.*)"$`)

// defaults are the values grub.cfg can set default to, apart from a one-off next_entry (grub-reboot).
func defaults(cfg string) []string {
	var out []string
	for _, raw := range strings.Split(cfg, "\n") {
		m := setDefault.FindStringSubmatch(strings.TrimSpace(raw))
		if m == nil || m[1] == "${next_entry}" {
			continue
		}
		out = append(out, m[1])
	}
	if len(out) == 0 {
		return []string{"0"}
	}
	return out
}

// resolve finds the entry a default value names, as GRUB does: parts split by ">", each a number (counting entries and submenus at
// that level) or an entry's title or id. The path's submenus come with it.
func resolve(top []*Entry, value string) *Entry {
	level := top
	var found *Entry
	for _, part := range strings.Split(value, ">") {
		found = nil
		if n, err := strconv.Atoi(part); err == nil {
			if n >= 0 && n < len(level) {
				found = level[n]
			}
		} else {
			for _, e := range level {
				if e.Title == part || (e.ID != "" && e.ID == part) {
					found = e
					break
				}
			}
		}
		if found == nil {
			return nil
		}
		level = found.Children
	}
	if found != nil && found.Submenu {
		return nil
	}
	return found
}

// Verification is what grub.cfg says about booting with a superuser set.
type Verification struct {
	// DefaultProblem says why the entry GRUB boots by default would ask for the password (or cannot be checked); empty when it would not.
	DefaultProblem string
	// Problem is the first thing wrong, DefaultProblem included; empty when an unattended boot is safe and recovery stays guarded.
	Problem      string
	DefaultEntry string
	Unrestricted int
	Guarded      int
}

// Verify checks a grub.cfg for an unattended boot under a superuser: the default entry is reached without the password, every normal
// Linux entry is marked --unrestricted, and no recovery entry boots without the password. Titles only, never anything secret.
func Verify(cfg string) Verification {
	var v Verification
	top := ParseMenu(cfg)
	var linux []*Entry
	var walk func([]*Entry)
	walk = func(es []*Entry) {
		for _, e := range es {
			if !e.Submenu && e.Linux() {
				linux = append(linux, e)
			}
			walk(e.Children)
		}
	}
	walk(top)
	fail := func(msg string) {
		if v.Problem == "" {
			v.Problem = msg
		}
	}

	for _, value := range defaults(cfg) {
		if value == "${saved_entry}" {
			v.DefaultProblem = "GRUB boots the saved entry (GRUB_DEFAULT=saved), which cannot be checked from grub.cfg"
			break
		}
		e := resolve(top, value)
		if e == nil {
			v.DefaultProblem = "the default entry \"" + clip(value) + "\" is not an entry of grub.cfg"
			break
		}
		if !e.Open() {
			v.DefaultProblem = "the entry GRUB boots by default (" + clip(e.Title) + ") would ask for the password"
			break
		}
		if v.DefaultEntry == "" {
			v.DefaultEntry = e.Title
		}
	}
	fail(v.DefaultProblem)

	if len(linux) == 0 {
		fail("grub.cfg has no Linux entries")
	}
	for _, e := range linux {
		switch {
		case e.Recovery() && e.Open():
			fail("the recovery entry (" + clip(e.Title) + ") would boot without the password (is GRUB_DISABLE_SUBMENU set?)")
		case !e.Recovery() && !e.Unrestricted:
			fail("the Linux entry (" + clip(e.Title) + ") is not marked --unrestricted")
		}
		if e.Open() {
			v.Unrestricted++
		} else {
			v.Guarded++
		}
	}
	return v
}

// State is the GRUB password's state as the survey reports it: never the hash, only its fingerprint.
type State struct {
	// State is "unsupported" (no Debian GRUB here: a Raspberry Pi), "none" (no superuser), "set" (a superuser, and the default entry boots
	// without the password), "set-but-default-restricted" (a superuser, and the default entry would wait for the password: a reboot
	// needs a person), or "withheld" (the agent's drop-in is there but grub.cfg has no superuser: 10_linux lost --unrestricted, or
	// update-grub has not run since).
	State string `json:"state"`
	// Ours is whether the agent's drop-in is there.
	Ours bool `json:"ours"`
	// Fingerprint is the fingerprint of the hash the drop-in put in grub.cfg (only when it did).
	Fingerprint string `json:"fingerprint,omitempty"`
	// Problem says why the state is not plain "set": titles only.
	Problem string `json:"problem,omitempty"`
}

// section is the drop-in's part of grub.cfg (between update-grub's BEGIN and END lines), or "".
func section(cfg string) string {
	begin := "### BEGIN " + DropIn + " ###"
	i := strings.Index(cfg, begin)
	if i < 0 {
		return ""
	}
	rest := cfg[i+len(begin):]
	if j := strings.Index(rest, "### END "+DropIn+" ###"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// Inspect reads the GRUB password's state from grub.cfg, and whether the agent's drop-in is there.
func Inspect(cfg string, ours bool) State {
	s := State{Ours: ours}
	superusers := false
	for _, raw := range strings.Split(cfg, "\n") {
		if strings.HasPrefix(strings.TrimSpace(raw), "set superusers=") {
			superusers = true
		}
	}
	for _, raw := range strings.Split(section(cfg), "\n") {
		line := strings.TrimSpace(raw)
		if rest, ok := strings.CutPrefix(line, "password_pbkdf2 "+Superuser+" "); ok && pbkdf2Hash.MatchString(rest) {
			s.Fingerprint = Fingerprint(rest)
		}
	}
	switch {
	case superusers:
		v := Verify(cfg)
		if v.DefaultProblem != "" {
			s.State, s.Problem = "set-but-default-restricted", v.DefaultProblem
		} else {
			s.State, s.Problem = "set", v.Problem
		}
	case ours:
		s.State = "withheld"
		if strings.Contains(section(cfg), WithheldMarker) {
			s.Problem = "/etc/grub.d/10_linux no longer marks the Linux entries --unrestricted, so the drop-in set no superuser"
		} else {
			s.Problem = "grub.cfg has no superuser: update-grub has not run since the drop-in was written"
		}
	default:
		s.State = "none"
	}
	return s
}
