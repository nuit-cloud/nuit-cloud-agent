// Package grubpassword sets or removes a GRUB superuser password (nuit-cloud/nuit-cloud#195), so a person at a machine's keyboard cannot
// edit a boot entry (`e`, adding init=/bin/sh), open GRUB's command line (`c`) or boot recovery mode without it, while the machine still
// boots unattended after power cuts, reboots and kernel updates. The platform generates the password, keeps the plaintext only in OpenBao
// and signs a task that carries nothing but its PBKDF2 hash (grub-mkpasswd-pbkdf2's `grub.pbkdf2.sha512.<iterations>.<salt>.<hash>`); the
// agent never sees the password.
//
// How an unattended boot is kept: with a superuser set, GRUB asks for the password before booting any entry that is not marked
// `--unrestricted`. Debian's /etc/grub.d/10_linux writes every Linux entry with the classes in its one `CLASS="…"` line, so the task adds
// `--unrestricted` to that line. The simple entry at the top (the one booted by default) is then unrestricted; the "Advanced options"
// submenu, which holds the older kernels and the recovery-mode entries, is written by 10_linux without CLASS and stays restricted, as do
// firmware setup and any other OS os-prober finds. So the password is needed only to edit, to open the command line, or to go into that
// submenu.
//
//   - set (before writing anything) refuses a machine that is not set up as Debian sets GRUB up: no /etc/grub.d/10_linux (a Raspberry Pi,
//     which boots from its firmware), no single CLASS="…" line, or a 10_linux that does not write its entries with ${CLASS}. Then it adds
//     --unrestricted to the CLASS line, writes the drop-in /etc/grub.d/01_nuit_cloud_password (mode 0700, so only root reads the hash) and
//     runs update-grub. It reads the /boot/grub/grub.cfg that made and confirms the superuser and the hash are in it, the entry GRUB boots by
//     default is reached without the password, every normal Linux entry carries --unrestricted, and no recovery entry can be booted without
//     the password. If any of that does not hold, it puts both files back as they were, runs update-grub again and fails: a machine is never
//     left needing a person to boot.
//   - remove takes the drop-in away, takes back the --unrestricted it added to 10_linux (and only that), runs update-grub and confirms its
//     superuser is gone from grub.cfg.
//
// The drop-in guards itself: whenever update-grub runs (a kernel update, a grub package update), it sets the superuser only while 10_linux
// still marks the Linux entries --unrestricted. If a package update has replaced 10_linux (a conffile) and dropped the mark, the drop-in
// sets no superuser and says so in grub.cfg: the password is withheld rather than a reboot that waits at a prompt. The survey reports that
// state (Inspect), so the platform can ask for it to be put back.
//
// The hash is never printed: not in the task's output, an error or a log. Only a fingerprint (the first 16 hex digits of SHA-256 over the
// hash) is reported, so the platform can tell which of its versions a machine holds.
//
// The agent's service unit has no ProtectSystem or read-only paths (a test in rootconsole holds the unit to that), so the agent writes
// /etc/grub.d and runs update-grub (which writes /boot/grub) directly as its children.
package grubpassword

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Name is the task's name.
const Name = "grub-password"

// Superuser is the GRUB user name the password belongs to (fixed: the platform never names one).
const Superuser = "root"

const (
	// DropIn is the agent's own script in /etc/grub.d, run first by update-grub.
	DropIn = "/etc/grub.d/01_nuit_cloud_password"
	// Linux is Debian's script that writes the Linux entries.
	Linux = "/etc/grub.d/10_linux"
	// Config is the grub.cfg update-grub writes (on UEFI too: the ESP's stub loads it).
	Config = "/boot/grub/grub.cfg"
	// Unrestricted is the option that lets an entry boot without the password.
	Unrestricted = "--unrestricted"
	// WithheldMarker is the comment the drop-in leaves in grub.cfg when it withholds the superuser.
	WithheldMarker = "# nuit-cloud: GRUB password withheld"
	// addedMarker, in the drop-in, says the task added --unrestricted to 10_linux, so remove takes back only what it added.
	addedMarker = "# nuit-cloud-added-unrestricted: yes"
	// MaxHash bounds the hash the agent accepts.
	MaxHash = 512
)

var (
	// pbkdf2Hash is grub-mkpasswd-pbkdf2's output: iterations, a hex salt (16 to 128 bytes) and a 64-byte hex digest. Upper-case hex as
	// that tool writes it; GRUB reads either case, the platform writes upper.
	pbkdf2Hash = regexp.MustCompile(`^grub\.pbkdf2\.sha512\.([0-9]{4,7})\.((?:[0-9A-F]{2}){16,128})\.([0-9A-F]{128})$`)
	// anyHash finds anything shaped like a GRUB PBKDF2 hash in a command's output, so it can be taken out.
	anyHash = regexp.MustCompile(`grub\.pbkdf2\.[A-Za-z0-9.]*`)
	// classLine is 10_linux's one CLASS assignment.
	classLine = regexp.MustCompile(`^CLASS="([^"]*)"$`)
	// classUsed is 10_linux writing an entry with ${CLASS}.
	classUsed = regexp.MustCompile(`menuentry .*\$\{CLASS\}`)
	// guardRule is what the drop-in looks for in 10_linux at every update-grub.
	guardRule = `^CLASS="[^"]*--unrestricted[^"]*"$`
)

// Params are what a grub-password task carries.
type Params struct {
	Action string // set or remove
	Hash   string // set only; never print it
}

// Parse checks a grub-password task's params: exactly {action: "set", hash} with hash a GRUB PBKDF2-SHA512 hash on one line (at least
// 1000 iterations), or exactly {action: "remove"}. Nothing else is accepted. No error names the hash's value.
func Parse(m map[string]any) (Params, error) {
	action, _ := m["action"].(string)
	switch action {
	case "remove":
		for k := range m {
			if k != "action" {
				return Params{}, fmt.Errorf("grub-password remove carries only action, not %q", clip(k))
			}
		}
		return Params{Action: "remove"}, nil
	case "set":
		for k := range m {
			if k != "action" && k != "hash" {
				return Params{}, fmt.Errorf("grub-password set carries only action and hash, not %q", clip(k))
			}
		}
		hash, ok := m["hash"].(string)
		if !ok || hash == "" {
			return Params{}, errors.New("grub-password set needs a hash")
		}
		if len(hash) > MaxHash {
			return Params{}, fmt.Errorf("the hash is longer than %d characters", MaxHash)
		}
		match := pbkdf2Hash.FindStringSubmatch(hash)
		if match == nil {
			return Params{}, errors.New("the hash is not a GRUB PBKDF2-SHA512 hash (grub.pbkdf2.sha512.<iterations>.<salt>.<hash>, upper-case hex) on one line")
		}
		if n, err := strconv.Atoi(match[1]); err != nil || n < 1000 {
			return Params{}, errors.New("the hash has fewer than 1000 iterations")
		}
		return Params{Action: "set", Hash: hash}, nil
	}
	return Params{}, errors.New(`the grub-password action must be "set" or "remove"`)
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40]
	}
	return s
}

// Fingerprint is what may be shown of a hash: "sha256:" and the first 16 hex digits of SHA-256 over it.
func Fingerprint(hash string) string {
	sum := sha256.Sum256([]byte(hash))
	return "sha256:" + hex.EncodeToString(sum[:])[:16]
}

// DropInScript is the drop-in for a hash. added says whether the task added --unrestricted to 10_linux (remove takes it back only then).
func DropInScript(hash string, added bool) string {
	marker := ""
	if added {
		marker = addedMarker + "\n"
	}
	return `#!/bin/sh
# Written by the Nuit Cloud agent's grub-password task (nuit-cloud/nuit-cloud#195). The platform rewrites or removes it: do not edit.
` + marker + `#
# GRUB asks for this superuser's password to edit an entry, open its command line, or boot an entry not marked --unrestricted (the
# Advanced options submenu with recovery mode, firmware setup). The normal Debian entries are marked --unrestricted in 10_linux, so the
# machine boots unattended. If 10_linux has lost that mark (a package update replaced it), no superuser is set: a reboot never waits for
# a password, and the agent's survey reports the password as withheld.
linux="$(dirname "$0")/10_linux"
if [ -x "$linux" ] && grep -Eq '` + guardRule + `' "$linux"; then
cat <<'EOF'
set superusers="` + Superuser + `"
password_pbkdf2 ` + Superuser + ` ` + hash + `
EOF
else
echo "` + WithheldMarker + `: /etc/grub.d/10_linux does not mark the Linux entries --unrestricted"
echo "nuit-cloud: /etc/grub.d/10_linux no longer marks the Linux entries --unrestricted, so no GRUB password is set (the machine still boots unattended)" >&2
fi
`
}

// MarkUnrestricted returns 10_linux with --unrestricted on its CLASS line, and whether it had to be added. It refuses a 10_linux it does
// not recognise: not exactly one CLASS="…" line, or no menuentry written with ${CLASS}.
func MarkUnrestricted(text string) (string, bool, error) {
	lines := strings.Split(text, "\n")
	at := -1
	for i, line := range lines {
		if classLine.MatchString(line) {
			if at >= 0 {
				return "", false, errors.New("/etc/grub.d/10_linux has more than one CLASS=\"…\" line, so it is not clear how its entries are marked")
			}
			at = i
		}
	}
	if at < 0 {
		return "", false, errors.New("/etc/grub.d/10_linux has no CLASS=\"…\" line to mark its entries --unrestricted with")
	}
	if !classUsed.MatchString(text) {
		return "", false, errors.New("/etc/grub.d/10_linux does not write its entries with ${CLASS}, so marking them --unrestricted would not reach grub.cfg")
	}
	classes := classLine.FindStringSubmatch(lines[at])[1]
	for _, w := range strings.Fields(classes) {
		if w == Unrestricted {
			return text, false, nil
		}
	}
	lines[at] = `CLASS="` + strings.TrimSpace(classes+" "+Unrestricted) + `"`
	return strings.Join(lines, "\n"), true, nil
}

// UnmarkUnrestricted takes --unrestricted off 10_linux's CLASS line (when it is there).
func UnmarkUnrestricted(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		m := classLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		var kept []string
		for _, w := range strings.Fields(m[1]) {
			if w != Unrestricted {
				kept = append(kept, w)
			}
		}
		lines[i] = `CLASS="` + strings.Join(kept, " ") + `"`
	}
	return strings.Join(lines, "\n")
}

// Exec runs a program (no shell) and returns what it printed. Injectable so tests touch no real machine.
type Exec func(ctx context.Context, name string, args ...string) (string, error)

func realExec(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

// Grub changes the machine's GRUB password. Its zero value works on the real machine.
type Grub struct {
	Root string // prefix for /etc and /boot ("" on a real machine; tests give a scratch directory)
	Exec Exec
}

// Result is what a grub-password task reports: never the hash.
type Result struct {
	Action string `json:"action"`
	// State is the GRUB password's state afterwards, as the survey reports it (set, none).
	State       string `json:"state"`
	Superuser   string `json:"superuser,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	// DefaultEntry is the title of the entry GRUB boots by default, which boots without the password.
	DefaultEntry string `json:"defaultEntry,omitempty"`
	// Unrestricted and Guarded count the Linux entries that boot without the password and those that need it (recovery mode, and the
	// entries only reached through the restricted Advanced options submenu).
	Unrestricted int `json:"unrestricted"`
	Guarded      int `json:"guarded"`
}

func (g Grub) path(p string) string { return filepath.Join(g.Root, p) }

func (g Grub) exec(ctx context.Context, name string, args ...string) (string, error) {
	if g.Exec != nil {
		return g.Exec(ctx, name, args...)
	}
	return realExec(ctx, name, args...)
}

// scrub takes out of a command's output the hash and anything shaped like one, and bounds it.
func scrub(out, hash string) string {
	if hash != "" {
		out = strings.ReplaceAll(out, hash, "<hash>")
	}
	out = anyHash.ReplaceAllString(out, "<hash>")
	out = strings.TrimSpace(out)
	if len(out) > 512 {
		out = out[:512] + "…"
	}
	return out
}

// Supported says why this machine cannot have a GRUB password, or nil.
func (g Grub) Supported() error {
	if _, err := os.Stat(g.path("/etc/grub.d")); err != nil {
		return errors.New("this machine does not boot with GRUB (no /etc/grub.d; a Raspberry Pi boots from its firmware): nothing was changed")
	}
	if info, err := os.Stat(g.path(Linux)); err != nil || !info.Mode().IsRegular() {
		return errors.New("this machine's GRUB is not set up as Debian sets it up (no /etc/grub.d/10_linux): nothing was changed")
	}
	if _, err := os.Stat(g.path(Config)); err != nil {
		return errors.New("this machine has no /boot/grub/grub.cfg, so it does not boot with Debian's GRUB: nothing was changed")
	}
	return nil
}

// saved is a file as it was, to put back.
type saved struct {
	path   string
	exists bool
	data   []byte
	mode   os.FileMode
}

func (g Grub) save(p string) (saved, error) {
	full := g.path(p)
	info, err := os.Stat(full)
	if errors.Is(err, os.ErrNotExist) {
		return saved{path: full}, nil
	}
	if err != nil {
		return saved{}, err
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return saved{}, err
	}
	return saved{path: full, exists: true, data: data, mode: info.Mode().Perm()}, nil
}

func (s saved) restore() error {
	if !s.exists {
		if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return writeAtomic(s.path, s.data, s.mode)
}

// writeAtomic writes beside the file and renames over it, so update-grub never reads half a script.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".nuit-cloud-new"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (g Grub) updateGrub(ctx context.Context, hash string) error {
	out, err := g.exec(ctx, "update-grub")
	if err != nil {
		msg := "update-grub failed: " + scrub(err.Error(), hash)
		if o := scrub(out, hash); o != "" {
			msg += ": " + o
		}
		return errors.New(msg)
	}
	return nil
}

func (g Grub) readConfig() (string, error) {
	raw, err := os.ReadFile(g.path(Config))
	if err != nil {
		return "", fmt.Errorf("could not read /boot/grub/grub.cfg to confirm: %w", err)
	}
	return string(raw), nil
}

// Set gives GRUB the superuser with the hash, leaving the default and normal Linux entries unrestricted, and confirms it from grub.cfg. On
// any failure after the first write it puts the files back and runs update-grub again.
func (g Grub) Set(ctx context.Context, p Params) (Result, error) {
	if p.Action != "set" || p.Hash == "" {
		return Result{}, errors.New("not a set")
	}
	if err := g.Supported(); err != nil {
		return Result{}, err
	}
	linux, err := g.save(Linux)
	if err != nil {
		return Result{}, fmt.Errorf("could not read /etc/grub.d/10_linux: %w: nothing was changed", err)
	}
	dropIn, err := g.save(DropIn)
	if err != nil {
		return Result{}, fmt.Errorf("could not read the current drop-in: %w: nothing was changed", err)
	}
	marked, added, err := MarkUnrestricted(string(linux.data))
	if err != nil {
		return Result{}, fmt.Errorf("%w: nothing was changed", err)
	}
	// a rotation keeps the record that --unrestricted was the agent's, so remove still takes it back
	added = added || bytes.Contains(dropIn.data, []byte(addedMarker))

	rollback := func(why error) (Result, error) {
		errs := []string{}
		if err := linux.restore(); err != nil {
			errs = append(errs, "10_linux: "+err.Error())
		}
		if err := dropIn.restore(); err != nil {
			errs = append(errs, "the drop-in: "+err.Error())
		}
		if err := g.updateGrub(ctx, p.Hash); err != nil {
			errs = append(errs, err.Error())
		} else if cfg, err := g.readConfig(); err == nil && Inspect(cfg, dropIn.exists).State == "set-but-default-restricted" {
			// what was there before would itself stop an unattended boot: take the drop-in away rather than leave that
			if err := os.Remove(g.path(DropIn)); err == nil {
				if err := g.updateGrub(ctx, p.Hash); err != nil {
					errs = append(errs, err.Error())
				}
			}
		}
		msg := scrub(why.Error(), p.Hash) + ": put back as it was"
		if len(errs) > 0 {
			msg += ", but putting it back went wrong (" + scrub(strings.Join(errs, "; "), p.Hash) + "): look at the machine before it next reboots"
		}
		return Result{}, errors.New(msg)
	}

	if marked != string(linux.data) {
		if err := writeAtomic(linux.path, []byte(marked), linux.mode); err != nil {
			return rollback(fmt.Errorf("could not mark 10_linux's entries --unrestricted: %w", err))
		}
	}
	if err := writeAtomic(dropIn.path, []byte(DropInScript(p.Hash, added)), 0o700); err != nil {
		return rollback(fmt.Errorf("could not write the drop-in: %w", err))
	}
	if err := g.updateGrub(ctx, p.Hash); err != nil {
		return rollback(err)
	}
	cfg, err := g.readConfig()
	if err != nil {
		return rollback(err)
	}
	if !strings.Contains(cfg, "\nset superusers=\""+Superuser+"\"\n") || !strings.Contains(cfg, "\npassword_pbkdf2 "+Superuser+" "+p.Hash+"\n") {
		return rollback(errors.New("update-grub finished but grub.cfg does not hold the superuser and the password"))
	}
	v := Verify(cfg)
	if v.Problem != "" {
		return rollback(errors.New(v.Problem))
	}
	return Result{Action: "set", State: "set", Superuser: Superuser, Fingerprint: Fingerprint(p.Hash), DefaultEntry: v.DefaultEntry, Unrestricted: v.Unrestricted, Guarded: v.Guarded}, nil
}

// Remove takes the GRUB password away: the drop-in, and the --unrestricted it added to 10_linux. A machine with neither is left alone.
func (g Grub) Remove(ctx context.Context) (Result, error) {
	if err := g.Supported(); err != nil {
		return Result{}, err
	}
	dropIn, err := g.save(DropIn)
	if err != nil {
		return Result{}, fmt.Errorf("could not read the drop-in: %w", err)
	}
	if !dropIn.exists {
		cfg, err := g.readConfig()
		if err != nil {
			return Result{}, err
		}
		return Result{Action: "remove", State: Inspect(cfg, false).State}, nil
	}
	var linux saved
	unmarked := false
	if bytes.Contains(dropIn.data, []byte(addedMarker)) {
		if linux, err = g.save(Linux); err != nil {
			return Result{}, fmt.Errorf("could not read /etc/grub.d/10_linux: %w", err)
		}
		if text := UnmarkUnrestricted(string(linux.data)); text != string(linux.data) {
			if err := writeAtomic(linux.path, []byte(text), linux.mode); err != nil {
				return Result{}, fmt.Errorf("could not take --unrestricted back off 10_linux: %w: nothing was changed", err)
			}
			unmarked = true
		}
	}
	if err := os.Remove(dropIn.path); err != nil {
		return Result{}, fmt.Errorf("could not remove the drop-in: %w", err)
	}
	if err := g.updateGrub(ctx, ""); err != nil {
		return Result{}, err
	}
	cfg, err := g.readConfig()
	if err != nil {
		return Result{}, err
	}
	if strings.Contains(cfg, "### BEGIN "+DropIn+" ###") {
		return Result{}, errors.New("update-grub finished but grub.cfg still holds the drop-in's section")
	}
	state := Inspect(cfg, false)
	if state.State == "set-but-default-restricted" && unmarked {
		// another superuser is set elsewhere (40_custom, say): the entries keep --unrestricted, so a reboot still needs nobody
		if err := linux.restore(); err != nil {
			return Result{}, fmt.Errorf("removed, but another GRUB superuser is set and putting --unrestricted back on 10_linux failed (%w): look at the machine before it next reboots", err)
		}
		if err := g.updateGrub(ctx, ""); err != nil {
			return Result{}, err
		}
		if cfg, err = g.readConfig(); err != nil {
			return Result{}, err
		}
		state = Inspect(cfg, false)
	}
	if state.State == "set-but-default-restricted" {
		return Result{}, errors.New("the platform's GRUB password is removed, but another GRUB superuser is set and the default entry asks for it: " + state.Problem)
	}
	return Result{Action: "remove", State: state.State}, nil
}
