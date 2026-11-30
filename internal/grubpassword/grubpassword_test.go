package grubpassword

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A hash as grub-mkpasswd-pbkdf2 writes it (for a password nobody uses).
var (
	salt     = strings.Repeat("A1B2C3D4", 16)
	digest   = strings.Repeat("0F1E2D3C", 16)
	testHash = "grub.pbkdf2.sha512.10000." + salt + "." + digest
	other    = "grub.pbkdf2.sha512.10000." + strings.Repeat("99", 64) + "." + strings.Repeat("77", 64)
)

// debian10Linux is the part of Debian's /etc/grub.d/10_linux that matters here: the CLASS line, the distributor's indented second one,
// and the menuentry lines written with ${CLASS}.
const debian10Linux = `#! /bin/sh
set -e

prefix="/usr"
. "$pkgdatadir/grub-mkconfig_lib"

CLASS="--class gnu-linux --class gnu --class os"
SUPPORTED_INITS="sysvinit:/lib/sysvinit/init systemd:/lib/systemd/systemd upstart:/sbin/upstart"

if [ "x${GRUB_DISTRIBUTOR}" = "x" ] ; then
  OS=GNU/Linux
else
  OS="${GRUB_DISTRIBUTOR} GNU/Linux"
  CLASS="--class $(echo ${GRUB_DISTRIBUTOR} | tr 'A-Z' 'a-z' | cut -d' ' -f1|LC_ALL=C sed 's,[^[:alnum:]_],_,g') ${CLASS}"
fi

linux_entry ()
{
  if [ x$type != xsimple ] ; then
      echo "menuentry '$(echo "$title" | grub_quote)' ${CLASS} \$menuentry_id_option 'gnulinux-$version-$type-$boot_device_id' {" | sed "s/^/$submenu_indentation/"
  else
      echo "menuentry '$(echo "$os" | grub_quote)' ${CLASS} \$menuentry_id_option 'gnulinux-simple-$boot_device_id' {" | sed "s/^/$submenu_indentation/"
  fi
}
`

// machine is a scratch root laid out as a stick-installed Debian machine, and a stand-in update-grub that writes grub.cfg as Debian's
// would from it: it really runs the drop-in with /bin/sh (so the drop-in's own guard is tested), and writes the Linux entries with the
// classes 10_linux's CLASS line has. defaultEntry is what /etc/default/grub's GRUB_DEFAULT would make it; flat is GRUB_DISABLE_SUBMENU.
type machine struct {
	root         string
	defaultEntry string
	flat         bool
	failNext     bool
	calls        int
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc/grub.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "boot/grub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, Linux), []byte(debian10Linux), 0o755); err != nil {
		t.Fatal(err)
	}
	m := &machine{root: root, defaultEntry: "0"}
	if _, err := m.exec(context.Background(), "update-grub"); err != nil {
		t.Fatal(err)
	}
	m.calls = 0
	return m
}

func (m *machine) grub() Grub { return Grub{Root: m.root, Exec: m.exec} }

var classOf = regexp.MustCompile(`(?m)^CLASS="([^"]*)"$`)

func (m *machine) exec(_ context.Context, name string, args ...string) (string, error) {
	m.calls++
	if name != "update-grub" || len(args) != 0 {
		return "", errors.New("unexpected command " + name)
	}
	if m.failNext {
		m.failNext = false
		return "/usr/sbin/grub-mkconfig: line 1: something printed " + testHash, errors.New("exit status 1")
	}
	var b strings.Builder
	b.WriteString("### BEGIN /etc/grub.d/00_header ###\nif [ -s $prefix/grubenv ]; then\n  load_env\nfi\nif [ \"${next_entry}\" ] ; then\n   set default=\"${next_entry}\"\n   set next_entry=\n   save_env next_entry\n   set boot_once=true\nelse\n   set default=\"" + m.defaultEntry + "\"\nfi\nfunction load_video {\n  insmod all_video\n}\n### END /etc/grub.d/00_header ###\n")
	dropIn := filepath.Join(m.root, DropIn)
	if info, err := os.Stat(dropIn); err == nil && info.Mode()&0o100 != 0 {
		out, err := exec.Command("/bin/sh", dropIn).Output()
		if err != nil {
			return "", err
		}
		b.WriteString("### BEGIN " + DropIn + " ###\n" + string(out) + "### END " + DropIn + " ###\n")
	}
	text, err := os.ReadFile(filepath.Join(m.root, Linux))
	if err != nil {
		return "", err
	}
	class := "--class debian " + classOf.FindStringSubmatch(string(text))[1]
	b.WriteString("### BEGIN /etc/grub.d/10_linux ###\n")
	b.WriteString("menuentry 'Debian GNU/Linux' " + class + " $menuentry_id_option 'gnulinux-simple-abc' {\n\tload_video\n\tlinux\t/boot/vmlinuz-6.1.0-18-amd64 root=UUID=abc ro quiet\n}\n")
	indent := ""
	if !m.flat {
		b.WriteString("submenu 'Advanced options for Debian GNU/Linux' $menuentry_id_option 'gnulinux-advanced-abc' {\n")
		indent = "\t"
	}
	for _, k := range []string{"6.1.0-18-amd64", "6.1.0-17-amd64"} {
		b.WriteString(indent + "menuentry 'Debian GNU/Linux, with Linux " + k + "' " + class + " $menuentry_id_option 'gnulinux-" + k + "-advanced-abc' {\n" + indent + "\tlinux\t/boot/vmlinuz-" + k + "\n" + indent + "}\n")
		b.WriteString(indent + "menuentry 'Debian GNU/Linux, with Linux " + k + " (recovery mode)' " + class + " $menuentry_id_option 'gnulinux-" + k + "-recovery-abc' {\n" + indent + "\tlinux\t/boot/vmlinuz-" + k + " single\n" + indent + "}\n")
	}
	if !m.flat {
		b.WriteString("}\n")
	}
	b.WriteString("### END /etc/grub.d/10_linux ###\n### BEGIN /etc/grub.d/30_uefi-firmware ###\nmenuentry 'UEFI Firmware Settings' $menuentry_id_option 'uefi-firmware' {\n\tfwsetup\n}\n### END /etc/grub.d/30_uefi-firmware ###\n")
	_ = os.Remove(filepath.Join(m.root, Config))
	return "Generating grub configuration file ...\ndone\n", os.WriteFile(filepath.Join(m.root, Config), []byte(b.String()), 0o400)
}

func (m *machine) read(t *testing.T, p string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(m.root, p))
	if err != nil {
		return ""
	}
	return string(raw)
}

func noHash(t *testing.T, what string, v any) {
	t.Helper()
	raw, _ := json.Marshal(v)
	s := string(raw) + what
	if strings.Contains(s, salt) || strings.Contains(s, digest) || strings.Contains(s, "A1B2C3D4") || strings.Contains(s, "grub.pbkdf2.sha512.10000.") {
		t.Errorf("the hash was printed: %s", s)
	}
}

func TestParseTakesOnlyAHashOrARemove(t *testing.T) {
	if p, err := Parse(map[string]any{"action": "set", "hash": testHash}); err != nil || p.Hash != testHash {
		t.Errorf("%v %v", p, err)
	}
	if p, err := Parse(map[string]any{"action": "remove"}); err != nil || p.Action != "remove" {
		t.Errorf("%v %v", p, err)
	}
	for _, m := range []map[string]any{
		{"action": "set", "hash": "correct horse battery staple"},
		{"action": "set", "hash": testHash + "\npassword_pbkdf2 root " + testHash},
		{"action": "set", "hash": strings.ToLower(testHash)},
		{"action": "set", "hash": "grub.pbkdf2.sha512.999." + salt + "." + digest},
		{"action": "set", "hash": "grub.pbkdf2.sha512.10000." + salt + "." + digest + "0"},
		{"action": "set", "hash": "grub.pbkdf2.sha256.10000." + salt + "." + digest},
		{"action": "set", "hash": testHash, "user": "admin"},
		{"action": "set", "hash": ""},
		{"action": "set", "hash": 42},
		{"action": "remove", "hash": testHash},
		{"action": "lock"},
		{},
	} {
		p, err := Parse(m)
		if err == nil {
			t.Errorf("%v was accepted: %v", m, p)
			continue
		}
		noHash(t, err.Error(), nil)
		if strings.Contains(err.Error(), "horse") {
			t.Errorf("the refusal repeats the value: %v", err)
		}
	}
}

func TestMarkUnrestrictedChangesOnlyTheClassLineAndRefusesWhatItDoesNotKnow(t *testing.T) {
	marked, added, err := MarkUnrestricted(debian10Linux)
	if err != nil || !added {
		t.Fatalf("%v %v", added, err)
	}
	if !strings.Contains(marked, "\nCLASS=\"--class gnu-linux --class gnu --class os --unrestricted\"\n") {
		t.Errorf("%s", marked)
	}
	if strings.Replace(marked, " --unrestricted\"", "\"", 1) != debian10Linux {
		t.Error("something else changed")
	}
	if again, added, err := MarkUnrestricted(marked); err != nil || added || again != marked {
		t.Errorf("not idempotent: %v %v", added, err)
	}
	if UnmarkUnrestricted(marked) != debian10Linux {
		t.Error("unmark does not give back the original")
	}
	for name, text := range map[string]string{
		"no class":  strings.Replace(debian10Linux, "\nCLASS=", "\nKLASS=", 1),
		"two class": debian10Linux + "\nCLASS=\"--class other\"\n",
		"unused":    strings.ReplaceAll(debian10Linux, "${CLASS}", "--class os"),
	} {
		if _, _, err := MarkUnrestricted(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSetLeavesTheDefaultEntryUnrestrictedAndRecoveryGuarded(t *testing.T) {
	m := newMachine(t)
	res, err := m.grub().Set(context.Background(), Params{Action: "set", Hash: testHash})
	if err != nil {
		t.Fatal(err)
	}
	if res.State != "set" || res.Superuser != "root" || res.Fingerprint != Fingerprint(testHash) || res.DefaultEntry != "Debian GNU/Linux" || res.Unrestricted != 1 || res.Guarded != 4 {
		t.Errorf("%+v", res)
	}
	noHash(t, "", res)
	if m.calls != 1 {
		t.Errorf("update-grub ran %d times", m.calls)
	}
	cfg := m.read(t, Config)
	if !strings.Contains(cfg, "\nset superusers=\"root\"\npassword_pbkdf2 root "+testHash+"\n") {
		t.Errorf("no superuser:\n%s", cfg)
	}
	if !strings.Contains(cfg, "menuentry 'Debian GNU/Linux' --class debian --class gnu-linux --class gnu --class os --unrestricted ") {
		t.Errorf("the default entry is not unrestricted:\n%s", cfg)
	}
	if strings.Contains(cfg, "submenu 'Advanced options for Debian GNU/Linux' --unrestricted") || strings.Contains(cfg, "'UEFI Firmware Settings' --unrestricted") {
		t.Error("the submenu or firmware setup was opened")
	}
	if info, err := os.Stat(filepath.Join(m.root, DropIn)); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("drop-in: %v %v", info, err)
	}
	if v := Verify(cfg); v.Problem != "" {
		t.Errorf("%+v", v)
	}
	if s := Inspect(cfg, true); s.State != "set" || !s.Ours || s.Fingerprint != Fingerprint(testHash) {
		t.Errorf("%+v", s)
	}

	// a rotation replaces the hash and still knows the mark is the agent's, so a remove puts 10_linux back as it was
	if _, err := m.grub().Set(context.Background(), Params{Action: "set", Hash: other}); err != nil {
		t.Fatal(err)
	}
	if cfg := m.read(t, Config); strings.Contains(cfg, testHash) || !strings.Contains(cfg, other) {
		t.Error("the rotation did not replace the hash")
	}
	res, err = m.grub().Remove(context.Background())
	if err != nil || res.State != "none" {
		t.Fatalf("%+v %v", res, err)
	}
	if m.read(t, Linux) != debian10Linux {
		t.Error("10_linux is not back as it was")
	}
	if _, err := os.Stat(filepath.Join(m.root, DropIn)); !errors.Is(err, os.ErrNotExist) {
		t.Error("the drop-in is still there")
	}
	if cfg := m.read(t, Config); strings.Contains(cfg, "superusers") || strings.Contains(cfg, "password_pbkdf2") {
		t.Errorf("still a superuser:\n%s", cfg)
	}

	// removing again changes nothing and runs nothing
	m.calls = 0
	if res, err := m.grub().Remove(context.Background()); err != nil || res.State != "none" || m.calls != 0 {
		t.Errorf("%+v %v %d", res, err, m.calls)
	}
}

func TestSetKeepsAMarkThatWasAlreadyThere(t *testing.T) {
	m := newMachine(t)
	marked, _, _ := MarkUnrestricted(debian10Linux)
	_ = os.WriteFile(filepath.Join(m.root, Linux), []byte(marked), 0o755)
	if _, err := m.grub().Set(context.Background(), Params{Action: "set", Hash: testHash}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.grub().Remove(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m.read(t, Linux) != marked {
		t.Error("remove took away a mark the agent did not add")
	}
}

func TestSetRollsBackRatherThanLeaveADefaultThatAsksForThePassword(t *testing.T) {
	for name, set := range map[string]func(*machine){
		"default in the submenu":    func(m *machine) { m.defaultEntry = "1>0" },
		"default is the firmware":   func(m *machine) { m.defaultEntry = "uefi-firmware" },
		"saved default":             func(m *machine) { m.defaultEntry = "${saved_entry}" },
		"recovery not in a submenu": func(m *machine) { m.flat = true },
		"update-grub fails":         func(m *machine) { m.failNext = true },
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			set(m)
			fail := m.failNext
			m.failNext = false
			if _, err := m.exec(context.Background(), "update-grub"); err != nil {
				t.Fatal(err)
			}
			m.failNext = fail
			before := m.read(t, Config)
			_, err := m.grub().Set(context.Background(), Params{Action: "set", Hash: testHash})
			if err == nil || !strings.Contains(err.Error(), "put back as it was") {
				t.Fatalf("%v", err)
			}
			noHash(t, err.Error(), nil)
			if m.read(t, Linux) != debian10Linux {
				t.Error("10_linux is not back as it was")
			}
			if _, err := os.Stat(filepath.Join(m.root, DropIn)); !errors.Is(err, os.ErrNotExist) {
				t.Error("the drop-in is still there")
			}
			if after := m.read(t, Config); strings.Contains(after, "superusers") || after != before {
				t.Errorf("grub.cfg is not back as it was:\n%s", after)
			}
		})
	}
}

func TestSetRefusesAMachineWithoutDebiansGrubAndWritesNothing(t *testing.T) {
	m := newMachine(t)
	_ = os.RemoveAll(filepath.Join(m.root, "etc/grub.d"))
	_, err := m.grub().Set(context.Background(), Params{Action: "set", Hash: testHash})
	if err == nil || !strings.Contains(err.Error(), "does not boot with GRUB") || !strings.Contains(err.Error(), "Raspberry Pi") {
		t.Errorf("%v", err)
	}
	if _, err := m.grub().Remove(context.Background()); err == nil {
		t.Error("remove on a Pi was accepted")
	}

	m = newMachine(t)
	_ = os.WriteFile(filepath.Join(m.root, Linux), []byte(strings.ReplaceAll(debian10Linux, "${CLASS}", "--class os")), 0o755)
	_, err = m.grub().Set(context.Background(), Params{Action: "set", Hash: testHash})
	if err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Errorf("%v", err)
	}
	if m.calls != 0 {
		t.Error("update-grub ran")
	}
	if _, err := os.Stat(filepath.Join(m.root, DropIn)); !errors.Is(err, os.ErrNotExist) {
		t.Error("the drop-in was written")
	}
}

// A grub package update replaces 10_linux (a conffile) with Debian's own and runs update-grub: the drop-in then withholds the superuser,
// so the machine still boots unattended, and the survey says the password is withheld.
func TestAPackageUpdateThatResets10LinuxWithholdsThePasswordInsteadOfStoppingTheBoot(t *testing.T) {
	m := newMachine(t)
	if _, err := m.grub().Set(context.Background(), Params{Action: "set", Hash: testHash}); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(m.root, Linux), []byte(debian10Linux), 0o755) // the package's own copy
	if _, err := m.exec(context.Background(), "update-grub"); err != nil {
		t.Fatal(err)
	}
	cfg := m.read(t, Config)
	if strings.Contains(cfg, "superusers") || strings.Contains(cfg, "password_pbkdf2") || !strings.Contains(cfg, WithheldMarker) {
		t.Errorf("the superuser was not withheld:\n%s", cfg)
	}
	s := Inspect(cfg, true)
	if s.State != "withheld" || !strings.Contains(s.Problem, "no longer marks") {
		t.Errorf("%+v", s)
	}
	// putting it back (the platform's re-apply is the same set) works
	if res, err := m.grub().Set(context.Background(), Params{Action: "set", Hash: testHash}); err != nil || res.State != "set" {
		t.Errorf("%+v %v", res, err)
	}
}

func TestInspectSaysWhenSomeoneElsesSuperuserStopsTheBoot(t *testing.T) {
	m := newMachine(t)
	cfg := m.read(t, Config)
	if s := Inspect(cfg, false); s.State != "none" {
		t.Errorf("%+v", s)
	}
	cfg = strings.Replace(cfg, "### BEGIN /etc/grub.d/10_linux ###\n", "### BEGIN /etc/grub.d/10_linux ###\nset superusers=\"admin\"\npassword admin plaintext\n", 1)
	s := Inspect(cfg, false)
	if s.State != "set-but-default-restricted" || !strings.Contains(s.Problem, "Debian GNU/Linux") || s.Fingerprint != "" {
		t.Errorf("%+v", s)
	}
	if s := Inspect(m.read(t, Config), true); s.State != "withheld" {
		t.Errorf("%+v", s)
	}
}

func TestDropInScriptHoldsTheGuard(t *testing.T) {
	s := DropInScript(testHash, true)
	if !strings.HasPrefix(s, "#!/bin/sh\n") || !strings.Contains(s, addedMarker) || !strings.Contains(s, "grep -Eq '"+guardRule+"'") {
		t.Errorf("%s", s)
	}
	if strings.Contains(DropInScript(testHash, false), addedMarker) {
		t.Error("marker without added")
	}
}

func TestParseMenuReadsQuotedTitlesAndNesting(t *testing.T) {
	top := ParseMenu("function f {\n  x\n}\nmenuentry 'It'\\''s \"here\"' --class gnu-linux --unrestricted --id 'one' {\n}\nsubmenu 'S' $menuentry_id_option 's' {\n\tmenuentry 'In' --class gnu-linux --unrestricted {\n\t}\n}\n")
	if len(top) != 2 || top[0].Title != `It's "here"` || top[0].ID != "one" || !top[0].Unrestricted || !top[0].Linux() {
		t.Fatalf("%+v", top)
	}
	if len(top[1].Children) != 1 || top[1].Children[0].Parent != top[1] || top[1].Children[0].Open() {
		t.Errorf("%+v", top[1])
	}
	if e := resolve(top, "s>0"); e == nil || e.Title != "In" {
		t.Errorf("%v", e)
	}
	if e := resolve(top, "1"); e != nil {
		t.Error("a submenu resolved as an entry")
	}
}
