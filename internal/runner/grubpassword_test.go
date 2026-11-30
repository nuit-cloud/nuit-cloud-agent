package runner

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/grubpassword"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/taskverify"
)

var grubHash = "grub.pbkdf2.sha512.10000." + strings.Repeat("5A", 64) + "." + strings.Repeat("C3", 64)

const grubLinux = "#! /bin/sh\nCLASS=\"--class gnu-linux --class gnu --class os\"\necho \"menuentry '$title' ${CLASS} \\$menuentry_id_option 'x' {\"\n"

// grubRunner has a scratch /etc/grub.d and a stand-in update-grub that writes a Debian-shaped grub.cfg from them.
func grubRunner(t *testing.T) (Runner, *[]string, string) {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"etc/grub.d", "boot/grub"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(root, grubpassword.Linux), []byte(grubLinux), 0o755)
	cfg := filepath.Join(root, grubpassword.Config)
	_ = os.WriteFile(cfg, []byte("set default=\"0\"\n"), 0o600)
	var calls []string
	exec := func(_ context.Context, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		linux, _ := os.ReadFile(filepath.Join(root, grubpassword.Linux))
		unrestricted := ""
		if strings.Contains(string(linux), "--unrestricted") {
			unrestricted = " --unrestricted"
		}
		text := "set default=\"0\"\n"
		if drop, err := os.ReadFile(filepath.Join(root, grubpassword.DropIn)); err == nil && unrestricted != "" {
			hash := strings.Fields(string(drop)[strings.Index(string(drop), "password_pbkdf2 "):])[2]
			text += "### BEGIN " + grubpassword.DropIn + " ###\nset superusers=\"root\"\npassword_pbkdf2 root " + hash + "\n### END " + grubpassword.DropIn + " ###\n"
		}
		text += "menuentry 'Debian GNU/Linux' --class debian --class gnu-linux" + unrestricted + " $menuentry_id_option 'gnulinux-simple-x' {\n}\n"
		text += "submenu 'Advanced options for Debian GNU/Linux' $menuentry_id_option 'gnulinux-advanced-x' {\n\tmenuentry 'Debian GNU/Linux, with Linux 6.1 (recovery mode)' --class gnu-linux" + unrestricted + " $menuentry_id_option 'gnulinux-6.1-recovery-x' {\n\t}\n}\n"
		return "", os.WriteFile(cfg, []byte(text), 0o600)
	}
	r := newRunner()
	r.Grub = grubpassword.Grub{Root: root, Exec: exec}
	return r, &calls, root
}

func grubTask(params map[string]any) *taskverify.Task {
	return &taskverify.Task{Name: "grub-password", TimeoutSeconds: 300, Params: params}
}

func TestGrubPasswordSetsAndRemovesAndNeverReportsTheHash(t *testing.T) {
	r, calls, root := grubRunner(t)
	rep := r.Run(context.Background(), grubTask(map[string]any{"action": "set", "hash": grubHash}))
	if rep.Status != "done" || *rep.ExitCode != 0 || !strings.HasPrefix(rep.Output, "the GRUB password is set (user root, "+grubpassword.Fingerprint(grubHash)+")") {
		t.Fatalf("%+v", rep)
	}
	res := rep.Result.(grubpassword.Result)
	if res.State != "set" || res.Unrestricted != 1 || res.Guarded != 1 {
		t.Errorf("%+v", res)
	}
	raw, _ := json.Marshal(rep)
	if strings.Contains(string(raw), "5A5A5A") || strings.Contains(string(raw), "C3C3C3") {
		t.Errorf("the hash reached the report: %s", raw)
	}
	if len(*calls) != 1 || (*calls)[0] != "update-grub " {
		t.Errorf("calls %q", *calls)
	}

	rep = r.Run(context.Background(), grubTask(map[string]any{"action": "remove"}))
	if rep.Status != "done" || rep.Output != "the platform's GRUB password is removed (GRUB password: none)" {
		t.Errorf("%+v", rep)
	}
	if raw, _ := os.ReadFile(filepath.Join(root, grubpassword.Linux)); string(raw) != grubLinux {
		t.Errorf("10_linux: %s", raw)
	}
}

func TestAHostileGrubPasswordTaskChangesNothing(t *testing.T) {
	r, calls, root := grubRunner(t)
	for _, p := range []map[string]any{
		{"action": "set", "hash": "correct horse battery staple"},
		{"action": "set", "hash": grubHash + "\nset superusers=\"\""},
		{"action": "set", "hash": grubHash, "user": "admin"},
		{"action": "set", "hash": grubHash, "path": "/etc/passwd"},
		{"action": "remove", "path": "/etc/grub.d/10_linux"},
		{"action": "run", "command": "update-grub"},
		{},
	} {
		rep := r.Run(context.Background(), grubTask(p))
		if rep.Status != "failed" {
			t.Errorf("%q was accepted: %+v", p, rep)
		}
		if strings.Contains(rep.Output, "horse") || strings.Contains(rep.Output, "5A5A5A") {
			t.Errorf("the refusal repeats the value: %s", rep.Output)
		}
	}
	if len(*calls) != 0 {
		t.Errorf("the machine was touched: %q", *calls)
	}
	if _, err := os.Stat(filepath.Join(root, grubpassword.DropIn)); err == nil {
		t.Error("the drop-in was written")
	}
	found := false
	for _, n := range r.Names() {
		found = found || n == "grub-password"
	}
	if !found {
		t.Error("grub-password is not in the catalog")
	}
}
