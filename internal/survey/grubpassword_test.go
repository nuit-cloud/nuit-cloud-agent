package survey

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/grubpassword"
)

func TestTheSurveySaysWhetherGrubHasAPasswordAndNeverTheHash(t *testing.T) {
	root := t.TempDir()
	// a Raspberry Pi: no GRUB at all
	r := Collect(context.Background(), authSources(root))
	if r.GrubPassword == nil || r.GrubPassword.State != "unsupported" {
		t.Errorf("%+v", r.GrubPassword)
	}

	_ = os.MkdirAll(filepath.Join(root, "etc/grub.d"), 0o755)
	_ = os.MkdirAll(filepath.Join(root, "boot/grub"), 0o755)
	_ = os.WriteFile(filepath.Join(root, grubpassword.Linux), []byte("#!/bin/sh\n"), 0o755)
	cfgPath := filepath.Join(root, grubpassword.Config)
	hash := "grub.pbkdf2.sha512.10000." + strings.Repeat("AB", 64) + "." + strings.Repeat("CD", 64)
	entries := func(mark string) string {
		return "menuentry 'Debian GNU/Linux' --class gnu-linux" + mark + " $menuentry_id_option 'gnulinux-simple-x' {\n}\n"
	}
	ours := "### BEGIN " + grubpassword.DropIn + " ###\nset superusers=\"root\"\npassword_pbkdf2 root " + hash + "\n### END " + grubpassword.DropIn + " ###\n"
	for _, c := range []struct {
		cfg    string
		dropIn bool
		want   string
	}{
		{entries(""), false, "none"},
		{ours + entries(" --unrestricted"), true, "set"},
		{ours + entries(""), true, "set-but-default-restricted"},
		{"### BEGIN " + grubpassword.DropIn + " ###\n" + grubpassword.WithheldMarker + ": 10_linux\n### END " + grubpassword.DropIn + " ###\n" + entries(""), true, "withheld"},
	} {
		_ = os.WriteFile(cfgPath, []byte(c.cfg), 0o600)
		_ = os.Remove(filepath.Join(root, grubpassword.DropIn))
		if c.dropIn {
			_ = os.WriteFile(filepath.Join(root, grubpassword.DropIn), []byte("#!/bin/sh\n"), 0o700)
		}
		r := Collect(context.Background(), authSources(root))
		if r.GrubPassword == nil || r.GrubPassword.State != c.want || r.GrubPassword.Ours != c.dropIn {
			t.Errorf("%s: %+v", c.want, r.GrubPassword)
			continue
		}
		raw, _ := json.Marshal(r)
		if !strings.Contains(string(raw), `"grubPassword":{"state":"`+c.want+`"`) {
			t.Errorf("the report's shape: %s", raw)
		}
		if strings.Contains(string(raw), "ABABAB") || strings.Contains(string(raw), "CDCDCD") {
			t.Errorf("a hash reached the report: %s", raw)
		}
		if c.want == "set" && r.GrubPassword.Fingerprint != grubpassword.Fingerprint(hash) {
			t.Errorf("fingerprint %q", r.GrubPassword.Fingerprint)
		}
	}
}
