// Package ocisaascerts is the oci-saas-certificates task (nuit-cloud/nuit-cloud#8, nuit-cloud/oci-saas#222): on a Nuit Container Service node,
// it puts the platform's renewed signing certificates, or the keys files of a root rotation, in place with the pinned oci-saas bundle's own
// installer, and reports the node's trust status afterwards.
//
// The behaviour is fixed. The task names one of two actions and carries the public files that action takes, by name from a closed list; the
// agent runs exactly
//
//	<bundle>/packaging/dedicated/install.sh --renew-certificates|--trust-keys <files dir> --bin <bundle>/bin
//
// with no shell and a clean environment, and then the bundle's `guest-artifacts trust status` for the artifacts keys and for the policy keys.
// Nothing from the task reaches a command line except through those fixed arguments: the action picks one of two flags, and the files are
// written by the agent under names it chose from its own list. The bundle is the one the runtime install uses: downloaded from the platform,
// checked against the SHA-256 in the signed task, and its artifacts.pub must name the root whose fingerprint the task pins (as the
// oci_saas_runtime feature checks in internal/profiles/bootstrap/features.sh).
//
// install.sh checks every file before it changes anything (a certificate must be issued by a listed root, valid now and for the installed
// key; new keys files must still verify what is installed), so a refusal leaves the node as it was and the task may be tried again. No private
// key is ever carried: the files are certificates, their signatures and public keys files.
package ocisaascerts

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/profiles"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/runtimeinstall"
)

// Name is the task's name in the catalog.
const Name = "oci-saas-certificates"

const (
	// MaxFileBytes bounds each file the task carries, decoded (a certificate or keys file is well under a kilobyte).
	MaxFileBytes = 64 << 10
	// MaxInstallerOutput bounds the installer's output in the result.
	MaxInstallerOutput = 16 << 10
	// MaxStatusOutput bounds each trust status in the result.
	MaxStatusOutput = 8 << 10
	// maxUnpacked bounds what the bundle may unpack to.
	maxUnpacked = 4 << 30
	// maxCaptured bounds what is read of a program's output before it is cut down for the result.
	maxCaptured = 1 << 20
)

// InstalledRecord is the file the runtime install writes with the SHA-256 of the bundle it came from: no record, no installed runtime.
const InstalledRecord = "/etc/oci-saas/installed-bundle"

// The files the node's trust status is read from (install.sh's own paths).
const (
	ArtifactsKeys    = "/etc/oci-saas/artifacts.pub"
	ArtifactsCert    = "/etc/oci-saas/artifacts/signer.json"
	ArtifactsCertSig = "/etc/oci-saas/artifacts/signer.sig"
	PolicyKeys       = "/etc/oci-saas/policy.pub"
	PolicyCert       = "/var/lib/oci-saas/policy/policy.json.cert"
	PolicyCertSig    = "/var/lib/oci-saas/policy/policy.json.cert.sig"
)

// Files is the closed list of file names each action takes: all of them, and no others.
var Files = map[string][]string{
	"renew-certificates": {"signer.json", "signer.sig", "policy-signer.json", "policy-signer.sig"},
	"trust-keys":         {"artifacts.pub", "policy.pub"},
}

// Params are what an oci-saas-certificates task carries.
type Params struct {
	Action  string
	Files   map[string][]byte
	Runtime runtimeinstall.Params
}

// Parse checks the task's params: exactly action, files and runtime. action is renew-certificates or trust-keys; files holds exactly that
// action's names, each standard base64 of 1 byte to 64 KiB; runtime is the profile-apply runtime object (runtimeinstall.ParseParams). No
// error repeats a file's contents.
func Parse(m map[string]any) (Params, error) {
	for k := range m {
		if k != "action" && k != "files" && k != "runtime" {
			return Params{}, fmt.Errorf("%s carries only action, files and runtime, not %q", Name, clip(k))
		}
	}
	action, _ := m["action"].(string)
	names, ok := Files[action]
	if !ok {
		return Params{}, errors.New(`the action must be "renew-certificates" or "trust-keys"`)
	}
	raw, ok := m["files"].(map[string]any)
	if !ok {
		return Params{}, errors.New("files must be an object of file name to base64 contents")
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	files := map[string][]byte{}
	for name, v := range raw {
		if !want[name] {
			return Params{}, fmt.Errorf("%s takes only %s, not %q", action, strings.Join(names, ", "), clip(name))
		}
		s, ok := v.(string)
		if !ok {
			return Params{}, fmt.Errorf("%s is not a base64 string", name)
		}
		if len(s) > base64.StdEncoding.EncodedLen(MaxFileBytes) {
			return Params{}, fmt.Errorf("%s is larger than %d bytes", name, MaxFileBytes)
		}
		b, err := base64.StdEncoding.Strict().DecodeString(s)
		if err != nil {
			return Params{}, fmt.Errorf("%s is not standard base64", name)
		}
		if len(b) == 0 || len(b) > MaxFileBytes {
			return Params{}, fmt.Errorf("%s must be 1 to %d bytes", name, MaxFileBytes)
		}
		files[name] = b
	}
	for _, n := range names {
		if _, ok := files[n]; !ok {
			return Params{}, fmt.Errorf("%s needs %s; %s is missing", action, strings.Join(names, ", "), n)
		}
	}
	rt, ok := m["runtime"].(map[string]any)
	if !ok {
		return Params{}, errors.New("runtime must be the pinned runtime's parameters")
	}
	p, err := runtimeinstall.ParseParams(rt)
	if err != nil {
		return Params{}, err
	}
	return Params{Action: action, Files: files, Runtime: p}, nil
}

// clip shortens a value from the task for an error message.
func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

// BundleStager downloads the pinned bundle and checks its SHA-256 (runtimeinstall.Stager).
type BundleStager interface {
	StageBundle(ctx context.Context, p runtimeinstall.Params) (bundle string, cleanup func(), err error)
}

// Exec runs a program directly (no shell) with exactly env as its environment, and returns its combined output and exit status. err is set
// only when the program could not be run at all. Injectable so tests run nothing.
type Exec func(ctx context.Context, env []string, name string, args ...string) (output string, exit int, err error)

// Env is the whole environment the installer and guest-artifacts get: nothing of the agent's (no DESTDIR, which would make install.sh stage
// instead of install).
var Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}

// Installer runs the task. Bundles and WorkDir must be set; the rest default to the real machine.
type Installer struct {
	Bundles BundleStager
	// WorkDir is where the private work directory is made (under the agent's state directory: /tmp may be a small tmpfs).
	WorkDir string
	// Record is the installed-bundle record (default InstalledRecord).
	Record string
	Exec   Exec
}

// TrustStatus is what `guest-artifacts trust status` says about each keys file and its installed certificate.
type TrustStatus struct {
	Artifacts string `json:"artifacts"`
	Policy    string `json:"policy"`
}

// Result is the task's result.
type Result struct {
	OK     bool   `json:"ok"`
	Action string `json:"action"`
	// InstallerOutput is install.sh's stdout and stderr together, cut to MaxInstallerOutput.
	InstallerOutput string `json:"installerOutput"`
	// Refused is true when install.sh exited non-zero: it checks everything first and leaves the node untouched when it refuses.
	Refused     bool        `json:"refused"`
	TrustStatus TrustStatus `json:"trustStatus"`
}

// Run does the task. Anything wrong before the installer runs (no installed runtime, a bundle that fails its checks) is an error and nothing
// was run. Once the installer has run, the result is returned with its exit status, and the trust status has been read whatever it said;
// err is then set only when the installer could not be started.
func (in Installer) Run(ctx context.Context, p Params) (*Result, int, error) {
	if _, ok := Files[p.Action]; !ok {
		return nil, 0, errors.New("unknown action")
	}
	record := in.Record
	if record == "" {
		record = InstalledRecord
	}
	if _, err := os.Stat(record); err != nil {
		return nil, 0, fmt.Errorf("the Nuit Container Service runtime is not installed on this machine (no %s): apply the nuit-container-service profile first", record)
	}
	if in.Bundles == nil || in.WorkDir == "" {
		return nil, 0, errors.New("this agent cannot fetch the runtime bundle")
	}
	run := in.Exec
	if run == nil {
		run = realExec
	}
	bundle, cleanup, err := in.Bundles.StageBundle(ctx, p.Runtime)
	if err != nil {
		return nil, 0, fmt.Errorf("could not stage the runtime bundle: %w", err)
	}
	defer cleanup()
	if err := os.MkdirAll(in.WorkDir, 0o700); err != nil {
		return nil, 0, err
	}
	work, err := os.MkdirTemp(in.WorkDir, "oci-saas-certificates-") // 0700
	if err != nil {
		return nil, 0, err
	}
	defer os.RemoveAll(work)
	if err := os.Chmod(work, 0o700); err != nil {
		return nil, 0, err
	}
	unpacked := filepath.Join(work, "bundle")
	if err := os.Mkdir(unpacked, 0o700); err != nil {
		return nil, 0, err
	}
	if err := unpack(bundle, unpacked); err != nil {
		return nil, 0, fmt.Errorf("the bundle could not be unpacked: %w; nothing was changed", err)
	}
	dir, err := bundleDir(unpacked)
	if err != nil {
		return nil, 0, err
	}
	got, err := RootFingerprint(filepath.Join(dir, "artifacts.pub"))
	if err != nil {
		return nil, 0, fmt.Errorf("cannot work out the bundle's root key fingerprint (%v): nothing was changed", err)
	}
	if got != p.Runtime.RootFingerprint {
		return nil, 0, fmt.Errorf("the bundle's keys chain to root %s, not the root the platform pinned: nothing was changed", got)
	}
	filesDir := filepath.Join(work, "files")
	if err := os.Mkdir(filesDir, 0o700); err != nil {
		return nil, 0, err
	}
	for _, name := range Files[p.Action] {
		if err := writeNew(filepath.Join(filesDir, name), p.Files[name], 0o600); err != nil {
			return nil, 0, err
		}
	}

	res := &Result{Action: p.Action}
	out, exit, runErr := run(ctx, Env, filepath.Join(dir, "packaging", "dedicated", "install.sh"), "--"+p.Action, filesDir, "--bin", filepath.Join(dir, "bin"))
	res.InstallerOutput = profiles.Truncate(out, MaxInstallerOutput)
	res.Refused = runErr == nil && exit != 0
	res.OK = runErr == nil && exit == 0
	gax := filepath.Join(dir, "bin", "guest-artifacts")
	res.TrustStatus.Artifacts = status(ctx, run, gax, ArtifactsKeys, ArtifactsCert, ArtifactsCertSig)
	res.TrustStatus.Policy = status(ctx, run, gax, PolicyKeys, PolicyCert, PolicyCertSig)
	if runErr != nil {
		return res, exit, fmt.Errorf("could not run the bundle's installer: %w", runErr)
	}
	return res, exit, nil
}

// status reads one keys file and its installed certificate with the bundle's guest-artifacts.
func status(ctx context.Context, run Exec, gax, keys, cert, sig string) string {
	out, exit, err := run(ctx, Env, gax, "trust", "status", "--keys", keys, "--cert", cert, "--cert-sig", sig)
	if err != nil {
		return "could not run guest-artifacts: " + err.Error()
	}
	if exit != 0 {
		out = strings.TrimRight(out, "\n") + fmt.Sprintf("\n(guest-artifacts exited %d)", exit)
	}
	return profiles.Truncate(out, MaxStatusOutput)
}

// RootFingerprint is the fingerprint of the root key in a keys file: the SHA-256 of the bytes of the hex key on its first `root <hex>` line,
// as features.sh's root_fingerprint_of works it out.
func RootFingerprint(keysFile string) (string, error) {
	f, err := os.Open(keysFile)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 1<<20))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == "root" {
			b, err := hex.DecodeString(fields[1])
			if err != nil || len(b) == 0 {
				return "", errors.New("the root key in artifacts.pub is not hex")
			}
			h := sha256.Sum256(b)
			return hex.EncodeToString(h[:]), nil
		}
	}
	return "", errors.New("artifacts.pub names no root key")
}

// bundleDir is the bundle's one top-level directory, with the layout of an oci-saas bundle.
func bundleDir(unpacked string) (string, error) {
	entries, err := os.ReadDir(unpacked)
	if err != nil {
		return "", err
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	sort.Strings(dirs)
	if len(dirs) != 1 {
		return "", errors.New("the bundle does not have the layout of an oci-saas bundle (one top-level directory): nothing was changed")
	}
	dir := filepath.Join(unpacked, dirs[0])
	for _, need := range []string{"packaging/dedicated/install.sh", "bin/guest-artifacts", "artifacts.pub"} {
		fi, err := os.Lstat(filepath.Join(dir, need))
		if err != nil || !fi.Mode().IsRegular() || (need != "artifacts.pub" && fi.Mode().Perm()&0o100 == 0) {
			return "", fmt.Errorf("the bundle does not have the layout of an oci-saas bundle (no %s): nothing was changed", need)
		}
	}
	return dir, nil
}

// unpack extracts a gzipped tar into dst: directories, regular files (their permission bits kept) and symbolic links. No entry may leave
// dst, none is written through a symbolic link, nothing is overwritten, and links of the hard kind and device files are refused.
func unpack(tgz, dst string) error {
	f, err := os.Open(tgz)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	var total int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(filepath.FromSlash(h.Name))
		if name == "." {
			continue
		}
		if !filepath.IsLocal(name) {
			return fmt.Errorf("an entry leaves the bundle (%q)", clip(h.Name))
		}
		target := filepath.Join(dst, name)
		if err := noLinkAbove(dst, name); err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.Mkdir(target, 0o700); err != nil && !os.IsExist(err) {
				return err
			}
			if fi, err := os.Lstat(target); err != nil || !fi.IsDir() {
				return fmt.Errorf("%q is not a directory", clip(h.Name))
			}
		case tar.TypeReg:
			total += h.Size
			if total > maxUnpacked {
				return errors.New("it unpacks to far more than expected")
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, os.FileMode(h.Mode).Perm()&0o755)
			if err != nil {
				return err
			}
			_, err = io.Copy(out, io.LimitReader(tr, h.Size))
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			if err := os.Symlink(h.Linkname, target); err != nil {
				return err
			}
		default:
			return fmt.Errorf("the bundle holds an entry of a kind it should not (%q)", clip(h.Name))
		}
	}
}

// noLinkAbove refuses a path whose existing parents under root include a symbolic link.
func noLinkAbove(root, name string) error {
	parts := strings.Split(filepath.Dir(name), string(filepath.Separator))
	p := root
	for _, part := range parts {
		if part == "." || part == "" {
			continue
		}
		p = filepath.Join(p, part)
		fi, err := os.Lstat(p)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("an entry is written through a symbolic link in the bundle")
		}
	}
	return nil
}

func writeNew(path string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// capped keeps the first maxCaptured bytes written to it and drops the rest. It must not embed bytes.Buffer: that would promote its
// ReadFrom, which os/exec's copy uses in place of Write, and the cap would never apply.
type capped struct{ buf []byte }

func (c *capped) Write(p []byte) (int, error) {
	keep := p
	if room := maxCaptured - len(c.buf); len(keep) > room {
		keep = keep[:max(room, 0)]
	}
	c.buf = append(c.buf, keep...)
	return len(p), nil
}

func (c *capped) String() string { return string(c.buf) }

// realExec runs the program as the agent's child (root), with exactly env.
func realExec(ctx context.Context, env []string, name string, args ...string) (string, int, error) {
	var out capped
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	cmd.Dir = "/"
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if ctx.Err() != nil {
		return out.String(), 0, fmt.Errorf("stopped at the task's time limit: %w", ctx.Err())
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.String(), ee.ExitCode(), nil
	}
	if err != nil {
		return out.String(), 0, err
	}
	return out.String(), 0, nil
}
