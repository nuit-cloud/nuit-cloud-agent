package machinetaskrun

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/machinetasks"
)

// What the agent keeps between runs, each a small file in Dir written atomically and readable only by root:
//   trust.json        the newest valid trust file's envelope and the highest version ever accepted (never lowered);
//   nonces.json       the nonces of runs accepted, each until an hour after its run expired;
//   definitions/<hex> verified definition archives by digest, at most CacheMaxBytes in all, the least recently used removed first.

const (
	trustFile  = "trust.json"
	noncesFile = "nonces.json"
	cacheDir   = "definitions"
	workDir    = "work"

	// MaxNonces bounds the nonce store. Runs live at most 30 minutes and run one at a time, so it is never near full; when it is, no run is
	// accepted until some expire, rather than one being forgotten early.
	MaxNonces = 4096
	// nonceKeep is how long after its run expired a nonce is kept: the run is refused as expired by then anyway, even if the clock offset moved.
	nonceKeep = time.Hour
	// DefaultCacheMaxBytes is how much of verified archives the cache keeps.
	DefaultCacheMaxBytes = 128 << 20
)

type storedTrust struct {
	Version  int64           `json:"version"`
	Envelope json.RawMessage `json:"envelope,omitempty"`
}

func writeAtomic(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, name+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, name))
}

// loadTrust reads the stored trust; a missing file is none (version 0). A damaged file is an error: the agent must not forget the highest
// version it accepted, so it accepts no run until the file is readable or replaced by a newer trust file.
func (a *Agent) loadTrust() (storedTrust, error) {
	raw, err := os.ReadFile(filepath.Join(a.Dir, trustFile))
	if errors.Is(err, os.ErrNotExist) {
		return storedTrust{}, nil
	}
	if err != nil {
		return storedTrust{}, err
	}
	var s storedTrust
	if err := json.Unmarshal(raw, &s); err != nil {
		return storedTrust{}, fmt.Errorf("the stored trust file is damaged: %w", err)
	}
	return s, nil
}

func (a *Agent) saveTrust(s storedTrust) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writeAtomic(a.Dir, trustFile, raw)
}

type nonceFile struct {
	// Nonces maps a nonce to when its run expires (epoch milliseconds).
	Nonces map[string]int64 `json:"nonces"`
}

func (a *Agent) loadNonces() (nonceFile, error) {
	n := nonceFile{Nonces: map[string]int64{}}
	raw, err := os.ReadFile(filepath.Join(a.Dir, noncesFile))
	if errors.Is(err, os.ErrNotExist) {
		return n, nil
	}
	if err != nil {
		return n, err
	}
	if err := json.Unmarshal(raw, &n); err != nil {
		return n, fmt.Errorf("the nonce store is damaged: %w", err)
	}
	if n.Nonces == nil {
		n.Nonces = map[string]int64{}
	}
	return n, nil
}

// seenNonce reports whether a nonce has been accepted before. A store that cannot be read counts every nonce as seen: a replay must never pass.
func (a *Agent) seenNonce(nonce string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	n, err := a.loadNonces()
	if err != nil {
		a.logf("machine tasks: %v; refusing runs as replayed until it is readable", err)
		return true
	}
	_, ok := n.Nonces[nonce]
	return ok
}

// markNonce records a run's nonce before it runs, on disk, so a crash in the middle can never lead to it running twice.
func (a *Agent) markNonce(nonce string, expiresMs int64, now time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	n, err := a.loadNonces()
	if err != nil {
		return err
	}
	for k, exp := range n.Nonces {
		if now.UnixMilli() > exp+nonceKeep.Milliseconds() {
			delete(n.Nonces, k)
		}
	}
	if _, ok := n.Nonces[nonce]; ok {
		return errors.New("its nonce has been seen")
	}
	if len(n.Nonces) >= MaxNonces {
		return fmt.Errorf("this machine already holds %d unexpired runs' nonces", MaxNonces)
	}
	n.Nonces[nonce] = expiresMs
	raw, err := json.Marshal(n)
	if err != nil {
		return err
	}
	return writeAtomic(a.Dir, noncesFile, raw)
}

func cacheName(digest string) (string, bool) {
	if !machinetasks.IsDigest(digest) {
		return "", false
	}
	return strings.TrimPrefix(digest, "sha256:"), true
}

// cached is the archive with this digest if the cache holds it and it still has that digest; a file that does not is removed.
func (a *Agent) cached(digest string, now time.Time) ([]byte, bool) {
	name, ok := cacheName(digest)
	if !ok {
		return nil, false
	}
	path := filepath.Join(a.Dir, cacheDir, name)
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	if machinetasks.DigestOf(b) != digest {
		_ = os.Remove(path)
		return nil, false
	}
	_ = os.Chtimes(path, now, now) // most recently used
	return b, true
}

// cache keeps a verified archive and removes the least recently used others until the cache is within its size.
func (a *Agent) cache(digest string, b []byte) error {
	name, ok := cacheName(digest)
	if !ok || machinetasks.DigestOf(b) != digest {
		return errors.New("not caching an archive that is not its digest")
	}
	limit := a.CacheMaxBytes
	if limit <= 0 {
		limit = DefaultCacheMaxBytes
	}
	if int64(len(b)) > limit {
		return nil // too big to keep; fetched again next time
	}
	dir := filepath.Join(a.Dir, cacheDir)
	if err := writeAtomic(dir, name, b); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	type file struct {
		name string
		size int64
		mod  time.Time
	}
	var files []file
	var total int64
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		files = append(files, file{e.Name(), info.Size(), info.ModTime()})
		total += info.Size()
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.Before(files[j].mod) })
	for _, f := range files {
		if total <= limit {
			break
		}
		if f.name == name {
			continue
		}
		if os.Remove(filepath.Join(dir, f.name)) == nil {
			total -= f.size
		}
	}
	return nil
}
