package machinetasks

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The definition archive (archive.ts). A task definition travels as one deterministic ustar archive, so its digest names exactly one set of files:
//   - regular files only (no directories, links, devices or extended headers), in byte order of their paths;
//   - each header: the path in `name` (at most 100 bytes; `prefix` empty), mode 0644 or 0755, uid/gid 0, mtime 0, empty owner names,
//     typeflag '0', magic "ustar\0" version "00", device numbers 0, the checksum written as six octal digits, NUL, space;
//   - each file's bytes padded with zeros to 512, then two zero blocks, and nothing after.
//
// ReadArchive refuses anything else: it reads the entries, then writes them again and requires the very same bytes.

const block = 512

// ArchiveFile is a file in an archive.
type ArchiveFile struct {
	Path       string
	Data       []byte
	Executable bool
}

// ArchiveLimits bound what ReadArchive reads; a zero field is the default (32 MiB, 256 files).
type ArchiveLimits struct {
	MaxBytes int
	MaxFiles int
}

// The default archive limits.
const (
	DefaultArchiveMaxBytes = 32 << 20
	DefaultArchiveMaxFiles = 256
)

// The archive refusals (ArchiveError.Code).
const (
	ArchiveTooLarge     = "archive-too-large"
	ArchiveTruncated    = "archive-truncated"
	ArchiveChecksum     = "archive-checksum"
	ArchiveEntryType    = "archive-entry-type"
	ArchivePath         = "archive-path"
	ArchiveMode         = "archive-mode"
	ArchiveDuplicate    = "archive-duplicate"
	ArchiveNotCanonical = "archive-not-canonical"
)

// ArchiveError says why an archive was refused.
type ArchiveError struct {
	Code    string
	Message string
}

func (e *ArchiveError) Error() string { return e.Message }

var pathShape = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)

// IsSafePath reports whether a path may be in an archive: letters, digits, `.`, `_`, `-`, separated by `/`, never `.` or `..`, at most 100 bytes.
func IsSafePath(path string) bool {
	if !pathShape.MatchString(path) || len(path) > 100 {
		return false
	}
	for _, s := range strings.Split(path, "/") {
		if s == "." || s == ".." {
			return false
		}
	}
	return true
}

// DigestOf is `sha256:<hex>` of the bytes.
func DigestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

var digestShape = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// IsDigest reports whether s is a digest as DigestOf writes it.
func IsDigest(v any) bool {
	s, ok := v.(string)
	return ok && digestShape.MatchString(s)
}

func octal(h []byte, offset, width int, value int64) {
	s := strconv.FormatInt(value, 8)
	for len(s) < width-1 {
		s = "0" + s
	}
	copy(h[offset:], s)
	h[offset+width-1] = 0
}

func header(path string, size int, executable bool) []byte {
	h := make([]byte, block)
	copy(h, path)
	mode := int64(0o644)
	if executable {
		mode = 0o755
	}
	octal(h, 100, 8, mode)
	octal(h, 108, 8, 0) // uid
	octal(h, 116, 8, 0) // gid
	octal(h, 124, 12, int64(size))
	octal(h, 136, 12, 0)      // mtime
	copy(h[148:], "        ") // the checksum counts its own field as spaces
	h[156] = '0'
	copy(h[257:], "ustar\x00")
	copy(h[263:], "00")
	octal(h, 329, 8, 0) // devmajor
	octal(h, 337, 8, 0) // devminor
	sum := 0
	for _, b := range h {
		sum += int(b)
	}
	s := strconv.FormatInt(int64(sum), 8)
	for len(s) < 6 {
		s = "0" + s
	}
	copy(h[148:], s+"\x00 ")
	return h
}

// WriteArchive writes the files as a deterministic archive. It refuses an unsafe path or a path given twice.
func WriteArchive(files []ArchiveFile) ([]byte, error) {
	sorted := append([]ArchiveFile(nil), files...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	var out bytes.Buffer
	for i, f := range sorted {
		if !IsSafePath(f.Path) {
			return nil, &ArchiveError{ArchivePath, fmt.Sprintf("an unsafe path in an archive: %q", f.Path)}
		}
		if i > 0 && sorted[i-1].Path == f.Path {
			return nil, &ArchiveError{ArchiveDuplicate, f.Path + " is given twice"}
		}
		out.Write(header(f.Path, len(f.Data), f.Executable))
		out.Write(f.Data)
		if pad := (block - len(f.Data)%block) % block; pad > 0 {
			out.Write(make([]byte, pad))
		}
	}
	out.Write(make([]byte, 2*block))
	return out.Bytes(), nil
}

var octalDigits = regexp.MustCompile(`^[0-7]{1,11}$`)

// readOctal reads a numeric header field as the TypeScript does: the bytes as Node's 'ascii' decoding gives them (the high bit of each byte
// unset), trailing NULs and spaces and leading spaces removed, then 1 to 11 octal digits.
func readOctal(h []byte, offset, width int) (int64, bool) {
	field := make([]byte, width)
	for i, b := range h[offset : offset+width] {
		field[i] = b & 0x7f
	}
	text := strings.TrimLeft(strings.TrimRight(string(field), "\x00 "), " ")
	if !octalDigits.MatchString(text) {
		return 0, false
	}
	n, err := strconv.ParseInt(text, 8, 64)
	return n, err == nil
}

func cString(h []byte, offset, width int) []byte {
	field := h[offset : offset+width]
	if end := bytes.IndexByte(field, 0); end >= 0 {
		return field[:end]
	}
	return field
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// latin1 is the bytes as Node's latin1 decoding gives them (each byte one character), for messages.
func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, x := range b {
		r[i] = rune(x)
	}
	return string(r)
}

var entryTypes = map[byte]string{'1': "a hard link", '2': "a symbolic link", '3': "a character device", '4': "a block device", '5': "a directory", '6': "a FIFO"}

// ReadArchive reads an archive's files, refusing (with an *ArchiveError) anything that is not a canonical archive of regular files at safe
// paths within the limits. The checks, in order: the size limit; then for each header checksum, entry type, path, mode, size within what is
// left, duplicates, the file limit; at the end the two zero blocks, and last the canonical form.
func ReadArchive(buf []byte, limits ArchiveLimits) ([]ArchiveFile, error) {
	maxBytes, maxFiles := limits.MaxBytes, limits.MaxFiles
	if maxBytes == 0 {
		maxBytes = DefaultArchiveMaxBytes
	}
	if maxFiles == 0 {
		maxFiles = DefaultArchiveMaxFiles
	}
	if len(buf) > maxBytes {
		return nil, &ArchiveError{ArchiveTooLarge, fmt.Sprintf("the archive is %d bytes, over the limit of %d", len(buf), maxBytes)}
	}
	var files []ArchiveFile
	seen := map[string]bool{}
	offset := 0
	for {
		if offset+block > len(buf) {
			return nil, &ArchiveError{ArchiveTruncated, "the archive ends without its two zero blocks"}
		}
		h := buf[offset : offset+block]
		if allZero(h) {
			if offset+2*block > len(buf) || !allZero(buf[offset+block:offset+2*block]) {
				return nil, &ArchiveError{ArchiveTruncated, "the archive ends without its two zero blocks"}
			}
			break
		}
		sum := int64(0)
		for i := 0; i < block; i++ {
			if i >= 148 && i < 156 {
				sum += 0x20
			} else {
				sum += int64(h[i])
			}
		}
		if got, ok := readOctal(h, 148, 8); !ok || got != sum {
			return nil, &ArchiveError{ArchiveChecksum, fmt.Sprintf("the header at byte %d has a wrong checksum", offset)}
		}
		if t := h[156]; t != '0' && t != 0 {
			what, ok := entryTypes[t]
			if !ok {
				what = fmt.Sprintf("an entry of type %q", string(rune(t)))
			}
			return nil, &ArchiveError{ArchiveEntryType, "the archive holds " + what + "; only regular files are allowed"}
		}
		name, prefix := cString(h, 0, 100), cString(h, 345, 155)
		path := latin1(name)
		if len(prefix) > 0 || !IsSafePath(path) {
			shown := path
			if len(prefix) > 0 {
				shown = latin1(prefix) + "/" + path
			}
			return nil, &ArchiveError{ArchivePath, fmt.Sprintf("an unsafe path in the archive: %q", shown)}
		}
		mode, ok := readOctal(h, 100, 8)
		if !ok || (mode != 0o644 && mode != 0o755) {
			m := "(unreadable)"
			if ok {
				m = strconv.FormatInt(mode, 8)
			}
			return nil, &ArchiveError{ArchiveMode, fmt.Sprintf("%s has mode %s; only 644 and 755 are allowed", path, m)}
		}
		size, ok := readOctal(h, 124, 12)
		padded := int64(0)
		if ok {
			padded = (size + block - 1) / block * block
		}
		if !ok || int64(offset)+block+padded > int64(len(buf)) {
			return nil, &ArchiveError{ArchiveTruncated, path + " runs past the end of the archive"}
		}
		if seen[path] {
			return nil, &ArchiveError{ArchiveDuplicate, path + " is in the archive twice"}
		}
		if len(files) >= maxFiles {
			return nil, &ArchiveError{ArchiveTooLarge, fmt.Sprintf("the archive holds more than %d files", maxFiles)}
		}
		seen[path] = true
		data := append([]byte(nil), buf[offset+block:offset+block+int(size)]...)
		files = append(files, ArchiveFile{Path: path, Data: data, Executable: mode == 0o755})
		offset += block + int(padded)
	}
	again, err := WriteArchive(files)
	if err != nil || !bytes.Equal(again, buf) {
		return nil, &ArchiveError{ArchiveNotCanonical, "the archive is not in canonical form (order, header fields, padding or trailing bytes)"}
	}
	return files, nil
}
