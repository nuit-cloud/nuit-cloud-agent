package runtimediag

import (
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Process is one process of a sandbox, as /proc says.
type Process struct {
	// Role is "supervisor" (oci-saas __supervise for the sandbox) or "shim" (containerd-shim-ocisaas-v1 for it).
	Role           string   `json:"role"`
	PID            int      `json:"pid"`
	PPID           int      `json:"ppid"`
	State          string   `json:"state"`
	ElapsedSeconds int64    `json:"elapsedSeconds"`
	Cmdline        []string `json:"cmdline"`
}

// proc is what is read of one /proc entry.
type proc struct {
	pid, ppid  int
	state      string
	startTicks uint64
	argv       []string
}

const (
	// clockTicks is USER_HZ, the unit of /proc/<pid>/stat's start time (100 on every Linux the agent runs on).
	clockTicks = 100
	// scanDeadline bounds a walk of /proc.
	scanDeadline = 10 * time.Second
	// maxArgs and maxArgBytes bound what a Process carries of a command line.
	maxArgs     = 64
	maxArgBytes = 512
)

// readStat reads /proc/<pid>/stat: state, parent and start time. The command name is skipped by the last ')' (it may hold anything).
func readStat(root string, pid int) (proc, bool) {
	b, err := os.ReadFile(filepath.Join(root, strconv.Itoa(pid), "stat"))
	if err != nil {
		return proc{}, false
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return proc{}, false
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 20 {
		return proc{}, false
	}
	ppid, err1 := strconv.Atoi(f[1])
	start, err2 := strconv.ParseUint(f[19], 10, 64)
	if err1 != nil || err2 != nil {
		return proc{}, false
	}
	return proc{pid: pid, ppid: ppid, state: f[0], startTicks: start}, true
}

func readCmdline(root string, pid int) []string {
	b, err := os.ReadFile(filepath.Join(root, strconv.Itoa(pid), "cmdline"))
	if err != nil || len(b) == 0 {
		return nil
	}
	b = bytes.TrimRight(b, "\x00")
	var argv []string
	for _, a := range bytes.Split(b, []byte{0}) {
		argv = append(argv, string(a))
	}
	return argv
}

// scan reads every process under root: its stat and command line. A process in uninterruptible sleep (D) is not asked for its command line
// (the read can block until it wakes) and is returned in unreadable; zombies have none and are skipped. The walk stops at its deadline.
func scan(root string, now func() time.Time) (procs []proc, unreadable []int, complete bool) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, nil, false
	}
	deadline := now().Add(scanDeadline)
	for _, e := range entries {
		if now().After(deadline) {
			return procs, unreadable, false
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		p, ok := readStat(root, pid)
		if !ok {
			continue
		}
		switch p.state {
		case "D":
			unreadable = append(unreadable, pid)
			continue
		case "Z", "X":
			continue
		}
		p.argv = readCmdline(root, pid)
		if len(p.argv) == 0 {
			continue
		}
		procs = append(procs, p)
	}
	sort.Slice(procs, func(i, j int) bool { return procs[i].pid < procs[j].pid })
	sort.Ints(unreadable)
	return procs, unreadable, true
}

// isSupervisor says whether argv is exactly the runtime's supervisor for the sandbox whose id starts with short (its first 16 hex digits):
// `oci-saas __supervise --id <short>` with `--state-dir <RuntimeRoot>/<short>`. Another root (a CI runner's runtime) or id is not it.
func isSupervisor(argv []string, short string) bool {
	if len(argv) < 4 || filepath.Base(argv[0]) != "oci-saas" || argv[1] != "__supervise" || argv[2] != "--id" || argv[3] != short {
		return false
	}
	v, ok := flagValue(argv, "--state-dir")
	return ok && v == RuntimeRoot+"/"+short
}

// isShim says whether argv is exactly the runtime's shim for the sandbox: `containerd-shim-ocisaas-v1 … -id <sandboxId>` with the runtime's
// own containerd as its `-address` (not another containerd's).
func isShim(argv []string, sandboxID string) bool {
	if len(argv) < 2 || filepath.Base(argv[0]) != "containerd-shim-ocisaas-v1" {
		return false
	}
	id, ok := flagValue(argv, "-id")
	if !ok || id != sandboxID {
		return false
	}
	addr, ok := flagValue(argv, "-address")
	return ok && addr == ContainerdAddress
}

// flagValue is the argument after the one exactly equal to name; a flag given twice is not trusted.
func flagValue(argv []string, name string) (string, bool) {
	value, found := "", false
	for i := 1; i+1 < len(argv); i++ {
		if argv[i] == name {
			if found {
				return "", false
			}
			value, found = argv[i+1], true
		}
	}
	return value, found
}

// sandboxProcesses are the processes that are exactly the sandbox's supervisor or shim, by role.
func sandboxProcesses(procs []proc, sandboxID string) (supervisors, shims []proc) {
	short := sandboxID[:16]
	self := os.Getpid()
	for _, p := range procs {
		if p.pid <= 1 || p.pid == self {
			continue
		}
		if isSupervisor(p.argv, short) {
			supervisors = append(supervisors, p)
		} else if isShim(p.argv, sandboxID) {
			shims = append(shims, p)
		}
	}
	return supervisors, shims
}

// uptime is the machine's uptime in seconds (/proc/uptime), or -1.
func uptime(root string) float64 {
	b, err := os.ReadFile(filepath.Join(root, "uptime"))
	if err != nil {
		return -1
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return -1
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return -1
	}
	return v
}

func describe(p proc, role string, up float64) Process {
	elapsed := int64(-1)
	if up >= 0 {
		elapsed = max(int64(up-float64(p.startTicks)/clockTicks), 0)
	}
	var argv []string
	for i, a := range p.argv {
		if i == maxArgs {
			argv = append(argv, "…")
			break
		}
		if len(a) > maxArgBytes {
			a = a[:maxArgBytes] + "…"
		}
		argv = append(argv, strings.ToValidUTF8(a, "?"))
	}
	return Process{Role: role, PID: p.pid, PPID: p.ppid, State: p.state, ElapsedSeconds: elapsed, Cmdline: argv}
}
