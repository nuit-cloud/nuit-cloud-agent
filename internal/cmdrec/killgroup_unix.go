//go:build linux || darwin

package cmdrec

import (
	"os/exec"
	"syscall"
)

// killGroup starts the program as the leader of a new process group and makes stopping it stop the whole group.
func killGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
