//go:build !linux && !darwin

package cmdrec

import "os/exec"

// killGroup does nothing here: only the program itself is stopped.
func killGroup(*exec.Cmd) {}
