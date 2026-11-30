package survey

import (
	"errors"
	"os"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/grubpassword"
)

// collectGrubPassword reports the GRUB password's state from /boot/grub/grub.cfg (nuit-cloud/nuit-cloud#195; see grubpassword.State):
// whether a superuser is set, whether the entry GRUB boots by default still boots without it, and whether the agent's drop-in is there.
// Never the hash, only its fingerprint. A machine without Debian's GRUB (no /etc/grub.d/10_linux, or no grub.cfg: a Raspberry Pi) is
// "unsupported". A grub.cfg that is there but cannot be read is nil (unknown) and a collection problem.
func collectGrubPassword(s Sources, problem func(string, error)) *grubpassword.State {
	if _, err := os.Stat(s.path(grubpassword.Linux)); errors.Is(err, os.ErrNotExist) {
		return &grubpassword.State{State: "unsupported"}
	}
	cfg, err := s.read(grubpassword.Config)
	if errors.Is(err, os.ErrNotExist) {
		return &grubpassword.State{State: "unsupported"}
	}
	if err != nil {
		problem("grub-password", err)
		return nil
	}
	_, statErr := os.Stat(s.path(grubpassword.DropIn))
	state := grubpassword.Inspect(cfg, statErr == nil)
	return &state
}
