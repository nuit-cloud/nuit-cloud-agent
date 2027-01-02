// Package bootlook is the one thing the agent does to a machine's network without a task: after a boot it looks once whether another machine
// answers for an address a signed take put on this one, and if so lets go of it.
//
// A machine puts its addresses back when it starts, from its own network files. While it was off, an address may have moved to another
// machine with the service that uses it. The platform sees that and releases it here, but only once this machine reaches the platform; if it
// never does, both would keep the address. So the look does not need the platform.
//
// Its bounds:
//
//   - it only ever lets go of an address, it never adds one;
//   - only of an address in the agent's own record of what signed takes put here (state.Addresses), and never of the machine's own;
//   - an address the look finds gone, from the interface and from the file, is forgotten: put back by hand later, it is not one a take put
//     here. One that is missing because its interface is not up yet is still in the file, and is waited for;
//   - only on a clear answer from another machine, twice. A probe that cannot be sent, silence on a network that is not shown to work, or
//     anything else that is unclear means the address stays;
//   - once for each boot, told by the kernel's boot id. A restart or an update of the agent is not a boot; it only finishes a look the boot
//     began. An address a take gave since the boot is not looked at.
//
// A port may come up late, or have a link before it passes anything on. So an address without a clear outcome is looked at again every few
// seconds, until Window after its interface was first seen with a link; until there is a link nothing is sent, however long that takes.
//
// When two machines start together both may find the other and both let go. The platform then gives the address back to the one it belongs on.
package bootlook

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/state"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/tenantaddress"
)

const (
	// Window is how long after an interface was first seen with a link an address on it is looked at for a clear outcome.
	Window = 5 * time.Minute
	// pause is between two rounds of looks, and longPause when none of the interfaces has a link.
	pause     = 5 * time.Second
	longPause = 15 * time.Second
	// letGoTimeout bounds taking an address off once that is decided, also when the agent is being stopped.
	letGoTimeout = 30 * time.Second
)

// Network looks at one address and lets go of it (tenantaddress.Mover).
type Network interface {
	LookAt(ctx context.Context, a netip.Addr, vlanID int) tenantaddress.Look
	LetGo(ctx context.Context, a netip.Addr, vlanID int) error
}

// Looker does the look.
type Looker struct {
	State   *state.State
	Network Network
	// BootID is this boot's id; empty when it cannot be read, and then nothing is looked at.
	BootID string
	// Uptime is how long the machine has been up (see Uptime).
	Uptime func() (time.Duration, error)
	// Changed is called after an address was let go of, or was tried to be, so that the platform is told at the next check-in.
	Changed func()
	Log     func(format string, args ...any)
	// Now and Sleep are replaceable in tests.
	Now   func() time.Time
	Sleep func(ctx context.Context, d time.Duration)
}

// Uptime reads how long the machine has been up from procRoot (/proc): a clock that setting the time does not move.
func Uptime(procRoot string) (time.Duration, error) {
	b, err := os.ReadFile(filepath.Join(procRoot, "uptime"))
	if err != nil {
		return 0, err
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0, fmt.Errorf("no uptime in %q", string(b))
	}
	s, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0, err
	}
	return time.Duration(s * float64(time.Second)), nil
}

// Run looks until every address is settled or ctx ends. Each look runs through slot, so never while a task changes the machine; between
// two looks a task can have its turn.
func (l Looker) Run(ctx context.Context, slot func(fn func()) bool) {
	if l.BootID == "" {
		l.Log("cannot tell which boot this is, so the addresses on this machine are not looked at")
		return
	}
	todo, err := l.State.BeginBoot(l.BootID)
	if err != nil {
		l.Log("could not save that this is a new boot, so the addresses on this machine are not looked at: %v", err)
		return
	}
	if !todo {
		return
	}
	waits := map[int]string{}
	l.Log("this machine has started: looking whether another one answers for the addresses it was given")
	for ctx.Err() == nil {
		linked := false
		for _, t := range l.State.ToLookAt() {
			for ctx.Err() == nil && !slot(func() { linked = l.one(ctx, t, waits) || linked }) {
				l.sleep(ctx, time.Second)
			}
		}
		if len(l.State.ToLookAt()) == 0 {
			return
		}
		if linked {
			l.sleep(ctx, pause)
		} else {
			l.sleep(ctx, longPause)
		}
	}
}

// one looks at one address and acts on what it finds; it says whether the address's interface has a link. waits is why each VLAN was last
// waited for, so that the log says it once.
func (l Looker) one(ctx context.Context, t state.TakenAddress, waits map[int]string) bool {
	if !l.waiting(t) {
		return true // a task has settled it since the round began
	}
	a, err := netip.ParseAddr(t.Address)
	if err != nil {
		l.settle(t, "")
		return false
	}
	look := l.Network.LookAt(ctx, a, t.VLANID)
	if ctx.Err() != nil {
		return true // the agent is stopping: what was found may be only half a look
	}
	switch look.Standing {
	case tenantaddress.Waiting:
		if waits[t.VLANID] != look.Why {
			waits[t.VLANID] = look.Why
			l.Log("waiting to look at the addresses on VLAN %d: %s", t.VLANID, look.Why)
		}
		return false
	case tenantaddress.NotHere:
		// It was let go of and that was not written down, or it was taken off by hand. Whoever puts it here next, it is no longer there by
		// that take.
		l.Log("%s is no longer on this machine: forgetting that it was given to it", t.Address)
		if err := l.State.RecordRelease(t.Address, t.VLANID); err != nil {
			l.Log("could not save that %s is no longer on this machine: %v", t.Address, err)
		}
		return true
	case tenantaddress.Quiet:
		l.Log("nobody else answers for %s: it stays", t.Address)
		l.settle(t, "")
		return true
	case tenantaddress.Answered:
		l.Log("%s answers for %s: letting go of it", look.MAC, t.Address)
		done, cancel := context.WithTimeout(context.WithoutCancel(ctx), letGoTimeout)
		defer cancel()
		err := l.Network.LetGo(done, a, t.VLANID)
		if err == nil {
			if err := l.State.RecordLetGo(t.Address, t.VLANID, look.MAC.String(), l.now()); err != nil {
				l.Log("could not save that %s was let go of: %v", t.Address, err)
			}
			l.changed()
			return true
		}
		l.Log("could not let go of %s: %v", t.Address, err)
		l.changed() // it may be off the interface and still in the file
		look.Why = fmt.Sprintf("%s answers for it, but it could not be let go of: %v", look.MAC, err)
	}
	if l.windowOver(t.VLANID) {
		l.Log("%s stays, without a clear answer: %s", t.Address, look.Why)
		l.settle(t, look.Why)
	}
	return true
}

func (l Looker) waiting(t state.TakenAddress) bool {
	for _, x := range l.State.ToLookAt() {
		if x == t {
			return true
		}
	}
	return false
}

// windowOver says whether the time for a clear outcome on this VLAN is over. Without an uptime it is: better no look than one without end.
func (l Looker) windowOver(vlanID int) bool {
	up, err := l.Uptime()
	if err != nil {
		l.Log("could not read how long this machine has been up: %v", err)
		return true
	}
	now := int64(up / time.Second)
	first, err := l.State.LinkUp(vlanID, now)
	if err != nil {
		l.Log("could not save when the interface came up: %v", err)
	}
	return now-first >= int64(Window/time.Second)
}

func (l Looker) settle(t state.TakenAddress, why string) {
	if r := []rune(why); len(r) > 300 {
		why = string(r[:300])
	}
	if err := l.State.Settle(t.Address, t.VLANID, why); err != nil {
		l.Log("could not save that %s was looked at: %v", t.Address, err)
	}
}

func (l Looker) changed() {
	if l.Changed != nil {
		l.Changed()
	}
}

func (l Looker) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l Looker) sleep(ctx context.Context, d time.Duration) {
	if l.Sleep != nil {
		l.Sleep(ctx, d)
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
