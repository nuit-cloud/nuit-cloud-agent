package bootlook

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/state"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/tenantaddress"
)

const (
	address = "192.168.50.30"
	second  = "192.168.50.31"
	vlan    = 7
)

// host is one machine: its state directory, what it carries, its uptime, and what its looks find.
type host struct {
	t       *testing.T
	dir     string
	boot    string
	up      time.Duration
	carries map[string]bool
	find    func(h *host, address string) tenantaddress.Look
	letGo   error
	looks   int
	changed int
	log     []string
	rest    func(h *host) // called at each pause
}

func newHost(t *testing.T) *host {
	h := &host{t: t, dir: t.TempDir(), boot: "boot-1", carries: map[string]bool{}, find: quiet}
	s := state.New(h.dir)
	s.PlatformURL, s.MachineID, s.Credential = "https://platform.example", "m", "c"
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	return h
}

func quiet(*host, string) tenantaddress.Look {
	return tenantaddress.Look{Standing: tenantaddress.Quiet}
}
func answered(*host, string) tenantaddress.Look {
	return tenantaddress.Look{Standing: tenantaddress.Answered, MAC: net.HardwareAddr{2, 0, 0, 0, 0, 9}}
}
func unclear(*host, string) tenantaddress.Look {
	return tenantaddress.Look{Standing: tenantaddress.Unclear, Why: "silence proves nothing"}
}
func noLink(*host, string) tenantaddress.Look {
	return tenantaddress.Look{Standing: tenantaddress.Waiting}
}

func (h *host) LookAt(_ context.Context, a netip.Addr, _ int) tenantaddress.Look {
	h.looks++
	return h.find(h, a.String())
}

func (h *host) LetGo(_ context.Context, a netip.Addr, _ int) error {
	if h.letGo != nil {
		return h.letGo
	}
	delete(h.carries, a.String())
	return nil
}

func (h *host) load() *state.State {
	s, err := state.Load(h.dir)
	if err != nil {
		h.t.Fatal(err)
	}
	return s
}

func (h *host) take(a string) {
	if err := h.load().RecordTake(a, vlan, h.boot); err != nil {
		h.t.Fatal(err)
	}
	h.carries[a] = true
}

func (h *host) looker() Looker {
	return Looker{
		State: h.load(), Network: h, BootID: h.boot,
		Uptime:  func() (time.Duration, error) { return h.up, nil },
		Changed: func() { h.changed++ },
		Log:     func(f string, a ...any) { h.log = append(h.log, fmt.Sprintf(f, a...)) },
		Now:     func() time.Time { return time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC) },
		Sleep: func(_ context.Context, d time.Duration) {
			h.up += d
			if h.rest != nil {
				h.rest(h)
			}
		},
	}
}

// start is the agent starting: with the same boot id it is a restart or an update.
func (h *host) start(ctx context.Context) {
	h.looker().Run(ctx, func(fn func()) bool { fn(); return true })
}

func (h *host) bootAs(id string) { h.boot, h.up = id, 20*time.Second }

func TestAfterABootAnAddressAnotherMachineAnswersForIsLetGoOf(t *testing.T) {
	h := newHost(t)
	h.start(context.Background())
	h.take(address)
	h.take(second)
	h.bootAs("boot-2")
	h.find = func(h *host, a string) tenantaddress.Look {
		if a == address {
			return answered(h, a)
		}
		return quiet(h, a)
	}
	h.start(context.Background())
	if h.carries[address] || !h.carries[second] || h.changed != 1 {
		t.Fatalf("carries %v, told %d times", h.carries, h.changed)
	}
	taken, letGo, unclear := h.load().AddressRecord()
	if len(taken) != 1 || taken[0].Address != second || len(unclear) != 0 {
		t.Fatalf("taken %v, unclear %v", taken, unclear)
	}
	if want := (state.LetGoAddress{Address: address, VLANID: vlan, MAC: "02:00:00:00:00:09", At: "2030-01-02T03:04:05Z", BootID: "boot-2"}); len(letGo) != 1 || letGo[0] != want {
		t.Fatalf("let go %v", letGo)
	}
}

func TestAnAddressNoSignedTakePutHereIsNotLookedAt(t *testing.T) {
	h := newHost(t)
	h.start(context.Background())
	h.carries[address] = true // by a profile, or by hand
	h.bootAs("boot-2")
	h.find = answered
	h.start(context.Background())
	if h.looks != 0 || !h.carries[address] {
		t.Fatalf("%d looks, carries %v", h.looks, h.carries)
	}
}

func TestARestartOrAnUpdateIsNotABoot(t *testing.T) {
	h := newHost(t)
	h.start(context.Background()) // the first start of an agent that knows the look: an update, not a boot
	h.take(address)
	h.find = answered
	h.start(context.Background())
	if h.looks != 0 {
		t.Fatal("looked after a restart")
	}
	h.bootAs("boot-2")
	h.find = quiet
	h.start(context.Background())
	h.find = answered
	h.start(context.Background())
	if h.looks != 1 || !h.carries[address] {
		t.Fatalf("%d looks: the look of a boot is done once", h.looks)
	}
}

func TestTheFirstStartWithoutARecordOfABootLooksAtNothing(t *testing.T) {
	h := newHost(t)
	h.take(address)
	h.bootAs("boot-2") // the take is recorded with its boot, but no look ever was: this agent cannot tell a start from an update
	h.find = answered
	h.start(context.Background())
	if h.looks != 0 || !h.carries[address] {
		t.Fatalf("%d looks at the first start", h.looks)
	}
}

func TestALookTheAgentStopsInTheMiddleOfCountsForNothing(t *testing.T) {
	h := newHost(t)
	h.start(context.Background())
	h.take(address)
	h.bootAs("boot-2")
	ctx, stop := context.WithCancel(context.Background())
	h.find = func(h *host, a string) tenantaddress.Look {
		stop()
		return quiet(h, a)
	}
	h.start(ctx)
	if left := h.load().ToLookAt(); len(left) != 1 {
		t.Fatalf("left to look at: %v", left)
	}
	h.find = answered
	h.start(context.Background())
	if h.carries[address] {
		t.Fatal("the look was not finished after the restart")
	}
}

func TestAnAgentThatLostItsRecordKeepsEverything(t *testing.T) {
	h := newHost(t)
	h.start(context.Background())
	h.take(address)
	s := h.load()
	s.Addresses = nil // as an agent from before the record saves it
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	h.bootAs("boot-2")
	h.find = answered
	h.start(context.Background())
	if h.looks != 0 || !h.carries[address] {
		t.Fatal("looked without a record")
	}
}

func TestAnAddressGivenAgainSinceTheBootIsNotLookedAt(t *testing.T) {
	h := newHost(t)
	h.start(context.Background())
	h.take(address)
	h.bootAs("boot-2")
	h.take(address)
	h.find = answered
	h.start(context.Background())
	if h.looks != 0 || !h.carries[address] {
		t.Fatal("looked at an address the platform gave since the boot")
	}
}

func TestAPortThatComesUpLateIsWaitedFor(t *testing.T) {
	h := newHost(t)
	h.start(context.Background())
	h.take(address)
	h.bootAs("boot-2")
	h.find = func(h *host, a string) tenantaddress.Look {
		switch {
		case h.up < 3*time.Hour:
			return noLink(h, a)
		case h.up < 3*time.Hour+40*time.Second: // a link, and nothing passes yet
			return unclear(h, a)
		}
		return answered(h, a)
	}
	h.start(context.Background())
	if h.carries[address] {
		t.Fatal("kept")
	}
	if h.up > 3*time.Hour+time.Minute {
		t.Fatalf("let go only at %v", h.up)
	}
}

func TestWithoutAClearAnswerTheAddressStaysAndTheWindowEnds(t *testing.T) {
	h := newHost(t)
	h.start(context.Background())
	h.take(address)
	h.bootAs("boot-2")
	h.find = unclear
	h.start(context.Background())
	if !h.carries[address] || h.changed != 0 {
		t.Fatal("let go without a clear answer")
	}
	if over := h.up - 20*time.Second; over < Window || over > Window+time.Minute {
		t.Fatalf("stopped looking after %v", over)
	}
	if _, _, u := h.load().AddressRecord(); len(u) != 1 || u[0].Address != address || u[0].Why != "silence proves nothing" || u[0].BootID != "boot-2" {
		t.Fatalf("unclear %v", u)
	}
	h.find = answered
	h.start(context.Background())
	if !h.carries[address] {
		t.Fatal("a restart opened the look again")
	}
}

func TestARestartWithinTheWindowFinishesTheLookWithoutANewWindow(t *testing.T) {
	h := newHost(t)
	h.start(context.Background())
	h.take(address)
	h.bootAs("boot-2")
	h.find = unclear
	ctx, stop := context.WithCancel(context.Background())
	h.rest = func(h *host) {
		if h.up > 2*time.Minute {
			stop()
		}
	}
	h.start(ctx)
	h.rest = nil
	before := h.looks
	h.start(context.Background())
	if h.looks == before {
		t.Fatal("the look was not finished")
	}
	if h.up > 20*time.Second+Window+time.Minute {
		t.Fatalf("looked until %v", h.up)
	}
}

func TestAnAddressThatCannotBeLetGoOfIsTriedAgainAndThenSaid(t *testing.T) {
	h := newHost(t)
	h.start(context.Background())
	h.take(address)
	h.bootAs("boot-2")
	h.find, h.letGo = answered, errors.New("read-only file system")
	h.start(context.Background())
	taken, letGo, u := h.load().AddressRecord()
	if len(taken) != 1 || len(letGo) != 0 || len(u) != 1 || !strings.Contains(u[0].Why, "read-only file system") || h.looks < 10 {
		t.Fatalf("taken %v, let go %v, unclear %v, %d looks", taken, letGo, u, h.looks)
	}
}

func TestALookWaitsForATaskAndHearsWhatItDid(t *testing.T) {
	h := newHost(t)
	h.start(context.Background())
	h.take(address)
	h.bootAs("boot-2")
	h.find = answered
	l := h.looker()
	busy := 3
	l.Run(context.Background(), func(fn func()) bool {
		if busy--; busy > 0 {
			return false
		}
		if busy == 0 { // the task that had the slot gave the address again
			if err := l.State.RecordTake(address, vlan, h.boot); err != nil {
				t.Fatal(err)
			}
		}
		fn()
		return true
	})
	if h.looks != 0 || !h.carries[address] {
		t.Fatal("looked at an address a task had just given")
	}
}

func TestWithoutABootIDOrAPlaceToSaveNothingIsLookedAt(t *testing.T) {
	h := newHost(t)
	h.start(context.Background())
	h.take(address)
	h.find = answered
	h.bootAs("")
	h.start(context.Background())
	h.bootAs("boot-2")
	l := h.looker()
	if err := os.RemoveAll(h.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.dir, nil, 0o600); err != nil { // no directory can be made there
		t.Fatal(err)
	}
	l.Run(context.Background(), func(fn func()) bool { fn(); return true })
	if h.looks != 0 || !h.carries[address] {
		t.Fatal("looked all the same")
	}
}

// Two machines that carry the same address, each answering the other as long as it does.
func TestTwoMachinesThatStart(t *testing.T) {
	pair := func(t *testing.T) (a, b *host) {
		a, b = newHost(t), newHost(t)
		for _, h := range []*host{a, b} {
			h.start(context.Background())
			h.take(address)
			h.bootAs("boot-2")
		}
		return a, b
	}
	seeing := func(o *host) func(*host, string) tenantaddress.Look {
		return func(h *host, x string) tenantaddress.Look {
			if o.carries[x] {
				return answered(h, x)
			}
			return quiet(h, x)
		}
	}
	t.Run("one after the other: one of them keeps it", func(t *testing.T) {
		a, b := pair(t)
		a.find, b.find = seeing(b), seeing(a)
		a.start(context.Background())
		b.start(context.Background())
		if a.carries[address] || !b.carries[address] {
			t.Fatalf("a %v, b %v", a.carries, b.carries)
		}
	})
	t.Run("at the same moment: both let go, and both say so", func(t *testing.T) {
		a, b := pair(t)
		a.find = func(h *host, x string) tenantaddress.Look {
			b.find = answered // b asks while a still has it
			b.start(context.Background())
			return answered(h, x)
		}
		a.start(context.Background())
		for _, h := range []*host{a, b} {
			if _, letGo, _ := h.load().AddressRecord(); h.carries[address] || len(letGo) != 1 {
				t.Fatalf("carries %v, let go %v", h.carries, letGo)
			}
		}
		b.take(address) // the platform gives it back
		if taken, letGo, _ := b.load().AddressRecord(); len(taken) != 1 || len(letGo) != 0 {
			t.Fatalf("taken %v, let go %v", taken, letGo)
		}
	})
}

func TestUptime(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "uptime"), []byte("93.52 301.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if up, err := Uptime(dir); err != nil || up != 93520*time.Millisecond {
		t.Fatalf("%v %v", up, err)
	}
	if _, err := Uptime(t.TempDir()); err == nil {
		t.Fatal("no error without the file")
	}
}
