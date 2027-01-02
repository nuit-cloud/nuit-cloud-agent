package tenantaddress_test

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/bootlook"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/state"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/tenantaddress"
)

// The real mover, the real record and the real look together: an address a take gave and that is gone is forgotten, and only then.
const (
	given = "192.168.50.30"
	gw    = "192.168.50.1"
)

type joined struct {
	*tenantaddress.LookRig
	t      *testing.T
	dir    string
	up     time.Duration
	rounds int
	rest   func() // called at each pause
}

// newJoined is a machine whose `given` was put there by a take in boot-1, and whose agent has known a boot.
func newJoined(t *testing.T) *joined {
	j := &joined{LookRig: tenantaddress.NewLookRig(t), t: t, dir: t.TempDir()}
	s := state.New(j.dir)
	s.PlatformURL, s.MachineID, s.Credential = "https://platform.example", "m", "c"
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	j.start("boot-1")
	if err := j.load().RecordTake(given, 7, "boot-1"); err != nil {
		t.Fatal(err)
	}
	return j
}

func (j *joined) load() *state.State {
	s, err := state.Load(j.dir)
	if err != nil {
		j.t.Fatal(err)
	}
	return s
}

func (j *joined) start(boot string) { j.startWith(boot, j.Mover) }

func (j *joined) startWith(boot string, n bootlook.Network) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	j.up, j.rounds = 20*time.Second, 0
	bootlook.Looker{
		State: j.load(), Network: n, BootID: boot,
		Uptime: func() (time.Duration, error) { return j.up, nil },
		Log:    func(string, ...any) {},
		Sleep: func(_ context.Context, d time.Duration) {
			j.up += d
			if j.rounds++; j.rounds > 200 {
				cancel() // it would wait without end
			}
			if j.rest != nil {
				j.rest()
			}
		},
	}.Run(ctx, func(fn func()) bool { fn(); return true })
}

func (j *joined) want(what string, live, inFile, taken bool) {
	j.t.Helper()
	l, f := j.Here(given)
	if l != live || f != inFile || j.taken() != taken {
		j.t.Fatalf("%s: on the interface %v, in the file %v, in the record %v", what, l, f, j.taken())
	}
}

func (j *joined) taken() bool {
	taken, _, _ := j.load().AddressRecord()
	return len(taken) == 1 && taken[0].Address == given
}

// keptWhenPutBackByHand puts the address back without a task and starts the machine while another one answers for it.
func (j *joined) keptWhenPutBackByHand() {
	j.t.Helper()
	j.ByHand(given)
	j.Answer(gw, 1)
	j.Answer(given, 3)
	j.start("boot-3")
	j.want("put back by hand", true, true, false)
}

func TestAnAddressLetGoOfJustBeforeTheAgentStoppedIsForgotten(t *testing.T) {
	j := newJoined(t)
	if _, err := j.load().BeginBoot("boot-2"); err != nil {
		t.Fatal(err)
	}
	if err := j.Mover.LetGo(context.Background(), netip.MustParseAddr(given), 7); err != nil {
		t.Fatal(err)
	}
	j.want("stopped before writing it down", false, false, true)
	j.start("boot-2")
	j.want("started again", false, false, false)
	j.keptWhenPutBackByHand()
}

// fullDisk lets go, and from then on the state cannot be saved.
type fullDisk struct {
	tenantaddress.Mover
	dir string
}

func (f fullDisk) LetGo(ctx context.Context, a netip.Addr, vlanID int) error {
	if err := f.Mover.LetGo(ctx, a, vlanID); err != nil {
		return err
	}
	if err := os.Rename(f.dir, f.dir+".aside"); err != nil {
		return err
	}
	return os.WriteFile(f.dir, nil, 0o600)
}

func TestAnAddressLetGoOfThatCouldNotBeWrittenDownIsForgotten(t *testing.T) {
	j := newJoined(t)
	j.Answer(given, 3)
	j.startWith("boot-2", fullDisk{j.Mover, j.dir})
	if err := os.Remove(j.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(j.dir+".aside", j.dir); err != nil {
		t.Fatal(err)
	}
	j.want("let go of, and not saved", false, false, true)
	j.start("boot-2")
	j.want("started again", false, false, false)
	j.keptWhenPutBackByHand()
}

func TestAnAddressTakenOffByHandIsForgotten(t *testing.T) {
	j := newJoined(t)
	j.OffInterface(given)
	j.OffFile(given)
	j.start("boot-2")
	j.want("gone at a boot", false, false, false)
	j.keptWhenPutBackByHand()
}

func TestAnAddressHalfLetGoOfIsFinishedBeforeItIsForgotten(t *testing.T) {
	for name, half := range map[string]func(j *joined){
		"off the interface, still in the file":    func(j *joined) { j.OffInterface(given) },
		"out of the file, still on the interface": func(j *joined) { j.OffFile(given) },
	} {
		t.Run(name, func(t *testing.T) {
			j := newJoined(t)
			half(j)
			j.rest = func() { // at first nothing is clear
				if !j.taken() {
					t.Fatal("forgotten while half of it is here")
				}
				j.Answer(given, 3)
			}
			j.start("boot-2")
			j.want("finished", false, false, false)
			if _, letGo, _ := j.load().AddressRecord(); j.rounds == 0 || len(letGo) != 1 || letGo[0].Address != given {
				t.Fatalf("after %d pauses, let go %v", j.rounds, letGo)
			}
		})
	}
}

func TestAnAddressWhoseInterfaceIsNotUpYetIsNotForgotten(t *testing.T) {
	j := newJoined(t)
	j.InterfaceGone()
	j.Answer(given, 3)
	j.rest = func() {
		if !j.taken() {
			t.Fatal("forgotten while its interface was not up")
		}
		if j.rounds == 100 {
			j.InterfaceBack()
		}
	}
	j.start("boot-2")
	j.want("once the interface came", false, false, false)
	if _, letGo, _ := j.load().AddressRecord(); j.rounds != 100 || len(letGo) != 1 {
		t.Fatalf("after %d pauses, let go %v", j.rounds, letGo)
	}
}

func TestAVLANThatIsGoneWithItsFileIsNotWaitedFor(t *testing.T) {
	j := newJoined(t)
	j.InterfaceGone()
	j.FileGone()
	j.start("boot-2")
	if j.rounds != 0 || j.taken() {
		t.Fatalf("%d pauses, in the record %v", j.rounds, j.taken())
	}
}

func TestAnAddressStillOnItsInterfaceWithoutAFileIsNotForgotten(t *testing.T) {
	j := newJoined(t)
	j.FileGone()
	j.start("boot-2")
	if !j.taken() {
		t.Fatal("forgotten while it is on the interface")
	}
}
