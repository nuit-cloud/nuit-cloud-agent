package tenantaddress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

const lookFile = `auto eth0.7
iface eth0.7 inet static
    address 192.168.50.2/24
    post-up ip addr add 192.168.50.30/24 dev eth0.7 2>/dev/null || true
    post-up ip addr add 192.168.50.31/24 dev eth0.7 2>/dev/null || true
    post-up ip route replace default via 192.168.50.1 dev eth0.7 table 107
`

var (
	service = netip.MustParseAddr("192.168.50.30")
	router  = netip.MustParseAddr("192.168.50.1")
)

// wire answers each probe for an address with the next of its claims; after the last it is silent.
type wire struct {
	claims map[netip.Addr][]Claim
	asked  []netip.Addr
	err    map[netip.Addr]error
}

func (w *wire) Probe(_ context.Context, _ Link, a netip.Addr, _ time.Duration) (Claim, error) {
	w.asked = append(w.asked, a)
	if err := w.err[a]; err != nil {
		return Claim{}, err
	}
	if len(w.claims[a]) == 0 {
		return Claim{}, nil
	}
	c := w.claims[a][0]
	w.claims[a] = w.claims[a][1:]
	return c, nil
}

func (w *wire) Announce(context.Context, Link, netip.Addr) error {
	return errors.New("a look announces nothing")
}

func hw(s string) net.HardwareAddr {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

func lookMachine() *fakeMachine {
	return &fakeMachine{ifaces: []iface{
		{Index: 2, Name: "eth0", MAC: vifMAC, Flags: []string{"UP", "LOWER_UP"}},
		{Index: 3, Name: "eth1", MAC: "aa:bb:cc:dd:ee:02", Flags: []string{"UP", "LOWER_UP"}},
		{Index: 4, Name: "eth0.7", MAC: vifMAC, Flags: []string{"UP", "LOWER_UP"}, LinkInfo: vlan(7), Addrs: []ifaceAddr{
			{Family: "inet", Local: "192.168.50.2", PrefixLen: 24},
			{Family: "inet", Local: "192.168.50.30", PrefixLen: 24, Secondary: true},
			{Family: "inet", Local: "192.168.50.31", PrefixLen: 24, Secondary: true},
		}},
	}}
}

func lookMover(t *testing.T, content string, m *fakeMachine, w *wire) (Mover, string) {
	t.Helper()
	root, _ := scratch(t, "")
	file := File(root, 7)
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return Mover{Root: root, IP: m.ip, ARP: w, Released: func(netip.Addr, int) { t.Error("letting go is not a signed release") }}, file
}

func TestWhatALookFinds(t *testing.T) {
	gw := Claim{MAC: hw("aa:bb:cc:dd:ee:50")}
	other := Claim{MAC: hw(otherMAC)}
	probing := Claim{MAC: hw(otherMAC), Probing: true}
	ownOther := Claim{MAC: hw("aa:bb:cc:dd:ee:02")}
	quiet := Claim{}
	for _, c := range []struct {
		name    string
		gateway []Claim
		claims  []Claim
		err     map[netip.Addr]error
		want    Standing
		why     string
	}{
		{name: "nobody, and the gateway answers", gateway: []Claim{gw}, want: Quiet},
		{name: "another machine, twice", gateway: []Claim{gw}, claims: []Claim{other, other}, want: Answered},
		{name: "another machine, though the gateway is silent", claims: []Claim{other, other}, want: Answered},
		{name: "another machine, with a silent probe between", gateway: []Claim{gw}, claims: []Claim{other, quiet, other}, want: Answered},
		{name: "another machine, only once", gateway: []Claim{gw}, claims: []Claim{other}, want: Unclear, why: "only once"},
		{name: "another machine that only asks", gateway: []Claim{gw}, claims: []Claim{probing, probing, probing}, want: Unclear, why: "asking for it too"},
		{name: "this machine's other interface", gateway: []Claim{gw}, claims: []Claim{ownOther, ownOther, ownOther}, want: Unclear, why: "another interface of this machine"},
		{name: "nobody, and the gateway is silent", want: Unclear, why: "proves nothing"},
		{name: "nobody, and only this machine answers as the gateway", gateway: []Claim{ownOther}, want: Unclear, why: "proves nothing"},
		{name: "a probe that cannot be sent", gateway: []Claim{gw}, err: map[netip.Addr]error{service: errors.New("network is down")}, want: Unclear, why: "network is down"},
		{name: "a gateway probe that cannot be sent", claims: []Claim{other, other}, err: map[netip.Addr]error{router: errors.New("network is down")}, want: Unclear, why: "network is down"},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := lookMachine()
			w := &wire{claims: map[netip.Addr][]Claim{router: c.gateway, service: c.claims}, err: c.err}
			mv, file := lookMover(t, lookFile, m, w)
			got := mv.LookAt(context.Background(), service, 7)
			if got.Standing != c.want || !strings.Contains(got.Why, c.why) {
				t.Fatalf("got %+v", got)
			}
			if c.want == Answered && got.MAC.String() != otherMAC {
				t.Fatalf("answered by %v", got.MAC)
			}
			if len(m.changes()) != 0 || read(t, file) != lookFile {
				t.Fatal("a look changed something")
			}
		})
	}
}

func TestALookSendsNothingWithoutALink(t *testing.T) {
	for name, change := range map[string]func(m *fakeMachine){
		"no link":           func(m *fakeMachine) { m.ifaces[2].Flags = []string{"UP"} },
		"no interface":      func(m *fakeMachine) { m.ifaces = m.ifaces[:2] },
		"a file for no one": func(m *fakeMachine) { m.ifaces[2].Name = "eth9.7" },
	} {
		t.Run(name, func(t *testing.T) {
			m, w := lookMachine(), &wire{}
			change(m)
			mv, _ := lookMover(t, lookFile, m, w)
			if got := mv.LookAt(context.Background(), service, 7); got.Standing != Waiting || len(w.asked) != 0 {
				t.Fatalf("got %+v, asked for %v", got, w.asked)
			}
		})
	}
}

func TestALookLeavesTheMachinesOwnAddressAndOneNotHereAlone(t *testing.T) {
	m, w := lookMachine(), &wire{}
	mv, _ := lookMover(t, lookFile, m, w)
	for _, a := range []string{"192.168.50.2", "192.168.50.99"} {
		if got := mv.LookAt(context.Background(), netip.MustParseAddr(a), 7); got.Standing != NotHere {
			t.Fatalf("%s: %+v", a, got)
		}
	}
	if len(w.asked) != 0 {
		t.Fatalf("asked for %v", w.asked)
	}
}

func TestLettingGoTakesOnlyThatAddressOff(t *testing.T) {
	m := lookMachine()
	mv, file := lookMover(t, lookFile, m, &wire{})
	if err := mv.LetGo(context.Background(), service, 7); err != nil {
		t.Fatal(err)
	}
	if m.on("eth0.7", "192.168.50.30") || !m.on("eth0.7", "192.168.50.31") || !m.on("eth0.7", "192.168.50.2") {
		t.Fatal("the wrong addresses are on the interface")
	}
	if want := strings.Replace(lookFile, "    post-up ip addr add 192.168.50.30/24 dev eth0.7 2>/dev/null || true\n", "", 1); read(t, file) != want {
		t.Fatalf("the file is\n%s", read(t, file))
	}
	if err := mv.LetGo(context.Background(), netip.MustParseAddr("192.168.50.2"), 7); err == nil || !m.on("eth0.7", "192.168.50.2") {
		t.Fatal("the machine's own address was let go of")
	}
	for _, c := range m.changes() {
		if !strings.HasPrefix(c, "addr del ") {
			t.Fatalf("letting go ran ip %s", c)
		}
	}
}

func TestTheGatewayIsReadFromTheFeaturesFile(t *testing.T) {
	if g, ok := gateway([]byte(agentFile)); !ok || g.String() != "10.20.0.1" {
		t.Fatalf("got %v %v", g, ok)
	}
	if _, ok := gateway([]byte("# ip route replace default via 192.168.50.1 dev eth0.7\n")); ok {
		t.Fatal("read from a comment")
	}
}

func TestTheRecordHearsOfTakesAndReleases(t *testing.T) {
	root, _ := scratch(t, agentFile)
	m := newMachine("10.20.0.3", "10.20.0.30", "10.20.0.4")
	a := &fakeARP{}
	mv := mover(root, m, a)
	var heard []string
	mv.Taken = func(a netip.Addr, _ int) { heard = append(heard, "took "+a.String()) }
	mv.Released = func(a netip.Addr, _ int) { heard = append(heard, "released "+a.String()) }
	if _, err := mv.Take(context.Background(), params("take", "10.20.0.3")); err != nil { // here already
		t.Fatal(err)
	}
	if _, err := mv.Release(context.Background(), params("release", "10.20.0.3")); err != nil {
		t.Fatal(err)
	}
	a.claim = Claim{MAC: hw(otherMAC)}
	if _, err := mv.Take(context.Background(), params("take", "10.20.0.9")); err == nil {
		t.Fatal("took an address another machine holds")
	}
	if got := strings.Join(heard, ", "); got != "took 10.20.0.3, released 10.20.0.3" {
		t.Fatal(got)
	}
}
