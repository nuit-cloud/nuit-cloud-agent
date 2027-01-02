package tenantaddress

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

// LookRig is the fake machine and wire of these tests, for the tests outside the package that join them with the real record and the real
// look (joined_test.go).
type LookRig struct {
	t     *testing.T
	Mover Mover
	m     *fakeMachine
	w     *wire
	file  string
	vif   []iface
}

func NewLookRig(t *testing.T) *LookRig {
	m, w := lookMachine(), &wire{claims: map[netip.Addr][]Claim{}}
	mv, file := lookMover(t, lookFile, m, w)
	return &LookRig{t: t, Mover: mv, m: m, w: w, file: file}
}

// Answer makes another machine answer the next n probes for an address.
func (r *LookRig) Answer(addr string, n int) {
	var c []Claim
	for ; n > 0; n-- {
		c = append(c, Claim{MAC: hw(otherMAC)})
	}
	r.w.claims[netip.MustParseAddr(addr)] = c
}

// Here says whether an address is on the interface, and whether it is in the file.
func (r *LookRig) Here(addr string) (live, inFile bool) {
	return r.m.on("eth0.7", addr), strings.Contains(read(r.t, r.file), "ip addr add "+addr+"/")
}

// OffInterface takes an address off the interface alone, OffFile its line out of the file alone; ByHand puts both back, without a task.
func (r *LookRig) OffInterface(addr string) {
	v := &r.m.ifaces[2]
	for i, a := range v.Addrs {
		if a.Local == addr {
			v.Addrs = append(v.Addrs[:i:i], v.Addrs[i+1:]...)
			return
		}
	}
	r.t.Fatalf("%s is not on the interface", addr)
}

func (r *LookRig) OffFile(addr string) {
	c, changed := withoutAddress([]byte(read(r.t, r.file)), netip.MustParseAddr(addr))
	if !changed {
		r.t.Fatalf("%s is not in the file", addr)
	}
	r.write(c)
}

func (r *LookRig) ByHand(addr string) {
	v := &r.m.ifaces[2]
	v.Addrs = append(v.Addrs, ifaceAddr{Family: "inet", Local: addr, PrefixLen: 24, Secondary: true})
	c, _, err := withAddress([]byte(read(r.t, r.file)), netip.MustParseAddr(addr), 24, "eth0.7")
	if err != nil {
		r.t.Fatal(err)
	}
	r.write(c)
}

func (r *LookRig) write(c []byte) {
	if err := os.WriteFile(r.file, c, 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// InterfaceGone takes the VLAN's interface away, InterfaceBack brings it back as it was; FileGone removes the file.
func (r *LookRig) InterfaceGone() { r.vif, r.m.ifaces = r.m.ifaces[2:], r.m.ifaces[:2:2] }
func (r *LookRig) InterfaceBack() { r.m.ifaces = append(r.m.ifaces, r.vif...) }
func (r *LookRig) FileGone() {
	if err := os.Remove(r.file); err != nil {
		r.t.Fatal(err)
	}
}
