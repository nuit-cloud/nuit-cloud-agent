package tenantaddress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
)

// Standing is what a look at one address found.
type Standing int

const (
	// Waiting: the VLAN's interface is not there yet, or has no link. Nothing was sent.
	Waiting Standing = iota
	// NotHere: the address is neither on the VLAN's interface nor in its file (or the file is gone and no interface has the address), or it
	// is this machine's own. There is nothing to let go of.
	NotHere
	// Quiet: nobody answered for the address, on a network that was shown to carry question and answer.
	Quiet
	// Answered: another machine answered for the address.
	Answered
	// Unclear: a probe could not be sent, or silence or what was heard proves nothing.
	Unclear
)

// Look is the outcome of one look: the hardware address that answered, or why nothing is clear.
type Look struct {
	Standing Standing
	MAC      net.HardwareAddr
	Why      string
}

// answersNeeded is how many of a look's probes another machine must answer: one stray packet is not an answer.
const answersNeeded = 2

var gatewayLine = regexp.MustCompile(`\bip route replace default via ([0-9.]+) dev `)

// gateway is the VLAN's gateway, as the feature's file routes by it.
func gateway(content []byte) (netip.Addr, bool) {
	for _, l := range lines(content) {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		if mm := gatewayLine.FindStringSubmatch(l); mm != nil {
			a, err := netip.ParseAddr(mm[1])
			return a, err == nil && a.Is4()
		}
	}
	return netip.Addr{}, false
}

func (i iface) linkUp() bool {
	for _, f := range i.Flags {
		if f == "LOWER_UP" {
			return true
		}
	}
	return false
}

// LookAt asks the VLAN whether another machine answers for an address this machine carries, with the probes a take sends. It changes
// nothing. This machine's own answer is never heard: a packet socket does not see what its own interface sends, and an answer from another
// of its interfaces is told by the hardware address.
//
// Silence counts only when the VLAN's gateway answered just before: a port with a link may still not be passing anything on.
func (m Mover) LookAt(ctx context.Context, a netip.Addr, vlanID int) Look {
	mc, err := m.read(ctx, Params{VLANID: vlanID})
	if err != nil {
		if m.gone(ctx, a, vlanID) {
			return Look{Standing: NotHere}
		}
		return Look{Standing: Waiting, Why: err.Error()}
	}
	_, inFile := withoutAddress(mc.content, a)
	if _, live := mc.vif.has(a); a == mc.node || (!live && !inFile) {
		return Look{Standing: NotHere}
	}
	if !mc.vif.linkUp() {
		return Look{Standing: Waiting, Why: mc.vif.Name + " has no link"}
	}
	mac, err := net.ParseMAC(mc.vif.MAC)
	if err != nil || len(mac) != 6 {
		return Look{Standing: Unclear, Why: mc.vif.Name + " has no Ethernet address to ask from"}
	}
	link := Link{Name: mc.vif.Name, Index: mc.vif.Index, MAC: mac}
	own := map[string]bool{}
	for _, i := range mc.ifaces {
		own[strings.ToLower(i.MAC)] = true
	}
	arp := m.arp()

	why := "the VLAN's gateway did not answer, so that nobody else did proves nothing"
	carries := false
	if gw, ok := gateway(mc.content); !ok {
		why = "the VLAN's file names no gateway to try the network with"
	} else if c, err := arp.Probe(ctx, link, gw, interval); err != nil {
		return Look{Standing: Unclear, Why: fmt.Sprintf("could not ask on the VLAN: %v", err)}
	} else {
		carries = c.MAC != nil && !c.Probing && !own[c.MAC.String()]
	}

	answers, strange := 0, ""
	var who net.HardwareAddr
	for i := 0; i < Probes && answers < answersNeeded; i++ {
		c, err := arp.Probe(ctx, link, a, interval)
		switch {
		case err != nil:
			return Look{Standing: Unclear, Why: fmt.Sprintf("could not ask on the VLAN: %v", err)}
		case c.MAC == nil:
		case own[c.MAC.String()]:
			strange = "another interface of this machine answered"
		case c.Probing:
			strange = fmt.Sprintf("%s was asking for it too", c.MAC)
		default:
			answers, who = answers+1, c.MAC
		}
	}
	switch {
	case answers >= answersNeeded:
		return Look{Standing: Answered, MAC: who}
	case answers > 0:
		return Look{Standing: Unclear, Why: fmt.Sprintf("%s answered only once", who)}
	case strange != "":
		return Look{Standing: Unclear, Why: strange}
	case !carries:
		return Look{Standing: Unclear, Why: why}
	}
	return Look{Standing: Quiet}
}

// gone says whether the VLAN's file does not exist and no interface has the address: then nothing will put it here, however long one waits.
// An interface that is missing while its file is there may still come up.
func (m Mover) gone(ctx context.Context, a netip.Addr, vlanID int) bool {
	if _, err := os.Lstat(File(m.Root, vlanID)); !errors.Is(err, os.ErrNotExist) {
		return false
	}
	out, err := m.ip(ctx, "-d", "-j", "addr", "show")
	var ifaces []iface
	if err != nil || json.Unmarshal([]byte(out), &ifaces) != nil {
		return false
	}
	for _, i := range ifaces {
		if _, on := i.has(a); on {
			return false
		}
	}
	return true
}

// LetGo takes an address another machine answers for off this machine, live and out of the VLAN's file: a release, which never takes off
// the machine's own address.
func (m Mover) LetGo(ctx context.Context, a netip.Addr, vlanID int) error {
	if !a.Is4() {
		return errors.New("not an IPv4 address")
	}
	m.Released = nil // the caller records it, with who answered
	_, err := m.Release(ctx, Params{Action: "release", Address: a, VLANID: vlanID})
	return err
}
