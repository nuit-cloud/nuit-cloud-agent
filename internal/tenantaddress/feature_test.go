package tenantaddress

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// renderByFeature is the VLAN file the real ncs_vlan feature (internal/profiles/bootstrap/features.sh, vlan_render) writes for node
// 10.20.0.2/24 on enp0s31f6.5 with the given tenant addresses, keeping the tenant lines of existing (when not empty), as its apply does.
func renderByFeature(t *testing.T, tenants, existing string) string {
	t.Helper()
	return renderByFeatureOn(t, "enp0s31f6", tenants, existing)
}

// renderByFeatureOn is renderByFeature with the VLAN on another parent interface, and env overriding the slice.
func renderByFeatureOn(t *testing.T, parent, tenants, existing string, env ...string) string {
	t.Helper()
	return renderWith(t, `. "$1"; vlan_render "$3" "$2"`, parent, existing, append([]string{"NCS_VLAN_ID=5", "NCS_VLAN_PREFIX=24", "NCS_VLAN_ADDRESS=10.20.0.2",
		"NCS_VLAN_GATEWAY=10.20.0.1", "NCS_VLAN_TENANT_ADDRESSES=" + tenants}, env...))
}

// renderPlatformByFeature is the VLAN file the real ncs_platform_vlan feature (nuit-cloud/nuit-cloud#251) writes for the platform services
// network as ncs-tower-tghf has it, 10.32.0.12/24 on VLAN 32 by 10.32.0.1, with the VLAN on parent, keeping the `ip addr add` lines of
// existing (when not empty), as its apply does.
func renderPlatformByFeature(t *testing.T, parent, existing string) string {
	t.Helper()
	return renderWith(t, `. "$1"; vlan_ctx platform; vlan_render "$3" "$2"`, parent, existing,
		[]string{"NCS_PSN_ID=32", "NCS_PSN_PREFIX=24", "NCS_PSN_ADDRESS=10.32.0.12", "NCS_PSN_GATEWAY=10.32.0.1"})
}

// renderWith runs script with features.sh, a file holding existing (or "" when it is empty) and parent as $1, $2 and $3, and env added.
func renderWith(t *testing.T, script, parent, existing string, env []string) string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh to run the feature with")
	}
	features, err := filepath.Abs(filepath.Join("..", "profiles", "bootstrap", "features.sh"))
	if err != nil {
		t.Fatal(err)
	}
	prev := ""
	if existing != "" {
		prev = filepath.Join(t.TempDir(), "previous")
		if err := os.WriteFile(prev, []byte(existing), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(sh, "-eu", "-c", script, "render", features, prev, parent)
	cmd.Env = append(append(os.Environ(), "NC_USER=nuit"), env...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("the feature did not render: %v", err)
	}
	return string(out)
}

func tenantLines(content string) []string {
	var out []string
	for _, l := range strings.Split(content, "\n") {
		if strings.Contains(l, "ip addr add ") {
			out = append(out, l)
		}
	}
	return out
}

// The file the feature renders today, with its tenant list given, is the one this package was written against.
func TestTheFeatureStillRendersTheFileTakeAndReleaseWereWrittenFor(t *testing.T) {
	if got := renderByFeature(t, "10.20.0.3 10.20.0.30 10.20.0.4", ""); got != agentFile {
		t.Errorf("the feature renders\n%s\nwant\n%s", got, agentFile)
	}
}

// Tenant addresses are leases the platform moves with tenant-address (nuit-cloud/nuit-cloud#189); the VLAN profile may be given none.
// Take, the feature again, and Release then each keep the others' work.
func TestTakeAndReleaseWorkOnAFileTheFeatureRenderedWithNoTenantAddresses(t *testing.T) {
	content := renderByFeature(t, "", "")
	if len(tenantLines(content)) != 0 {
		t.Fatalf("an empty list rendered tenant lines:\n%s", content)
	}
	root, file := scratch(t, content)
	m := newMachine()
	if _, err := mover(root, m, &fakeARP{}).Take(context.Background(), params("take", "10.20.0.3")); err != nil {
		t.Fatal(err)
	}
	if _, err := mover(root, m, &fakeARP{}).Take(context.Background(), params("take", "10.20.0.7")); err != nil {
		t.Fatal(err)
	}
	line7 := "    post-up ip addr add 10.20.0.7/24 dev enp0s31f6.5 2>/dev/null || true\n"
	if want := strings.Replace(content, "    address 10.20.0.2/24\n", "    address 10.20.0.2/24\n"+line3+line7, 1); read(t, file) != want {
		t.Fatalf("after two takes the file is\n%s", read(t, file))
	}

	// the profile applied again, given one address of its own: the task's lines stay, the given one is added after them
	again := renderByFeature(t, "10.20.0.4", read(t, file))
	want := []string{strings.TrimSuffix(line3, "\n"), strings.TrimSuffix(line7, "\n"), "    post-up ip addr add 10.20.0.4/24 dev enp0s31f6.5 2>/dev/null || true"}
	if got := tenantLines(again); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("the feature rendered the tenant lines\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// given an address already there, it is not written twice; given none, nothing is dropped
	if got := tenantLines(renderByFeature(t, "10.20.0.7", again)); len(got) != 3 {
		t.Errorf("a given address already in the file was written again: %v", got)
	}
	if got := tenantLines(renderByFeature(t, "", again)); len(got) != 3 {
		t.Errorf("an empty list dropped tenant lines: %v", got)
	}
	if err := os.WriteFile(file, []byte(again), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := mover(root, m, &fakeARP{}).Release(context.Background(), params("release", "10.20.0.7")); err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(again, line7, "", 1); read(t, file) != want {
		t.Errorf("after the release the file is\n%s", read(t, file))
	}
}

// A hand-made file (scripts/server-vlan5.sh) the feature rewrites keeps every tenant line, and Take and Release find them after.
func TestAFileTheFeatureRewroteFromAHandMadeOneKeepsItsTenantAddresses(t *testing.T) {
	content := renderByFeature(t, "10.20.0.5", handFile)
	want := []string{
		"    post-up ip addr add 10.20.0.3/24 dev enp0s31f6.5 2>/dev/null || true",
		"    post-up ip addr add 10.20.0.30/24 dev enp0s31f6.5 2>/dev/null || true",
		"    post-up ip addr add 10.20.0.4/24 dev enp0s31f6.5 2>/dev/null || true",
		"    post-up ip addr add 10.20.0.5/24 dev enp0s31f6.5 2>/dev/null || true",
	}
	if got := tenantLines(content); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("the tenant lines are\n%s", strings.Join(got, "\n"))
	}
	root, file := scratch(t, content)
	m := newMachine("10.20.0.3", "10.20.0.30", "10.20.0.4", "10.20.0.5")
	if _, err := mover(root, m, &fakeARP{}).Release(context.Background(), params("release", "10.20.0.30")); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read(t, file), "10.20.0.30/") || !strings.Contains(read(t, file), "ip addr add 10.20.0.3/24") {
		t.Errorf("the release took the wrong line:\n%s", read(t, file))
	}
}

// On a parent whose name leaves no room for <parent>.5 (a Raspberry Pi's enx<mac>, 15 characters; nuit-cloud/nuit-cloud#197) the feature
// writes vlan5, tied to its parent by vlan-raw-device, and Take and Release work on that file and that interface.
func TestTakeAndReleaseWorkOnTheVLAN5FileTheFeatureWritesForAFifteenCharacterParent(t *testing.T) {
	const parent = "enxb827ebdbcb96"
	content := renderByFeatureOn(t, parent, "10.20.0.3", "")
	for _, want := range []string{"auto vlan5\n", "iface vlan5 inet static\n", "    vlan-raw-device " + parent + "\n",
		"ip link add link " + parent + " name vlan5 type vlan id 5", "net.ipv4.conf.vlan5.rp_filter=2", TenantLine(netip.MustParseAddr("10.20.0.3"), 24, "vlan5")} {
		if !strings.Contains(content, want) {
			t.Fatalf("the feature rendered no %q:\n%s", want, content)
		}
	}
	if strings.Contains(content, parent+".5") {
		t.Fatalf("the feature rendered an interface name longer than 15 characters:\n%s", content)
	}
	root, file := scratch(t, content)
	m := newMachine("10.20.0.3")
	m.ifaces[1].Name, m.ifaces[3].Name = parent, "vlan5"
	if _, err := mover(root, m, &fakeARP{}).Take(context.Background(), params("take", "10.20.0.7")); err != nil {
		t.Fatal(err)
	}
	if got := m.changes(); len(got) != 1 || got[0] != "addr add 10.20.0.7/24 dev vlan5" || !strings.Contains(read(t, file), TenantLine(netip.MustParseAddr("10.20.0.7"), 24, "vlan5")) {
		t.Fatalf("ran %v; the file is\n%s", got, read(t, file))
	}
	if _, err := mover(root, m, &fakeARP{}).Release(context.Background(), params("release", "10.20.0.3")); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read(t, file), "10.20.0.3/") || m.on("vlan5", "10.20.0.3") {
		t.Errorf("after the release the file is\n%s", read(t, file))
	}
}

// The tenant VLAN's network grows from /24 to /16 and the node gets an address of its own in 10.20.255.0/24 (nuit-cloud/nuit-cloud#197): the
// feature rewrites the stanza with the new address and prefix and gives every tenant line kept the new prefix, the rest of each line as it
// was. That is the file a take with prefix 16 then works on, and a take with the old prefix is refused.
func TestTheFeatureMovesTheFileTo16AndTakeThenUses16(t *testing.T) {
	got := renderByFeatureOn(t, "enp0s31f6", "10.20.0.3 10.20.0.30 10.20.0.4", agentFile, "NCS_VLAN_PREFIX=16", "NCS_VLAN_ADDRESS=10.20.255.2")
	if got != agentFile16 {
		t.Fatalf("the feature renders\n%s\nwant\n%s", got, agentFile16)
	}
	root, file := scratch(t, got)
	m := newMachine16("10.20.0.3", "10.20.0.30", "10.20.0.4")
	p := params("take", "10.20.0.7")
	p.Prefix = 16
	if _, err := mover(root, m, &fakeARP{}).Take(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, file), "    post-up ip addr add 10.20.0.7/16 dev enp0s31f6.5 2>/dev/null || true\n") || !m.onWith("enp0s31f6.5", "10.20.0.7", 16) {
		t.Errorf("not taken with /16: %v\n%s", m.changes(), read(t, file))
	}
	before := read(t, file)
	m.calls = nil
	if _, err := mover(root, m, &fakeARP{}).Take(context.Background(), params("take", "10.20.0.8")); err == nil || !strings.Contains(err.Error(), "/24") {
		t.Errorf("a take with the old prefix: %v", err)
	}
	if read(t, file) != before || len(m.changes()) != 0 {
		t.Error("a refused take changed something")
	}
}

// The platform services network (nuit-cloud/nuit-cloud#251) is a second VLAN beside the tenant VLAN, set up by the ncs_platform_vlan
// feature in a file of the same shape. Its service addresses (10.32.0.20 to .254) are leases container-management hands to platform
// services on the platform's Docker, and nuit-cloud-servers puts each on the machine with this same task, {vlanId: 32, prefix: 24}.

// newPlatformMachine is newMachine (the tenant VLAN enp0s31f6.5 with 10.20.0.2 and 10.20.0.3) with the platform services network beside
// it as ncs-tower-tghf has it: enp0s31f6.32, VLAN 32 on the same parent (so the same MAC), with its own 10.32.0.12/24 and the given
// addresses taken on it, and docker0, the bridge of the platform's Docker.
func newPlatformMachine(taken ...string) *fakeMachine {
	m := newMachine("10.20.0.3")
	psn := iface{Index: 5, Name: "enp0s31f6.32", MAC: vifMAC, Addrs: []ifaceAddr{{Family: "inet", Local: "10.32.0.12", PrefixLen: 24}}, LinkInfo: vlan(32)}
	for _, a := range taken {
		psn.Addrs = append(psn.Addrs, ifaceAddr{Family: "inet", Local: a, PrefixLen: 24, Secondary: true})
	}
	m.ifaces = append(m.ifaces, psn, iface{Index: 6, Name: "docker0", MAC: "aa:bb:cc:dd:ee:03", Addrs: []ifaceAddr{{Family: "inet", Local: "172.30.0.1", PrefixLen: 24}}})
	return m
}

// platformScratch is scratch with the tenant VLAN's file holding tenant and the platform services network's (nuit-cloud-vlan32) platform.
func platformScratch(t *testing.T, tenant, platform string) (root, tenantFile, platformFile string) {
	t.Helper()
	root, tenantFile = scratch(t, tenant)
	platformFile = File(root, 32)
	if err := os.WriteFile(platformFile, []byte(platform), 0o640); err != nil {
		t.Fatal(err)
	}
	return root, tenantFile, platformFile
}

// psnParams is a tenant-address task for the platform services network, as nuit-cloud-servers sends it for a service address.
func psnParams(action, addr string) Params {
	return Params{Action: action, Address: netip.MustParseAddr(addr), Prefix: 24, VLANID: 32}
}

const psnLine25 = "    post-up ip addr add 10.32.0.25/24 dev enp0s31f6.32 2>/dev/null || true\n"

// Take and release with vlanId 32 work on the file ncs_platform_vlan writes: the line goes in after the address line and out again, its
// first line and every line of the feature's are kept byte for byte, the probes and announcements go out on the VLAN 32 interface, and
// the tenant VLAN's file and addresses are not touched. The feature applied again keeps the line, and the machine's own platform address
// is never released.
func TestTakeAndReleaseWorkOnThePlatformServicesNetworksFile(t *testing.T) {
	content := renderPlatformByFeature(t, "enp0s31f6", "")
	if !strings.HasPrefix(content, "# Managed by the nuit-cloud agent (ncs_platform_vlan)") || len(tenantLines(content)) != 0 {
		t.Fatalf("the feature rendered\n%s", content)
	}
	root, tf, pf := platformScratch(t, agentFile, content)
	m := newPlatformMachine()
	a := &fakeARP{}
	res, err := mover(root, m, a).Take(context.Background(), psnParams("take", "10.32.0.25"))
	if err != nil {
		t.Fatal(err)
	}
	if res != (TakeResult{Action: "take", Address: "10.32.0.25", FileChanged: true, Announcements: 3}) {
		t.Errorf("%+v", res)
	}
	if want := strings.Replace(content, "    address 10.32.0.12/24\n", "    address 10.32.0.12/24\n"+psnLine25, 1); read(t, pf) != want {
		t.Fatalf("after the take the file is\n%s\nwant\n%s", read(t, pf), want)
	}
	if got := m.changes(); len(got) != 1 || got[0] != "addr add 10.32.0.25/24 dev enp0s31f6.32" {
		t.Errorf("ran %v", got)
	}
	if a.probes != Probes || len(a.announced) != Announcements {
		t.Errorf("%d probes, %d announcements", a.probes, len(a.announced))
	}
	for _, x := range a.announced {
		if x != netip.MustParseAddr("10.32.0.25") {
			t.Errorf("announced %s", x)
		}
	}
	for _, l := range a.links {
		if l.Name != "enp0s31f6.32" || l.Index != 5 || l.MAC.String() != vifMAC {
			t.Errorf("ARP on %+v, not on the VLAN 32 interface", l)
		}
	}
	if read(t, tf) != agentFile || !m.on("enp0s31f6.32", "10.32.0.25") || m.on("enp0s31f6.5", "10.32.0.25") || !m.on("enp0s31f6.5", "10.20.0.3") {
		t.Error("the take touched the tenant VLAN")
	}

	// ncs_platform_vlan applied again (its live path and a fresh ifup both render the file from the one there): the task's line is
	// kept, every other line is the feature's as before, and rendering that again changes nothing
	again := renderPlatformByFeature(t, "enp0s31f6", read(t, pf))
	if got := tenantLines(again); len(got) != 1 || got[0] != strings.TrimSuffix(psnLine25, "\n") {
		t.Fatalf("the feature kept the lines %v", got)
	}
	if strings.Replace(again, psnLine25, "", 1) != content {
		t.Fatalf("the feature rendered its own lines differently with the task's line in the file:\n%s", again)
	}
	if renderPlatformByFeature(t, "enp0s31f6", again) != again {
		t.Error("the feature's rendering of its own file is not stable")
	}
	if err := os.WriteFile(pf, []byte(again), 0o640); err != nil {
		t.Fatal(err)
	}

	// the machine's own address on the platform services network is never released, nor taken as a service address
	m.calls = nil
	if _, err := mover(root, m, &fakeARP{}).Release(context.Background(), psnParams("release", "10.32.0.12")); err == nil || !strings.Contains(err.Error(), "this machine's own address") {
		t.Errorf("release of the own address: %v", err)
	}
	if _, err := mover(root, m, &fakeARP{}).Take(context.Background(), psnParams("take", "10.32.0.12")); err == nil || !strings.Contains(err.Error(), "this machine's own address") {
		t.Errorf("take of the own address: %v", err)
	}
	if read(t, pf) != again || len(m.changes()) != 0 || !m.on("enp0s31f6.32", "10.32.0.12") {
		t.Fatal("something was changed")
	}

	// the release takes the address off VLAN 32 and its line out: the file is the feature's again, byte for byte
	rel, err := mover(root, m, &fakeARP{}).Release(context.Background(), psnParams("release", "10.32.0.25"))
	if err != nil {
		t.Fatal(err)
	}
	if rel != (ReleaseResult{Action: "release", Address: "10.32.0.25", WasPresent: true, FileChanged: true}) {
		t.Errorf("%+v", rel)
	}
	if read(t, pf) != content {
		t.Errorf("after the release the file is\n%s\nwant\n%s", read(t, pf), content)
	}
	if got := m.changes(); len(got) != 1 || got[0] != "addr del 10.32.0.25/24 dev enp0s31f6.32" || !m.on("enp0s31f6.32", "10.32.0.12") {
		t.Errorf("ran %v", got)
	}
	if fi, _ := os.Stat(pf); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	if read(t, tf) != agentFile || !m.on("enp0s31f6.5", "10.20.0.3") {
		t.Error("the release touched the tenant VLAN")
	}
}

// What a take refuses on the tenant VLAN it refuses on the platform services network: an address another machine on VLAN 32 answers for
// or is probing for (the probes go out on VLAN 32), a prefix other than the stanza's /24, and an address on another interface of this
// machine (the tenant VLAN's, or Docker's bridge).
func TestOnThePlatformServicesNetworkTakeRefusesWhatItRefusesOnTheTenantVLAN(t *testing.T) {
	content := renderPlatformByFeature(t, "enp0s31f6", "")
	other := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x99}
	cases := map[string]struct {
		claim  Claim
		prefix int
		on     int // the index in newPlatformMachine's interfaces that already holds 10.32.0.25, or 0
		want   string
		probed bool
	}{
		"another machine answers":   {claim: Claim{MAC: other}, want: "still answered on the VLAN by " + otherMAC, probed: true},
		"another machine probes":    {claim: Claim{MAC: other, Probing: true}, want: "being taken on the VLAN by " + otherMAC, probed: true},
		"another prefix":            {prefix: 16, want: "the prefix /16 is not the VLAN's on this machine (/24)"},
		"on the tenant VLAN":        {on: 3, want: "10.32.0.25 is on enp0s31f6.5 on this machine, not on the VLAN interface enp0s31f6.32"},
		"on the platform's bridge":  {on: 5, want: "10.32.0.25 is on docker0 on this machine"},
		"on the physical interface": {on: 1, want: "10.32.0.25 is on enp0s31f6 on this machine"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			root, tf, pf := platformScratch(t, agentFile, content)
			m := newPlatformMachine()
			if c.on != 0 {
				m.ifaces[c.on].Addrs = append(m.ifaces[c.on].Addrs, ifaceAddr{Family: "inet", Local: "10.32.0.25", PrefixLen: 32})
			}
			p := psnParams("take", "10.32.0.25")
			if c.prefix != 0 {
				p.Prefix = c.prefix
			}
			a := &fakeARP{claim: c.claim}
			_, err := mover(root, m, a).Take(context.Background(), p)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%v", err)
			}
			if read(t, pf) != content || read(t, tf) != agentFile || len(m.changes()) != 0 || len(a.announced) != 0 || (a.probes > 0) != c.probed {
				t.Errorf("something was changed or sent: %v, %d probes, %d announcements", m.changes(), a.probes, len(a.announced))
			}
			for _, l := range a.links {
				if l.Name != "enp0s31f6.32" {
					t.Errorf("probed on %s", l.Name)
				}
			}
		})
	}
}

// A task for one VLAN never moves an address of the other: the platform services network's own address is not taken onto, nor released
// from, the tenant VLAN, and a tenant address not onto or from VLAN 32. Each VLAN's file stays as it was.
func TestATaskForOneVLANLeavesTheOthersAddressesAlone(t *testing.T) {
	content := renderPlatformByFeature(t, "enp0s31f6", "")
	for _, c := range []struct {
		p    Params
		want string // "" for a release that finds nothing to do on its VLAN
	}{
		{params("take", "10.32.0.12"), "10.32.0.12 is on enp0s31f6.32 on this machine, not on the VLAN interface enp0s31f6.5"},
		{params("release", "10.32.0.12"), ""},
		{psnParams("take", "10.20.0.3"), "10.20.0.3 is on enp0s31f6.5 on this machine, not on the VLAN interface enp0s31f6.32"},
		{psnParams("release", "10.20.0.3"), ""},
		{psnParams("release", "10.20.0.2"), ""},
	} {
		root, tf, pf := platformScratch(t, agentFile, content)
		m := newPlatformMachine()
		a := &fakeARP{}
		var err error
		var res ReleaseResult
		if c.p.Action == "take" {
			_, err = mover(root, m, a).Take(context.Background(), c.p)
		} else {
			res, err = mover(root, m, a).Release(context.Background(), c.p)
		}
		switch {
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s %s on VLAN %d: %v", c.p.Action, c.p.Address, c.p.VLANID, err)
		case c.want == "" && (err != nil || res.WasPresent || res.FileChanged):
			t.Errorf("%s %s on VLAN %d: %+v %v", c.p.Action, c.p.Address, c.p.VLANID, res, err)
		}
		if read(t, pf) != content || read(t, tf) != agentFile || len(m.changes()) != 0 || a.probes != 0 || len(a.announced) != 0 ||
			!m.on("enp0s31f6.32", "10.32.0.12") || !m.on("enp0s31f6.5", "10.20.0.3") || !m.on("enp0s31f6.5", "10.20.0.2") {
			t.Errorf("%s %s on VLAN %d changed something: %v", c.p.Action, c.p.Address, c.p.VLANID, m.changes())
		}
	}
}

// On a parent whose name leaves no room for <parent>.32 (15 characters, nuit-cloud/nuit-cloud#197) the feature writes vlan32 beside vlan5,
// and take and release with vlanId 32 work on that interface and its file.
func TestOnAFifteenCharacterParentTakeAndReleaseWorkOnVlan32(t *testing.T) {
	const parent = "enxb827ebdbcb96"
	content := renderPlatformByFeature(t, parent, "")
	for _, want := range []string{"auto vlan32\n", "iface vlan32 inet static\n", "    vlan-raw-device " + parent + "\n", "ip link add link " + parent + " name vlan32 type vlan id 32",
		"net.ipv4.conf.vlan32.rp_filter=2", "-i vlan32 -m conntrack --ctstate NEW -j CONNMARK --set-mark 0x20"} {
		if !strings.Contains(content, want) {
			t.Fatalf("the feature rendered no %q:\n%s", want, content)
		}
	}
	if strings.Contains(content, parent+".32") {
		t.Fatalf("the feature rendered an interface name longer than 15 characters:\n%s", content)
	}
	tenant := renderByFeatureOn(t, parent, "10.20.0.3", "")
	root, tf, pf := platformScratch(t, tenant, content)
	m := newPlatformMachine()
	m.ifaces[1].Name, m.ifaces[3].Name, m.ifaces[4].Name = parent, "vlan5", "vlan32"
	a := &fakeARP{}
	if _, err := mover(root, m, a).Take(context.Background(), psnParams("take", "10.32.0.25")); err != nil {
		t.Fatal(err)
	}
	line := TenantLine(netip.MustParseAddr("10.32.0.25"), 24, "vlan32") + "\n"
	if got := m.changes(); len(got) != 1 || got[0] != "addr add 10.32.0.25/24 dev vlan32" || read(t, pf) != strings.Replace(content, "    address 10.32.0.12/24\n", "    address 10.32.0.12/24\n"+line, 1) {
		t.Fatalf("ran %v; the file is\n%s", got, read(t, pf))
	}
	for _, l := range a.links {
		if l.Name != "vlan32" || l.Index != 5 {
			t.Errorf("ARP on %+v", l)
		}
	}
	again := renderPlatformByFeature(t, parent, read(t, pf))
	if strings.Replace(again, line, "", 1) != content || len(tenantLines(again)) != 1 {
		t.Fatalf("the feature applied again rendered\n%s", again)
	}
	if err := os.WriteFile(pf, []byte(again), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := mover(root, m, &fakeARP{}).Release(context.Background(), psnParams("release", "10.32.0.25")); err != nil {
		t.Fatal(err)
	}
	if read(t, pf) != content || m.on("vlan32", "10.32.0.25") || !m.on("vlan32", "10.32.0.12") || read(t, tf) != tenant {
		t.Errorf("after the release the file is\n%s", read(t, pf))
	}
}

// A take whose address is outside the VLAN's network (the network of the stanza's own address with the VLAN's prefix) is refused with
// nothing sent or changed, naming both networks: a tenant address sent with vlanId 32, a platform service's address sent with the tenant
// VLAN's id. A take inside the network works on both VLANs exactly as before, and a release of an address that is not there is still
// nothing to do.
func TestTakeRefusesAnAddressOutsideTheVLANsNetwork(t *testing.T) {
	content := renderPlatformByFeature(t, "enp0s31f6", "")
	tenant16 := func(addr string) Params {
		return Params{Action: "take", Address: netip.MustParseAddr(addr), Prefix: 16, VLANID: 5}
	}

	for _, c := range []struct {
		name string
		p    Params
		want string
	}{
		{"a tenant address on VLAN 32", psnParams("take", "10.20.0.40"), "10.20.0.40/24 is in 10.20.0.0/24, not in VLAN 32's network 10.32.0.0/24 (this machine's own address on it is 10.32.0.12)"},
		{"a platform address on VLAN 5", tenant16("10.32.0.25"), "10.32.0.25/16 is in 10.32.0.0/16, not in VLAN 5's network 10.20.0.0/16 (this machine's own address on it is 10.20.255.2)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, tf, pf := platformScratch(t, agentFile16, content)
			m := newPlatformMachine()
			m.ifaces[3].Addrs = newMachine16("10.20.0.3").ifaces[3].Addrs
			a := &fakeARP{}
			_, err := mover(root, m, a).Take(context.Background(), c.p)
			if err == nil || err.Error() != c.want {
				t.Fatalf("got %v\nwant %s", err, c.want)
			}
			if read(t, pf) != content || read(t, tf) != agentFile16 || len(m.changes()) != 0 || a.probes != 0 || len(a.announced) != 0 {
				t.Errorf("something was changed or sent: %v, %d probes, %d announcements", m.changes(), a.probes, len(a.announced))
			}
			// a release of the same address finds nothing to do, as before
			res, err := mover(root, m, a).Release(context.Background(), Params{Action: "release", Address: c.p.Address, Prefix: c.p.Prefix, VLANID: c.p.VLANID})
			if err != nil || res != (ReleaseResult{Action: "release", Address: c.p.Address.String()}) || len(m.changes()) != 0 {
				t.Errorf("release: %+v %v %v", res, err, m.changes())
			}
		})
	}

	t.Run("inside the network on both VLANs", func(t *testing.T) {
		root, tf, pf := platformScratch(t, agentFile16, content)
		m := newPlatformMachine()
		m.ifaces[3].Addrs = newMachine16("10.20.0.3").ifaces[3].Addrs
		a := &fakeARP{}
		res, err := mover(root, m, a).Take(context.Background(), psnParams("take", "10.32.0.25"))
		if err != nil || res != (TakeResult{Action: "take", Address: "10.32.0.25", FileChanged: true, Announcements: 3}) {
			t.Fatalf("VLAN 32: %+v %v", res, err)
		}
		if want := strings.Replace(content, "    address 10.32.0.12/24\n", "    address 10.32.0.12/24\n"+psnLine25, 1); read(t, pf) != want {
			t.Errorf("VLAN 32 file\n%s", read(t, pf))
		}
		res, err = mover(root, m, a).Take(context.Background(), tenant16("10.20.0.40"))
		if err != nil || res != (TakeResult{Action: "take", Address: "10.20.0.40", FileChanged: true, Announcements: 3}) {
			t.Fatalf("VLAN 5: %+v %v", res, err)
		}
		line4 := "    post-up ip addr add 10.20.0.4/16 dev enp0s31f6.5 2>/dev/null || true\n"
		if want := strings.Replace(agentFile16, line4, line4+"    post-up ip addr add 10.20.0.40/16 dev enp0s31f6.5 2>/dev/null || true\n", 1); read(t, tf) != want {
			t.Errorf("VLAN 5 file\n%s", read(t, tf))
		}
		if got := strings.Join(m.changes(), "|"); got != "addr add 10.32.0.25/24 dev enp0s31f6.32|addr add 10.20.0.40/16 dev enp0s31f6.5" {
			t.Errorf("ran %s", got)
		}
		if a.probes != 2*Probes || len(a.announced) != 2*Announcements {
			t.Errorf("%d probes, %d announcements", a.probes, len(a.announced))
		}
	})
}

// With no file for the VLAN the task names, the message names the VLAN by its id, not as the tenant VLAN.
func TestWithoutTheVLAN32FileTheMessageNamesVLAN32(t *testing.T) {
	root, _ := scratch(t, agentFile)
	for _, p := range []Params{psnParams("take", "10.32.0.25"), psnParams("release", "10.32.0.25")} {
		m := newPlatformMachine()
		var err error
		if p.Action == "take" {
			_, err = mover(root, m, &fakeARP{}).Take(context.Background(), p)
		} else {
			_, err = mover(root, m, &fakeARP{}).Release(context.Background(), p)
		}
		want := "this machine has no file for VLAN 32 set up by the platform (no /etc/network/interfaces.d/nuit-cloud-vlan32 configuring enp0s31f6.32)"
		if err == nil || err.Error() != want || len(m.changes()) != 0 {
			t.Errorf("%s: %v", p.Action, err)
		}
	}
}
