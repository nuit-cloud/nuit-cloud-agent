#!/bin/sh
# Runs bootstrap.sh against a REAL NetworkManager, in throwaway containers (nuit-cloud/nuit-cloud#134). test-bootstrap.sh checks the
# decisions with a stub nmcli; this checks that NetworkManager does what those decisions count on.
#   sh internal/profiles/test-networkmanager.sh        (make test-networkmanager; needs Docker, skipped without it; not part of make test)
#
# Each case has a container of its own: a "router" in a second network namespace gives eth9 an address by DHCP on 10.30.0.0/24 (untagged)
# and also has 10.31.0.0/24 on VLAN 31. On arm64 the NetworkManager is Raspberry Pi OS's own build, on amd64 Debian's.
# Real here: NetworkManager, nmcli, DHCP, the VLAN, arping, ping, resolv.conf. NOT real, because a container has no systemd: systemctl,
# systemd-run (the timer is recorded, and a case runs its command itself), and a restart of the machine (NetworkManager is stopped, its
# run-time state and the interface's addresses are cleared, and it is started again). The platform's answer is a stub too: it answers when
# the router can be pinged from the address the proof uses. There is no wireless device: of ncs_wifi_off only the forgetting of saved
# networks runs here; taking a real Wi-Fi interface down does not.
set -eu
if [ "${1:-}" != --inside ]; then
  docker info >/dev/null 2>&1 || { echo "skipped: test-networkmanager needs Docker"; exit 0; }
  src="$(cd "$(dirname "$0")" && pwd)"; img=nuit-nm-test; tmp="$(mktemp -d)"; run="nuit-nm-test-$$"
  cases="same untagged tagged interrupted dns"
  trap 'for c in $cases; do docker rm -f "$run-$c" >/dev/null 2>&1 || true; done; rm -rf "$tmp"' EXIT
  docker build -q -t "$img" - >/dev/null <<'DOCKERFILE'
FROM debian:trixie
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends network-manager udev netplan.io dbus iproute2 iputils-ping iputils-arping dnsmasq-base curl ca-certificates procps kmod sqv >/dev/null
# Raspberry Pi OS's own NetworkManager (it keeps profiles in netplan's files); the archive's key comes from its keyring package, by checksum
RUN [ "$(dpkg --print-architecture)" != arm64 ] || { set -e; curl -fsS -o /tmp/k.deb https://archive.raspberrypi.com/debian/pool/main/r/raspberrypi-archive-keyring/raspberrypi-archive-keyring_2025.1+rpt1_all.deb; \
  echo "2e727149d7acb8cc7f604e66d0049161039c8aa1eaf1175e54f9e69d963d60e4  /tmp/k.deb" | sha256sum -c; dpkg-deb -x /tmp/k.deb /; \
  echo 'deb [signed-by=/usr/share/keyrings/raspberrypi-archive-keyring.pgp] http://archive.raspberrypi.com/debian trixie main' >/etc/apt/sources.list.d/raspi.list; \
  apt-get update -qq; apt-get install -y -qq --no-install-recommends network-manager netplan.io >/dev/null; }
# (Debian's rule leaves veth interfaces alone, and the test's cable is one)
RUN rm -f /usr/lib/udev/rules.d/85-nm-unmanaged.rules
DOCKERFILE
  for c in $cases; do
    docker run --rm --name "$run-$c" --privileged --memory 400m -v "$src:/src:ro" "$img" sh /src/test-networkmanager.sh --inside "$c" >"$tmp/$c" 2>&1 && echo pass >"$tmp/$c.rc" || echo fail >"$tmp/$c.rc" &
  done
  wait
  rc=0
  for c in $cases; do
    if [ "$(cat "$tmp/$c.rc")" = pass ]; then grep -E '^(ok|note) - ' "$tmp/$c"; else rc=1; echo "--- $c"; cat "$tmp/$c"; fi
  done
  [ "$rc" = 0 ] && echo "all passed" || echo "FAILED"
  exit "$rc"
fi

# ─── Inside a container ───────────────────────────────────────────────────────────────────────────────────────────────────────────
ok() { echo "ok - $1"; }
bad() { echo "FAIL - $1"; cat /tmp/out 2>/dev/null || true; ip -4 -br addr; ip -4 route; nmcli -g NAME,UUID,DEVICE,ACTIVE,AUTOCONNECT,AUTOCONNECT-PRIORITY connection show; cat /etc/resolv.conf; exit 1; }
mkdir -p /stub /tmp/s
cat >/stub/systemctl <<'S'
#!/bin/sh
case "$*" in
  "is-active --quiet NetworkManager") pgrep -x NetworkManager >/dev/null ;;
  "is-active"*) exit 1 ;;
  "stop nuit-cloud-address-rollback.timer") rm -f /tmp/s/timer ;;
esac
S
cat >/stub/systemd-run <<'S'
#!/bin/sh
for a in "$@"; do l="$a"; done; echo "$l" >/tmp/s/timer
S
cat >/stub/curl <<'S'
#!/bin/sh
# the platform: it answers when the router can be reached from the address asked for. /tmp/s/mode changes what happens at the proof
src=""; while [ $# -gt 0 ]; do [ "$1" != --interface ] || src="$2"; shift; done
echo "proof from $src" >>/tmp/s/proofs
case "$(cat /tmp/s/mode 2>/dev/null)" in
  down) exit 7 ;;
  down-once-old-address-gone) ip -4 -o addr show dev eth9 | grep -q inet || exit 7 ;;
  die) kill -9 "$(cat /tmp/s/pid)"; exit 7 ;;
  timer-fires) sh "$(cat /tmp/s/timer)" >/dev/null 2>&1; exit 0 ;;
esac
ping -c 1 -W 2 -I "$src" 10.30.0.1 >/dev/null 2>&1
S
printf '#!/bin/sh\nexec /usr/bin/sleep 0.3\n' >/stub/sleep   # the proof's waits between tries
chmod +x /stub/*
export PATH="/stub:$PATH"

ip link set eth0 down   # Docker's own: this machine has one cable
ip link add lan7 type dummy; ip addr add 192.168.7.2/24 dev lan7; ip link set lan7 up; ip route add 192.168.8.0/24 via 192.168.7.1   # something else, that must survive
ip netns add r; ip link add eth9 type veth peer name re0 netns r
ip netns exec r sh -c 'ip link set lo up; ip addr add 10.30.0.1/24 dev re0; ip link set re0 up; ip link add link re0 name re0.31 type vlan id 31; ip addr add 10.31.0.1/24 dev re0.31; ip link set re0.31 up; ip addr add 10.30.0.99/24 dev re0; ip addr add 10.31.0.99/24 dev re0.31'
ip netns exec r dnsmasq --port=0 --interface=re0 --dhcp-range=10.30.0.50,10.30.0.60,1h --dhcp-option=6,10.30.0.1 --domain=lab.example --dhcp-leasefile=/tmp/leases
umount /etc/resolv.conf 2>/dev/null || true
mkdir -p /run/dbus; dbus-daemon --system --fork
/usr/lib/systemd/systemd-udevd --daemon 2>/dev/null; udevadm trigger; udevadm settle
printf '[main]\nplugins=keyfile\nno-auto-default=*\n[device-others]\nmatch-device=interface-name:eth0,interface-name:lan7\nmanaged=0\n' >/etc/NetworkManager/conf.d/lab.conf
wait_for() { _n=0; until eval "$1"; do _n=$((_n + 1)); [ "$_n" -lt 60 ] || return 1; /usr/bin/sleep 0.25; done; }
start_nm() { NetworkManager; wait_for 'nmcli -g RUNNING general 2>/dev/null | grep -q running'; }
# a restart of the machine, as near as a container comes to it: nothing the kernel or NetworkManager held at run time is left
restart() {
  pkill -x NetworkManager; wait_for '! pgrep -x NetworkManager >/dev/null'
  ip link del eth9.31 2>/dev/null || true; ip addr flush dev eth9; ip link set eth9 down; rm -rf /run/NetworkManager; rm -f /tmp/s/timer
  start_nm; wait_for 'ip -4 route show default | grep -q default' || bad "no network after a restart"; /usr/bin/sleep 1
}
start_nm
# the machine's own profile, as Raspberry Pi OS makes it: any wired interface, DHCP
nmcli connection add type ethernet con-name netplan-eth9 ifname eth9 ipv4.method auto >/dev/null
OWN="$(nmcli -g connection.uuid connection show netplan-eth9)"
wait_for 'ip -4 route show default | grep -q "dev eth9"' || nmcli -w 20 connection up uuid "$OWN" >/dev/null
nmcli connection show uuid "$OWN" | grep -E '^(connection|ipv4|ipv6)\.' | grep -v timestamp >/tmp/own

addr4() { ip -4 -o addr show dev "$1" 2>/dev/null | awk '{print $4}' | tr '\n' ' '; }
gw() { ip -4 route show default | awk '{print $3, $5; exit}'; }
run() { # run <address> [vlan prefix gateway] [--check]
  _a="$1"; _v=""; [ -z "${2:-}" ] || _v="NCS_MANAGEMENT_VLAN=$2 NCS_MANAGEMENT_PREFIX=$3 NCS_MANAGEMENT_GATEWAY=$4"
  env NCS_MANAGEMENT_ADDRESS="$_a" NCS_PLATFORM_URL=https://agent.example $_v sh -c 'echo $$ >/tmp/s/pid; exec sh /src/bootstrap/bootstrap.sh nuit-cloud-address "$@"' sh ${5:-} >/tmp/out 2>&1
}
dhcp_back() { # the machine is as it was: DHCP's address, its own profile in use and untouched, none of the agent's left
  case "$(addr4 eth9)" in 10.30.0.5?/24\ |10.30.0.60/24\ ) ;; *) return 1 ;; esac
  [ "$(gw)" = "10.30.0.1 eth9" ] && [ ! -e /sys/class/net/eth9.31 ] && [ "$(nmcli -g UUID,DEVICE connection show --active | grep ':eth9$')" = "$OWN:eth9" ] && own_kept && others_kept
}
own_kept() { nmcli connection show uuid "$OWN" | grep -E '^(connection|ipv4|ipv6)\.' | grep -v timestamp | cmp -s - /tmp/own; }
others_kept() { [ "$(addr4 lan7)" = "192.168.7.2/24 " ] && ip -4 route | grep -q '^192.168.8.0/24 via 192.168.7.1'; }
# back: dhcp_back with nothing of the agent's left, within the moment NetworkManager takes to remove a deleted profile's interface
back() { wait_for 'dhcp_back && no_agent_profile' || return 1; [ "$_n" = 0 ] || echo "note - settled after $((_n * 250)) ms"; }
no_agent_profile() { ! nmcli -g NAME connection show | grep -q '^nuit-cloud-'; }
static_on() { # static_on <interface> <address/prefix> <gateway>
  [ "$(addr4 "$1")" = "$2 " ] && [ "$(gw)" = "$3 $1" ] && [ "$(nmcli -g NAME connection show | grep -c '^nuit-cloud-address$')" = 1 ] && own_kept && others_kept && [ ! -e /tmp/s/timer ]
}
wait_for 'dhcp_back' || bad "the lab's DHCP did not come up"
echo "note - $2: NetworkManager $(NetworkManager --version)"

case "$2" in
  same)
    run 10.30.0.99 && bad "an address another device has was taken"
    grep -q 'already answers' /tmp/out && back && ok "same subnet: an address another device answers for is refused and nothing changes" || bad "duplicate"
    run 10.30.0.11 || bad "apply"
    static_on eth9 10.30.0.11/24 10.30.0.1 && grep -q '^nameserver 10.30.0.1' /etc/resolv.conf && grep -q 'lab.example' /etc/resolv.conf && ok "same subnet: static, same gateway, the resolvers and search domain kept, the machine's own profile untouched" || bad "static"
    run 10.30.0.11 "" "" "" --check && ok "same subnet: --check is clean afterwards" || bad "check"
    restart; static_on eth9 10.30.0.11/24 10.30.0.1 && run 10.30.0.11 "" "" "" --check && ok "same subnet: after a restart it comes back static" || bad "restart"
    echo down >/tmp/s/mode; run 10.30.0.12 && bad "an unproved change of address passed"
    static_on eth9 10.30.0.11/24 10.30.0.1 && ok "same subnet: a failed change from one static address to another puts the first back" || bad "static to static undo"
    rm /tmp/s/mode; run 10.30.0.12 && static_on eth9 10.30.0.12/24 10.30.0.1 && ok "same subnet: a new address replaces the agent's earlier one" || bad "static to static"
    ;;
  untagged)
    echo down >/tmp/s/mode; run 10.30.0.11 30 24 10.30.0.1 && bad "an unproved change passed"
    grep -q 'old configuration was put back' /tmp/out && back && ok "untagged port: when the platform cannot be reached DHCP is back" || bad "undo"
    echo timer-fires >/tmp/s/mode; run 10.30.0.11 30 24 10.30.0.1 && bad "a change the timer had undone passed"
    grep -q 'took too long' /tmp/out && back && ok "untagged port: a change the safety timer undid is not kept" || bad "timer"
    rm /tmp/s/mode; run 10.30.0.11 30 24 10.30.0.1 || bad "apply"
    static_on eth9 10.30.0.11/24 10.30.0.1 && [ ! -e /sys/class/net/eth9.30 ] && run 10.30.0.11 30 24 10.30.0.1 --check && ok "untagged port: the VLAN's network is already there, so the address goes on the interface itself" || bad "static"
    restart; static_on eth9 10.30.0.11/24 10.30.0.1 && run 10.30.0.11 30 24 10.30.0.1 --check && ok "untagged port: after a restart it comes back static" || bad "restart"
    ;;
  tagged)
    run 10.31.0.99 31 24 10.31.0.1 && bad "an address another device has on the VLAN was taken"
    grep -q 'already answers for 10.31.0.99 on VLAN 31' /tmp/out && back && ok "tagged: an address another device answers for on the VLAN is refused" || bad "duplicate"
    echo down >/tmp/s/mode; run 10.31.0.11 31 24 10.31.0.1 && bad "an unproved move passed"
    grep -q 'old configuration was put back' /tmp/out && back && ok "tagged: when the platform cannot be reached the VLAN goes and DHCP stays" || bad "undo"
    echo down-once-old-address-gone >/tmp/s/mode; run 10.31.0.11 31 24 10.31.0.1 && bad "a move that fails without the old address passed"
    grep -q 'once the old address was gone' /tmp/out && back && ok "tagged: when the platform is lost once the old address goes, DHCP is back" || bad "second undo"
    rm /tmp/s/mode; run 10.31.0.11 31 24 10.31.0.1 || bad "apply"
    static_on eth9.31 10.31.0.11/24 10.31.0.1 && [ -z "$(addr4 eth9)" ] && run 10.31.0.11 31 24 10.31.0.1 --check && ok "tagged: the address and default route are on the VLAN, and the cable has no address" || bad "vlan"
    restart; wait_for 'static_on eth9.31 10.31.0.11/24 10.31.0.1' && [ -z "$(addr4 eth9)" ] && run 10.31.0.11 31 24 10.31.0.1 --check && ok "tagged: after a restart the VLAN comes back" || bad "restart"
    echo down >/tmp/s/mode; run 10.31.0.12 31 24 10.31.0.1 && bad "an unproved change on the VLAN passed"
    static_on eth9.31 10.31.0.11/24 10.31.0.1 && [ -z "$(addr4 eth9)" ] && ok "tagged: a failed change of address on the VLAN puts the first back" || bad "vlan to vlan undo"
    rm /tmp/s/mode; run 10.31.0.12 31 24 10.31.0.1 && static_on eth9.31 10.31.0.12/24 10.31.0.1 && [ -z "$(addr4 eth9)" ] && run 10.31.0.12 31 24 10.31.0.1 --check && ok "tagged: a new address on the same VLAN replaces the earlier one" || bad "vlan address change"
    ;;
  interrupted)
    # the machine goes down in the middle of the proof: the agent, its script and the timer are all gone
    echo die >/tmp/s/mode; run 10.30.0.11 30 24 10.30.0.1 && bad "it was not interrupted"
    [ "$(addr4 eth9)" = "10.30.0.11/24 " ] || bad "it was interrupted too early"
    restart; wait_for 'dhcp_back' && ok "interrupted, untagged: a restart before the proof comes back on DHCP" || bad "restart before the proof"
    run 10.31.0.11 31 24 10.31.0.1 && bad "it was not interrupted"
    [ "$(addr4 eth9.31)" = "10.31.0.11/24 " ] || bad "it was interrupted too early (tagged)"
    restart; wait_for 'dhcp_back' && ok "interrupted, tagged: a restart before the proof comes back on DHCP" || bad "restart before the proof (tagged)"
    # the timer alone, with the script dead and no restart
    run 10.31.0.11 31 24 10.31.0.1 && bad "it was not interrupted"
    sh "$(cat /tmp/s/timer)" >/dev/null 2>&1; rm -f /tmp/s/timer
    wait_for 'dhcp_back' && ok "interrupted: the safety timer alone puts DHCP back" || bad "timer alone"
    rm /tmp/s/mode; run 10.30.0.11 30 24 10.30.0.1 && static_on eth9 10.30.0.11/24 10.30.0.1 && ok "interrupted: the next run is not stopped by what was left, and leaves one profile" || bad "after an interruption"
    ;;
  dns)
    res() { env NCS_DNS_SERVERS="$1" sh /src/bootstrap/bootstrap.sh nuit-cloud-resolvers ${2:-} >/tmp/out 2>&1; }
    servers() { awk '$1 == "nameserver" {printf "%s ", $2}' /etc/resolv.conf; }
    res "10.20.0.22 10.20.0.67" --check && bad "DHCP's resolvers passed the check"
    res "10.20.0.22 10.20.0.67" || bad "resolvers"
    [ "$(servers)" = "10.20.0.22 10.20.0.67 " ] && grep -q lab.example /etc/resolv.conf && res "10.20.0.22 10.20.0.67" --check && ok "resolvers: NetworkManager lists exactly the platform's, the search domain kept" || bad "resolvers result"
    nmcli -w 20 connection up uuid "$OWN" >/dev/null; [ "$(servers)" = "10.20.0.22 10.20.0.67 " ] && ok "resolvers: a new lease does not bring DHCP's back" || bad "resolvers after a lease"
    run 10.30.0.11 && static_on eth9 10.30.0.11/24 10.30.0.1 && [ "$(servers)" = "10.20.0.22 10.20.0.67 " ] || bad "resolvers after the address"
    restart; [ "$(servers)" = "10.20.0.22 10.20.0.67 " ] && grep -q lab.example /etc/resolv.conf && ok "resolvers: kept with the static address and after a restart" || bad "resolvers after a restart"
    # what is saved of a wireless network: one profile in NetworkManager's directory, one in netplan's (as Raspberry Pi OS has it), and cloud-init's
    nmcli connection add type wifi con-name plain ifname wlan0 ssid lab wifi-sec.key-mgmt wpa-psk wifi-sec.psk SECRETPASS1 >/dev/null
    nmcli connection add type wifi con-name netplan-wlan0-lab ifname wlan0 ssid lab wifi-sec.key-mgmt wpa-psk wifi-sec.psk SECRETPASS2 >/dev/null
    echo "note - saved wireless profiles were in: $(grep -rl SECRETPASS /etc | tr '\n' ' ')"
    mkdir -p /boot/firmware /var/lib/cloud/instances/i /etc/cloud
    printf 'network:\n  version: 2\n  wifis:\n    wlan0:\n      access-points:\n        "lab":\n          password: "SECRETPASS3"\n' >/boot/firmware/network-config
    printf '{"wifis": {"wlan0": {"access-points": {"lab": {"password": "SECRETPASS4"}}}}}' >/var/lib/cloud/instances/i/network-config.json
    printf '\200\004\225\005wifis\224\010password\224\013SECRETPASS5\224' >/var/lib/cloud/instances/i/obj.pkl   # as cloud-init pickles it: no colon
    # sourced as bootstrap.sh does (the feature itself starts from a wireless interface, which is not there)
    ( p() { printf '%s%s\n' "" "$1"; }; ROOT=""; NC_USER=nuitcloud; . /src/bootstrap/features.sh; ! wifi_forgotten && nm_wifi_forget && wifi_forgotten ) >/tmp/out 2>&1 || bad "forgetting the wireless network"
    ! grep -rlq SECRETPASS /etc /run /var /boot && [ -f /etc/cloud/cloud-init.disabled ] && ! grep -q SECRETPASS /tmp/out && static_on eth9 10.30.0.11/24 10.30.0.1 \
      && ok "wireless: every saved copy of the passphrase is gone (NetworkManager's, netplan's, cloud-init's), and the wired address stays" || { grep -rl SECRETPASS /etc /run /var /boot; bad "a passphrase is left"; }
    ;;
esac
