#!/bin/sh
# Tests ncs_no_root (nuit-cloud/nuit-cloud#134) with Debian's real sudo, visudo, gpasswd, su, sshd and polkit rules, in a throwaway container.
#   sh internal/profiles/test-no-root.sh        (make test-no-root)
# Not real there, because a container has no systemd, cable or firewall of its own: systemctl, loginctl and nft are stubs, the three network
# features are taken as satisfied, and the machine's files are dated before the (real) boot. test-bootstrap.sh covers those conditions.
set -eu
src="$(cd "$(dirname "$0")" && pwd)"
if ! docker info >/dev/null 2>&1; then echo "skipped: no Docker here"; exit 0; fi
name="nuit-noroot-134"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker rm -f "$name" >/dev/null 2>&1 || true
docker run -d --name "$name" --memory 300m -v "$src/bootstrap:/src:ro" debian:trixie sleep 600 >/dev/null
docker exec -i "$name" sh -s <<'INSIDE'
set -eu
ok() { echo "ok - $1"; }
bad() { echo "FAIL - $1" >&2; [ ! -f /tmp/out ] || cat /tmp/out >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
apt-get update -qq && apt-get install -y -qq --no-install-recommends sudo polkitd openssh-server procps >/dev/null 2>&1 || bad "could not install the packages"
cp -R /src /b
printf 'f_ncs_address_ok() { :; }\nf_ncs_wired_ok() { :; }\nf_ncs_wifi_off_ok() { :; }\n' >>/b/features.sh
for c in systemctl loginctl nft; do printf '#!/bin/sh\necho "%s $*" >>/tmp/calls\n' "$c" >/usr/local/bin/$c; chmod 755 /usr/local/bin/$c; done
# a stock Raspberry Pi OS's login: an administrator, by group and by cloud-init's file
groupadd -f netdev; useradd -m -s /bin/bash -G adm,sudo,netdev nuitcloud; echo 'nuitcloud:pw' | chpasswd
mkdir -p /home/nuitcloud/.ssh /etc/cloud /etc/nuit-cloud/control-plane /var/lib/nuit-cloud-agent /run/sshd
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc test' >/home/nuitcloud/.ssh/authorized_keys
printf '# Created by cloud-init v. 25.2 on Thu\n\n# User rules for nuitcloud\nnuitcloud ALL=(ALL) NOPASSWD:ALL\n' >/etc/sudoers.d/90-cloud-init-users; chmod 440 /etc/sudoers.d/90-cloud-init-users
printf 'PermitRootLogin no\nPasswordAuthentication no\n' >/etc/ssh/sshd_config.d/00-nuit-cloud.conf
echo t >/etc/nuit-cloud/firewall.nft; echo r >/etc/nuit-cloud/control-plane/applied-scheduler; echo '{"machineId":"m"}' >/var/lib/nuit-cloud-agent/state.json
# NetworkManager's own polkit rule, as Debian ships it
cat >/usr/share/polkit-1/rules.d/org.freedesktop.NetworkManager.rules <<'R'
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.NetworkManager.settings.modify.system" && subject.local && subject.active &&
        (subject.isInGroup ("sudo") || subject.isInGroup ("netdev"))) { return polkit.Result.YES; }
});
R
run() { NCS_MANAGEMENT_ADDRESS=10.30.0.11 sh /b/bootstrap.sh nuit-cloud-no-root "$@" >/tmp/out 2>&1; }

[ "$(su - nuitcloud -c 'sudo -n id -u')" = 0 ] && ok "before: the login becomes root with sudo" || bad "the login could not sudo before"
rm -f /etc/sudoers.d/90-cloud-init-users.off; mv /etc/sudoers.d/90-cloud-init-users /tmp/ci
[ "$(su - nuitcloud -c 'echo pw | sudo -S -p "" id -u' 2>/dev/null)" = 0 ] && ok "before: and by the sudo group alone, with its password" || bad "the sudo group gave nothing before"
mv /tmp/ci /etc/sudoers.d/90-cloud-init-users
rm -f /tmp/calls; run && bad "applied although the machine has not restarted"
grep -q 'MANUAL  ncs_no_root' /tmp/out && grep -q 'has not restarted' /tmp/out && [ "$(grep -c '^  - ' /tmp/out)" = 1 ] && id -nG nuitcloud | grep -qw sudo && [ -e /etc/sudoers.d/90-cloud-init-users ] \
  && ok "files newer than the boot: refused, for that alone, and nothing changed" || bad "the restart refusal"
touch -d '2020-01-01' /etc/nuit-cloud/firewall.nft /etc/nuit-cloud/control-plane/applied-scheduler /etc/ssh/sshd_config.d/00-nuit-cloud.conf

echo 'nuitcloud ALL=(root) /usr/bin/id' >/etc/sudoers.d/010_own; chmod 440 /etc/sudoers.d/010_own
run && bad "applied with a stray rule"; grep -q 'other sudoers rules give nuitcloud something: /etc/sudoers.d/010_own' /tmp/out && id -nG nuitcloud | grep -qw sudo && ok "a stray rule: named, refused, nothing changed" || bad "the stray rule"
rm /etc/sudoers.d/010_own

su - nuitcloud -c 'nohup sleep 500 >/dev/null 2>&1 &'; sleep 1; old="$(pgrep -u nuitcloud sleep)"; [ -n "$old" ] || bad "no old session to end"
run || bad "the apply"
grep -q 'done    ncs_no_root' /tmp/out && ok "the apply says it is done" || bad "the apply's result"
grep -q 'loginctl terminate-user nuitcloud' /tmp/calls && ! ps -o stat= -p "$old" | grep -qv "^Z" && ok "a process holding the old groups was ended, even though loginctl (a stub) ended nothing" || bad "the old session"
sudo -l -U nuitcloud >/tmp/out 2>&1 || true; grep -q 'User nuitcloud is not allowed to run sudo' /tmp/out && ok "sudo -l -U: $(cat /tmp/out)" || bad "sudo -l -U"
groups="$(su - nuitcloud -c 'id -nG')"; case " $groups " in *" sudo "*|*" netdev "*) bad "a new login has: $groups" ;; *) ok "a new login has only: $groups" ;; esac
[ "$(su - nuitcloud -c 'echo pw | sudo -S -p "" id -u' 2>/dev/null || true)" = "" ] && ok "a new login with the right password gets nothing from sudo" || bad "sudo still works"
[ ! -e /etc/sudoers.d/90-cloud-init-users ] && [ -s /etc/cloud/cloud-init.disabled ] && visudo -c >/dev/null && ok "cloud-init's rule is gone, cloud-init is off, sudoers is valid" || bad "cloud-init"
grep -q AAAA /home/nuitcloud/.ssh/authorized_keys && getent shadow nuitcloud | grep -q ':\$' && ok "the account, its password and its key are untouched" || bad "the account changed"
run && run --check && ok "again: nothing to do, and the check is clean" || bad "the second run"
usermod -aG sudo nuitcloud; run --check && bad "the check passed with the account back in sudo"; ok "the account back in sudo is drift"
INSIDE
echo "all passed"
