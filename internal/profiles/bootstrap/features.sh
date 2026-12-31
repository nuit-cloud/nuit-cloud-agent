# Features for bootstrap.sh. Each is a pair: f_<name>_ok (exit 0 if already satisfied, changing nothing) and
# f_<name>_do (make it so; exit 3 = "a person has to do this", with a message). Profiles may set the defaults below.
LOG_MAX_SIZE="${LOG_MAX_SIZE:-10m}"
LOG_MAX_FILE="${LOG_MAX_FILE:-3}"
NGINX_DIR="${NGINX_DIR:-/home/$NC_USER/nginx}"
JOURNAL_MAX="${JOURNAL_MAX:-50M}"

# The user the platform logs in as over SSH. Creating it (and installing the platform's key) is deliberately by hand.
f_user_ok() { id "$NC_USER" >/dev/null 2>&1; }
f_user_do() { echo "  create $NC_USER and install the platform's SSH key (ssh-copy-id) first, then run this again" >&2; return 3; }

# A feature that is about to download something first checks the machine can resolve the host it will use, so a machine with dead resolvers
# is told so plainly (MANUAL, before anything is changed) instead of failing deep inside apt or curl. Call it only on the path that downloads.
net_resolves() { # net_resolves [host]
  _h="${1:-deb.debian.org}"
  if command -v timeout >/dev/null 2>&1; then timeout 8 getent hosts "$_h" >/dev/null 2>&1; else getent hosts "$_h" >/dev/null 2>&1; fi && return 0
  _ns="$(awk '$1=="nameserver" {printf "%s%s", sep, $2; sep=", "}' "$(p /etc/resolv.conf)" 2>/dev/null)"
  echo "  this machine cannot resolve names (its resolvers: ${_ns:-none}): set them first (the platform's Name resolution panel, or the nuit-cloud-resolvers profile)" >&2
  return 3
}

# The proof a network change makes before it is kept: the platform answers (GET /api/agent/download/VERSION, which needs no credential).
# The agent passes NCS_PLATFORM_URL and, with it, NCS_PLATFORM_ROUTES (nuit-cloud/nuit-cloud#260): the ways it reaches the platform itself,
# best first, space-separated, so the proof does not depend on the machine's own resolvers. `name` (curl looks the name up), `resolve=<host>:
# <port>:<address>` (the name at an address the control plane resolver gave the agent just before the task: curl --resolve) and
# `connect-to=<host>:<port>:<address>:<port>` (a fallback address: curl --connect-to). TLS is checked against the platform's name on every
# route. Unset (an older agent): by name, as before; set and empty: the agent knows no route that works now, so nothing can prove the change.
# platform_reach [curl options...]: one try by each route, in order; 0 as soon as one answers
platform_reach() {
  for _pr in ${NCS_PLATFORM_ROUTES-name}; do
    case "$_pr" in
      name) _pr_opt="" ;;
      resolve=*) _pr_opt=--resolve ;;
      connect-to=*) _pr_opt=--connect-to ;;
      *) continue ;;
    esac
    _pr_val="${_pr#*=}"
    if [ -n "$_pr_opt" ]; then
      case "$_pr_val" in ''|*[!A-Za-z0-9.:-]*) continue ;; esac   # only what the agent sends: a host, ports and addresses
      curl -fsS --connect-timeout 5 --max-time 15 "$@" "$_pr_opt" "$_pr_val" -o /dev/null "$NCS_PLATFORM_URL/api/agent/download/VERSION" 2>/dev/null && return 0
    else
      curl -fsS --connect-timeout 5 --max-time 15 "$@" -o /dev/null "$NCS_PLATFORM_URL/api/agent/download/VERSION" 2>/dev/null && return 0
    fi
  done
  return 1
}
# platform_prove [curl options...]: platform_reach up to six times, 5 s apart, and not started again after two minutes (a rollback timer
# that waits ADDR_ROLLBACK_SECONDS, 180 s, must not fire while it is still trying)
platform_prove() {
  _pp_end=$(( $(date +%s) + 120 ))
  for _ in 1 2 3 4 5 6; do
    platform_reach "$@" && return 0
    [ "$(date +%s)" -lt "$_pp_end" ] || return 1
    sleep 5
  done
  return 1
}

f_docker_ok() { command -v docker >/dev/null 2>&1 && systemctl is-enabled --quiet docker 2>/dev/null; }
f_docker_do() {
  if ! command -v docker >/dev/null 2>&1; then
    # Debian's own package from the machine's apt sources (the platform's package source once it is in use, nuit-cloud/nuit-cloud#129),
    # never a script fetched from the internet and piped into a shell.
    net_resolves || return 3
    apt-get update -qq && apt-get install -y -qq docker.io || return 1
  fi
  systemctl enable --now docker
}

# The platform drives `docker` as the user: the docker group and nothing else (no sudo).
f_docker_group_ok() { id -nG "$NC_USER" 2>/dev/null | tr ' ' '\n' | grep -qx docker; }
f_docker_group_do() { usermod -aG docker "$NC_USER"; }

# Cap every container's log; one chatty service filling the disk is the likeliest outage. Docker applies it only to
# containers created afterwards, so nuit-nginx (stateless: bind mounts) is removed here and recreated by the nginx feature.
f_docker_logs_ok() { grep -q '"max-size"' "$(p /etc/docker/daemon.json)" 2>/dev/null; }
f_docker_logs_do() {
  if [ -e "$(p /etc/docker/daemon.json)" ]; then echo "  /etc/docker/daemon.json exists without a log cap; left alone — add log-opts max-size/max-file yourself" >&2; return 3; fi
  write_if_missing /etc/docker/daemon.json <<JSON
{
  "log-driver": "json-file",
  "log-opts": { "max-size": "$LOG_MAX_SIZE", "max-file": "$LOG_MAX_FILE" }
}
JSON
  systemctl restart docker
  docker rm -f nuit-nginx >/dev/null 2>&1 || true
}

f_updates_ok() { dpkg -s unattended-upgrades >/dev/null 2>&1 && [ -e "$(p /etc/apt/apt.conf.d/20auto-upgrades)" ]; }
f_updates_do() {
  dpkg -s unattended-upgrades >/dev/null 2>&1 || { net_resolves || return 3; apt-get update -qq && apt-get install -y -qq unattended-upgrades; }
  printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' | write_if_missing /etc/apt/apt.conf.d/20auto-upgrades
}

# Certificate checks and token expiry depend on the clock. A clock service that is *running* is not enough: one that cannot reach a time server leaves the
# clock wherever it was (a fresh install's was hours out, and the agent refused every task as expired), so where timedatectl can say, the check is that
# the clock is synchronised, and applying waits a little for it to be.
f_timesync_running() { systemctl is-active --quiet systemd-timesyncd || systemctl is-active --quiet chrony || systemctl is-active --quiet ntpsec; }
f_timesync_synced() { [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = yes ]; }
f_timesync_ok() { f_timesync_running && { ! command -v timedatectl >/dev/null 2>&1 || f_timesync_synced; }; }
f_timesync_do() {
  if ! systemctl is-active --quiet chrony && ! systemctl is-active --quiet ntpsec; then
    dpkg -s systemd-timesyncd >/dev/null 2>&1 || { net_resolves || return 3; apt-get install -y -qq systemd-timesyncd; }
    systemctl enable systemd-timesyncd >/dev/null 2>&1 || true
    systemctl restart systemd-timesyncd >/dev/null 2>&1 || true
  fi
  timedatectl set-ntp true 2>/dev/null || true
  command -v timedatectl >/dev/null 2>&1 || return 0
  _ts=0
  while [ "$_ts" -lt "${TIMESYNC_WAIT_SECONDS:-30}" ]; do f_timesync_synced && return 0; _ts=$((_ts + 1)); sleep 1; done
  echo "  the clock service is running but the clock is not synchronising (can this machine reach a time server on UDP port 123?)" >&2
  return 1
}

# Unused images cleared weekly by a systemd timer (a minimal Debian has no cron). Running containers' images are kept.
f_prune_ok() { [ -e "$(p /etc/systemd/system/nuit-docker-prune.timer)" ]; }
f_prune_do() {
  write_if_missing /etc/systemd/system/nuit-docker-prune.service <<'UNIT'
[Unit]
Description=Remove unused Docker images older than a week

[Service]
Type=oneshot
ExecStart=/usr/bin/docker image prune --all --force --filter until=168h
UNIT
  write_if_missing /etc/systemd/system/nuit-docker-prune.timer <<'UNIT'
[Unit]
Description=Weekly removal of unused Docker images

[Timer]
OnCalendar=weekly
Persistent=true

[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable --now nuit-docker-prune.timer
}

# nginx in Docker on 80/443, config and certificates managed by the platform. certs is mounted at the SAME path inside
# the container because the platform writes host paths into the nginx config.
f_nginx_ok() { docker inspect nuit-nginx >/dev/null 2>&1; }
f_nginx_do() {
  install -d -o "$NC_USER" -g "$NC_USER" "$NGINX_DIR" "$NGINX_DIR/conf.d" "$NGINX_DIR/certs"
  docker run -d --name nuit-nginx -p 80:80 -p 443:443 \
    -v "$NGINX_DIR/conf.d:/etc/nginx/conf.d" -v "$NGINX_DIR/certs:$NGINX_DIR/certs" \
    --restart unless-stopped nginx:alpine
}

# ---- Raspberry Pi ----------------------------------------------------------------------------------------------

# Boot files moved to /boot/firmware in Bookworm.
boot_dir() { if [ -e "$(p /boot/firmware/cmdline.txt)" ]; then p /boot/firmware; else p /boot; fi; }

# 64-bit OS: many images (Pi-hole, Unbound, Technitium, the dyndns probe) are arm64-first, and a 32-bit userland is
# no help to the Pi 3's 1 GB. The OS cannot be switched in place, so this is for a person.
f_pi_arch_ok() { [ "$(uname -m)" = aarch64 ]; }
f_pi_arch_do() { echo "  this is a $(uname -m) system; reinstall Raspberry Pi OS Lite (64-bit) — it cannot be switched in place" >&2; return 3; }

# Docker's memory limits (a service's limits.memoryMb) need the memory cgroup, off by default on Raspberry Pi OS.
f_pi_cgroup_ok() { grep -q 'cgroup_enable=memory' "$(boot_dir)/cmdline.txt" 2>/dev/null && grep -q 'cgroup_memory=1' "$(boot_dir)/cmdline.txt"; }
f_pi_cgroup_do() {
  f="$(boot_dir)/cmdline.txt"; [ -e "$f" ] || { echo "  no cmdline.txt found" >&2; return 1; }
  rewrite "$f" sh -c 'printf "%s cgroup_enable=memory cgroup_memory=1\n" "$(tr -d "\n" <"$1")"' _ "$f"
  REBOOT=1
}

# Headless: give the GPU the minimum so the 1 GB goes to containers.
f_pi_gpumem_ok() { grep -q '^gpu_mem=' "$(boot_dir)/config.txt" 2>/dev/null; }
f_pi_gpumem_do() {
  f="$(boot_dir)/config.txt"; [ -e "$f" ] || { echo "  no config.txt found" >&2; return 1; }
  rewrite "$f" sh -c 'cat "$1"; printf "\n# nuit-cloud: headless\ngpu_mem=16\n"' _ "$f"
  REBOOT=1
}

# Swap in compressed RAM, not on the SD card (slow, and swapping wears the card out). Replaces the SD swap file.
f_pi_zram_ok() { dpkg -s zram-tools >/dev/null 2>&1 && ! systemctl is-enabled --quiet dphys-swapfile 2>/dev/null; }
f_pi_zram_do() {
  dpkg -s zram-tools >/dev/null 2>&1 || { net_resolves || return 3; apt-get update -qq && apt-get install -y -qq zram-tools; }
  printf 'ALGO=zstd\nPERCENT=50\n' | write_if_missing /etc/default/zramswap
  systemctl disable --now dphys-swapfile 2>/dev/null || true
  systemctl enable --now zramswap
}

# Fewer SD-card writes and a bounded journal.
f_pi_journal_ok() { [ -e "$(p /etc/systemd/journald.conf.d/nuit-cloud.conf)" ]; }
f_pi_journal_do() {
  printf '[Journal]\nSystemMaxUse=%s\nSyncIntervalSec=5m\n' "$JOURNAL_MAX" | write_if_missing /etc/systemd/journald.conf.d/nuit-cloud.conf
  systemctl restart systemd-journald
}

# A hung unattended Pi reboots itself (the SoC has a hardware watchdog).
f_pi_watchdog_ok() { [ -e "$(p /etc/systemd/system.conf.d/nuit-watchdog.conf)" ]; }
f_pi_watchdog_do() {
  printf '[Manager]\nRuntimeWatchdogSec=15\nRebootWatchdogSec=2min\n' | write_if_missing /etc/systemd/system.conf.d/nuit-watchdog.conf
  systemctl daemon-reexec
}

summary() {
  echo "Clock synchronised: $(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo unknown)"
  echo "Still to do by hand: open 80 and 443 to the internet if this serves routes (firewall / router / cloud security group)."
  if command -v vcgencmd >/dev/null 2>&1; then echo "Power/thermal flags (0x0 is healthy): $(vcgencmd get_throttled 2>/dev/null)"; fi
}

# ─── Nuit Cloud Server (a machine the platform controls; see CONTEXT.md and ADR 0001) ──────────────────────────────────
# These are conservative on purpose: anything that could lock a person out of the machine (SSH settings) or needs a person
# at the hardware (a cable, the BIOS) is reported MANUAL and never changed behind their back.

# What the agent and the runtime need on a minimal Debian: a way to fetch things over TLS, and the network tools.
f_ncs_packages_ok() { dpkg -s ca-certificates >/dev/null 2>&1 && dpkg -s curl >/dev/null 2>&1 && dpkg -s iproute2 >/dev/null 2>&1 && dpkg -s iputils-arping >/dev/null 2>&1; }
f_ncs_packages_do() { net_resolves || return 3; apt-get update -qq && apt-get install -y -qq ca-certificates curl iproute2 iputils-arping; }

# Wired by default: at least one physical, non-wireless interface that is up and has an address. A cable is a person's job.
f_ncs_wired_ok() {
  for d in "$(p /sys/class/net)"/*; do
    [ -e "$d" ] || continue
    n="$(basename "$d")"
    case "$n" in lo) continue ;; esac
    [ -e "$d/wireless" ] || [ -e "$d/phy80211" ] && continue          # wireless
    [ -L "$d" ] && case "$(readlink "$d")" in *virtual*) continue ;; esac   # bridges, veths, tunnels
    [ "$(cat "$d/operstate" 2>/dev/null)" = up ] && return 0
  done
  return 1
}
f_ncs_wired_do() { echo "  no wired connection is up: connect a cable (or record a decision to allow wireless in the portal), then run this again" >&2; return 3; }

# Root over SSH with a password, or password logins at all, are left to a person: changing sshd before key login is proven
# can lock everyone out. Satisfied once neither is allowed.
sshd_effective() { # sshd_effective <keyword>: the value sshd would use, or empty
  if command -v sshd >/dev/null 2>&1; then sshd -T 2>/dev/null | awk -v k="$1" 'tolower($1)==k {print tolower($2); exit}'; fi
}
f_ncs_ssh_ok() {
  root="$(sshd_effective permitrootlogin)"; pass="$(sshd_effective passwordauthentication)"
  [ -n "$root" ] && [ "$root" != yes ] && [ "$pass" = no ]
}
f_ncs_ssh_do() {
  echo "  set PermitRootLogin no (or prohibit-password) and PasswordAuthentication no in /etc/ssh/sshd_config.d/, AFTER you have shown that key login as $NC_USER works" >&2
  return 3
}

# A bounded journal on every server (the Pi profile's is the same file).
f_journal_ok() { [ -e "$(p /etc/systemd/journald.conf.d/nuit-cloud.conf)" ]; }
f_journal_do() {
  printf '[Journal]\nSystemMaxUse=%s\n' "$JOURNAL_MAX" | write_if_missing /etc/systemd/journald.conf.d/nuit-cloud.conf
  systemctl restart systemd-journald
}

# The Nuit Container Service runs each container as a microVM: it needs /dev/kvm. If the CPU supports it and the module is
# simply not loaded, load it; if virtualisation is off in the firmware, only a person can turn it on.
f_kvm_ok() { [ -e "$(p /dev/kvm)" ]; }
f_kvm_do() {
  modprobe kvm_intel 2>/dev/null || modprobe kvm_amd 2>/dev/null || true
  [ -e "$(p /dev/kvm)" ] && return 0
  echo "  no /dev/kvm: turn on Intel VT-x / AMD-V in the BIOS/UEFI (or enable nested virtualisation on the host), then run this again" >&2
  return 3
}

# cgroup v2 (the unified hierarchy): the runtime enforces each tenant's limits through it. The default on current Debian.
f_cgroup2_ok() { [ -e "$(p /sys/fs/cgroup/cgroup.controllers)" ]; }
f_cgroup2_do() { echo "  boot with the unified cgroup hierarchy (systemd.unified_cgroup_hierarchy=1 on the kernel command line), then reboot" >&2; return 3; }

# The Nuit Container Service runtime (a dedicated containerd service beside any Docker, the shim, the CNI bridge, the signed
# guest artifacts), installed from the oci-saas bundle. The agent hands this feature what it needs when the platform asks for a
# profile-apply, already downloaded and checked against the SHA-256 in the signed task:
#   NCS_RUNTIME_BUNDLE            the bundle tarball (oci-saas-bundle.tar.gz)
#   NCS_RUNTIME_BUNDLE_SHA256     its SHA-256 (recorded on the machine, so a different pinned bundle shows as drift)
#   NCS_RUNTIME_ROOT_FINGERPRINT  the fingerprint of the root key the bundle's keys must chain to. artifacts.pub comes from the
#                                 bundle, so checking the guest artifacts against it alone would be circular: this pins the anchor
#   NCS_CONTAINERD_TARBALL        the pinned official containerd 2.x release (Debian's own package is 1.7)
#   NCS_CONTAINERD_VERSION        its version ("2.2.10"), also given to a check: the runtime's containerd must be that one
#   NCS_CRICTL_TARBALL            the pinned crictl release (Debian 13 has no cri-tools package)
# Run by hand without them, the feature says what is missing. The first install gives the node the bundle's initial policy, which
# admits namespace nuit-cloud-platform only; the platform's hourly policy-sync replaces it once the node is a registered pool host.
OCISAAS_ETC="${OCISAAS_ETC:-/etc/oci-saas}"
# Where the pinned containerd 2.x lives, always (nuit-cloud/nuit-cloud#251): a directory of the runtime's own that no package ships into,
# with the runtime's unit pointed at it by a systemd drop-in (which survives the bundle rewriting the unit). /usr/bin/containerd is the
# path of Debian's `containerd` package (1.7, pulled in by docker.io): a pinned 2.x put there is overwritten when Docker is installed,
# and the runtime would then start 1.7 with its v3 config on its next restart. Before #251 the pinned 2.x went to /usr/bin/containerd
# when nothing was there; such a machine is drift, and an apply moves it here (ocisaas_containerd_move).
OCISAAS_CONTAINERD_DIR="${OCISAAS_CONTAINERD_DIR:-/usr/local/lib/oci-saas/bin}"
OCISAAS_CONTAINERD_DROPIN=/etc/systemd/system/containerd-ocisaas.service.d/10-dedicated-containerd.conf
# The bundle's smoke test (a pod in a microVM answers HTTP) is kept here so the agent's runtime-smoke task can run it later: root-owned, copied from the verified bundle.
OCISAAS_SMOKE="${OCISAAS_SMOKE:-/usr/local/lib/nuit-cloud/oci-saas-smoke.sh}"
# What "installed" means, in two parts the platform tells apart: the runtime is *running* here (its binary, its service, its socket, its keys),
# and the platform has a *record* of it (the smoke script it keeps, and the SHA-256 of the bundle it came from). A runtime installed by hand
# before the profile existed is running with no record; the first note below says exactly that, and the nuit-container-service-record profile
# writes the record, after comparing what is installed with the pinned bundle, without restarting anything.
# The platform looks for this phrase in the notes of a drifting oci_saas_runtime (lib/src/commissioning.ts in nuit-cloud/nuit-cloud-servers).
OCISAAS_UNRECORDED_NOTE='installed and running, but not recorded'
ocisaas_running() {
  [ -x "$(p /usr/local/bin/crictl-ocisaas)" ] && systemctl is-active --quiet containerd-ocisaas \
    && [ -e "$(p /run/oci-saas/containerd.sock)" ] \
    && [ -s "$(p "$OCISAAS_ETC/artifacts.pub")" ] && [ -s "$(p "$OCISAAS_ETC/policy.pub")" ]
}
ocisaas_recorded() {
  [ -x "$(p "$OCISAAS_SMOKE")" ] || return 1
  # when the platform names a bundle, the one recorded must be it (an upgrade then shows as drift)
  [ -z "${NCS_RUNTIME_BUNDLE_SHA256:-}" ] || [ "$(cat "$(p "$OCISAAS_ETC/installed-bundle")" 2>/dev/null)" = "$NCS_RUNTIME_BUNDLE_SHA256" ]
}
ocisaas_containerd_dropin() { printf '[Service]\nExecStart=\nExecStart=%s/containerd --config %s/containerd.toml\n' "$OCISAAS_CONTAINERD_DIR" "$OCISAAS_ETC"; }
# containerd_version_of <binary> -> the version it says it is, without a leading v ("2.2.10" from "containerd github.com/containerd/
# containerd/v2 v2.2.10 <commit>"), or nothing
containerd_version_of() {
  "$1" --version 2>/dev/null | awk '{for (i = 2; i <= NF; i++) if ($i ~ /^v?[0-9]+\.[0-9]+\.[0-9]+/) {v = $i; sub(/^v/, "", v); print v; exit}}'
}
# containerd_version_ok <version>: the pinned one when the platform names it (NCS_CONTAINERD_VERSION), else any 2.x
containerd_version_ok() {
  if [ -n "${NCS_CONTAINERD_VERSION:-}" ]; then [ "$1" = "${NCS_CONTAINERD_VERSION#v}" ]; else case "$1" in 2.*) return 0 ;; *) return 1 ;; esac; fi
}
containerd_wanted() { if [ -n "${NCS_CONTAINERD_VERSION:-}" ]; then echo "the pinned ${NCS_CONTAINERD_VERSION#v}"; else echo "containerd 2.x"; fi; }
# ocisaas_containerd_why -> why the runtime's containerd is not the pinned one in its own directory, or nothing when it is: the binary there
# and its version, the drop-in that points the unit at it, and the running containerd-ocisaas started from that file (the kernel shows a
# file replaced since as "<path> (deleted)"). The running one is skipped when it cannot be read (not running, or /proc not readable).
ocisaas_containerd_why() {
  _cb="$(p "$OCISAAS_CONTAINERD_DIR/containerd")"
  [ -x "$_cb" ] || { echo "it is not in $OCISAAS_CONTAINERD_DIR (the runtime's own directory)"; return 0; }
  _cv="$(containerd_version_of "$_cb")"
  containerd_version_ok "$_cv" || { echo "$OCISAAS_CONTAINERD_DIR/containerd is ${_cv:-of no version it says}, not $(containerd_wanted)"; return 0; }
  [ "$(cat "$(p "$OCISAAS_CONTAINERD_DROPIN")" 2>/dev/null)" = "$(ocisaas_containerd_dropin)" ] || { echo "the runtime's unit is not pointed at it ($OCISAAS_CONTAINERD_DROPIN)"; return 0; }
  _cpid="$(systemctl show -p MainPID --value containerd-ocisaas 2>/dev/null)" || _cpid=
  case "$_cpid" in '' | 0 | *[!0-9]*) return 0 ;; esac
  _cexe="$(readlink "$(p "/proc/$_cpid/exe")" 2>/dev/null)" || return 0
  [ -z "$_cexe" ] || [ "$_cexe" = "$OCISAAS_CONTAINERD_DIR/containerd" ] || echo "the running containerd-ocisaas was started from $_cexe, not $OCISAAS_CONTAINERD_DIR/containerd"
  return 0
}
f_oci_saas_runtime_ok() {
  if ocisaas_running; then
    _cwhy="$(ocisaas_containerd_why)"
    ocisaas_recorded && [ -z "$_cwhy" ] && return 0
    [ -z "$_cwhy" ] || echo "  the runtime's containerd: $_cwhy. Applying this profile puts the pinned containerd in $OCISAAS_CONTAINERD_DIR and restarts containerd-ocisaas (running pods keep running)" >&2
    ocisaas_recorded && return 1
    missing=
    [ -x "$(p "$OCISAAS_SMOKE")" ] || missing="the smoke-test script ($OCISAAS_SMOKE)"
    if [ ! -e "$(p "$OCISAAS_ETC/installed-bundle")" ]; then
      missing="${missing:+$missing, }the record of which bundle it came from ($OCISAAS_ETC/installed-bundle)"
      echo "  $OCISAAS_UNRECORDED_NOTE: missing $missing. Nothing needs installing: the nuit-container-service-record profile compares what is here with the pinned bundle and writes the record without restarting anything" >&2
    elif [ -n "$missing" ]; then
      echo "  $OCISAAS_UNRECORDED_NOTE: missing $missing. The nuit-container-service-record profile puts it back without restarting anything" >&2
    else
      echo "  a different bundle is recorded here than the one the platform pins: applying this profile upgrades the runtime (and restarts it)" >&2
    fi
    return 1
  fi
  miss=
  [ -x "$(p /usr/local/bin/crictl-ocisaas)" ] || miss="$miss crictl-ocisaas"
  systemctl is-active --quiet containerd-ocisaas || miss="$miss containerd-ocisaas(service not active)"
  [ -e "$(p /run/oci-saas/containerd.sock)" ] || miss="$miss the-runtime-socket"
  { [ -s "$(p "$OCISAAS_ETC/artifacts.pub")" ] && [ -s "$(p "$OCISAAS_ETC/policy.pub")" ]; } || miss="$miss the-key-files"
  echo "  not installed, or not running here; missing:$miss" >&2
  return 1
}

# The fingerprint of the root key in a keys file (`root <hex>`): the SHA-256 of the key's bytes. Nothing at all (and no output) when it cannot be
# worked out: a missing tool must never look like a different key, so the empty input's hash is refused too. perl is part of Debian's base system
# (xxd is not: it comes with vim-common, and a machine installed by hand may lack it); xxd is the fallback.
root_fingerprint_of() { # root_fingerprint_of <artifacts.pub>
  hex="$(awk '$1=="root" {print $2; exit}' "$1")"
  [ -n "$hex" ] || return 1
  if command -v perl >/dev/null 2>&1; then got="$(printf '%s' "$hex" | perl -ne 'print pack("H*", $_)' | sha256sum | awk '{print $1}')"
  elif command -v xxd >/dev/null 2>&1; then got="$(printf '%s' "$hex" | xxd -r -p | sha256sum | awk '{print $1}')"
  else return 1; fi
  [ -n "$got" ] && [ "$got" != e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ] && printf '%s\n' "$got"
}

f_oci_saas_runtime_do() {
  if [ -z "${NCS_RUNTIME_BUNDLE:-}" ] || [ -z "${NCS_CONTAINERD_TARBALL:-}" ] || [ -z "${NCS_CRICTL_TARBALL:-}" ] || [ -z "${NCS_RUNTIME_ROOT_FINGERPRINT:-}" ]; then
    echo "  the runtime comes from the oci-saas bundle: ask for this profile from the platform, which gives the agent the bundle, containerd and the root fingerprint to check it against" >&2; return 3
  fi
  [ -f "$NCS_RUNTIME_BUNDLE" ] && [ -f "$NCS_CONTAINERD_TARBALL" ] || { echo "  the bundle or the containerd tarball is not where the agent said it put it" >&2; return 1; }
  [ -e "$(p /dev/kvm)" ] || { echo "  /dev/kvm is missing: the kvm feature comes first" >&2; return 3; }
  sv="$(systemctl --version 2>/dev/null | awk 'NR==1 {print $2}')"
  [ "${sv:-0}" -ge 254 ] 2>/dev/null || { echo "  the runtime needs systemd 254 or newer (this is ${sv:-unknown})" >&2; return 3; }

  # Only the runtime's containerd is not what it should be (a machine set up before nuit-cloud/nuit-cloud#251, with the pinned 2.x at
  # /usr/bin/containerd, or a newly pinned containerd): it is moved on its own, with one containerd-ocisaas restart and nothing else.
  if ocisaas_running && ocisaas_recorded; then
    ocisaas_containerd_move
    return
  fi

  _need=
  for _pk in erofs-utils e2fsprogs iptables containernetworking-plugins xxd python3-minimal; do dpkg -s "$_pk" >/dev/null 2>&1 || _need=1; done
  if [ -n "$_need" ]; then
    net_resolves || return 3
    apt-get update -qq && apt-get install -y -qq erofs-utils e2fsprogs iptables containernetworking-plugins xxd python3-minimal || return 1
  fi

  work="$(mktemp -d)"
  tar -xzf "$NCS_RUNTIME_BUNDLE" -C "$work" || { rm -rf "$work"; echo "  the bundle is not a readable tarball" >&2; return 1; }
  dir="$(find "$work" -mindepth 1 -maxdepth 1 -type d | head -1)"
  [ -n "$dir" ] && [ -x "$dir/packaging/dedicated/install.sh" ] && [ -f "$dir/artifacts.pub" ] && [ -f "$dir/policy.pub" ] \
    || { rm -rf "$work"; echo "  the bundle does not have the layout of an oci-saas bundle" >&2; return 1; }
  got="$(root_fingerprint_of "$dir/artifacts.pub")" || got=
  if [ -z "$got" ]; then
    rm -rf "$work"; echo "  cannot work out the bundle's root key fingerprint here (it needs perl or xxd, and a root key in artifacts.pub): nothing was installed" >&2; return 1
  fi
  if [ "$got" != "$NCS_RUNTIME_ROOT_FINGERPRINT" ]; then
    rm -rf "$work"; echo "  the bundle's keys chain to root $got, not the root the platform pinned: nothing was installed" >&2; return 1
  fi

  # The runtime runs the pinned containerd 2.x from its own directory, whatever /usr/bin/containerd is (nuit-cloud/nuit-cloud#251). The
  # bundle's installer is told where it is (--containerd, every bundle from oci-saas 0.1.1) and finds it first on PATH.
  ocisaas_containerd_put "$work" || { rm -rf "$work"; return 1; }
  ocisaas_usr_bin_note
  containerd_flag=
  if grep -q -- '--containerd)' "$dir/packaging/dedicated/install.sh"; then containerd_flag="--containerd $OCISAAS_CONTAINERD_DIR/containerd"; fi

  if [ ! -x "$(p /usr/local/bin/crictl)" ] && ! command -v crictl >/dev/null 2>&1; then
    work2="$(mktemp -d)"
    tar -xzf "$NCS_CRICTL_TARBALL" -C "$work2" crictl || { rm -rf "$work" "$work2"; echo "  could not unpack crictl" >&2; return 1; }
    install -m 0755 "$work2/crictl" "$(p /usr/local/bin/crictl)"; rm -rf "$work2"
  fi

  # first install: the bundle's own policy; every later run keeps the policy the platform has published and restarts
  mode="--policy-dir $dir/policy"; restart_after=
  if [ -e "$(p "$OCISAAS_ETC/installed-bundle")" ]; then
    if grep -q -- '--keep-policy' "$dir/packaging/dedicated/install.sh"; then
      mode="--keep-policy --restart"
    else
      # an older bundle's install.sh has no --keep-policy: hand it a copy of the policy files the node has now
      mkdir -p "$work/keep-policy" && cp "$(p /var/lib/oci-saas/policy)"/policy.json* "$work/keep-policy/" \
        || { rm -rf "$work"; echo "  could not read the installed policy to keep it; nothing was changed" >&2; return 1; }
      mode="--policy-dir $work/keep-policy"; restart_after=1
    fi
  fi
  # shellcheck disable=SC2086
  PATH="$(p "$OCISAAS_CONTAINERD_DIR"):$PATH" "$dir/packaging/dedicated/install.sh" --bin "$dir/bin" --guest "$dir/guest" --artifacts-pub "$dir/artifacts.pub" \
    --policy-pub "$dir/policy.pub" $mode $containerd_flag --cni-bin /usr/lib/cni --add-user "$NC_USER" \
    || { rm -rf "$work"; echo "  the bundle's install.sh failed (its output is above)" >&2; return 1; }
  # running pods keep running through a restart (KillMode=process). A runtime that was running before and that the installer did not restart
  # (an older install.sh, or one run over a runtime installed by hand) is restarted when it is not yet on the pinned containerd.
  if [ -n "$restart_after" ] || { systemctl is-active --quiet containerd-ocisaas && [ -n "$(ocisaas_containerd_why)" ]; }; then
    systemctl daemon-reload; systemctl restart containerd-ocisaas
  fi
  mkdir -p "$(p "$OCISAAS_ETC")" "$(dirname "$(p "$OCISAAS_SMOKE")")"
  install -m 0755 "$dir/packaging/dedicated/smoke.sh" "$(p "$OCISAAS_SMOKE")"
  printf '%s\n' "${NCS_RUNTIME_BUNDLE_SHA256:-unknown}" >"$(p "$OCISAAS_ETC/installed-bundle")"
  rm -rf "$work"
  ocisaas_usr_bin_retire
}

# ocisaas_containerd_put <work dir>: the pinned containerd from NCS_CONTAINERD_TARBALL into the runtime's own directory, and the drop-in that
# points the runtime's unit at it. The binary goes through a new file and a rename (the running containerd may be that file: writing it in
# place would fail as busy). It must say it is 2.x, and the pinned version when one is named. Nothing is restarted.
ocisaas_containerd_put() {
  mkdir -p "$1/containerd-new"
  tar -xzf "$NCS_CONTAINERD_TARBALL" -C "$1/containerd-new" bin/containerd || { echo "  could not unpack containerd" >&2; return 1; }
  _nv="$(containerd_version_of "$1/containerd-new/bin/containerd")"
  case "$_nv" in 2.*) ;; *) echo "  the containerd tarball holds ${_nv:-a containerd of no version it says}, not containerd 2.x: nothing was changed" >&2; return 1 ;; esac
  containerd_version_ok "$_nv" || { echo "  the containerd tarball holds $_nv, not $(containerd_wanted): nothing was changed" >&2; return 1; }
  _ded="$(p "$OCISAAS_CONTAINERD_DIR")"; _dropin="$(p "$OCISAAS_CONTAINERD_DROPIN")"
  mkdir -p "$_ded" "$(dirname "$_dropin")"
  install -m 0755 "$1/containerd-new/bin/containerd" "$_ded/containerd.nuit-new" && mv -f "$_ded/containerd.nuit-new" "$_ded/containerd" || return 1
  ocisaas_containerd_dropin >"$_dropin.nuit-new" && mv -f "$_dropin.nuit-new" "$_dropin"
}

# ocisaas_runtime_up: containerd-ocisaas is active with its socket, waiting up to 30 seconds for it
ocisaas_runtime_up() {
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    systemctl is-active --quiet containerd-ocisaas && [ -e "$(p /run/oci-saas/containerd.sock)" ] && return 0
    sleep 2
  done
  return 1
}

# ocisaas_containerd_move: put the pinned containerd in the runtime's own directory and restart containerd-ocisaas on it. Only containerd
# stops (KillMode=process): running pods keep running and their shims reconnect, as for any containerd-ocisaas restart. If it does not
# come back, the binary and the drop-in it had are put back and it is restarted on them, and the apply fails.
ocisaas_containerd_move() {
  _mw="$(mktemp -d)"
  _ded="$(p "$OCISAAS_CONTAINERD_DIR")"; _dropin="$(p "$OCISAAS_CONTAINERD_DROPIN")"
  [ ! -e "$_ded/containerd" ] || cp -p "$_ded/containerd" "$_mw/containerd.before"
  [ ! -e "$_dropin" ] || cp -p "$_dropin" "$_mw/dropin.before"
  ocisaas_containerd_put "$_mw" || { rm -rf "$_mw"; return 1; }
  echo "  restarting containerd-ocisaas on the pinned containerd $_nv from $OCISAAS_CONTAINERD_DIR: only containerd restarts, running pods keep running" >&2
  systemctl daemon-reload; systemctl restart containerd-ocisaas
  if ! ocisaas_runtime_up; then
    if [ -e "$_mw/containerd.before" ]; then cp -p "$_mw/containerd.before" "$_ded/containerd.nuit-new" && mv -f "$_ded/containerd.nuit-new" "$_ded/containerd"; else rm -f "$_ded/containerd"; fi
    if [ -e "$_mw/dropin.before" ]; then cp -p "$_mw/dropin.before" "$_dropin"; else rm -f "$_dropin"; fi
    systemctl daemon-reload; systemctl restart containerd-ocisaas
    rm -rf "$_mw"
    echo "  containerd-ocisaas did not come back on $OCISAAS_CONTAINERD_DIR/containerd ($_nv), so the containerd it ran before was put back and it was restarted on that (journalctl -u containerd-ocisaas)" >&2
    return 1
  fi
  rm -rf "$_mw"
  ocisaas_usr_bin_retire
  return 0
}

# What /usr/bin/containerd is now, said once: another service's containerd (Docker's 1.x, say) is left alone.
ocisaas_usr_bin_note() {
  _ubv="$(containerd_version_of "$(p /usr/bin/containerd)")"
  [ -n "$_ubv" ] || return 0
  case "$_ubv" in 2.*) ;; *) echo "  /usr/bin/containerd is $_ubv, which other services use: it is left alone, and the runtime runs the pinned containerd from $OCISAAS_CONTAINERD_DIR" >&2 ;; esac
}

# ocisaas_usr_bin_retire: once the runtime runs from its own directory, a /usr/bin/containerd that an earlier agent put there (a 2.x no package
# owns) goes, so a later docker.io finds the path free; one a package owns (Debian's containerd, Docker's containerd.io) is never touched,
# and neither is one that is not 2.x, one a containerd or docker service may use, one a process is running from, or any when dpkg cannot
# say who owns it.
ocisaas_usr_bin_retire() {
  _ub="$(p /usr/bin/containerd)"
  [ -e "$_ub" ] || return 0
  [ -z "$(ocisaas_containerd_why)" ] || return 0
  command -v dpkg >/dev/null 2>&1 || return 0
  if dpkg -S /usr/bin/containerd >/dev/null 2>&1; then echo "  /usr/bin/containerd belongs to a package and is left alone" >&2; return 0; fi
  case "$(containerd_version_of "$_ub")" in 2.*) ;; *) return 0 ;; esac
  for _us in containerd docker; do
    if systemctl is-active --quiet "$_us" || systemctl is-enabled --quiet "$_us"; then echo "  /usr/bin/containerd is left alone: the $_us service may use it" >&2; return 0; fi
  done
  for _ue in "$(p /proc)"/[0-9]*/exe; do
    case "$(readlink "$_ue" 2>/dev/null)" in /usr/bin/containerd | "/usr/bin/containerd (deleted)") echo "  /usr/bin/containerd is left alone: a process still runs it" >&2; return 0 ;; esac
  done
  rm -f "$_ub" && echo "  removed /usr/bin/containerd, the copy of the pinned containerd an earlier agent put there (no package owns it): the runtime runs it from $OCISAAS_CONTAINERD_DIR" >&2
}

# What is installed, compared with the pinned bundle: the first file that differs, or nothing when the install is that bundle. Only what the
# bundle's own install.sh puts down from the bundle itself is compared (the programs, the guest artifacts and the two key files), never the
# policy, which the platform publishes after the install.
ocisaas_mismatch() { # ocisaas_mismatch <unpacked bundle dir>
  for f in "$1"/bin/*; do cmp -s "$f" "$(p "/usr/local/bin/$(basename "$f")")" || { basename "$f"; return; }; done
  for f in "$1"/guest/*; do cmp -s "$f" "$(p "$OCISAAS_ETC/artifacts/$(basename "$f")")" || { echo "artifacts/$(basename "$f")"; return; }; done
  cmp -s "$1/artifacts.pub" "$(p "$OCISAAS_ETC/artifacts.pub")" || { echo artifacts.pub; return; }
  cmp -s "$1/policy.pub" "$(p "$OCISAAS_ETC/policy.pub")" || echo policy.pub
}
# File-mounted secrets (nuit-cloud/nuit-cloud#222): the runtime copies a pod volume into a tmpfs inside the microVM when a container's bind
# names `<kubelet dir>/pods/<uid>/volumes/kubernetes.io~secret/<name>` (oci-saas docs/containerd.md, "Pod volumes"). There is no kubelet
# here: container-management, logged in as the platform's user, writes a secret's files under this directory just before it creates the
# container and removes them straight after. So the directory is the platform user's alone (0700; the shim runs as root and only reads it),
# lives under /run (memory, gone at reboot, made again at boot by systemd-tmpfiles), and the runtime's containerd is told it is the kubelet
# dir. The shim takes OCI_SAAS_KUBELET_DIR from containerd's environment when containerd starts it, so the setting is a drop-in on
# containerd-ocisaas and needs containerd restarted. That restart stops only containerd (KillMode=process): running pods keep running and
# containerd re-attaches their shims, but those shims keep the environment they started with, so file secrets work for pods started after it.
# Written before the runtime is installed, the setting is in place when the runtime first starts and nothing is restarted.
# The agent's runtime observation reports the same path (observe.FileSecretsDir); change both together.
NCS_KUBELET_DIR=/run/nuit-cloud/kubelet
NCS_KUBELET_DROPIN=/etc/systemd/system/containerd-ocisaas.service.d/20-nuit-kubelet-dir.conf
NCS_KUBELET_TMPFILES=/etc/tmpfiles.d/nuit-cloud-kubelet.conf
ncs_kubelet_dropin() { printf '[Service]\n# file-mounted secrets: container-management writes them here (nuit-cloud/nuit-cloud#222)\nEnvironment=OCI_SAAS_KUBELET_DIR=%s\n' "$NCS_KUBELET_DIR"; }
ncs_kubelet_tmpfiles() { printf 'd %s 0755 root root -\nd %s 0700 %s - -\n' "$(dirname "$NCS_KUBELET_DIR")" "$NCS_KUBELET_DIR" "$NC_USER"; }
owner_mode_of() { stat -c '%U %a' "$1" 2>/dev/null || stat -f '%Su %Lp' "$1" 2>/dev/null; }
# Whether the running containerd-ocisaas has the setting: 0 it has, 1 it has not, 2 cannot tell (not running, or its environment unreadable).
ncs_kubelet_live() {
  systemctl is-active --quiet containerd-ocisaas || return 2
  _pid="$(systemctl show -p MainPID --value containerd-ocisaas 2>/dev/null)" || _pid=
  case "$_pid" in '' | 0 | *[!0-9]*) return 2 ;; esac
  [ -r "$(p "/proc/$_pid/environ")" ] || return 2
  tr '\0' '\n' <"$(p "/proc/$_pid/environ")" | grep -qx "OCI_SAAS_KUBELET_DIR=$NCS_KUBELET_DIR" && return 0
  return 1
}
f_ncs_file_secrets_ok() {
  _why=
  [ ! -L "$(p "$NCS_KUBELET_DIR")" ] && [ -d "$(p "$NCS_KUBELET_DIR")" ] && [ "$(owner_mode_of "$(p "$NCS_KUBELET_DIR")")" = "$NC_USER 700" ] \
    || _why="$NCS_KUBELET_DIR is not a directory of $NC_USER's with mode 0700"
  [ "$(cat "$(p "$NCS_KUBELET_TMPFILES")" 2>/dev/null)" = "$(ncs_kubelet_tmpfiles)" ] || _why="${_why:+$_why; }$NCS_KUBELET_TMPFILES does not make it at boot"
  [ "$(cat "$(p "$NCS_KUBELET_DROPIN")" 2>/dev/null)" = "$(ncs_kubelet_dropin)" ] || _why="${_why:+$_why; }the runtime is not told OCI_SAAS_KUBELET_DIR=$NCS_KUBELET_DIR ($NCS_KUBELET_DROPIN)"
  if [ -z "$_why" ]; then
    _lrc=0; ncs_kubelet_live || _lrc=$?
    [ "$_lrc" != 1 ] || _why="the running containerd-ocisaas was started without OCI_SAAS_KUBELET_DIR=$NCS_KUBELET_DIR"
  fi
  [ -z "$_why" ] && return 0
  echo "  file secrets: $_why" >&2
  return 1
}
f_ncs_file_secrets_do() {
  id "$NC_USER" >/dev/null 2>&1 || { echo "  $NC_USER does not exist yet (the user feature comes first)" >&2; return 3; }
  _d="$(p "$NCS_KUBELET_DIR")"
  if [ -L "$_d" ] || { [ -e "$_d" ] && [ ! -d "$_d" ]; }; then echo "  $NCS_KUBELET_DIR exists and is not a directory: left alone" >&2; return 1; fi
  mkdir -p "$_d"
  chown "$NC_USER" "$_d" 2>/dev/null || [ -n "$ROOT" ] || return 1
  chmod 0700 "$_d"
  mkdir -p "$(dirname "$(p "$NCS_KUBELET_TMPFILES")")" "$(dirname "$(p "$NCS_KUBELET_DROPIN")")"
  [ "$(cat "$(p "$NCS_KUBELET_TMPFILES")" 2>/dev/null)" = "$(ncs_kubelet_tmpfiles)" ] || ncs_kubelet_tmpfiles >"$(p "$NCS_KUBELET_TMPFILES")"
  _changed=
  if [ "$(cat "$(p "$NCS_KUBELET_DROPIN")" 2>/dev/null)" != "$(ncs_kubelet_dropin)" ]; then
    ncs_kubelet_dropin >"$(p "$NCS_KUBELET_DROPIN")"
    _changed=1
    systemctl daemon-reload
  fi
  # restart only when the running containerd lacks the setting: it says so, or the drop-in just changed and it cannot be read
  _lrc=0; ncs_kubelet_live || _lrc=$?
  if systemctl is-active --quiet containerd-ocisaas && { [ "$_lrc" = 1 ] || { [ -n "$_changed" ] && [ "$_lrc" = 2 ]; }; }; then
    echo "  restarting containerd-ocisaas for OCI_SAAS_KUBELET_DIR=$NCS_KUBELET_DIR: only containerd restarts, running pods keep running, and file secrets work for pods started from now on" >&2
    systemctl restart containerd-ocisaas || return 1
  fi
  return 0
}

f_oci_saas_record_ok() { ocisaas_running && ocisaas_recorded; }
f_oci_saas_record_do() {
  if [ -z "${NCS_RUNTIME_BUNDLE:-}" ] || [ -z "${NCS_RUNTIME_ROOT_FINGERPRINT:-}" ] || [ -z "${NCS_RUNTIME_BUNDLE_SHA256:-}" ]; then
    echo "  recording needs the pinned bundle: ask for this profile from the platform, which gives the agent the bundle and the root fingerprint to check it against" >&2; return 3
  fi
  ocisaas_running || { echo "  the runtime is not installed or not running here: there is nothing to record. Install it with the nuit-container-service profile" >&2; return 3; }
  [ -f "$NCS_RUNTIME_BUNDLE" ] || { echo "  the bundle is not where the agent said it put it" >&2; return 1; }
  work="$(mktemp -d)"
  tar -xzf "$NCS_RUNTIME_BUNDLE" -C "$work" || { rm -rf "$work"; echo "  the bundle is not a readable tarball" >&2; return 1; }
  dir="$(find "$work" -mindepth 1 -maxdepth 1 -type d | head -1)"
  [ -n "$dir" ] && [ -x "$dir/packaging/dedicated/smoke.sh" ] && [ -f "$dir/artifacts.pub" ] && [ -f "$dir/policy.pub" ] \
    || { rm -rf "$work"; echo "  the bundle does not have the layout of an oci-saas bundle" >&2; return 1; }
  got="$(root_fingerprint_of "$dir/artifacts.pub")" || got=
  if [ -z "$got" ]; then
    rm -rf "$work"; echo "  cannot work out the bundle's root key fingerprint here (it needs perl or xxd, and a root key in artifacts.pub): nothing was recorded" >&2; return 1
  fi
  if [ "$got" != "$NCS_RUNTIME_ROOT_FINGERPRINT" ]; then
    rm -rf "$work"; echo "  the bundle's keys chain to root $got, not the root the platform pinned: nothing was recorded" >&2; return 1
  fi
  diff="$(ocisaas_mismatch "$dir")"
  if [ -n "$diff" ]; then
    rm -rf "$work"; echo "  what is installed here is not the pinned bundle ($diff differs): nothing was recorded. Applying the nuit-container-service profile installs the pinned bundle, which restarts the runtime" >&2; return 3
  fi
  mkdir -p "$(p "$OCISAAS_ETC")" "$(dirname "$(p "$OCISAAS_SMOKE")")"
  install -m 0755 "$dir/packaging/dedicated/smoke.sh" "$(p "$OCISAAS_SMOKE")"
  printf '%s\n' "$NCS_RUNTIME_BUNDLE_SHA256" >"$(p "$OCISAAS_ETC/installed-bundle")"
  rm -rf "$work"
}

# Tenants' volumes are disk images under the runtime's directory (default /var/lib/oci-saas) and need room to grow. If the
# filesystem that directory would be on has less than MIN_VOLUMES_GIB free and another real filesystem has far more, the
# directory is put on that one with a bind mount (the runtime sees an ordinary directory). It never touches a directory
# that already has content, and the fstab line is `nofail`, so a mistake cannot stop the machine booting.
VOLUMES_DIR="${VOLUMES_DIR:-/var/lib/oci-saas}"
MIN_VOLUMES_GIB="${MIN_VOLUMES_GIB:-20}"

# Free space in KiB on the filesystem that holds <path>, or on its nearest existing parent.
free_kib_of() {
  d="$1"; while [ ! -e "$d" ] && [ "$d" != / ]; do d="$(dirname "$d")"; done
  df -Pk "$d" 2>/dev/null | awk 'NR==2 {print $4}'
}
# The real filesystems worth putting volumes on, one per line: "<free KiB> <mount point>", roomiest first. Not the boot
# partitions, not virtual or removable filesystems, and not the filesystem the volumes directory is already on.
roomy_mounts() {
  here="$(free_kib_of "$(p "$VOLUMES_DIR")")"
  awk '$3 ~ /^(ext[234]|xfs|btrfs|f2fs)$/ {print $2}' "$(p /proc/mounts)" 2>/dev/null | while read -r m; do
    case "$m" in /boot|/boot/*|/run|/run/*|/snap/*|/var/lib/docker/*) continue ;; esac
    free="$(df -Pk "$(p "$m")" 2>/dev/null | awk 'NR==2 {print $4}')"
    [ -n "$free" ] && [ "$free" != "$here" ] && echo "$free $m"
  done | sort -rn
}
f_ncs_volumes_ok() {
  mountpoint -q "$(p "$VOLUMES_DIR")" 2>/dev/null && return 0              # already its own mount (a bind mount or a volume)
  free="$(free_kib_of "$(p "$VOLUMES_DIR")")"
  [ -n "$free" ] && [ "$free" -ge $((MIN_VOLUMES_GIB * 1024 * 1024)) ]       # or it already has room
}
f_ncs_volumes_do() {
  dest="$(p "$VOLUMES_DIR")"
  if [ -d "$dest" ] && [ -n "$(ls -A "$dest" 2>/dev/null)" ]; then
    echo "  $VOLUMES_DIR already has content and not enough room: move it by hand, then bind-mount the new place onto it" >&2; return 3
  fi
  here="$(free_kib_of "$dest")"
  pick="$(roomy_mounts | awk -v here="${here:-0}" -v min=$((MIN_VOLUMES_GIB * 1024 * 1024)) '$1 >= min && $1 >= here * 4 {print; exit}')"
  if [ -z "$pick" ]; then echo "  no filesystem has $MIN_VOLUMES_GIB GiB and four times the room of the one $VOLUMES_DIR is on: grow one, or add a disk" >&2; return 3; fi
  mnt="${pick#* }"; src="${mnt%/}/oci-saas"
  echo "  putting $VOLUMES_DIR on $mnt ($((${pick%% *} / 1024 / 1024)) GiB free) as $src" >&2
  mkdir -p "$(p "$src")" "$dest"
  chmod 755 "$(p "$src")" "$dest"
  line="$src $VOLUMES_DIR none bind,nofail,x-systemd.requires-mounts-for=$mnt 0 0"
  grep -qsF " $VOLUMES_DIR " "$(p /etc/fstab)" 2>/dev/null || printf '%s\n' "$line" >>"$(p /etc/fstab)"
  systemctl daemon-reload 2>/dev/null || true
  mount "$VOLUMES_DIR"
}

# ─── Where tenants' container logs are written ─────────────────────────────────────────────────────────────────────────────────
# containerd (root) creates each log file 0640 with the group of the directory it lands in, and the platform reads logs as its login
# (`crictl logs` opens the file as that user). Without a shared root that is group-owned by the runtime's group and setgid, the logs land under the
# login's home where root's files are unreadable to it, and the portal's Logs view fails with "permission denied". The connector uses this
# directory when it exists and is writable by the login (container-management's DEFAULT_LOG_ROOT). A pod made before the directory existed keeps its
# old log place: it logs here once it is deployed again.
OCISAAS_LOG_ROOT="${OCISAAS_LOG_ROOT:-/var/lib/oci-saas/logs}"
OCISAAS_GROUP="${OCISAAS_GROUP:-oci-saas}"
f_ncs_log_root_ok() {
  d="$(p "$OCISAAS_LOG_ROOT")"
  [ -d "$d" ] && [ -g "$d" ] || return 1
  [ -n "$ROOT" ] || [ "$(ls -ld "$d" | awk '{print $4}')" = "$OCISAAS_GROUP" ]   # (the group is not checked under a test ROOT: it cannot be changed there)
}
f_ncs_log_root_do() {
  # the runtime's install makes the group and this directory's parent: before it there is nothing to give the logs to
  if [ ! -d "$(p "$OCISAAS_ETC")" ] || { [ -z "$ROOT" ] && ! getent group "$OCISAAS_GROUP" >/dev/null 2>&1; }; then
    echo "  the runtime is not installed yet (it makes the group $OCISAAS_GROUP): this runs after it" >&2; return 3
  fi
  d="$(p "$OCISAAS_LOG_ROOT")"
  mkdir -p "$d"
  chgrp "$OCISAAS_GROUP" "$d"
  chmod 2775 "$d"
}

# ─── The management address the platform allocated (ticket #67) ──────────────────────────────────────────────────────────────
# Turns the machine's DHCP address into the static one the platform allocated for it. This can cut a machine off from the platform,
# so it is built to be undone without anyone's help:
#   * a systemd timer that restores the old configuration is armed BEFORE anything changes, and cancelled only once the machine has
#     reached the platform from the new address; if the agent, the network or the machine dies in between, the timer still fires;
#   * the change is additive while it is tried: the new address is added beside the old one, and the old one is removed only after
#     that works; the interface is never taken down (VLANs and containers on it stay up);
#   * ifupdown (Debian's default) is handled here and NetworkManager (Raspberry Pi OS) by nm_addr_do below; systemd-networkd or an
#     address in another subnet are reported MANUAL and left alone.
# The agent passes NCS_MANAGEMENT_ADDRESS (from the signed task) and NCS_PLATFORM_URL (what to reach to prove it works), with
# NCS_PLATFORM_ROUTES (how to reach it without the machine's own resolvers: platform_reach).
# Another subnet is handled only when it is a tagged VLAN the platform names (nuit-cloud/nuit-cloud#197): the agent then also passes
# NCS_MANAGEMENT_VLAN, NCS_MANAGEMENT_PREFIX and NCS_MANAGEMENT_GATEWAY, and the address moves onto the VLAN's interface (<parent>.<vlan>,
# or vlan<vlan> where that name would not fit: vlan_ifname) together with the machine's default route (addr_vlan_ok and addr_vlan_do).
ADDR_DIR="${ADDR_DIR:-/var/lib/nuit-cloud-agent/address}"
ADDR_ROLLBACK_SECONDS="${ADDR_ROLLBACK_SECONDS:-180}"
ADDR_STATIC_FILE="/etc/network/interfaces.d/nuit-cloud-address"

# addr_net_of <address> <prefix> -> the number of the subnet the address is in (the same for two addresses in one subnet)
addr_net_of() { awk -v ip="$1" -v pl="$2" 'BEGIN {split(ip, o, "."); v = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]; b = 2 ^ (32 - pl); print int(v / b)}'; }
# addr_is_private <address>: an IPv4 address in 10/8, 172.16/12 or 192.168/16
addr_is_private() {
  addr_is_ipv4 "$1" || return 1
  case "$1" in 10.* | 192.168.*) return 0 ;; 172.*) _o2="${1#172.}"; _o2="${_o2%%.*}"; [ "$_o2" -ge 16 ] && [ "$_o2" -le 31 ] ;; *) return 1 ;; esac
}
addr_is_ipv4() { printf '%s' "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' && ! printf '%s' "$1" | grep -Eq '(^|\.)(25[6-9]|2[6-9][0-9]|[3-9][0-9][0-9])(\.|$)'; }

# ─── VLAN interface names (nuit-cloud/nuit-cloud#197) ────────────────────────────────────────────────────────────────────────────
# A VLAN interface is <parent>.<id> wherever that fits the kernel's 15 characters (IFNAMSIZ); a parent whose name is already long (a
# Raspberry Pi's enx<mac> is 15) gets vlan<id>, tied to its parent by ifupdown's vlan-raw-device. Whatever looks for "the interface of
# VLAN <id>" asks the kernel (/proc/net/vlan/config), so either name is found, and so are interfaces made by hand.

# vlan_kernel: one "<name> <vlan id> <parent>" line for each VLAN interface the kernel has (nothing when the 8021q module is not loaded,
# which means there are none).
vlan_kernel() {
  _vkf="$(p /proc/net/vlan/config)"
  [ -r "$_vkf" ] || return 0
  awk -F'|' '{for (k = 1; k <= 3; k++) gsub(/[[:space:]]/, "", $k)} NF >= 3 && $1 != "" && $2 ~ /^[0-9]+$/ && $3 != "" {print $1, $2, $3}' "$_vkf"
}

# vlan_ifname <parent> <vlan id> -> the name the agent gives a new VLAN interface: <parent>.<id> when the parent is a plain name and the
# whole fits in 15 characters, vlan<id> otherwise. The dotted name is kept wherever it fits, so machines set up before keep theirs.
vlan_ifname() {
  _vn="$1.$2"
  if printf '%s\n' "$1" | grep -Eq '^[a-zA-Z0-9_-]+$' && [ "${#_vn}" -le 15 ]; then printf '%s\n' "$_vn"; else printf 'vlan%s\n' "$2"; fi
}

# vlan_dev <parent> <vlan id> -> the interface carrying VLAN <id> on <parent>: the one the kernel has, whatever its name, or else the
# name the agent would give it.
vlan_dev() {
  _vd="$(vlan_kernel | awk -v l="$1" -v i="$2" '$3 == l && $2 == i {print $1; exit}')"
  if [ -n "$_vd" ]; then printf '%s\n' "$_vd"; else vlan_ifname "$1" "$2"; fi
}

# vlan_name_free <name> <parent> <vlan id>: no interface has <name> yet, or it is VLAN <id> on <parent> already. An existing interface
# the kernel knows as another VLAN, or a vlan<id> the kernel does not know as a VLAN at all, is someone else's; an existing dotted
# <parent>.<id> the kernel says nothing about is taken as what its name says (as before).
vlan_name_free() {
  ip link show dev "$1" >/dev/null 2>&1 || return 0
  _vk="$(vlan_kernel | awk -v n="$1" '$1 == n {print $2, $3; exit}')"
  if [ -n "$_vk" ]; then [ "$_vk" = "$3 $2" ]; return; fi
  [ "$1" = "$2.$3" ]
}

# The physical interface under <interface>: for a VLAN interface, its parent (from the kernel; else from the vlan-raw-device line of
# its ifupdown stanza; else <if> from a name <if>.<n>); for any other, the interface itself. Once the management address is on a VLAN
# the default route is on that VLAN's interface, and whatever hangs a VLAN of its own off the machine's link (the tenant VLAN) must hang
# it off the parent, beside it.
addr_lower() {
  _lk="$(vlan_kernel | awk -v n="$1" '$1 == n {print $3; exit}')"
  if [ -n "$_lk" ]; then printf '%s\n' "$_lk"; return 0; fi
  _lk="$(for _lf in "$(p /etc/network/interfaces)" "$(p /etc/network/interfaces.d)"/*; do
    [ -f "$_lf" ] && awk -v i="$1" '$1 == "iface" {s = ($2 == i); next} /^(auto|allow-[a-z]+|mapping|source)/ {s = 0} s && $1 == "vlan-raw-device" {print $2; exit}' "$_lf"
  done | head -n 1)"
  if printf '%s\n' "$_lk" | grep -Eq '^[a-zA-Z0-9_-]{1,15}$'; then printf '%s\n' "$_lk"; return 0; fi
  case "$1" in
    ?*.*)
      _n="${1##*.}"; _l="${1%.*}"
      if [ -n "$_l" ] && printf '%s' "$_n" | grep -Eq '^[0-9]{1,4}$'; then printf '%s\n' "$_l"; return 0; fi
      ;;
  esac
  printf '%s\n' "$1"
}

# The interface and gateway of the default route, the machine's own address on it, and the physical interface under it (set A_IF,
# A_GW, A_CUR, A_PREFIX, A_PARENT).
addr_discover() {
  A_IF="$(ip -4 route show default 2>/dev/null | awk '/^default/ {for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')"
  A_GW="$(ip -4 route show default 2>/dev/null | awk '/^default/ {for (i = 1; i < NF; i++) if ($i == "via") {print $(i + 1); exit}}')"
  A_CUR=""; A_PREFIX=""; A_PARENT=""
  [ -n "$A_IF" ] || return 1
  A_PARENT="$(addr_lower "$A_IF")"
  cur="$(ip -4 -o addr show dev "$A_IF" scope global 2>/dev/null | awk '{print $4; exit}')"
  A_CUR="${cur%/*}"; A_PREFIX="${cur#*/}"
}

# The ifupdown files that define <interface> (the main file and interfaces.d/*).
addr_files_for() {
  for f in "$(p /etc/network/interfaces)" "$(p /etc/network/interfaces.d)"/*; do
    [ -f "$f" ] && grep -Eq "^[[:space:]]*iface[[:space:]]+$1[[:space:]]" "$f" && printf '%s\n' "$f"
  done
  return 0
}

f_ncs_address_ok() {
  [ -n "${NCS_MANAGEMENT_ADDRESS:-}" ] && addr_discover || return 1
  if nm_active; then nm_addr_ok; return; fi
  if [ -n "${NCS_MANAGEMENT_VLAN:-}" ]; then addr_vlan_ok; return; fi
  ip -4 -o addr show dev "$A_IF" 2>/dev/null | awk '{print $4}' | grep -qx "$NCS_MANAGEMENT_ADDRESS/$A_PREFIX" || return 1
  grep -Eq "^[[:space:]]*address[[:space:]]+$NCS_MANAGEMENT_ADDRESS/" "$(p "$ADDR_STATIC_FILE")" 2>/dev/null || return 1
  for f in $(addr_files_for "$A_IF"); do
    [ "$f" = "$(p "$ADDR_STATIC_FILE")" ] && continue
    ! grep -Eq "^[[:space:]]*iface[[:space:]]+$A_IF[[:space:]]+inet[[:space:]]+dhcp" "$f" || return 1
  done
  return 0
}

# Comment out the stanza that defines <interface> (inet) in <file>, keeping every other line. A stanza ends at the next line
# that begins a new one (auto, allow-*, iface, mapping, source, no-*) or at a line with no indentation that is not a comment.
addr_neutralise() { # addr_neutralise <file> <interface>
  awk -v ifc="$2" '
    /^[[:space:]]*iface[[:space:]]+/ { in_stanza = ($2 == ifc && $3 == "inet") }
    /^(auto|allow-[a-z]+|mapping|source|source-directory|no-auto-down|no-scripts)([[:space:]]|$)/ { in_stanza = 0 }
    { if (in_stanza && $0 !~ /^[[:space:]]*#/ && $0 !~ /^[[:space:]]*$/) print "# nuit-cloud: " $0; else print }
  ' "$1"
}

# Everything else on the machine that depends on the network: every IPv4 address (VLAN interfaces, tenant addresses), every route
# and every policy rule. Taken before the change, so the change can be proved not to have lost any of it, and so the rollback
# can put back what was lost.
addr_snapshot() { # addr_snapshot <dir>
  ip -4 -o addr show 2>/dev/null | awk '{print $2, $4}' | sort >"$1/before.addrs"
  ip -4 route show 2>/dev/null | sort >"$1/before.routes"
  ip -4 rule show 2>/dev/null | sed 's/^[0-9]*:[[:space:]]*//' | sort >"$1/before.rules"
}
# What the snapshot had that is gone now, ignoring what the change was meant to replace (the old address and routes that name it).
# Writes one line per loss ("addr <if> <cidr>", "route <route>", "rule <rule>") to <dir>/lost and returns 1 if there is any.
addr_lost() { # addr_lost <dir> <old address or empty> [<old gateway> <old interface>: the old default route, meant to go too]
  ld="$1"; lold="$2"; lgw="${3:-}"; lif="${4:-}"
  ip -4 -o addr show 2>/dev/null | awk '{print $2, $4}' | sort >"$ld/after.addrs"
  ip -4 route show 2>/dev/null | sort >"$ld/after.routes"
  ip -4 rule show 2>/dev/null | sed 's/^[0-9]*:[[:space:]]*//' | sort >"$ld/after.rules"
  : >"$ld/lost"
  for kind in addrs routes rules; do
    comm -23 "$ld/before.$kind" "$ld/after.$kind" | while IFS= read -r line; do
      if [ -n "$lold" ]; then case "$line" in *" $lold/"*|*"src $lold"*|*" $lold "*) continue ;; esac; fi
      if [ -n "$lgw" ]; then case "$line" in "default via $lgw dev $lif"|"default via $lgw dev $lif "*) continue ;; esac; fi
      printf '%s %s\n' "${kind%s}" "$line" >>"$ld/lost"
    done
  done
  # what the change meant to take away (<dir>/meant: fixed strings, one per line; the tenant VLAN's renumbering, #197) is not a loss
  if [ -s "$ld/meant" ]; then grep -vF -f "$ld/meant" "$ld/lost" >"$ld/lost.kept" || true; mv "$ld/lost.kept" "$ld/lost"; fi
  [ ! -s "$ld/lost" ]
}
# Put back what is missing: an address by "ip addr add", a route by "ip route replace". Rules are reported, not restored.
addr_heal() { # addr_heal <dir>
  while IFS= read -r l; do
    case "$l" in
      "addr "*) set -- ${l#addr }; ip addr add "$2" dev "$1" 2>/dev/null || true ;;
      "route "*) ip route replace ${l#route } 2>/dev/null || true ;;
    esac
  done <"$1/lost"
}

f_ncs_address_do() {
  target="${NCS_MANAGEMENT_ADDRESS:-}"
  [ -n "$target" ] || { echo "  no management address was given: allocate one in the portal, then apply this profile from there" >&2; return 3; }
  addr_is_ipv4 "$target" || { echo "  $target is not an IPv4 address" >&2; return 3; }
  if nm_active; then nm_addr_do; return; fi
  command -v ifup >/dev/null 2>&1 && [ -f "$(p /etc/network/interfaces)" ] || { echo "  this machine does not use ifupdown (no /etc/network/interfaces): set $target by hand" >&2; return 3; }
  for m in NetworkManager systemd-networkd; do
    ! systemctl is-active --quiet "$m" 2>/dev/null || { echo "  $m manages the network here; this feature only handles ifupdown: set $target by hand" >&2; return 3; }
  done
  command -v systemd-run >/dev/null 2>&1 || { echo "  systemd-run is needed for the safety timer; set $target by hand" >&2; return 3; }
  addr_discover && [ -n "$A_GW" ] && [ -n "$A_CUR" ] || { echo "  could not find the default route and the address on it" >&2; return 3; }
  addr_is_ipv4 "$A_CUR" && addr_is_ipv4 "$A_GW" || { echo "  the default route is not plain IPv4" >&2; return 3; }
  # another subnet only when the platform names it as a tagged VLAN, with its gateway
  if [ -n "${NCS_MANAGEMENT_VLAN:-}" ]; then addr_vlan_do; return; fi
  # otherwise the same subnet only: another subnet changes the gateway and routes, which a person should see
  [ "$(addr_net_of "$target" "$A_PREFIX")" = "$(addr_net_of "$A_CUR" "$A_PREFIX")" ] || { echo "  $target is not in the machine's current subnet ($A_CUR/$A_PREFIX): change subnets by hand" >&2; return 3; }
  [ "$target" != "$A_GW" ] || { echo "  $target is the gateway's own address" >&2; return 3; }
  files="$(addr_files_for "$A_IF")"
  [ -n "$files" ] || { echo "  $A_IF is not defined in /etc/network/interfaces: it is configured some other way; set $target by hand" >&2; return 3; }
  printf '%s\n' "$files" | grep -q "$ADDR_STATIC_FILE\$" && files="$(printf '%s\n' "$files" | grep -v "$ADDR_STATIC_FILE\$")"
  printf '%s\n' "$A_IF" | grep -Eq '^[a-zA-Z0-9._-]{1,15}$' || { echo "  odd interface name $A_IF" >&2; return 3; }

  added=0
  if [ "$A_CUR" != "$target" ]; then
    # somebody else may already answer for it
    command -v arping >/dev/null 2>&1 || { apt-get install -y -qq iputils-arping >/dev/null 2>&1 || true; }
    if command -v arping >/dev/null 2>&1; then
      arping -D -q -c 2 -w 3 -I "$A_IF" "$target" >/dev/null 2>&1 || { echo "  another device already answers for $target on the network: nothing was changed" >&2; return 1; }
    fi
    added=1
  fi

  # backups, then the timer that undoes everything
  d="$(p "$ADDR_DIR")"; rm -rf "$d/backup"; mkdir -p "$d/backup"; chmod 700 "$d"
  addr_snapshot "$d"
  : >"$d/backup/files"
  for f in $files; do cp -p "$f" "$d/backup/$(printf '%s' "$f" | tr '/' '_')" && printf '%s\n' "$f" >>"$d/backup/files"; done
  dhcp_was=0; for f in $files; do grep -Eq "^[[:space:]]*iface[[:space:]]+$A_IF[[:space:]]+inet[[:space:]]+dhcp" "$f" && dhcp_was=1; done
  cat >"$d/rollback.sh" <<ROLLBACK
#!/bin/sh
# Put the machine's network back as it was before the management address was applied. Run by the safety timer, or at once if the
# change could not be proved to work. Written by the nuit-cloud agent's ncs_address feature.
PATH="\$PATH:/usr/local/sbin:/usr/sbin:/sbin"
echo "nuit-cloud: undoing the management address change"
while IFS= read -r f; do cp -p "$d/backup/\$(printf '%s' "\$f" | tr '/' '_')" "\$f"; done <"$d/backup/files"
rm -f "$(p "$ADDR_STATIC_FILE")"
ip addr add $A_CUR/$A_PREFIX dev $A_IF 2>/dev/null
[ "$added" = 1 ] && ip addr del $target/$A_PREFIX dev $A_IF 2>/dev/null
ip route replace default via $A_GW dev $A_IF 2>/dev/null
[ "$dhcp_was" = 1 ] && ifup --force $A_IF 2>/dev/null
# and whatever else the machine had on its network: VLAN interfaces, tenant addresses, routes (put back if they are missing)
if [ -f "$d/before.addrs" ]; then while read -r ifc cidr; do ip addr add "\$cidr" dev "\$ifc" 2>/dev/null; done <"$d/before.addrs"; fi
if [ -f "$d/before.routes" ]; then while IFS= read -r line; do ip route replace \$line 2>/dev/null; done <"$d/before.routes"; fi
rm -f "$d/armed"
exit 0
ROLLBACK
  chmod 700 "$d/rollback.sh"
  systemd-run --quiet --unit=nuit-cloud-address-rollback --collect --on-active="${ADDR_ROLLBACK_SECONDS}s" /bin/sh "$d/rollback.sh" || { echo "  could not arm the safety timer; nothing was changed" >&2; return 1; }
  : >"$d/armed"

  # 1. live, additive: the new address beside the old one
  if [ "$added" = 1 ]; then
    sysctl -q -w "net.ipv4.conf.$A_IF.promote_secondaries=1" >/dev/null 2>&1 || true
    ip addr add "$target/$A_PREFIX" dev "$A_IF" || { sh "$d/rollback.sh"; echo "  could not add $target to $A_IF" >&2; return 1; }
  fi
  # 2. persistent: the DHCP stanza out, the static one in
  for f in $files; do
    addr_neutralise "$f" "$A_IF" >"$f.nuit-new" && mv "$f.nuit-new" "$f" || { sh "$d/rollback.sh"; echo "  could not rewrite $f" >&2; return 1; }
  done
  mkdir -p "$(dirname "$(p "$ADDR_STATIC_FILE")")"
  cat >"$(p "$ADDR_STATIC_FILE")" <<STATIC
# Written by the nuit-cloud agent: the management address the platform allocated for this machine. The previous configuration is
# commented out where it was, and kept in $ADDR_DIR/backup.
iface $A_IF inet static
    address $target/$A_PREFIX
    gateway $A_GW
STATIC
  # 3. the DHCP client stops, so it does not take the address back or rewrite the routes (the address stays on the interface)
  for pf in "/run/dhclient.$A_IF.pid" "/run/dhcpcd/$A_IF.pid" "/run/udhcpc.$A_IF.pid"; do
    [ -f "$(p "$pf")" ] && kill "$(cat "$(p "$pf")")" 2>/dev/null || true
  done
  ip -4 -o addr show dev "$A_IF" 2>/dev/null | awk '{print $4}' | grep -qx "$target/$A_PREFIX" || ip addr add "$target/$A_PREFIX" dev "$A_IF" 2>/dev/null || true
  ip route replace default via "$A_GW" dev "$A_IF" 2>/dev/null || true
  # 4. the old address goes, only now
  if [ "$added" = 1 ]; then
    ip addr del "$A_CUR/$A_PREFIX" dev "$A_IF" 2>/dev/null || true
    # removing the primary address takes its secondaries with it unless the kernel promotes them (the sysctl above, which a
    # restricted system may refuse): so the new address and the route are asserted again, which is harmless when they survived
    ip -4 -o addr show dev "$A_IF" 2>/dev/null | awk '{print $4}' | grep -qx "$target/$A_PREFIX" || ip addr add "$target/$A_PREFIX" dev "$A_IF" 2>/dev/null || true
    ip route replace default via "$A_GW" dev "$A_IF" 2>/dev/null || true
  fi

  # 5. nothing else may have been lost (VLAN interfaces, tenant addresses, routes): what is missing is put back, and if it still
  #    is, everything is undone
  old_for_check=""; [ "$added" = 1 ] && old_for_check="$A_CUR"
  if ! addr_lost "$d" "$old_for_check"; then
    addr_heal "$d"
    if ! addr_lost "$d" "$old_for_check"; then
      lost_list="$(tr '\n' ';' <"$d/lost")"
      sh "$d/rollback.sh"
      echo "  the change would have lost other network configuration ($lost_list), so the old configuration was put back" >&2
      return 1
    fi
  fi

  # 6. proof: the platform must be reachable from the new address
  proved=0
  if [ -n "${NCS_PLATFORM_URL:-}" ]; then
    platform_prove --interface "$target" && proved=1
  else
    ping -c 2 -W 3 -I "$target" "$A_GW" >/dev/null 2>&1 && proved=1
  fi
  if [ "$proved" != 1 ]; then
    sh "$d/rollback.sh"
    echo "  the platform could not be reached from $target, so the old configuration was put back" >&2
    return 1
  fi
  systemctl stop nuit-cloud-address-rollback.timer >/dev/null 2>&1 || true
  rm -f "$d/armed"
  echo "  $A_IF now uses $target/$A_PREFIX as a static address (was $A_CUR; the old configuration is in $ADDR_DIR/backup)"
}

# ─── The management address on a tagged VLAN (nuit-cloud/nuit-cloud#197) ─────────────────────────────────────────────────────────
# The platform names a VLAN (NCS_MANAGEMENT_VLAN), the address's prefix and the VLAN's gateway: the address moves onto the VLAN's
# interface (<parent>.<vlan>, or vlan<vlan> when the dotted name would be longer than 15 characters: vlan_ifname), and the machine's
# default route with it (the owner's decision), off the untagged address it had. <parent> is the physical interface under today's
# default route. The parent stays up with no address of its own ("inet manual"): the tenant VLAN and its tenant addresses hang off it.
# The same discipline as above, with a state directory and a safety timer of its own (nuit-cloud-address-vlan-rollback; the tenant
# VLAN's timer, table 105 and mark 0x5 are not touched):
#   * the timer that puts everything back is armed before anything changes;
#   * the VLAN interface and the new address come first, beside the old address; the default route then moves to the new gateway;
#   * proof: the platform answers from the new address and the new gateway answers on the VLAN, or everything is undone at once;
#   * only then does the old address go, and nothing else on the network may have been lost.
ADDR_VLAN_DIR="${ADDR_VLAN_DIR:-$ADDR_DIR/management-vlan}"

# addr_vlan_inputs_ok: the VLAN, prefix and gateway the agent passed are what the platform may send (checked again here: they reach
# files and commands).
addr_vlan_inputs_ok() {
  printf '%s' "${NCS_MANAGEMENT_VLAN:-}" | grep -Eq '^[1-9][0-9]{0,3}$' && [ "$NCS_MANAGEMENT_VLAN" -le 4094 ] || return 1
  printf '%s' "${NCS_MANAGEMENT_PREFIX:-}" | grep -Eq '^[1-3][0-9]$' && [ "$NCS_MANAGEMENT_PREFIX" -ge 16 ] && [ "$NCS_MANAGEMENT_PREFIX" -le 30 ] || return 1
  addr_is_ipv4 "${NCS_MANAGEMENT_ADDRESS:-}" && addr_is_ipv4 "${NCS_MANAGEMENT_GATEWAY:-}" || return 1
  [ "$NCS_MANAGEMENT_GATEWAY" != "$NCS_MANAGEMENT_ADDRESS" ] || return 1
  [ "$(addr_net_of "$NCS_MANAGEMENT_GATEWAY" "$NCS_MANAGEMENT_PREFIX")" = "$(addr_net_of "$NCS_MANAGEMENT_ADDRESS" "$NCS_MANAGEMENT_PREFIX")" ]
}

# addr_stanza <file> <interface> <method>: the file defines `iface <interface> inet <method>` (not commented out)
addr_stanza() { [ -f "$1" ] && awk -v i="$2" -v m="$3" '$1 == "iface" && $2 == i && $3 == "inet" && $4 == m {f = 1} END {exit !f}' "$1"; }

# Moved already: the VLAN interface carries the address, the default route goes by the VLAN's gateway on it, the static file holds the
# stanza, and no other file still asks DHCP for the parent.
addr_vlan_ok() {
  addr_vlan_inputs_ok || return 1
  mvif="$(vlan_dev "$A_PARENT" "$NCS_MANAGEMENT_VLAN")"
  [ "$A_IF" = "$mvif" ] && [ "$A_GW" = "$NCS_MANAGEMENT_GATEWAY" ] || return 1
  ip -4 -o addr show dev "$mvif" 2>/dev/null | awk '{print $4}' | grep -qx "$NCS_MANAGEMENT_ADDRESS/$NCS_MANAGEMENT_PREFIX" || return 1
  sf="$(p "$ADDR_STATIC_FILE")"
  addr_stanza "$sf" "$mvif" static || return 1
  grep -Eq "^[[:space:]]*address[[:space:]]+$NCS_MANAGEMENT_ADDRESS/$NCS_MANAGEMENT_PREFIX([[:space:]]|$)" "$sf" || return 1
  grep -Eq "^[[:space:]]*gateway[[:space:]]+$NCS_MANAGEMENT_GATEWAY([[:space:]]|$)" "$sf" || return 1
  for f in $(addr_files_for "$A_PARENT"); do
    [ "$f" = "$sf" ] && continue
    ! addr_stanza "$f" "$A_PARENT" dhcp || return 1
  done
  return 0
}

addr_vlan_do() {
  # (f_ncs_address_do has checked the address, ifupdown, NetworkManager/systemd-networkd and systemd-run, and run addr_discover)
  addr_vlan_inputs_ok || { echo "  the management VLAN, prefix or gateway is not valid (a VLAN from 1 to 4094, a prefix from 16 to 30, a gateway in the address's subnet that is not the address)" >&2; return 3; }
  vid="$NCS_MANAGEMENT_VLAN"; mpfx="$NCS_MANAGEMENT_PREFIX"; mgw="$NCS_MANAGEMENT_GATEWAY"
  [ -n "${NCS_PLATFORM_URL:-}" ] || { echo "  the platform's address was not passed in, so the move cannot be proved safe" >&2; return 3; }
  printf '%s\n' "$A_IF" | grep -Eq '^[a-zA-Z0-9._-]{1,15}$' || { echo "  odd interface name $A_IF" >&2; return 3; }
  par="$A_PARENT"
  printf '%s\n' "$par" | grep -Eq '^[a-zA-Z0-9_-]{1,15}$' || { echo "  the interface name $par cannot carry a VLAN sub-interface here: set $target by hand" >&2; return 3; }
  mvif="$(vlan_dev "$par" "$vid")"
  printf '%s\n' "$mvif" | grep -Eq '^[a-zA-Z0-9._-]{1,15}$' || { echo "  odd VLAN interface name $mvif: set $target by hand" >&2; return 3; }
  vlan_name_free "$mvif" "$par" "$vid" || { echo "  $mvif exists already and is not VLAN $vid on $par: set $target by hand" >&2; return 3; }
  # from the untagged network, or again onto the same VLAN (a move that did not finish); from one VLAN onto another is a person's job
  [ "$A_IF" = "$par" ] || [ "$A_IF" = "$mvif" ] || { echo "  the default route is on the VLAN interface $A_IF already: moving from one VLAN to another is left to a person" >&2; return 3; }
  [ ! -e "$(p "/etc/network/interfaces.d/nuit-cloud-vlan$vid")" ] || { echo "  VLAN $vid is this machine's tenant VLAN or platform services network: the management address cannot go on it" >&2; return 3; }
  if [ "$A_IF" = "$par" ] && [ "$(addr_net_of "$A_CUR" "$mpfx")" = "$(addr_net_of "$target" "$mpfx")" ]; then
    echo "  $target/$mpfx overlaps the machine's current network ($A_CUR on $par): that is not a move to another network" >&2; return 3
  fi
  files="$(addr_files_for "$par" | grep -v "$ADDR_STATIC_FILE\$" || true)"
  # (defined only in the agent's own file is fine: a static address applied before, or a move onto this VLAN that did not finish)
  [ -n "$files" ] || grep -Eq "^[[:space:]]*iface[[:space:]]+$par[[:space:]]+inet[[:space:]]" "$(p "$ADDR_STATIC_FILE")" 2>/dev/null || { echo "  $par is not defined in /etc/network/interfaces: it is configured some other way; set $target by hand" >&2; return 3; }
  # what is on the VLAN interface already (from a move that did not finish) may only be this address
  existed=0
  if ip link show dev "$mvif" >/dev/null 2>&1; then
    existed=1
    other="$(ip -4 -o addr show dev "$mvif" 2>/dev/null | awk '{print $4}' | grep -vx "$target/$mpfx" || true)"
    [ -z "$other" ] || { echo "  $mvif exists already and carries $(echo $other): it is configured some other way; set $target by hand" >&2; return 3; }
  fi
  # the address must not be anywhere else on this machine
  if ip -4 -o addr show 2>/dev/null | awk -v v="$mvif" '$2 != v {print $4}' | grep -q "^$target/"; then echo "  $target is already on another interface of this machine: nothing was changed" >&2; return 1; fi
  target_added=1; ip -4 -o addr show dev "$mvif" 2>/dev/null | awk '{print $4}' | grep -qx "$target/$mpfx" && target_added=0
  old_goes=1; [ "$A_IF" = "$mvif" ] && [ "$A_CUR" = "$target" ] && old_goes=0
  created=1; [ "$existed" = 1 ] && created=0
  dhcp_was=0; for f in $files; do addr_stanza "$f" "$par" dhcp && dhcp_was=1; done
  sf="$(p "$ADDR_STATIC_FILE")"
  need_auto=1
  for f in "$(p /etc/network/interfaces)" "$(p /etc/network/interfaces.d)"/*; do
    [ -f "$f" ] && [ "$f" != "$sf" ] || continue
    awk -v i="$par" '$1 == "auto" || $1 == "allow-hotplug" {for (k = 2; k <= NF; k++) if ($k == i) f = 1} END {exit !f}' "$f" && need_auto=0
  done

  # backups, then the timer that undoes everything
  d="$(p "$ADDR_VLAN_DIR")"; rm -rf "$d"; mkdir -p "$d/backup"; chmod 700 "$(p "$ADDR_DIR")" "$d"
  addr_snapshot "$d"
  : >"$d/backup/files"
  for f in $files; do cp -p "$f" "$d/backup/$(printf '%s' "$f" | tr '/' '_')" && printf '%s\n' "$f" >>"$d/backup/files"; done
  static_was=0; [ -f "$sf" ] && { cp -p "$sf" "$d/backup/static"; static_was=1; }
  cat >"$d/rollback.sh" <<ROLLBACK
#!/bin/sh
# Put the machine's network back as it was before the management address moved onto VLAN $vid. Run by the safety timer, or at once if
# the move could not be proved to work. Written by the nuit-cloud agent's ncs_address feature.
PATH="\$PATH:/usr/local/sbin:/usr/sbin:/sbin"
echo "nuit-cloud: undoing the move of the management address onto VLAN $vid"
while IFS= read -r f; do cp -p "$d/backup/\$(printf '%s' "\$f" | tr '/' '_')" "\$f"; done <"$d/backup/files"
if [ "$static_was" = 1 ]; then cp -p "$d/backup/static" "$sf"; else rm -f "$sf"; fi
if [ "$created" = 1 ]; then ip link del dev $mvif 2>/dev/null; elif [ "$target_added" = 1 ]; then ip addr del $target/$mpfx dev $mvif 2>/dev/null; fi
ip addr add $A_CUR/$A_PREFIX dev $A_IF 2>/dev/null
ip route replace default via $A_GW dev $A_IF 2>/dev/null
[ "$dhcp_was" = 1 ] && ifup --force $par 2>/dev/null
# and whatever else the machine had on its network: the tenant VLAN, tenant addresses, routes (put back if they are missing)
if [ -f "$d/before.addrs" ]; then while read -r ifc cidr; do ip addr add "\$cidr" dev "\$ifc" 2>/dev/null; done <"$d/before.addrs"; fi
if [ -f "$d/before.routes" ]; then while IFS= read -r line; do ip route replace \$line 2>/dev/null; done <"$d/before.routes"; fi
rm -f "$d/armed"
exit 0
ROLLBACK
  chmod 700 "$d/rollback.sh"
  systemd-run --quiet --unit=nuit-cloud-address-vlan-rollback --collect --on-active="${ADDR_ROLLBACK_SECONDS}s" /bin/sh "$d/rollback.sh" || { echo "  could not arm the safety timer; nothing was changed" >&2; return 1; }
  : >"$d/armed"
  addr_vlan_undo() { sh "$d/rollback.sh" >/dev/null 2>&1; systemctl stop nuit-cloud-address-vlan-rollback.timer >/dev/null 2>&1 || true; echo "  $1, so the old configuration was put back" >&2; return 1; }

  # 1. live, additive: the VLAN interface and the new address on it, beside the old address
  modprobe 8021q 2>/dev/null || true
  if [ "$created" = 1 ]; then ip link add link "$par" name "$mvif" type vlan id "$vid" || { addr_vlan_undo "could not create $mvif"; return 1; }; fi
  ip link set dev "$mvif" up || { addr_vlan_undo "could not bring $mvif up"; return 1; }
  if [ "$target_added" = 1 ]; then
    # somebody else may already answer for it on that network
    command -v arping >/dev/null 2>&1 || { apt-get install -y -qq iputils-arping >/dev/null 2>&1 || true; }
    if command -v arping >/dev/null 2>&1; then
      arping -D -q -c 2 -w 3 -I "$mvif" "$target" >/dev/null 2>&1 || { addr_vlan_undo "another device already answers for $target on VLAN $vid"; return 1; }
    fi
    ip addr add "$target/$mpfx" dev "$mvif" || { addr_vlan_undo "could not add $target to $mvif"; return 1; }
  fi
  # 2. persistent: the parent's own stanza out, the parent kept up with no address, the VLAN interface with the address and gateway
  for f in $files; do
    addr_neutralise "$f" "$par" >"$f.nuit-new" && mv "$f.nuit-new" "$f" || { addr_vlan_undo "could not rewrite $f"; return 1; }
  done
  mkdir -p "$(dirname "$sf")"
  {
    echo "# Written by the nuit-cloud agent: the management address the platform allocated for this machine, on VLAN $vid. The"
    echo "# previous configuration is commented out where it was, and kept in $ADDR_VLAN_DIR/backup. $par stays up with no address:"
    echo "# the tenant VLAN hangs off it too."
    [ "$need_auto" = 0 ] || echo "auto $par"
    echo "iface $par inet manual"
    echo "    up ip link set dev $par up"
    echo ""
    echo "auto $mvif"
    echo "iface $mvif inet static"
    echo "    address $target/$mpfx"
    echo "    gateway $mgw"
    echo "    vlan-raw-device $par"
    echo "    pre-up modprobe 8021q 2>/dev/null || true"
    echo "    pre-up ip link show $mvif >/dev/null 2>&1 || ip link add link $par name $mvif type vlan id $vid"
    echo "    post-down ip link del $mvif 2>/dev/null || true"
  } >"$sf"
  [ -e "$(p /etc/modules-load.d/8021q.conf)" ] || { mkdir -p "$(p /etc/modules-load.d)"; echo 8021q >"$(p /etc/modules-load.d/8021q.conf)"; }   # load the VLAN module at boot
  # 3. the default route moves to the VLAN's gateway, and the parent's DHCP client stops (it would take the route back on renewal)
  for pf in "/run/dhclient.$par.pid" "/run/dhcpcd/$par.pid" "/run/udhcpc.$par.pid"; do
    [ -f "$(p "$pf")" ] && kill "$(cat "$(p "$pf")")" 2>/dev/null || true
  done
  ip route replace default via "$mgw" dev "$mvif" || { addr_vlan_undo "could not move the default route to $mgw on $mvif"; return 1; }

  # 4. proof: the VLAN's gateway answers on the VLAN, and the platform answers from the new address
  ping -c 2 -W 3 -I "$mvif" "$mgw" >/dev/null 2>&1 || { addr_vlan_undo "the gateway $mgw did not answer on $mvif"; return 1; }
  proved=0
  platform_prove --interface "$target" && proved=1
  [ "$proved" = 1 ] || { addr_vlan_undo "the platform could not be reached from $target on $mvif"; return 1; }

  # 5. the old address goes, only now; then nothing else may have been lost (the tenant VLAN, tenant addresses, routes): what is
  #    missing is put back, and if it still is, everything is undone
  old_for_check=""; old_gw=""; old_if=""
  if [ "$old_goes" = 1 ]; then
    sysctl -q -w "net.ipv4.conf.$A_IF.promote_secondaries=1" >/dev/null 2>&1 || true
    ip addr del "$A_CUR/$A_PREFIX" dev "$A_IF" 2>/dev/null || true
    old_for_check="$A_CUR"; old_gw="$A_GW"; old_if="$A_IF"
  fi
  if ! addr_lost "$d" "$old_for_check" "$old_gw" "$old_if"; then
    addr_heal "$d"
    if ! addr_lost "$d" "$old_for_check" "$old_gw" "$old_if"; then
      lost_list="$(tr '\n' ';' <"$d/lost")"
      addr_vlan_undo "the move would have lost other network configuration ($lost_list)"
      return 1
    fi
  fi
  systemctl stop nuit-cloud-address-vlan-rollback.timer >/dev/null 2>&1 || true
  rm -f "$d/armed"
  echo "  $mvif now carries $target/$mpfx and the default route by $mgw (was $A_CUR on $A_IF; the old configuration is in $ADDR_VLAN_DIR/backup)"
}

# ─── The management address where NetworkManager runs the network (nuit-cloud/nuit-cloud#134) ─────────────────────────────────────────
# Raspberry Pi OS has NetworkManager and no ifupdown. The same discipline as above in NetworkManager's own terms:
#   * the address goes in a profile of its own (nuit-cloud-address); the machine's own profile is never edited or deleted. It is the undo,
#     and what the machine falls back to when the static one cannot start;
#   * the new profile does not start by itself until the platform has been reached from it, so a restart in the middle of the change comes
#     back on the old configuration; only then is it given a priority above every other wired profile;
#   * the timer that undoes it is armed before anything changes, and a change is finished only while that timer has not fired.
# With a VLAN named by the platform there are two forms. A port that already delivers that network untagged (today's address is in the
# target's subnet, with its prefix and gateway) needs no VLAN interface: the address goes on the interface itself. Otherwise the VLAN
# comes up beside the old address, the platform is reached through it, and a second profile (nuit-cloud-parent) then takes the old
# address off the cable; the platform must answer once more before it is kept.
NM_ADDR_NAME=nuit-cloud-address
NM_PARENT_NAME=nuit-cloud-parent
NM_ADDR_DIR="${NM_ADDR_DIR:-$ADDR_DIR/networkmanager}"
NM_VLAN_METRIC=50   # below a cable's (100) and Wi-Fi's (600), so the VLAN's default route is the one used while both are there
NM_DNS_FILE=/etc/NetworkManager/conf.d/90-nuit-cloud-dns.conf

nm_active() { systemctl is-active --quiet NetworkManager 2>/dev/null && command -v nmcli >/dev/null 2>&1; }
nm_is_uuid() { printf '%s\n' "$1" | grep -Eq '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'; }
# nm_con_of <interface> -> the UUID of the profile active on it (empty when NetworkManager does not run it)
nm_con_of() { nmcli -g UUID,DEVICE connection show --active 2>/dev/null | awk -F: -v d="$1" '$2 == d {print $1; exit}'; }
nm_prop() { nmcli -g "$2" connection show uuid "$1" 2>/dev/null; }   # nm_prop <uuid> <property>
nm_named() { nmcli -g UUID,NAME connection show 2>/dev/null | awk -F: -v n="$1" 'NF == 2 && $2 == n {print $1}'; }   # the UUIDs of every profile of that name
nm_ours() { nm_named "$NM_ADDR_NAME"; nm_named "$NM_PARENT_NAME"; }
# nm_top_priority -> the highest priority of the wired profiles that start by themselves, the agent's own left out
nm_top_priority() {
  nmcli -g TYPE,AUTOCONNECT,AUTOCONNECT-PRIORITY,NAME connection show 2>/dev/null \
    | awk -F: -v a="$NM_ADDR_NAME" -v b="$NM_PARENT_NAME" 'BEGIN {m = -999} $1 == "802-3-ethernet" && $2 == "yes" && !(NF == 4 && ($4 == a || $4 == b)) && $3 + 0 > m {m = $3 + 0} END {print m}'
}
nm_starts_first() { [ "$(nm_prop "$1" connection.autoconnect)" = yes ] && [ "$(nm_prop "$1" connection.autoconnect-priority)" -gt "$(nm_top_priority)" ] 2>/dev/null; }

# In place: the default route's interface runs the agent's profile with exactly this address and gateway, and it is what starts at boot;
# on a VLAN, the cable under it runs the agent's profile with no address, which starts at boot too.
nm_addr_ok() {
  _ou="$(nm_con_of "$A_IF")"
  nm_is_uuid "$_ou" && [ "$(nm_prop "$_ou" connection.id)" = "$NM_ADDR_NAME" ] || return 1
  _op="$A_PREFIX"; _og="$A_GW"
  if [ -n "${NCS_MANAGEMENT_VLAN:-}" ]; then
    addr_vlan_inputs_ok || return 1
    _op="$NCS_MANAGEMENT_PREFIX"; _og="$NCS_MANAGEMENT_GATEWAY"
  fi
  [ "$A_CUR/$A_PREFIX" = "$NCS_MANAGEMENT_ADDRESS/$_op" ] && [ "$A_GW" = "$_og" ] || return 1
  [ "$(nm_prop "$_ou" ipv4.method)" = manual ] && [ "$(nm_prop "$_ou" ipv4.addresses)" = "$NCS_MANAGEMENT_ADDRESS/$_op" ] && [ "$(nm_prop "$_ou" ipv4.gateway)" = "$_og" ] || return 1
  nm_starts_first "$_ou" || return 1
  case "$(nm_prop "$_ou" connection.type)" in
    802-3-ethernet) return 0 ;;
    vlan)
      [ -z "${NCS_MANAGEMENT_VLAN:-}" ] || [ "$(nm_prop "$_ou" vlan.id)" = "$NCS_MANAGEMENT_VLAN" ] || return 1
      nm_parent_ok "$A_PARENT" ;;
    *) return 1 ;;
  esac
}
nm_parent_ok() { # nm_parent_ok <interface>: it runs the agent's profile with no IPv4 address, and will at boot
  _pu="$(nm_con_of "$1")"
  nm_is_uuid "$_pu" && [ "$(nm_prop "$_pu" connection.id)" = "$NM_PARENT_NAME" ] && [ "$(nm_prop "$_pu" ipv4.method)" = disabled ] && nm_starts_first "$_pu"
}

# nm_new <name>: the UUID of the profile of that name this run made (not in the list taken before the change)
nm_new() { nm_named "$1" | grep -vxF -f "$d/before.ours" | head -n 1; }
nm_up() { nmcli -w 20 connection up uuid "$1" >/dev/null 2>&1; }
nm_start_at_boot() { nmcli connection modify uuid "$1" connection.autoconnect yes connection.autoconnect-priority "$nm_prio" >/dev/null 2>&1; }
# nm_undo <why>: everything back at once, and the timer off
nm_undo() {
  sh "$d/rollback.sh" >/dev/null 2>&1
  systemctl stop nuit-cloud-address-rollback.timer >/dev/null 2>&1 || true
  echo "  $1, so the old configuration was put back" >&2
  return 1
}
# nm_carries <interface> <address/prefix> <gateway>: the default route goes by that gateway on that interface, from that address
nm_carries() { addr_discover && [ "$A_IF" = "$1" ] && [ "$A_CUR/$A_PREFIX" = "$2" ] && [ "$A_GW" = "$3" ]; }
nm_others_on() { ip -4 -o addr show dev "$1" 2>/dev/null | awk '{print $4}' | grep -vxF "${2:-none}" || true; }   # nm_others_on <interface> [<address/prefix>]
nm_free() { # nm_free <interface> <address>: no other device on that network answers for it
  command -v arping >/dev/null 2>&1 || { apt-get install -y -qq iputils-arping >/dev/null 2>&1 || true; }
  ! command -v arping >/dev/null 2>&1 || arping -D -q -c 2 -w 3 -I "$1" "$2" >/dev/null 2>&1
}

nm_addr_do() {
  # (f_ncs_address_do has checked that $target is an IPv4 address and that NetworkManager runs this machine's network)
  command -v systemd-run >/dev/null 2>&1 || { echo "  systemd-run is needed for the safety timer; set $target by hand" >&2; return 3; }
  addr_discover && [ -n "$A_GW" ] && [ -n "$A_CUR" ] || { echo "  could not find the default route and the address on it" >&2; return 3; }
  addr_is_ipv4 "$A_CUR" && addr_is_ipv4 "$A_GW" || { echo "  the default route is not plain IPv4" >&2; return 3; }
  o_if="$A_IF"; o_cur="$A_CUR"; o_pfx="$A_PREFIX"; o_gw="$A_GW"; par="$A_PARENT"
  printf '%s\n' "$o_if" | grep -Eq '^[a-zA-Z0-9._-]{1,15}$' && printf '%s\n' "$par" | grep -Eq '^[a-zA-Z0-9_-]{1,15}$' || { echo "  odd interface name $o_if" >&2; return 3; }
  o_con="$(nm_con_of "$o_if")"
  nm_is_uuid "$o_con" || { echo "  NetworkManager manages the network here but not $o_if, which has the default route: set $target by hand" >&2; return 3; }
  case "$(nm_prop "$o_con" connection.type)" in
    802-3-ethernet) ;;
    802-11-wireless) echo "  the default route is on the wireless interface $o_if: connect a cable first, then run this again" >&2; return 3 ;;
    vlan)
      [ -n "${NCS_MANAGEMENT_VLAN:-}" ] || { echo "  the default route is on the VLAN interface $o_if and the platform names no VLAN: set $target by hand" >&2; return 3; }
      [ "$(nm_prop "$o_con" connection.id)" = "$NM_ADDR_NAME" ] || { echo "  the default route is on the VLAN interface $o_if, which the agent did not make: moving it is left to a person" >&2; return 3; } ;;
    *) echo "  the default route is on $o_if, which is not a wired interface: set $target by hand" >&2; return 3 ;;
  esac
  [ -z "$(nm_others_on "$o_if" "$o_cur/$o_pfx")" ] || { echo "  $o_if carries other addresses too ($(echo $(nm_others_on "$o_if" "$o_cur/$o_pfx"))): set $target by hand" >&2; return 3; }

  # which form: an address on the interface itself, or on the VLAN's own
  tagged=0; t_if="$o_if"; t_pfx="$o_pfx"; t_gw="$o_gw"
  if [ -n "${NCS_MANAGEMENT_VLAN:-}" ]; then
    addr_vlan_inputs_ok || { echo "  the management VLAN, prefix or gateway is not valid (a VLAN from 1 to 4094, a prefix from 16 to 30, a gateway in the address's subnet that is not the address)" >&2; return 3; }
    [ -n "${NCS_PLATFORM_URL:-}" ] || { echo "  the platform's address was not passed in, so the move cannot be proved safe" >&2; return 3; }
    vid="$NCS_MANAGEMENT_VLAN"; t_pfx="$NCS_MANAGEMENT_PREFIX"; t_gw="$NCS_MANAGEMENT_GATEWAY"
    if [ "$o_if" = "$par" ] && [ "$(addr_net_of "$o_cur" "$t_pfx")" = "$(addr_net_of "$target" "$t_pfx")" ]; then
      [ "$o_pfx" = "$t_pfx" ] && [ "$o_gw" = "$t_gw" ] || { echo "  $target/$t_pfx overlaps the machine's current network ($o_cur/$o_pfx by $o_gw on $par), which is not the one the platform names (gateway $t_gw): nothing was changed" >&2; return 3; }
    else
      tagged=1; t_if="$(vlan_dev "$par" "$vid")"
      printf '%s\n' "$t_if" | grep -Eq '^[a-zA-Z0-9._-]{1,15}$' || { echo "  odd VLAN interface name $t_if: set $target by hand" >&2; return 3; }
      vlan_name_free "$t_if" "$par" "$vid" || { echo "  $t_if exists already and is not VLAN $vid on $par: set $target by hand" >&2; return 3; }
      [ "$o_if" = "$par" ] || [ "$o_if" = "$t_if" ] || { echo "  the default route is on the VLAN interface $o_if already: moving from one VLAN to another is left to a person" >&2; return 3; }
      if [ "$o_if" = "$par" ] && ip link show dev "$t_if" >/dev/null 2>&1; then echo "  $t_if exists already, configured some other way: set $target by hand" >&2; return 3; fi
      [ "$o_if" = "$par" ] || [ -z "$(nm_others_on "$par")" ] || nm_is_uuid "$(nm_con_of "$par")" || { echo "  $par has an address NetworkManager did not give it: set $target by hand" >&2; return 3; }
    fi
  else
    [ "$(addr_net_of "$target" "$o_pfx")" = "$(addr_net_of "$o_cur" "$o_pfx")" ] || { echo "  $target is not in the machine's current subnet ($o_cur/$o_pfx): change subnets by hand" >&2; return 3; }
  fi
  [ "$target" != "$t_gw" ] || { echo "  $target is the gateway's own address" >&2; return 3; }
  if ip -4 -o addr show 2>/dev/null | awk -v v="$t_if" '$2 != v {print $4}' | grep -q "^$target/"; then echo "  $target is already on another interface of this machine: nothing was changed" >&2; return 1; fi
  nm_prio="$(nm_top_priority)"
  [ "$nm_prio" -lt 999 ] || { echo "  another wired profile already has the highest priority there is (999): lower it, then run this again" >&2; return 3; }
  nm_prio=$((nm_prio + 1)); [ "$nm_prio" -ge 100 ] || nm_prio=100

  # what the cable's own profile holds that the new one would not: left to a person rather than dropped
  p_con="$(nm_con_of "$par")"
  for _np in ipv4.routes ipv4.routing-rules ipv6.addresses ipv6.routes 802-3-ethernet.cloned-mac-address; do
    [ "$tagged" = 0 ] || break
    [ -z "$(nm_prop "$o_con" "$_np")" ] || { echo "  $o_if's own profile sets $_np, which the static profile would not carry: set $target by hand" >&2; return 3; }
  done
  v6="$(nm_prop "$o_con" ipv6.method)"; case "$v6" in auto|ignore|disabled|link-local) ;; *) v6=auto ;; esac
  [ "$tagged" = 0 ] || v6=auto
  dns=""; search=""
  if [ ! -f "$(p "$NM_DNS_FILE")" ]; then   # (with it, NetworkManager lists the platform's resolvers whatever a profile says)
    for _nd in $(nmcli -g IP4.DNS device show "$o_if" 2>/dev/null | tr '|,' '  '); do if addr_is_ipv4 "$_nd"; then dns="$dns${dns:+,}$_nd"; fi; done
    for _nd in $(nmcli -g IP4.DOMAIN device show "$o_if" 2>/dev/null | tr '|,' '  '); do if nm_is_domain "$_nd"; then search="$search${search:+,}$_nd"; fi; done
  fi
  if [ "$o_cur" != "$target" ] && [ "$t_if" = "$o_if" ]; then
    nm_free "$o_if" "$target" || { echo "  another device already answers for $target on the network: nothing was changed" >&2; return 1; }
  fi

  # what there is now (NetworkManager owns the addresses and routes of the interfaces it changes here; everything else must survive), then
  # the timer that undoes everything
  d="$(p "$NM_ADDR_DIR")"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$(p "$ADDR_DIR")" "$d"
  addr_snapshot "$d"
  awk -v a="$o_if" -v b="$par" -v c="$t_if" '$1 != a && $1 != b && $1 != c' "$d/before.addrs" >"$d/x" && mv "$d/x" "$d/before.addrs"
  awk -v a="$o_if" -v b="$par" -v c="$t_if" '{for (i = 1; i < NF; i++) if ($i == "dev" && ($(i + 1) == a || $(i + 1) == b || $(i + 1) == c)) next; print}' "$d/before.routes" >"$d/x" && mv "$d/x" "$d/before.routes"
  { echo none; nm_ours; } >"$d/before.ours"
  o_cons="$o_con"; [ "$p_con" = "$o_con" ] || ! nm_is_uuid "$p_con" || o_cons="$p_con $o_con"
  cat >"$d/rollback.sh" <<ROLLBACK
#!/bin/sh
# Put the machine's network back as it was before the management address was applied. Run by the safety timer, or at once if the
# change could not be proved to work. Written by the nuit-cloud agent's ncs_address feature.
PATH="\$PATH:/usr/local/sbin:/usr/sbin:/sbin"
echo "nuit-cloud: undoing the management address change"
rm -f "$d/armed"
# the profiles this change made: they stop starting by themselves first, so nothing brings them back
made="\$(nmcli -g UUID,NAME connection show | awk -F: 'NF == 2 && (\$2 == "$NM_ADDR_NAME" || \$2 == "$NM_PARENT_NAME") {print \$1}' | grep -vxF -f "$d/before.ours")"
for u in \$made; do nmcli connection modify uuid "\$u" connection.autoconnect no; done
# the profiles that were in use, wherever they are no longer
for u in $o_cons; do
  nmcli -g UUID connection show --active | grep -qx "\$u" || nmcli -w 30 connection up uuid "\$u" || nmcli -w 30 connection up uuid "\$u"
done
for u in \$made; do nmcli connection delete uuid "\$u"; done
# and whatever else the machine had on its network (put back if it is missing)
while read -r ifc cidr; do ip addr add "\$cidr" dev "\$ifc" 2>/dev/null; done <"$d/before.addrs"
while IFS= read -r line; do ip route replace \$line 2>/dev/null; done <"$d/before.routes"
exit 0
ROLLBACK
  chmod 700 "$d/rollback.sh"
  after="$ADDR_ROLLBACK_SECONDS"; [ "$tagged" = 0 ] || after=$((ADDR_ROLLBACK_SECONDS * 2))   # two proofs
  systemd-run --quiet --unit=nuit-cloud-address-rollback --collect --on-active="${after}s" /bin/sh "$d/rollback.sh" || { echo "  could not arm the safety timer; nothing was changed" >&2; return 1; }
  : >"$d/armed"
  # what an unfinished run left: profiles of the agent's that are not in use and would never start
  for _nl in $(nm_ours); do
    nmcli -g UUID connection show --active 2>/dev/null | grep -qx "$_nl" || [ "$(nm_prop "$_nl" connection.autoconnect)" = yes ] || nmcli connection delete uuid "$_nl" >/dev/null 2>&1 || true
  done

  # 1. the new profile, which does not start by itself yet
  if [ "$tagged" = 0 ]; then
    set -- type ethernet con-name "$NM_ADDR_NAME" ifname "$t_if"
  else
    set -- type vlan con-name "$NM_ADDR_NAME" ifname "$t_if" dev "$par" id "$vid" ipv4.route-metric "$NM_VLAN_METRIC"
  fi
  set -- "$@" autoconnect no ipv6.method "$v6" ipv4.method manual ipv4.addresses "$target/$t_pfx" ipv4.gateway "$t_gw"
  [ -z "$dns" ] || set -- "$@" ipv4.dns "$dns"
  [ -z "$search" ] || set -- "$@" ipv4.dns-search "$search"
  nmcli connection add "$@" >/dev/null 2>&1 || { nm_undo "NetworkManager did not take the new profile"; return 1; }
  n_con="$(nm_new "$NM_ADDR_NAME")"
  nm_is_uuid "$n_con" || { nm_undo "the new profile is not there after adding it"; return 1; }
  if [ "$tagged" = 1 ] && [ "$o_if" != "$t_if" ]; then
    # the VLAN with no address first, to ask that network whether another device has it
    nmcli connection modify uuid "$n_con" ipv4.method disabled ipv4.addresses "" ipv4.gateway "" ipv4.dns "" ipv4.dns-search "" ipv6.method disabled >/dev/null 2>&1 && nm_up "$n_con" || { nm_undo "could not bring $t_if up"; return 1; }
    nm_free "$t_if" "$target" || { nm_undo "another device already answers for $target on VLAN $vid"; return 1; }
    nmcli connection modify uuid "$n_con" ipv4.addresses "$target/$t_pfx" ipv4.gateway "$t_gw" ipv4.dns "$dns" ipv4.dns-search "$search" ipv4.method manual ipv6.method "$v6" >/dev/null 2>&1 || { nm_undo "could not give $t_if its address"; return 1; }
  fi
  # 2. in use: on the interface itself it takes the old profile's place; a VLAN comes up beside it
  nm_up "$n_con" || { nm_undo "NetworkManager could not bring $target up on $t_if"; return 1; }
  nm_carries "$t_if" "$target/$t_pfx" "$t_gw" || { nm_undo "the default route did not move to $t_gw from $target on $t_if"; return 1; }
  # 3. proof: the platform must be reachable from the new address
  if [ "$tagged" = 1 ]; then ping -c 2 -W 3 -I "$t_if" "$t_gw" >/dev/null 2>&1 || { nm_undo "the gateway $t_gw did not answer on $t_if"; return 1; }; fi
  if [ -n "${NCS_PLATFORM_URL:-}" ]; then
    platform_prove --interface "$target" || { nm_undo "the platform could not be reached from $target"; return 1; }
  else
    ping -c 2 -W 3 -I "$target" "$t_gw" >/dev/null 2>&1 || { nm_undo "the gateway $t_gw could not be reached from $target"; return 1; }
  fi
  # 4. on a VLAN, the old address goes only now, and the platform must still answer
  np_con=""
  if [ "$tagged" = 1 ] && ! nm_parent_ok "$par"; then
    nmcli connection add type ethernet con-name "$NM_PARENT_NAME" ifname "$par" autoconnect no ipv4.method disabled ipv6.method disabled >/dev/null 2>&1 || { nm_undo "NetworkManager did not take the profile for $par"; return 1; }
    np_con="$(nm_new "$NM_PARENT_NAME")"
    nm_is_uuid "$np_con" && nm_up "$np_con" || { nm_undo "could not take the old address off $par"; return 1; }
    nm_carries "$t_if" "$target/$t_pfx" "$t_gw" || { nm_undo "$t_if did not keep $target when the old address went"; return 1; }
    platform_prove --interface "$target" || { nm_undo "the platform could not be reached from $target once the old address was gone"; return 1; }
  fi
  # 5. nothing else on the network may have been lost
  if ! addr_lost "$d" ""; then
    addr_heal "$d"
    addr_lost "$d" "" || { nm_undo "the change would have lost other network configuration ($(tr '\n' ';' <"$d/lost"))"; return 1; }
  fi
  # 6. kept: the timer off, and from now on these are what starts at boot (unless the timer got there first)
  systemctl stop nuit-cloud-address-rollback.timer >/dev/null 2>&1 || true
  [ -e "$d/armed" ] || { nm_undo "the change took too long and the safety timer undid it"; return 1; }
  nm_start_at_boot "$n_con" && { [ -z "$np_con" ] || nm_start_at_boot "$np_con"; } || { nm_undo "could not make the new profile start at boot"; return 1; }
  rm -f "$d/armed"
  # an earlier address of the agent's own is replaced; the machine's own profiles stay
  for _nl in $(nm_named "$NM_ADDR_NAME"); do [ "$_nl" = "$n_con" ] || nmcli connection delete uuid "$_nl" >/dev/null 2>&1 || true; done
  if [ "$tagged" = 0 ]; then for _nl in $(nm_named "$NM_PARENT_NAME"); do nmcli connection delete uuid "$_nl" >/dev/null 2>&1 || true; done
  elif [ -n "$np_con" ]; then for _nl in $(nm_named "$NM_PARENT_NAME"); do [ "$_nl" = "$np_con" ] || nmcli connection delete uuid "$_nl" >/dev/null 2>&1 || true; done; fi
  echo "  $t_if now uses $target/$t_pfx as a static address, default route by $t_gw (was $o_cur on $o_if; NetworkManager profile $NM_ADDR_NAME, the machine's own profile is kept)"
}

# nm_is_domain <word>: a DNS name such as a DHCP server gives as the search domain
nm_is_domain() { printf '%s\n' "$1" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$'; }

# ─── The tenant VLAN slice (ticket #67; ports nuit-cloud/nuit-cloud-servers scripts/server-vlan5.sh) ───────────────────────────────────────────────────────
# Adds a VLAN sub-interface (<parent>.<id>, or vlan<id> where that would not fit) on the machine's default-route interface carrying
# the slice the platform allocated: the node's own address and the tenant block as secondary addresses, plus the rules that send
# replies for connections that arrived on the VLAN back out by the VLAN gateway (without them a reply from a tenant address leaves by
# the wrong interface and the router drops it).
# The agent passes NCS_VLAN_ID, NCS_VLAN_ADDRESS, NCS_VLAN_PREFIX, NCS_VLAN_GATEWAY and NCS_VLAN_TENANT_ADDRESSES (may be empty).
# Tenant addresses are leases that follow their services between machines (nuit-cloud/nuit-cloud#189): the tenant-address task adds
# and removes them, one `post-up ip addr add` line each in the same file. This feature owns the interface and the node's own address; it
# makes sure every tenant address it is given is there, and never removes a tenant line it finds (those belong to the task).
# The VLAN is assumed to be carried to the port already, so a gateway that does not answer is a note, not a failure. What can hurt
# is the change taking the machine's own connectivity with it, so as for the management address: a timer that undoes it is armed
# first; a snapshot proves no address or route was lost; and the platform must still be reachable afterwards, or everything is undone.
# A new machine gets a new interface (ifup). A VLAN in service (the interface is there with addresses) is never taken down: what is
# missing is added as it runs, and since #197 its own address and its prefix can change as it runs too (10.20.0.34/24 to
# 10.20.255.34/16, the tenant addresses keeping their addresses with the new prefix): the new own address first, so it is the network's
# primary and the source of its connected route; each tenant address with the new prefix beside its old one, then the old one removed
# (never missing); the old own address only after the platform was reached, unless it is given as a tenant address (the Ingress Service
# keeps 10.20.0.34). Its rollback puts back the addresses and prefixes it had and removes only what the run added; it never runs ifdown.
VLAN_TABLE="${VLAN_TABLE:-105}"
VLAN_MARK="${VLAN_MARK:-0x5}"

# ─── The platform services network (nuit-cloud/nuit-cloud#251) ─────────────────────────────────────────────────────────────────────────
# ncs_platform_vlan (profile nuit-cloud-platform-network) puts the machine on a second VLAN, the platform services network (10.32.0.0/24 on
# VLAN 32, decided 8 Dec 2026; the values come only from the signed task: NCS_PSN_ID, NCS_PSN_ADDRESS, NCS_PSN_PREFIX, NCS_PSN_GATEWAY),
# with a static address of its own. It is the tenant VLAN's feature with the same rendering and safeguards (the helpers below work on
# whichever VLAN vlan_ctx names), and these differences, so the two never touch each other:
#   * its own file /etc/network/interfaces.d/nuit-cloud-vlan<id>, saying in its first line that ncs_platform_vlan manages it;
#   * its own routing table (132) and CONNMARK (0x20): a connection that arrived on it is marked, the mark is restored on packets from
#     other interfaces (a reply from a container), and "fwmark 0x20 lookup 132" (1032) sends those replies back by its gateway;
#   * a source rule "from <its network> iif lo lookup 132" (1033, e.g. "from 10.32.0.0/24 iif lo"): whatever the machine itself sends
#     from any address in the platform services network leaves by it too. That is its own address and every service address the
#     tenant-address task takes on its interface (10.32.0.20 to .254): a daemon on the machine itself listening on a service address (the
#     Ingress Service's nginx, INGRESS_CONTAINER=host, on 10.32.0.254) answers a client beyond the network (the internet through the
#     router's forward, the control plane, the tenant VLAN, the home networks) by VLAN 32's gateway, not by the main table's default route
#     on the management VLAN with a 10.32 source (an asymmetric path the router drops).
#     A "from" rule with no iif matches every packet whose source is inside it when it is routed, whatever it arrived on: the kernel
#     checks the rule's iif only when the rule has one (fib_rule_match, net/core/fib_rules.c), and the source for any packet
#     (fib4_rule_match, net/ipv4/fib_rules.c). So "from 10.32.0.0/24" alone (agent 0.4.45) also caught packets the machine forwards: a DNS
#     reply from 10.32.0.21 (a platform resolver on the other machine) to a pod, coming back through the router on the tenant VLAN and
#     de-masqueraded in PREROUTING to the pod's 10.89 address, was sent out of VLAN 32 by table 132's default route, and the pod never
#     had it. "iif lo" limits it to what the machine sends itself (ip-rule(8): iif loopback matches only locally originated packets):
#     an output route lookup is made with the loopback interface as its input (flowi4_iif = LOOPBACK_IFINDEX, net/ipv4/route.c), so a
#     socket bound to, or accepted on, a 10.32 address, docker-proxy, and a packet Docker's OUTPUT chain DNATs and the kernel routes
#     again all still match, and a forwarded packet never does.
#     It matches only a packet whose source is already one of those addresses when it is routed (a socket bound to one, or accepted on
#     one: an accepted TCP socket's source is the address the client connected to). A socket with no source of its own is routed first
#     with none, which no "from" rule matches; the source is then taken from the route found (the management address for the main
#     default route), so the machine's other traffic is not moved by it. A container's packets arrive on Docker's bridge, not lo, and are
#     routed with the container's own source (172.30.x), which Docker's NAT changes only after routing, in POSTROUTING, so neither a
#     container's outbound traffic nor its replies are caught by it (replies to a connection that arrived on VLAN 32 go by the mark,
#     1032). In agent 0.4.44 and before the rule was "from <its own address>" alone, and in 0.4.45 and 0.4.46 "from <its network>" with
#     no iif; both are stale (drift), and an apply adds the rule with "iif lo" and then removes the old one;
#   * table 132 holds "default via <gateway>" and the network's own route from its address, so the network's other hosts are reached
#     directly, not through the router, and "throw <PLATFORM_DOCKER_NET>" (the platform's Docker's networks): a packet to a container
#     keeps the source 10.32.0.x when the machine sends it to one of its addresses and Docker's OUTPUT chain DNATs it to the container
#     (`curl 10.32.0.20:8080` on the machine), or when docker-proxy answers a container that connected to that address; rule 1033 would
#     send it to the router, which has no route to Docker's networks. The throw ends the lookup in table 132 for those addresses, so the
#     rules after it are tried and the main table, which has Docker's connected routes, routes it (a route, not a rule: written,
#     checked and taken away with the table's other routes, and never one of the rules its pruning looks at). A packet to its own
#     network stays on the link by the network's route in table 132, and one to an address of the machine itself never reaches 1033
#     (the local table, rule 0, comes first);
#   * rp_filter=2 on its interface, as on the tenant VLAN;
#   * no pod rules: pods reach the platform services network only through the router (their traffic goes by the tenant VLAN, 1045);
#   * its own rollback unit (nuit-cloud-platform-vlan-rollback) and state directory ($ADDR_DIR/platform-vlan);
#   * pruning of its own rules only: a rule to table 132 other than its two (the old "from <its address>" rule, the old "from <its
#     network>" rule with no iif, or a network it had
#     before) is stale. The tenant VLAN's pruning only ever looks at rules from ocisaas0 to the main table and the old 0x31 mark, so
#     neither removes the other's rules.
# The tenant-address task's `post-up ip addr add` lines in its file are kept, as in the tenant VLAN's file.
PSN_TABLE="${PSN_TABLE:-132}"
PSN_MARK="${PSN_MARK:-0x20}"
# The platform's Docker's own networks, defined here once for the features that need them: ncs_platform_docker puts its default bridge
# (PSD_BIP) and its address pools (PSD_POOL) inside it, ncs_platform_vlan throws it in table 132 (see above), and ncs_vlan's pod rule 1042
# lets pods reach it by Docker's bridges where the machine has them (see the pod routing below).
PLATFORM_DOCKER_NET=172.30.0.0/16

# vlan_ctx tenant|platform: which VLAN the helpers below work on (V_*), from the variables the agent passes for it
vlan_ctx() {
  case "$1" in
    tenant)
      V_KIND=tenant V_FEATURE=ncs_vlan V_NAME="tenant VLAN" V_ID="${NCS_VLAN_ID:-}" V_ADDRESS="${NCS_VLAN_ADDRESS:-}" V_PREFIX="${NCS_VLAN_PREFIX:-}"
      V_GATEWAY="${NCS_VLAN_GATEWAY:-}" V_TENANTS="${NCS_VLAN_TENANT_ADDRESSES:-}" V_TABLE="$VLAN_TABLE" V_MARK="$VLAN_MARK" V_ITEMS="$VLAN_ROUTE_ITEMS"
      V_UNIT=nuit-cloud-vlan-rollback V_DIR="$ADDR_DIR/vlan" V_CARRIES=" and the tenant addresses" V_ID_MIN=1 ;;
    platform)
      V_KIND=platform V_FEATURE=ncs_platform_vlan V_NAME="platform services network" V_ID="${NCS_PSN_ID:-}" V_ADDRESS="${NCS_PSN_ADDRESS:-}"
      V_PREFIX="${NCS_PSN_PREFIX:-}" V_GATEWAY="${NCS_PSN_GATEWAY:-}" V_TENANTS="" V_TABLE="$PSN_TABLE" V_MARK="$PSN_MARK" V_ITEMS="pm ps"
      V_UNIT=nuit-cloud-platform-vlan-rollback V_DIR="$ADDR_DIR/platform-vlan" V_CARRIES="" V_ID_MIN=2 ;;
  esac
}

# Pod routing (nuit-cloud/nuit-cloud#197). Nuit Container Service pods sit on the bridge ocisaas0 and are masqueraded as whatever
# interface their traffic leaves by. Once the management address and the default route moved onto the management VLAN, pod traffic
# followed the main table out of the management network. Policy rules route it by where it comes from instead:
#   1040  to 10.89.0.0/16 iif ocisaas0 lookup main: pods reach their own range (the bridge) directly.
#   1041  to <the tenant VLAN's network> iif ocisaas0 lookup main: pods reach the tenant VLAN directly (its connected route). The
#         network is the one of NCS_VLAN_ADDRESS/NCS_VLAN_PREFIX, so it follows a renumbering (/24 to /16).
#   1042  to 172.30.0.0/16 iif ocisaas0 lookup main suppress_prefixlength 0: pods reach a container on this machine's platform Docker
#         (PLATFORM_DOCKER_NET) by Docker's bridge, when the machine has one. A pod that sends to a service address this machine
#         carries (a platform resolver on 10.32.0.21:53, published by the platform's Docker) is DNAT'd by Docker's nat PREROUTING
#         (`-m addrtype --dst-type LOCAL -j DOCKER`) to the container's 172.30 address before it is routed; without this rule 1045
#         sent it by the tenant VLAN's gateway to the router, which has no route to 172.30, and it was lost. The main table is used
#         only for a route more specific than its default (suppress_prefixlength 0), that is a Docker bridge's connected route: on a
#         machine with no such bridge (every pool node without the platform's Docker), or for a 172.30 network no bridge has, the
#         lookup goes on to 1045 as before and nothing leaves by the management VLAN. (A throw of 172.30.0.0/16 in table 105 would
#         have fallen through to the main table's default route there.) The container's reply comes in on Docker's bridge, not on
#         ocisaas0, so it is routed by the main table's 10.89.0.0/16 route to ocisaas0, and Docker's NAT then gives it the service
#         address as its source. Forwarding ocisaas0 to a Docker bridge is accepted by the runtime's DOCKER-USER rule
#         (`-i ocisaas0 -j ACCEPT`, oci-saas firewall.sh) and by ncs_firewall's bridge-to-bridge accept. Note that this also lets a pod
#         on this machine reach a platform container's own 172.30 address on any port, not only its published ones (nothing filters
#         ocisaas0 to a Docker bridge); limiting it to DNAT'd connections is a forward-chain rule for the firewall policy set.
#   1045  iif ocisaas0 lookup 105: everything else from pods goes by the tenant VLAN gateway, never out of the management interface.
#         A connection that arrived on the tenant VLAN carries 0x5 and goes there too (1045, and 1050 for traffic that is not from a
#         pod), as before.
# Pods reach only their own range, the tenant VLAN and this machine's own platform Docker directly. Before 22 Nov 2026 rule 1040 was "iif ocisaas0 lookup main
# suppress_prefixlength 0", which gave pods every specific route in the main table, the management VLAN's connected route among them:
# a tenant pod reached other machines' management addresses directly, masqueraded as this machine's own (nuit-cloud/nuit-cloud#197).
# Any other "iif ocisaas0 ... lookup main" rule (that one, or a tenant VLAN network this machine no longer has) is stale: the check
# reports it as drift and an apply removes it, after the rules above are in place, and its rollback puts it back. A machine set up by
# agent 0.4.44 or before has no 1042: that is drift too, and an apply adds it as it runs (and in the file), and its rollback takes it away.
# A rule on an interface that does not exist yet is accepted by the kernel (shown as "[detached]") and takes effect when the bridge
# appears, so the order the VLAN and the runtime are installed in does not matter, and on a machine without the runtime the rules
# match nothing. Rules are found by what they select, whatever their priority.
# No connection that arrives on the management interface reaches a pod since 24 Nov 2026 (nuit-cloud/nuit-cloud#205): container-management
# publishes every port of a tenant's container service on the machine's tenant VLAN address, never its management address, so a reply
# from a pod never needs to go back by the management network. Until then the agent marked such connections and sent the pods' replies by
# the main table: rule 1030 "fwmark 0x31 lookup main", and in the mangle table's PREROUTING chain "-i <management interface> -m conntrack
# --ctstate NEW -j CONNMARK --set-mark 0x31" and "-i ocisaas0 -m connmark --mark 0x31 -j CONNMARK --restore-mark". On a machine that
# still has them they are stale: the check reports them (in place or in the file) as drift, and an apply removes them, after the rules
# above are in place, and its rollback puts back exactly the ones it removed. The tenant VLAN's own mark (0x5, rule 1050) is not touched.
VLAN_POD_IF=ocisaas0
# the mark the agent no longer sets (see above): every rule that sets, matches or routes by it is stale
VLAN_OLD_MGMT_MARK=0x31
# the pods' own address range (Nuit Container Service), shared with the firewall (FW_POD_RANGE)
POD_RANGE="10.89.0.0/16"
# the items, in the order they are added: p1 pv pd p2 (the policy rules). The platform services network's are pm ps (its mark's rule, its
# source rule from its whole network; see vlan_ctx).
VLAN_ROUTE_ITEMS="p1 pv pd p2"
# the tenant VLAN's network (NCS_VLAN_ADDRESS/NCS_VLAN_PREFIX, checked by vlan_inputs_ok before any rule is made)
vlan_pod_net() { vlan_net_cidr "$V_ADDRESS" "$V_PREFIX"; }
vlan_rule_sel() { # vlan_rule_sel <p1|pv|pd|p2|pm|ps> -> the policy rule's selector (in the order "ip rule show" prints it)
  case "$1" in
    p1) echo "to $POD_RANGE iif $VLAN_POD_IF lookup main" ;;
    pv) echo "to $(vlan_pod_net) iif $VLAN_POD_IF lookup main" ;;
    pd) echo "to $PLATFORM_DOCKER_NET iif $VLAN_POD_IF lookup main suppress_prefixlength 0" ;;
    p2) echo "iif $VLAN_POD_IF lookup $V_TABLE" ;;
    pm) echo "fwmark $V_MARK lookup $V_TABLE" ;;
    ps) echo "from $(vlan_net_cidr "$V_ADDRESS" "$V_PREFIX") iif lo lookup $V_TABLE" ;;
  esac
}
vlan_rule_prio() { case "$1" in p1) echo 1040 ;; pv) echo 1041 ;; pd) echo 1042 ;; p2) echo 1045 ;; pm) echo 1032 ;; ps) echo 1033 ;; esac; }
vlan_rule_re() { # vlan_rule_re <p1|pv|pd|p2|pm|ps> -> a grep -Ew pattern for the rule in "ip -4 rule show" (attached or not)
  case "$1" in
    p1) echo "to $(vlan_re "$POD_RANGE") iif $VLAN_POD_IF ([[]detached[]] )?lookup main" ;;
    pv) echo "to $(vlan_re "$(vlan_pod_net)") iif $VLAN_POD_IF ([[]detached[]] )?lookup main" ;;
    pd) echo "to $(vlan_re "$PLATFORM_DOCKER_NET") iif $VLAN_POD_IF ([[]detached[]] )?lookup main suppress_prefixlength 0" ;;
    p2) echo "iif $VLAN_POD_IF ([[]detached[]] )?lookup $V_TABLE" ;;
    pm) echo "from all fwmark $V_MARK lookup $V_TABLE" ;;
    ps) echo "from $(vlan_re "$(vlan_net_cidr "$V_ADDRESS" "$V_PREFIX")") iif lo ([[]detached[]] )?lookup $V_TABLE" ;;
  esac
}
# vlan_pod_stale -> each stale policy rule in place, as "<selector> priority <n>" (what "ip rule del" and "ip rule add" take): any rule
# from ocisaas0 to the main table other than exactly p1, pv and pd (the old "suppress_prefixlength 0" one, a tenant VLAN network the machine
# had before a renumbering), and the old management reply rule "fwmark 0x31 lookup main" (#205). Only plain words are given back: such
# a rule with anything else in it is given as "?", which the check counts as drift and an apply refuses to touch (it fails, and is
# put back). With "shown", each is given as "ip -4 rule show" prints it, without its priority (as the snapshot holds it: what the
# change means to take away is not counted as lost).
vlan_pod_stale() { # vlan_pod_stale [shown]
  ip -4 rule show 2>/dev/null | awk -v shown="${1:-}" -v i="$VLAN_POD_IF" -v k1="from all to $POD_RANGE iif $VLAN_POD_IF lookup main" \
    -v k2="from all to $(vlan_pod_net) iif $VLAN_POD_IF lookup main" -v k3="from all $(vlan_rule_sel pd)" -v km="from all fwmark $VLAN_OLD_MGMT_MARK lookup main" '
    $1 ~ /^[0-9]+:$/ {
      pr = substr($1, 1, length($1) - 1); out = ""; iif = ""; tb = ""; odd = 0; raw = $0; sub(/^[0-9]+:[ \t]*/, "", raw)
      for (j = 2; j <= NF; j++) { if ($j == "[detached]") continue; if ($j !~ /^[A-Za-z0-9._\/:-]+$/) odd = 1
        if ($j == "iif") iif = $(j + 1); if ($j == "lookup") tb = $(j + 1); out = out (out == "" ? "" : " ") $j }
      if (out != km && (iif != i || tb != "main" || out == k1 || out == k2 || out == k3)) next
      if (shown != "") { print raw; next }
      if (odd) { print "?"; next }
      sub(/^from all /, "", out); print out " priority " pr }'
}
# psn_stale [shown] -> each stale rule of the platform services network in place, as vlan_pod_stale gives them: any rule to its own table
# other than exactly its mark's rule and its source rule (the old source rule from its own address alone, from agent 0.4.44 and before;
# the one from its network with no iif, from 0.4.45 and 0.4.46; or one from a network it had before). Rules to any other table, the tenant
# VLAN's among them, are never given. The 0.4.45 rule is deleted by "ip rule del from <network> lookup 132 priority 1033", which names no
# iif, and the kernel then takes the first rule that matches what it names whatever its iif (rule_find, net/core/fib_rules.c): that is the
# old one, because the rule with "iif lo" was added after it at the same priority and the kernel keeps rules of one priority in the order
# they were added (fib_nl_newrule). Both checked on Linux 7.0 with iproute2 6.15: with the old rule first the old one goes, with it second
# the one with "iif lo" goes, which is why the apply checks its rules again after the pruning.
psn_stale() { # psn_stale [shown]
  ip -4 rule show 2>/dev/null | awk -v shown="${1:-}" -v t="$V_TABLE" -v k1="from all $(vlan_rule_sel pm)" -v k2="$(vlan_rule_sel ps)" '
    $1 ~ /^[0-9]+:$/ {
      pr = substr($1, 1, length($1) - 1); out = ""; tb = ""; odd = 0; raw = $0; sub(/^[0-9]+:[ \t]*/, "", raw)
      for (j = 2; j <= NF; j++) { if ($j == "[detached]") continue; if ($j !~ /^[A-Za-z0-9._\/:-]+$/) odd = 1
        if ($j == "lookup") tb = $(j + 1); out = out (out == "" ? "" : " ") $j }
      if (tb != t || out == k1 || out == k2) next
      if (shown != "") { print raw; next }
      if (odd) { print "?"; next }
      sub(/^from all /, "", out); print out " priority " pr }'
}
# vlan_stale [shown] and vlan_mangle_stale_of: the stale rules of the VLAN vlan_ctx names (the platform services network has no stale mangle rules)
vlan_stale() { if [ "$V_KIND" = platform ]; then psn_stale "$@"; else vlan_pod_stale "$@"; fi; }
vlan_mangle_stale_of() { [ "$V_KIND" = platform ] || vlan_mangle_stale; }
# vlan_mark_rule <new|restore> <interface> -> the mangle PREROUTING rule (after "-A PREROUTING") that marks a connection arriving on the VLAN,
# or restores its mark on packets from other interfaces
vlan_mark_rule() {
  case "$1" in
    new) echo "-i $2 -m conntrack --ctstate NEW -j CONNMARK --set-mark $V_MARK" ;;
    restore) echo "! -i $2 -m connmark --mark $V_MARK -j CONNMARK --restore-mark" ;;
  esac
}

# vlan_mangle_stale -> each stale mangle PREROUTING rule in place (#205), as "iptables -S" prints it without its "-A PREROUTING": any
# that sets the old management mark on a connection (CONNMARK --set-mark, which iptables shows as --set-xmark 0x31/0xffffffff) or
# matches a connection by it (-m connmark --mark) to restore it, whatever its interface (the management interface may have moved since):
# a CONNMARK rule only, as the agent made them. As for the policy rules, only plain words are given back: such a rule with anything else
# in it is given as "?".
vlan_mangle_stale() {
  iptables -t mangle -S PREROUTING 2>/dev/null | awk -v m="$VLAN_OLD_MGMT_MARK" '
    $1 == "-A" && $2 == "PREROUTING" {
      hit = 0; cm = 0; odd = 0; out = ""
      for (j = 3; j <= NF; j++) {
        if ($j !~ /^[A-Za-z0-9._\/:!-]+$/) odd = 1
        if ($j == "-j" && $(j + 1) == "CONNMARK") cm = 1
        if (($j == "--set-mark" || $j == "--set-xmark" || $j == "--mark") && ($(j + 1) == m || $(j + 1) == m "/0xffffffff")) hit = 1
        out = out (out == "" ? "" : " ") $j }
      if (!hit || !cm) next
      print (odd ? "?" : out) }'
}
# shellcheck disable=SC2046 # selectors are split into the command's words on purpose
vlan_item_has() { ip -4 rule show 2>/dev/null | grep -Ewq "$(vlan_rule_re "$1")"; }   # vlan_item_has <item>: in place now
vlan_item_add() { ip rule add $(vlan_rule_sel "$1") priority "$(vlan_rule_prio "$1")"; }   # vlan_item_add <item>
vlan_item_undo() { echo "ip rule del $(vlan_rule_sel "$1") priority $(vlan_rule_prio "$1")"; }   # -> the command that takes it away again
vlan_item_persisted() { # vlan_item_persisted <item> <file>: the file puts it back at boot
  grep -v '^[[:space:]]*#' "$2" 2>/dev/null | grep -Fq -- "ip rule add $(vlan_rule_sel "$1")"
}
# Add each item that is missing. The ones added are listed in <file>, if given, for the rollback.
vlan_route_ensure() { # vlan_route_ensure [file]
  for _ri in $V_ITEMS; do
    vlan_item_has "$_ri" && continue
    vlan_item_add "$_ri" || return 1
    [ -z "${1:-}" ] || echo "$_ri" >>"$1"
  done
}
# Remove each stale policy rule (vlan_pod_stale) and each stale mangle rule (vlan_mangle_stale). The ones removed are listed in <file>
# and <mangle file>, if given, for the rollback to put back; nothing is removed unless every stale rule can be read.
# shellcheck disable=SC2086 # the rule's words are split on purpose (plain words only, see vlan_pod_stale and vlan_mangle_stale)
vlan_route_prune() { # vlan_route_prune [file] [file of what is meant to go] [mangle file]
  if vlan_stale | grep -qx '?'; then
    if [ "$V_KIND" = platform ]; then echo "  a rule to table $V_TABLE could not be read: remove it by hand" >&2; else echo "  a rule from $VLAN_POD_IF to the main table could not be read: remove it by hand" >&2; fi
    return 1
  fi
  if vlan_mangle_stale_of | grep -qx '?'; then echo "  a mangle rule with the mark $VLAN_OLD_MGMT_MARK could not be read: remove it by hand" >&2; return 1; fi
  [ -z "${2:-}" ] || vlan_stale shown | sed 's/^/rule /' >>"$2"
  vlan_stale | while IFS= read -r _rs; do
    [ -n "$_rs" ] || continue
    ip rule del $_rs || return 1
    [ -z "${1:-}" ] || printf '%s\n' "$_rs" >>"$1"
  done || return 1
  vlan_mangle_stale_of | while IFS= read -r _ms; do
    [ -n "$_ms" ] || continue
    iptables -t mangle -D PREROUTING $_ms || return 1
    [ -z "${3:-}" ] || printf '%s\n' "$_ms" >>"$3"
  done
}

vlan_file() { printf '/etc/network/interfaces.d/nuit-cloud-vlan%s' "$V_ID"; }

# vlan_tenant_lines <vlan interface> [existing file] -> the tenant lines: every `ip addr add <a>/` line already in the file (not comments),
# as it is, then one line for each given address the file does not have yet. One line per address (the first kept), in that order. A
# line kept whose address is inside the VLAN's network gets the VLAN's prefix (the network may have grown, /24 to /16: #197); the rest
# of the line stays as it was.
vlan_tenant_lines() {
  _tv="$1"; _tf="${2:-}"; _seen=" "
  if [ -n "$_tf" ] && [ -f "$_tf" ]; then
    while IFS= read -r _tl || [ -n "$_tl" ]; do
      case "$_tl" in *"ip addr add "*) ;; *) continue;; esac
      printf '%s\n' "$_tl" | grep -q '^[[:space:]]*#' && continue
      _ta="$(printf '%s\n' "$_tl" | sed -n 's/.*ip addr add \([0-9][0-9.]*\)\/.*/\1/p')"
      [ -n "$_ta" ] || continue
      case "$_seen" in *" $_ta "*) continue;; esac
      _seen="$_seen$_ta "
      if addr_is_ipv4 "$_ta" && vlan_in_net "$_ta"; then
        _tre="$(printf '%s' "$_ta" | sed 's/\./\\./g')"
        printf '%s\n' "$_tl" | sed "s#ip addr add $_tre/[0-9]*#ip addr add $_ta/$V_PREFIX#"
      else
        printf '%s\n' "$_tl"
      fi
    done <"$_tf"
  fi
  for _ta in $V_TENANTS; do
    case "$_seen" in *" $_ta "*) continue;; esac
    _seen="$_seen$_ta "
    echo "    post-up ip addr add ${_ta}/${V_PREFIX} dev ${_tv} 2>/dev/null || true"
  done
}

# vlan_render <parent> [existing file] [VLAN interface] -> the stanza on stdout, keeping the existing file's tenant lines. The VLAN
# interface is <parent>.<id> unless given, or unless that would not fit (vlan<id>, which then names its parent with vlan-raw-device).
vlan_render() { # vlan_render <parent> [existing file] [VLAN interface]; the tenant VLAN's file unless vlan_ctx chose another
  [ -n "${V_KIND:-}" ] || vlan_ctx tenant   # internal/tenantaddress's tests render the tenant file by calling this alone
  _if="$1"; _vif="${3:-$(vlan_ifname "$_if" "$V_ID")}"
  _vsys="$(printf '%s' "$_vif" | tr . /)"   # sysctl writes a dot in an interface name as a slash
  if [ "$V_KIND" = platform ]; then
    echo "# Managed by the nuit-cloud agent (ncs_platform_vlan): this machine's address on the platform services network."
  else
    echo "# Managed by the nuit-cloud agent (ncs_vlan): the tenant VLAN slice the platform allocated for this machine."
  fi
  cat <<EOF
auto ${_vif}
iface ${_vif} inet static
    address ${V_ADDRESS}/${V_PREFIX}
EOF
  [ "$_vif" = "$_if.$V_ID" ] || echo "    vlan-raw-device ${_if}"
  cat <<EOF
    pre-up modprobe 8021q 2>/dev/null || true
    pre-up ip link show ${_vif} >/dev/null 2>&1 || ip link add link ${_if} name ${_vif} type vlan id ${V_ID}
    pre-up sysctl -qw net.ipv4.conf.${_vsys}.promote_secondaries=1 2>/dev/null || true
EOF
  vlan_tenant_lines "$_vif" "${2:-}"
  _mn="$(vlan_mark_rule new "$_vif")"; _mr="$(vlan_mark_rule restore "$_vif")"
  cat <<EOF
    post-up sysctl -qw net.ipv4.conf.${_vsys}.rp_filter=2
    post-up iptables -t mangle -C PREROUTING ${_mn} 2>/dev/null || iptables -t mangle -A PREROUTING ${_mn}
    post-up iptables -t mangle -C PREROUTING ${_mr} 2>/dev/null || iptables -t mangle -A PREROUTING ${_mr}
EOF
  vlan_table_routes "$_vif" | while IFS= read -r _rt; do printf '    post-up ip route replace %s table %s\n' "$_rt" "$V_TABLE"; done
  # the tenant VLAN's own mark rule (1050) is written as it always was; the platform services network's is one of its items (pm)
  [ "$V_KIND" = platform ] || printf '    post-up ip rule show | grep -q "fwmark %s lookup %s" || ip rule add fwmark %s lookup %s priority 1050\n' "$V_MARK" "$V_TABLE" "$V_MARK" "$V_TABLE"
  for _ri in $V_ITEMS; do
    printf "    post-up ip -4 rule show | grep -Ewq '%s' || ip rule add %s priority %s\n" "$(vlan_rule_re "$_ri")" "$(vlan_rule_sel "$_ri")" "$(vlan_rule_prio "$_ri")"
  done
  for _ri in $(printf '%s\n' $V_ITEMS | vlan_reverse); do printf '    pre-down ip rule del %s 2>/dev/null || true\n' "$(vlan_rule_sel "$_ri")"; done
  [ "$V_KIND" = platform ] || printf '    pre-down ip rule del fwmark %s lookup %s 2>/dev/null || true\n' "$V_MARK" "$V_TABLE"
  cat <<EOF
    pre-down iptables -t mangle -D PREROUTING ${_mr} 2>/dev/null || true
    pre-down iptables -t mangle -D PREROUTING ${_mn} 2>/dev/null || true
    pre-down ip route flush table ${V_TABLE} 2>/dev/null || true
    post-down ip link del ${_vif} 2>/dev/null || true
EOF
}

# vlan_in_net <address>: inside the VLAN's network (V_ADDRESS/V_PREFIX)
vlan_in_net() { [ "$(addr_net_of "$1" "$V_PREFIX")" = "$(addr_net_of "$V_ADDRESS" "$V_PREFIX")" ]; }
# vlan_net_cidr <address> <prefix> -> the network the address is in, written a.b.c.d/<prefix> (as the kernel names its connected route)
vlan_net_cidr() {
  awk -v ip="$1" -v pl="$2" 'BEGIN {split(ip, o, "."); v = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]; b = 2 ^ (32 - pl); v = int(v / b) * b
    printf "%d.%d.%d.%d/%d\n", int(v / 16777216) % 256, int(v / 65536) % 256, int(v / 256) % 256, v % 256, pl}'
}
# vlan_live <interface> -> its IPv4 addresses as <address>/<prefix>, in the kernel's order (each network's primary before its secondaries)
vlan_live() { ip -4 -o addr show dev "$1" 2>/dev/null | awk '$4 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ {print $4}'; }
# vlan_stanza_address <file> <interface> -> the address line of the interface's stanza (<address>/<prefix>), if there is one
vlan_stanza_address() {
  [ -f "$1" ] || return 0
  awk -v i="$2" '$1 == "iface" {s = ($2 == i && $3 == "inet"); next} /^(auto|allow-[a-z]+|mapping|source)/ {s = 0} s && $1 == "address" {print $2; exit}' "$1"
}
# vlan_file_tenants <file> -> the addresses the file's tenant lines add (comments left out)
vlan_file_tenants() {
  [ -f "$1" ] || return 0
  grep -v '^[[:space:]]*#' "$1" | sed -n 's/.*ip addr add \([0-9][0-9.]*\)\/.*/\1/p' | while read -r _fa; do addr_is_ipv4 "$_fa" && echo "$_fa"; done
}
# vlan_re <address> -> the address as an extended regular expression (its dots literal)
vlan_re() { printf '%s' "$1" | sed 's/\./\\./g'; }
# vlan_route_src <interface> -> the source of the connected route of the VLAN's network on the interface (empty when there is none)
vlan_route_src() {
  ip -4 route show 2>/dev/null | awk -v n="$(vlan_net_cidr "$V_ADDRESS" "$V_PREFIX")" -v v="$1" \
    '$1 == n && $2 == "dev" && $3 == v {for (i = 4; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}'
}
vlan_reverse() { awk '{l[NR] = $0} END {for (i = NR; i > 0; i--) print l[i]}'; }
# vlan_table_routes <interface> -> the routes the VLAN's own table holds (without "table"): its default by the gateway, and on the
# platform services network also the network's own route from its address (it has a source rule, so the network's other hosts are
# reached directly rather than through the router) and the throw of the platform's Docker's networks (so what the machine sends to a
# container from one of its addresses on the network is routed by the main table, not by rule 1033 to the router)
vlan_table_routes() {
  echo "default via ${V_GATEWAY} dev $1"
  [ "$V_KIND" != platform ] || { echo "$(vlan_net_cidr "$V_ADDRESS" "$V_PREFIX") dev $1 src ${V_ADDRESS}"; echo "throw $PLATFORM_DOCKER_NET"; }
}
# vlan_table_ok <interface>: the VLAN's own table sends by its gateway on the interface (and, on the platform services network, reaches its
# own network from its address and throws the platform's Docker's networks)
vlan_table_ok() {
  ip -4 route show table "$V_TABLE" 2>/dev/null | awk -v g="$V_GATEWAY" -v v="$1" '$1 == "default" && $2 == "via" && $3 == g && $4 == "dev" && $5 == v {f = 1} END {exit !f}' || return 1
  [ "$V_KIND" = platform ] || return 0
  ip -4 route show table "$V_TABLE" 2>/dev/null | awk -v n="$(vlan_net_cidr "$V_ADDRESS" "$V_PREFIX")" -v v="$1" -v a="$V_ADDRESS" \
    '$1 == n && $2 == "dev" && $3 == v {for (i = 4; i < NF; i++) if ($i == "src" && $(i + 1) == a) f = 1} END {exit !f}' || return 1
  ip -4 route show table "$V_TABLE" 2>/dev/null | awk -v n="$PLATFORM_DOCKER_NET" '$1 == "throw" && $2 == n {f = 1} END {exit !f}'
}
# vlan_drop_old_routes <interface> <file of <address>/<prefix> lines>: a connected route of a network those addresses were in, with their
# prefix, that lingers once the interface has no address left in it (the kernel normally takes it away itself)
vlan_drop_old_routes() {
  while IFS=/ read -r _oa _oq; do
    [ -n "$_oa" ] && [ "$_oq" != "$V_PREFIX" ] || continue
    _on="$(vlan_net_cidr "$_oa" "$_oq")"
    _still=0
    for _c in $(vlan_live "$1"); do [ "${_c#*/}" = "$_oq" ] && [ "$(vlan_net_cidr "${_c%/*}" "$_oq")" = "$_on" ] && _still=1; done
    [ "$_still" = 0 ] || continue
    if ip -4 route show 2>/dev/null | awk -v n="$_on" -v v="$1" '$1 == n && $2 == "dev" && $3 == v {f = 1} END {exit !f}'; then
      ip route del "$_on" dev "$1" 2>/dev/null || true
    fi
  done <"$2"
}
# vlan_prove: the platform answers (or, with no platform address given, the management gateway)
vlan_prove() {
  if [ -n "${NCS_PLATFORM_URL:-}" ]; then
    platform_prove
    return
  fi
  ping -c 2 -W 3 "$A_GW" >/dev/null 2>&1
}
# vlan_intact <dir>: nothing the machine had is gone apart from what the change meant to replace (<dir>/meant); what is missing is put
# back once and looked at again
vlan_intact() {
  addr_lost "$1" "" && return 0
  addr_heal "$1"
  addr_lost "$1" ""
}

vlan_inputs_ok() {
  printf '%s' "${V_ID:-}" | grep -Eq '^[0-9]{1,4}$' || return 1
  # the platform services network: a VLAN id from 2 to 4094 and a private address (as the agent checks them before the scripts run)
  if [ "$V_KIND" = platform ]; then
    [ "$V_ID" -ge "$V_ID_MIN" ] && [ "$V_ID" -le 4094 ] && addr_is_private "${V_ADDRESS:-}" || return 1
  fi
  printf '%s' "${V_PREFIX:-}" | grep -Eq '^[0-9]{1,2}$' && [ "$V_PREFIX" -ge 16 ] && [ "$V_PREFIX" -le 30 ] || return 1
  addr_is_ipv4 "${V_ADDRESS:-}" && addr_is_ipv4 "${V_GATEWAY:-}" || return 1
  # one network: the gateway and every tenant address are in the node's own address's network, and none of them is another
  [ "$V_GATEWAY" != "$V_ADDRESS" ] && vlan_in_net "$V_GATEWAY" || return 1
  for a in $V_TENANTS; do
    addr_is_ipv4 "$a" && vlan_in_net "$a" && [ "$a" != "$V_ADDRESS" ] && [ "$a" != "$V_GATEWAY" ] || return 1
  done
  return 0
}

# vlan_file_other <file>: the file is the other VLAN feature's (the two share the name pattern nuit-cloud-vlan<id>, so the same VLAN id
# given to both must not let one take the other's file). A file the platform services network's feature did not write is never its own.
vlan_file_other() {
  [ -f "$1" ] || return 1
  if [ "$V_KIND" = platform ]; then ! head -n 1 "$1" | grep -Fq '(ncs_platform_vlan)'; else head -n 1 "$1" | grep -Fq '(ncs_platform_vlan)'; fi
}

f_ncs_vlan_ok() { vlan_ctx tenant; vlan_ok; }
f_ncs_vlan_do() { vlan_ctx tenant; vlan_do; }
f_ncs_platform_vlan_ok() { vlan_ctx platform; vlan_ok; }
f_ncs_platform_vlan_do() { vlan_ctx platform; vlan_do; }

vlan_ok() {
  vlan_inputs_ok && addr_discover || return 1
  _file="$(p "$(vlan_file)")"
  ! vlan_file_other "$_file" || return 1
  _vif="$(vlan_dev "$A_PARENT" "$V_ID")"
  # what this feature writes, or an equivalent configuration made by hand (nuit-cloud/nuit-cloud-servers scripts/server-vlan5.sh): the
  # sub-interface with the node's own address, and every given tenant address named in it. Other tenant lines are the tenant-address
  # task's and are allowed. A working VLAN made by hand is adopted as it is, never rewritten, once it also carries the pod rules.
  grep -Eq "^[[:space:]]*iface[[:space:]]+$_vif[[:space:]]+inet[[:space:]]+static" "$_file" 2>/dev/null || return 1
  grep -Eq "^[[:space:]]*address[[:space:]]+$(vlan_re "$V_ADDRESS")/$V_PREFIX([[:space:]]|$)" "$_file" || return 1
  # every tenant line inside the VLAN's network (the given ones, which must be there, and the task's) has the VLAN's prefix (#197)
  for a in $V_TENANTS; do grep -v '^[[:space:]]*#' "$_file" | grep -Fq "ip addr add $a/" || return 1; done
  for a in $(vlan_file_tenants "$_file"); do
    vlan_in_net "$a" || continue
    grep -v '^[[:space:]]*#' "$_file" | grep -Eq "ip addr add $(vlan_re "$a")/$V_PREFIX([[:space:]]|$)" || return 1
  done
  _have="$(vlan_live "$_vif")"
  for a in "$V_ADDRESS" $V_TENANTS; do printf '%s\n' "$_have" | grep -qxF "$a/$V_PREFIX" || return 1; done
  # nothing in the VLAN's network with another prefix (an address with the prefix the network had before, or the old own address),
  # and the network's connected route is from the node's own address, not a tenant's
  for c in $_have; do [ "${c#*/}" = "$V_PREFIX" ] || ! vlan_in_net "${c%/*}" || return 1; done
  [ "$(vlan_route_src "$_vif")" = "$V_ADDRESS" ] || return 1
  # pod routing (nuit-cloud/nuit-cloud#197), or the platform services network's mark and source rules: every item in place now, and in
  # the file so it comes back at boot
  command -v iptables >/dev/null 2>&1 || return 1
  for _ri in $V_ITEMS; do
    vlan_item_has "$_ri" && vlan_item_persisted "$_ri" "$_file" || return 1
  done
  if [ "$V_KIND" = platform ]; then
    # its own table (the throw of the platform's Docker's networks in the file too, so it comes back at boot), its marks in place, and no
    # stale rule to its table (the old source rule from its own address alone, or one from a network it had before)
    vlan_table_ok "$_vif" || return 1
    grep -v '^[[:space:]]*#' "$_file" | grep -Fq -- "ip route replace throw $PLATFORM_DOCKER_NET table $V_TABLE" || return 1
    iptables -t mangle -C PREROUTING $(vlan_mark_rule new "$_vif") 2>/dev/null && iptables -t mangle -C PREROUTING $(vlan_mark_rule restore "$_vif") 2>/dev/null || return 1
    [ -z "$(psn_stale)" ] || return 1
    return 0
  fi
  # no stale pod rule in place (the old "suppress_prefixlength 0" one, an old tenant VLAN network), and none in the file for boot
  [ -z "$(vlan_pod_stale)" ] || return 1
  ! grep -v '^[[:space:]]*#' "$_file" | grep -E "ip rule add .*iif $VLAN_POD_IF .*lookup main" | grep -vFq -e "ip rule add $(vlan_rule_sel p1) " -e "ip rule add $(vlan_rule_sel pv) " -e "ip rule add $(vlan_rule_sel pd) " || return 1
  # nothing with the old management mark (#205): no rule in place, in the mangle table or the policy rules, and nothing in the file
  [ -z "$(vlan_mangle_stale)" ] || return 1
  ! grep -v '^[[:space:]]*#' "$_file" | grep -Eq -- "(fwmark|--set-mark|--set-xmark|--mark) $VLAN_OLD_MGMT_MARK([/[:space:]]|\$)" || return 1
  return 0
}

vlan_do() {
  if ! vlan_inputs_ok; then
    if [ "$V_KIND" = platform ]; then echo "  the platform services network's address was not given, or is not valid: give the machine one in the portal, then apply this profile from there" >&2
    else echo "  the VLAN slice was not given, or is not valid: allocate one in the portal, then apply this profile from there" >&2; fi
    return 3
  fi
  command -v ifup >/dev/null 2>&1 && [ -f "$(p /etc/network/interfaces)" ] || { echo "  this machine does not use ifupdown: set the VLAN up by hand (nuit-cloud/nuit-cloud-servers scripts/server-vlan5.sh)" >&2; return 3; }
  for m in NetworkManager systemd-networkd; do
    ! systemctl is-active --quiet "$m" 2>/dev/null || { echo "  $m manages the network here; this feature only handles ifupdown" >&2; return 3; }
  done
  # A minimal Debian has nftables and no iptables, and this runs before the runtime (which installs it) on a new machine.
  command -v iptables >/dev/null 2>&1 || apt-get install -y -qq iptables >/dev/null 2>&1 || true
  command -v systemd-run >/dev/null 2>&1 && command -v iptables >/dev/null 2>&1 || { echo "  systemd-run (the safety timer) and iptables (reply routing) are needed" >&2; return 3; }
  addr_discover && [ -n "$A_GW" ] || { echo "  could not find the default route and its interface" >&2; return 3; }
  # the VLAN hangs off the physical interface: when the management address is itself on a VLAN (nuit-cloud/nuit-cloud#197), off that
  # VLAN's parent, beside it. Its interface is <parent>.<id>, or vlan<id> when that would be longer than 15 characters (vlan_ifname).
  printf '%s\n' "$A_PARENT" | grep -Eq '^[a-zA-Z0-9_-]{1,15}$' || { echo "  the interface name $A_PARENT cannot carry a VLAN sub-interface here" >&2; return 3; }
  vif="$(vlan_dev "$A_PARENT" "$V_ID")"
  printf '%s\n' "$vif" | grep -Eq '^[a-zA-Z0-9._-]{1,15}$' || { echo "  odd VLAN interface name $vif: set the VLAN up by hand" >&2; return 3; }
  [ "$A_IF" != "$vif" ] || { echo "  the machine's default route is on $A_IF, which is the $V_NAME's own interface: set this up by hand" >&2; return 3; }
  ! vlan_file_other "$(p "$(vlan_file)")" || { echo "  $(vlan_file) is not the $V_NAME's (VLAN $V_ID is already the other VLAN feature's, or was set up by hand): nothing was changed" >&2; return 3; }
  printf '%s\n' "$A_IF" | grep -Eq '^[a-zA-Z0-9._-]{1,15}$' || { echo "  odd interface name for the default route: set the VLAN up by hand" >&2; return 3; }
  vlan_name_free "$vif" "$A_PARENT" "$V_ID" || { echo "  $vif exists already and is not VLAN $V_ID on $A_PARENT: set the VLAN up by hand" >&2; return 3; }
  # A VLAN interface that is there with addresses on it is in service (#197): it is never taken down and brought up again, which would
  # drop its tenant addresses and the services on them. It is brought to what is wanted as it runs (the live path below).
  link_was=0; ip link show dev "$vif" >/dev/null 2>&1 && link_was=1
  live=0; [ "$link_was" = 1 ] && [ -n "$(vlan_live "$vif")" ] && live=1
  # ifup of a VLAN sub-interface first brings up its parent interface unless ifupdown already has it recorded as up; on a machine whose
  # parent was configured another way that would run its address configuration again. Found on a real kernel: only proceed if ifupdown
  # itself holds the parent up. (The live path runs no ifup.)
  if [ "$live" = 0 ]; then
    command -v ifquery >/dev/null 2>&1 && ifquery --state "$A_PARENT" >/dev/null 2>&1 || {
      echo "  $A_PARENT is not held up by ifupdown here (ifquery --state says it is not), and ifup of its VLAN would try to bring it up itself and could disturb its address: set the VLAN up by hand (nuit-cloud/nuit-cloud-servers scripts/server-vlan5.sh)" >&2
      return 3
    }
  fi
  # the VLAN's own addresses must not already be somewhere else on this machine, with any prefix
  for a in "$V_ADDRESS" $V_TENANTS; do
    if ip -4 -o addr show 2>/dev/null | awk -v v="$vif" -v a="$a" '$2 != v {split($4, x, "/"); if (x[1] == a) f = 1} END {exit !f}'; then echo "  $a is already on another interface of this machine: nothing was changed" >&2; return 1; fi
  done

  file="$(p "$(vlan_file)")"
  vsys="$(printf '%s' "$vif" | tr . /)"   # sysctl writes a dot in an interface name as a slash
  pfx="$V_PREFIX"; own="$V_ADDRESS"
  d="$(p "$V_DIR")"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
  addr_snapshot "$d"
  vlan_live "$vif" >"$d/before.vif"
  ip -4 route show table "$V_TABLE" 2>/dev/null | awk -v k="$V_KIND" 'k == "platform" || $1 == "default"' >"$d/before.table"
  promote_was="$(cat "$(p "/proc/sys/net/ipv4/conf/$vif/promote_secondaries")" 2>/dev/null || true)"
  printf '%s' "$promote_was" | grep -Eq '^[0-9]$' || promote_was=""
  existing=0; [ -f "$file" ] && { cp -p "$file" "$d/previous"; existing=1; }
  : >"$d/added.rules"; : >"$d/removed.rules"; : >"$d/removed.mangle"; : >"$d/added.mangle"; : >"$d/table.routes"; : >"$d/added.addrs"; : >"$d/meant"; : >"$d/reprefix"; : >"$d/stale"
  # On a VLAN in service, what changes is worked out before anything does (#197). The addresses kept are the node's own, the given
  # tenant addresses and the file's tenant lines (the tenant-address task's); one of them on the interface with another prefix is moved
  # to the VLAN's prefix (reprefix). The old own address (the file's address line, else the interface's first address), unless it is
  # kept as a tenant address, and anything else in the VLAN's network with another prefix, go once the change is proved (stale).
  # Both lists run secondaries first, so a network's primary is the last of it to go.
  old="$(vlan_stanza_address "$file" "$vif")"; [ -n "$old" ] || old="$(head -n 1 "$d/before.vif")"; old="${old%/*}"
  addr_is_ipv4 "$old" || old=""
  keep=" $own $V_TENANTS $(vlan_file_tenants "$file" | tr '\n' ' ') "
  if [ "$live" = 1 ]; then
    vlan_reverse <"$d/before.vif" | while IFS=/ read -r a q; do
      case "$keep" in *" $a "*) [ "$q" = "$pfx" ] || ! vlan_in_net "$a" || echo "$a/$q" >>"$d/reprefix"; continue ;; esac
      if [ "$a" = "$old" ] || { [ "$q" != "$pfx" ] && vlan_in_net "$a"; }; then echo "$a/$q" >>"$d/stale"; fi
    done
    # what the change means to take away is not counted as lost: those addresses, and the connected routes of their networks
    cat "$d/reprefix" "$d/stale" | while IFS=/ read -r a q; do
      echo "addr $vif $a/$q" >>"$d/meant"; echo "route $(vlan_net_cidr "$a" "$q") dev $vif " >>"$d/meant"
    done
    echo "route $(vlan_net_cidr "$own" "$pfx") dev $vif " >>"$d/meant"   # its source may become the node's own address
  fi
  if [ "$live" = 1 ]; then
    undo_link="# the VLAN was up before: it stays up; only what this run added is taken away and what it removed put back"
  else
    undo_link="ifdown --force $vif 2>/dev/null"
  fi
  undo_items="$(for i in $V_ITEMS; do printf '    %s) %s 2>/dev/null ;;\n' "$i" "$(vlan_item_undo "$i")"; done)"
  cat >"$d/rollback.sh" <<ROLLBACK
#!/bin/sh
# Take the $V_NAME change off the machine again. Run by the safety timer, or at once if the change could not be proved to work.
PATH="\$PATH:/usr/local/sbin:/usr/sbin:/sbin"
echo "nuit-cloud: undoing the $V_NAME change"
$undo_link
if [ "$existing" = 1 ]; then cp -p "$d/previous" "$file"; else rm -f "$file"; fi
[ "$live" = 1 ] || [ "$link_was" = 1 ] || ip link del $vif 2>/dev/null
# a VLAN in service: the addresses it had come back first, each network's primary first, so no tenant address is ever missing
if [ "$live" = 1 ]; then while read -r cidr; do ip addr add "\$cidr" dev $vif 2>/dev/null; done <"$d/before.vif"; fi
# the stale rules this run removed come back first (so pods are never left with less than they had): the policy rules, then the
# mangle rules with the old management mark (#205) in the order they were found; then the routing items this run added go (the ones
# that were there before stay)
set -f; while IFS= read -r spec; do ip rule add \$spec 2>/dev/null; done <"$d/removed.rules"
while IFS= read -r spec; do iptables -t mangle -A PREROUTING \$spec 2>/dev/null; done <"$d/removed.mangle"
while IFS= read -r spec; do iptables -t mangle -D PREROUTING \$spec 2>/dev/null; done <"$d/added.mangle"; set +f
while read -r n; do
  case "\$n" in
$undo_items
  esac
done <"$d/added.rules"
# then what this run added goes, the last added first (secondaries before the primary they hang on)
awk '{l[NR] = \$0} END {for (i = NR; i > 0; i--) print l[i]}' "$d/added.addrs" | while read -r cidr; do ip addr del "\$cidr" dev $vif 2>/dev/null; done
if [ -f "$d/before.addrs" ]; then while read -r ifc cidr; do ip addr add "\$cidr" dev "\$ifc" 2>/dev/null; done <"$d/before.addrs"; fi
if [ -f "$d/before.routes" ]; then while IFS= read -r line; do ip route replace \$line 2>/dev/null; done <"$d/before.routes"; fi
if [ "$live" = 1 ]; then
  # the VLAN's own table: the routes this run put there that were not there before go, and what was there comes back
  if [ -f "$d/table.added" ]; then while IFS= read -r line; do grep -qxF "\$line" "$d/before.table" || ip route del \$line table $V_TABLE 2>/dev/null; done <"$d/table.routes"; fi
  if [ -s "$d/before.table" ]; then while IFS= read -r line; do ip route replace \$line table $V_TABLE 2>/dev/null; done <"$d/before.table"; fi
  [ -z "$promote_was" ] || sysctl -qw net.ipv4.conf.$vsys.promote_secondaries=$promote_was >/dev/null 2>&1
fi
rm -f "$d/armed"
exit 0
ROLLBACK
  chmod 700 "$d/rollback.sh"
  systemd-run --quiet --unit="$V_UNIT" --collect --on-active="${ADDR_ROLLBACK_SECONDS}s" /bin/sh "$d/rollback.sh" || { echo "  could not arm the safety timer; nothing was changed" >&2; return 1; }
  : >"$d/armed"

  mkdir -p "$(dirname "$file")"
  # the tenant lines already there (the tenant-address task's, or a hand setup's) are kept, with the VLAN's prefix; the given ones are added
  if [ "$existing" = 1 ]; then vlan_render "$A_PARENT" "$d/previous" "$vif" >"$file"; else vlan_render "$A_PARENT" "" "$vif" >"$file"; fi
  [ -e "$(p /etc/modules-load.d/8021q.conf)" ] || { mkdir -p "$(p /etc/modules-load.d)"; echo 8021q >"$(p /etc/modules-load.d/8021q.conf)"; }   # load the VLAN module at boot
  systemctl restart systemd-modules-load.service >/dev/null 2>&1 || true   # the agent's own sandbox may not load modules; systemd can
  if [ "$live" = 1 ]; then
    # As it runs (the file's lines did not run: no ifup). Checked on a real kernel (Linux 7.0, #197): one address can be on an interface
    # with two prefixes at once (each is its own entry, with its own local route), so a tenant address gets its new prefix before its
    # old one goes and is never missing; the first address of a network is its primary and the source of the network's connected
    # route; and removing a primary removes its secondaries with it unless promote_secondaries is on.
    sysctl -qw "net.ipv4.conf.$vsys.promote_secondaries=1" >/dev/null 2>&1 || true
    # 1. the node's own address with the VLAN's prefix, first (the primary of the network), then every tenant address with it
    for a in "$own" $V_TENANTS $(sed 's#/.*##' "$d/reprefix"); do
      vlan_live "$vif" | grep -qxF "$a/$pfx" && continue
      if ! ip addr add "$a/$pfx" dev "$vif"; then sh "$d/rollback.sh"; echo "  could not add $a/$pfx to $vif, so the change was taken away" >&2; return 1; fi
      echo "$a/$pfx" >>"$d/added.addrs"
    done
    # 2. the network's connected route is from the node's own address (a tenant address may have held the network first)
    if [ "$(vlan_route_src "$vif")" != "$own" ]; then
      if ! ip route replace "$(vlan_net_cidr "$own" "$pfx")" dev "$vif" proto kernel scope link src "$own"; then
        sh "$d/rollback.sh"; echo "  could not make $own the source of the VLAN's connected route, so the change was taken away" >&2; return 1
      fi
    fi
    # 3. the kept addresses' old prefixes go (each is on the interface with the VLAN's prefix already), secondaries first
    while IFS= read -r c; do
      vlan_live "$vif" | grep -qxF "$c" || continue
      if ! ip addr del "$c" dev "$vif"; then sh "$d/rollback.sh"; echo "  could not remove $c from $vif, so the change was taken away" >&2; return 1; fi
    done <"$d/reprefix"
    vlan_drop_old_routes "$vif" "$d/reprefix"
    # 4. the VLAN's own table still sends by its gateway (and on the platform services network reaches its own network from its address)
    if ! vlan_table_ok "$vif"; then
      : >"$d/table.added"; vlan_table_routes "$vif" >"$d/table.routes"
      # shellcheck disable=SC2086 # a route's words are split on purpose
      while IFS= read -r _rt; do
        if ! ip route replace $_rt table "$V_TABLE"; then
          sh "$d/rollback.sh"; echo "  could not route table $V_TABLE by $V_GATEWAY, so the change was taken away" >&2; return 1
        fi
      done <"$d/table.routes"
    fi
    # 4b. the platform services network's marks (its file's post-up lines add them at ifup; here the VLAN was up already)
    if [ "$V_KIND" = platform ]; then
      for _mk in new restore; do
        _spec="$(vlan_mark_rule "$_mk" "$vif")"
        # shellcheck disable=SC2086
        iptables -t mangle -C PREROUTING $_spec 2>/dev/null && continue
        if ! iptables -t mangle -A PREROUTING $_spec; then sh "$d/rollback.sh"; echo "  could not add the mark $V_MARK for $vif, so the change was taken away" >&2; return 1; fi
        printf '%s\n' "$_spec" >>"$d/added.mangle"
      done
    fi
  elif ! ifup "$vif" >"$d/ifup.out" 2>&1; then
    sh "$d/rollback.sh"
    echo "  ifup $vif failed ($(tr '\n' ' ' <"$d/ifup.out" | cut -c1-200)), so the machine was put back" >&2
    return 1
  fi
  # pod routing: the file's post-up lines add the items at ifup; on a VLAN that was up already they are added here, and in either case
  # anything still missing is added now (a rule by its selector, so one there already, whatever its priority, is not doubled)
  if ! vlan_route_ensure "$d/added.rules"; then
    sh "$d/rollback.sh"
    if [ "$V_KIND" = platform ]; then echo "  could not add the rules to table $V_TABLE (mark $V_MARK, from $(vlan_net_cidr "$V_ADDRESS" "$V_PREFIX")), so the machine was put back" >&2
    else echo "  could not add the pod routing rules (iif $VLAN_POD_IF), so the machine was put back" >&2; fi
    return 1
  fi
  # then the stale rules go (the old "suppress_prefixlength 0" rule that let pods use every route of the main table, a tenant VLAN
  # network from before a renumbering, the old management mark's rules, #205): the new rules are in place first, so pods are never
  # without a route
  if ! vlan_route_prune "$d/removed.rules" "$d/meant" "$d/removed.mangle"; then
    sh "$d/rollback.sh"
    if [ "$V_KIND" = platform ]; then echo "  could not remove the stale rules to table $V_TABLE, so the machine was put back" >&2
    else echo "  could not remove the stale routing rules (iif $VLAN_POD_IF lookup main, mark $VLAN_OLD_MGMT_MARK), so the machine was put back" >&2; fi
    return 1
  fi
  # and the new rules are still there, with nothing stale left: "ip rule del" with a selector that names no iif takes the first rule
  # that matches the rest of it (the platform services network's 0.4.45 source rule, beside the one with "iif lo"; see psn_stale), so
  # the run proves it took the stale one rather than trusting the kernel's order. When it took the new one (it was before the stale
  # one), the new one is added again, now after the stale one, and the stale one removed again; then it must hold.
  _kept=1; for _ri in $V_ITEMS; do vlan_item_has "$_ri" || _kept=0; done
  if [ "$_kept" = 0 ] || [ -n "$(vlan_stale)" ]; then
    _kept=1
    vlan_route_ensure "$d/added.rules" && vlan_route_prune "$d/removed.rules" "$d/meant" "$d/removed.mangle" || _kept=0
    for _ri in $V_ITEMS; do vlan_item_has "$_ri" || _kept=0; done
  fi
  if [ "$_kept" = 0 ] || [ -n "$(vlan_stale)" ]; then
    sh "$d/rollback.sh"
    echo "  removing the stale routing rules did not leave exactly the rules meant in place, so the machine was put back" >&2
    return 1
  fi

  # nothing that was there may be gone (apart from what was meant to go), and the platform must still be reachable
  if ! vlan_intact "$d"; then
    lost_list="$(tr '\n' ';' <"$d/lost")"
    sh "$d/rollback.sh"
    echo "  the change would have lost other network configuration ($lost_list), so the machine was put back" >&2
    return 1
  fi
  if ! vlan_prove; then
    sh "$d/rollback.sh"
    echo "  the platform could not be reached after the change, so the machine was put back" >&2
    return 1
  fi
  # 5. only now, with the platform reached: the old own address (unless it is kept as a tenant address) and what else in the VLAN's
  #    network still has another prefix, secondaries first; then the platform must still be reached, or all of it comes back
  if [ -s "$d/stale" ]; then
    while IFS= read -r c; do
      vlan_live "$vif" | grep -qxF "$c" || continue
      if ! ip addr del "$c" dev "$vif"; then sh "$d/rollback.sh"; echo "  could not remove $c from $vif, so the change was taken away" >&2; return 1; fi
    done <"$d/stale"
    vlan_drop_old_routes "$vif" "$d/stale"
    if ! vlan_intact "$d"; then
      lost_list="$(tr '\n' ';' <"$d/lost")"
      sh "$d/rollback.sh"
      echo "  removing the old addresses would have lost other network configuration ($lost_list), so the machine was put back" >&2
      return 1
    fi
    if ! vlan_prove; then
      sh "$d/rollback.sh"
      echo "  the platform could not be reached once the old addresses were removed, so the machine was put back" >&2
      return 1
    fi
  fi
  systemctl stop "$V_UNIT.timer" >/dev/null 2>&1 || true
  rm -f "$d/armed"
  if [ "$live" = 1 ]; then
    # what this run changed as it ran, each kind of item counted on its own: the policy rules it added and removed, the VLAN's own
    # table (its routes written again when one was missing or different; 10 Dec 2026 a run that put table 132's throw back said
    # "0 routing item(s)"), the platform services network's mark rules, the addresses
    if [ -f "$d/table.added" ]; then _tbl="table $V_TABLE's routes written ($(wc -l <"$d/table.routes" | tr -d ' '))"; else _tbl="table $V_TABLE's routes unchanged"; fi
    _mk=""; [ "$V_KIND" != platform ] || _mk=", $(wc -l <"$d/added.mangle" | tr -d ' ') mark rule(s) added"
    echo "  $vif was up already and was left up; changed as it runs: $(wc -l <"$d/added.rules" | tr -d ' ') $( [ "$V_KIND" = platform ] && echo "routing" || echo "pod routing") rule(s) added (stale rules removed: $(wc -l <"$d/removed.rules" | tr -d ' ') policy, $(wc -l <"$d/removed.mangle" | tr -d ' ') mangle), $_tbl$_mk, $(wc -l <"$d/added.addrs" | tr -d ' ') address(es) with /$pfx; moved to /$pfx: $(wc -l <"$d/reprefix" | tr -d ' '); removed: $( [ -s "$d/stale" ] && tr '\n' ' ' <"$d/stale" | sed 's/ $//' || echo nothing)"
  fi
  if ping -c 2 -W 2 -I "$vif" "$V_GATEWAY" >/dev/null 2>&1; then
    echo "  $vif carries $V_ADDRESS/$pfx$V_CARRIES; the VLAN gateway $V_GATEWAY answers"
  else
    echo "  $vif carries $V_ADDRESS/$pfx$V_CARRIES. Note: the VLAN gateway $V_GATEWAY did not answer yet; the VLAN is assumed to reach this port, so this is left in place"
  fi
}

# ─── SSH hardening, with the platform in the check ──────────────────────────────────────────────────────────────────────────────
# Writes /etc/ssh/sshd_config.d/00-nuit-cloud.conf (PermitRootLogin no, PasswordAuthentication no; the 00- makes it win, since sshd
# keeps the first value it sees). This is the one change that can lock everyone out, so:
#   * it refuses unless the login account's authorized_keys holds at least one of the keys the platform names
#     (NCS_SSH_REQUIRE_FINGERPRINTS, SHA256 fingerprints), sshd accepts keys at all, sshd's configuration is valid and includes
#     sshd_config.d, and the keys file is one sshd will honour (owned by the account, not group- or world-writable);
#   * before anything changes a timer is armed (nuit-cloud-ssh-rollback) that takes the file away and reloads sshd;
#   * after the reload it checks what sshd now uses and that it still listens, then leaves the timer ARMED: the platform tests sshd
#     from outside (answers, offers a key and no password) and only then sends `ssh-confirm`, which cancels the timer. If the
#     platform's test fails or never happens, passwords come back by themselves.
SSH_DROPIN="${SSH_DROPIN:-/etc/ssh/sshd_config.d/00-nuit-cloud.conf}"
SSH_CONFIRM_SECONDS="${NCS_SSH_CONFIRM_SECONDS:-600}"

f_ncs_ssh_harden_ok() { f_ncs_ssh_ok; }

ssh_reload() { systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null; }

f_ncs_ssh_harden_do() {
  required="${NCS_SSH_REQUIRE_FINGERPRINTS:-}"
  [ -n "$required" ] || { echo "  the platform named no administrator key that must still be able to log in: apply this profile from the portal" >&2; return 3; }
  for f in $required; do printf '%s' "$f" | grep -Eq '^SHA256:[A-Za-z0-9+/]{43}$' || { echo "  '$f' is not a key fingerprint (SHA256:…)" >&2; return 3; }; done
  command -v sshd >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1 && command -v systemd-run >/dev/null 2>&1 || { echo "  sshd, ssh-keygen and systemd-run are needed" >&2; return 3; }
  sshd -t 2>/dev/null || { echo "  sshd's configuration is not valid as it stands: nothing was changed" >&2; return 3; }
  grep -Eqi '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "$(p /etc/ssh/sshd_config)" 2>/dev/null \
    || { echo "  /etc/ssh/sshd_config does not include sshd_config.d/*.conf, so the override would do nothing: edit it by hand" >&2; return 3; }
  [ "$(sshd_effective pubkeyauthentication)" = yes ] || { echo "  sshd does not accept keys (PubkeyAuthentication is not yes): turning passwords off would lock everyone out" >&2; return 3; }

  home="$(getent passwd "$NC_USER" 2>/dev/null | cut -d: -f6)"
  [ -n "$home" ] || { echo "  there is no account $NC_USER" >&2; return 3; }
  keys="$home/.ssh/authorized_keys"
  case "$(sshd_effective authorizedkeysfile)" in *.ssh/authorized_keys*) ;; *) echo "  sshd reads keys from somewhere other than .ssh/authorized_keys: set it up by hand" >&2; return 3 ;; esac
  [ -s "$keys" ] || { echo "  $keys is missing or empty: $NC_USER has no key to log in with" >&2; return 3; }
  owner="$(stat -c %U "$keys" 2>/dev/null || stat -f %Su "$keys" 2>/dev/null)"
  [ "$owner" = "$NC_USER" ] || [ "$owner" = root ] || { echo "  $keys is owned by $owner, so sshd ignores it" >&2; return 3; }
  [ -z "$(find "$keys" \( -perm -020 -o -perm -002 \) 2>/dev/null)" ] || { echo "  $keys is writable by others, so sshd ignores it" >&2; return 3; }
  have="$(ssh-keygen -lf "$keys" 2>/dev/null | awk '{print $2}')"
  found=0; for f in $required; do printf '%s\n' "$have" | grep -qx "$f" && found=1; done
  [ "$found" = 1 ] || { echo "  none of the keys the platform expects ($required) is in $keys: add one before passwords are turned off" >&2; return 3; }

  d="$(p "$ADDR_DIR")/ssh"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
  dropin="$(p "$SSH_DROPIN")"; existing=0
  [ -f "$dropin" ] && { cp -p "$dropin" "$d/previous"; existing=1; }
  cat >"$d/rollback.sh" <<ROLLBACK
#!/bin/sh
# Put SSH back as it was before it was hardened. Run by the safety timer, or at once if the change could not be proved to work.
PATH="\$PATH:/usr/local/sbin:/usr/sbin:/sbin"
echo "nuit-cloud: undoing the SSH hardening"
if [ "$existing" = 1 ]; then cp -p "$d/previous" "$dropin"; else rm -f "$dropin"; fi
sshd -t && { systemctl reload ssh || systemctl reload sshd; }
rm -f "$d/armed"
exit 0
ROLLBACK
  chmod 700 "$d/rollback.sh"
  systemd-run --quiet --unit=nuit-cloud-ssh-rollback --collect --on-active="${SSH_CONFIRM_SECONDS}s" /bin/sh "$d/rollback.sh" || { echo "  could not arm the safety timer; nothing was changed" >&2; return 1; }
  : >"$d/armed"

  mkdir -p "$(dirname "$dropin")"
  printf '# Written by the nuit-cloud agent: SSH is for keys only. The 00- prefix makes these win over later files.\nPermitRootLogin no\nPasswordAuthentication no\n' >"$dropin"
  if ! sshd -t 2>"$d/sshd-t.out"; then
    sh "$d/rollback.sh"; echo "  sshd rejected the new configuration ($(tr '\n' ' ' <"$d/sshd-t.out" | cut -c1-160)), so it was taken away" >&2; return 1
  fi
  ssh_reload || { sh "$d/rollback.sh"; echo "  sshd could not be reloaded, so the change was taken away" >&2; return 1; }
  sleep 2
  root="$(sshd_effective permitrootlogin)"; pass="$(sshd_effective passwordauthentication)"
  if [ "$root" = yes ] || [ "$pass" != no ]; then
    sh "$d/rollback.sh"; echo "  sshd still uses PermitRootLogin $root / PasswordAuthentication $pass (another file wins?), so the change was taken away" >&2; return 1
  fi
  port="$(sshd_effective port)"; port="${port:-22}"
  ss -ltnH 2>/dev/null | awk '{print $4}' | grep -q ":$port\$" || { sh "$d/rollback.sh"; echo "  sshd is not listening on port $port after the reload, so the change was taken away" >&2; return 1; }
  echo "  SSH now refuses passwords and root login (sshd uses PermitRootLogin $root, PasswordAuthentication $pass). Waiting for the platform to test sshd from outside and confirm within ${SSH_CONFIRM_SECONDS}s; otherwise passwords come back."
}

# ─── Taking a machine off Wi-Fi, with the platform in the check ──────────────────────────────────────────────────────────────────
# A Nuit Cloud Server is wired. This turns a machine's wireless interfaces off and removes what remembers the network (the stanzas
# in /etc/network/interfaces*, and wpa_supplicant files that hold a passphrase), but only when a wired interface carries the
# default route AND the platform can still be reached with the wireless interfaces down. Order matters: the interfaces go down
# first and come straight back if the platform cannot be reached, and the configuration is removed only after that proof, because
# removing a passphrase cannot be undone.
wifi_ifaces() {
  for d in "$(p /sys/class/net)"/*; do
    [ -e "$d" ] || continue
    if [ -e "$d/wireless" ] || [ -e "$d/phy80211" ]; then basename "$d"; fi
  done
}
wifi_files() { # the ifupdown files and wpa_supplicant files that mention wireless
  for f in "$(p /etc/network/interfaces)" "$(p /etc/network/interfaces.d)"/* "$(p /etc/wpa_supplicant)"/*.conf; do
    [ -f "$f" ] && printf '%s\n' "$f"
  done
}
# What NetworkManager and cloud-init keep of a wireless network (Raspberry Pi OS, nuit-cloud/nuit-cloud#134): NetworkManager's saved
# profiles (in its own directory or netplan's), the network-config the image was given on the boot partition, and cloud-init's copies of
# that and its logs. Only names of files are ever printed.
nm_wifi_profiles() { nmcli -g UUID,TYPE connection show 2>/dev/null | awk -F: '$2 == "802-11-wireless" {print $1}'; }
WIFI_WORDS='(^|[^A-Za-z0-9_-])(wifis|access-points)["'"'"']?[[:space:]]*:'
wifi_yaml() { # the netplan files and network-config that name a wireless network (a comment does not count)
  for f in "$(p /etc/netplan)"/*.yaml "$(p /boot/firmware/network-config)"; do
    [ -f "$f" ] && grep -v '^[[:space:]]*#' "$f" | grep -Eq "$WIFI_WORDS" && printf '%s\n' "$f"
  done
  return 0
}
# (cloud-init's own copies: one is a Python pickle, where no colon follows the word, so the word alone counts)
wifi_cached() { [ ! -d "$(p /var/lib/cloud)" ] || LC_ALL=C grep -rlaE 'wifis|access-points' "$(p /var/lib/cloud)" 2>/dev/null || true; }
wifi_logs() { for f in "$(p /var/log)"/cloud-init*.log; do [ -f "$f" ] && grep -qaE "$WIFI_WORDS" "$f" && printf '%s\n' "$f"; done; return 0; }
wifi_forgotten() { [ -z "$(nm_wifi_profiles)$(wifi_yaml)$(wifi_cached)$(wifi_logs)" ]; }
# wifi_yaml_without <file>: the file without its wifis: block (the line and everything indented under it)
wifi_yaml_without() {
  awk '
    { match($0, /^[ ]*/); ind = RLENGTH; blank = ($0 ~ /^[[:space:]]*$/) }
    skip && (blank || ind > depth) { next }
    { skip = 0 }
    /^[ ]*["\047]?wifis["\047]?[[:space:]]*:/ { skip = 1; depth = ind; next }
    { print }' "$1"
}
nm_wifi_forget() {
  for u in $(nm_wifi_profiles); do nmcli connection delete uuid "$u" >/dev/null 2>&1 || { echo "  NetworkManager did not delete a saved wireless network" >&2; return 1; }; done
  nmcli radio wifi off >/dev/null 2>&1 || true
  for f in $(wifi_yaml); do
    wifi_yaml_without "$f" >"$f.nuit-new" && cat "$f.nuit-new" >"$f" || { rm -f "$f.nuit-new"; echo "  could not take the wireless network out of ${f#"$ROOT"}" >&2; return 1; }
    rm -f "$f.nuit-new"
  done
  if [ -n "$(wifi_cached)" ]; then
    # cloud-init has done its work (the machine is enrolled); without its copies it must not take the next start for a first one
    mkdir -p "$(p /etc/cloud)" && : >"$(p /etc/cloud/cloud-init.disabled)" || return 1
    wifi_cached | while IFS= read -r f; do rm -f "$f"; done
  fi
  for f in $(wifi_logs); do grep -vaE "$WIFI_WORDS" "$f" >"$f.nuit-new" || true; cat "$f.nuit-new" >"$f"; rm -f "$f.nuit-new"; done
  wifi_forgotten || { echo "  a wireless network is still saved in: $(echo $(wifi_yaml) $(wifi_cached) $(wifi_logs))" >&2; return 1; }
}
f_ncs_wifi_off_ok() {
  ifs="$(wifi_ifaces)"
  if [ -n "$ifs" ] && nm_active; then wifi_forgotten || return 1; fi
  for i in $ifs; do
    [ "$(cat "$(p /sys/class/net)/$i/operstate" 2>/dev/null)" = up ] && return 1
    for f in $(wifi_files); do
      case "$f" in
        */wpa_supplicant/*) grep -Eq '^[[:space:]]*(psk|password)=' "$f" && return 1 ;;
        *) grep -Eq "^[[:space:]]*(auto|allow-hotplug|iface)[[:space:]]+$i([[:space:]]|\$)|^[[:space:]]*wpa-(ssid|psk|conf)" "$f" && return 1 ;;
      esac
    done
  done
  return 0
}
wifi_proof() {
  [ -n "${NCS_PLATFORM_URL:-}" ] || return 1
  platform_prove
}
wifi_default_dev() { _d="$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')"; [ -z "$_d" ] || addr_lower "$_d"; }
f_ncs_wifi_off_do() {
  ifs="$(wifi_ifaces)"
  [ -n "$ifs" ] || { echo "  no wireless interface here"; return 0; }
  dev="$(wifi_default_dev)"
  case " $(echo $ifs) " in *" $dev "*) echo "  the default route is on the wireless interface $dev: connect a cable first, then run this again" >&2; return 3 ;; esac
  [ -n "$dev" ] || { echo "  there is no default route: nothing is carrying the machine's traffic" >&2; return 3; }
  f_ncs_wired_ok || { echo "  no wired connection is up: connect a cable, then run this again" >&2; return 3; }
  [ -n "${NCS_PLATFORM_URL:-}" ] || { echo "  the platform's address was not passed in, so the change cannot be proved safe" >&2; return 3; }
  # 1. wireless interfaces down (reversible; NetworkManager would bring back one that was only set down, so it is asked to let go)
  nm=0; nm_cons=""
  if nm_active; then
    nm=1
    for i in $ifs; do u="$(nm_con_of "$i")"; if nm_is_uuid "$u"; then nm_cons="$nm_cons $u"; nmcli -w 15 device disconnect "$i" >/dev/null 2>&1 || true; fi; done
  else
    for i in $ifs; do ip link set "$i" down; done
  fi
  # 2. proof: the platform must still be reachable by the wired path
  if ! wifi_proof; then
    if [ "$nm" = 1 ]; then for u in $nm_cons; do nmcli -w 30 connection up uuid "$u" >/dev/null 2>&1 || true; done
    else for i in $ifs; do ip link set "$i" up; done; fi
    echo "  the platform could not be reached with wireless off, so the wireless interfaces were switched back on" >&2
    return 1
  fi
  # 3. only now remove what remembers the network (not undoable)
  for i in $ifs; do
    for f in $(wifi_files); do
      case "$f" in
        */wpa_supplicant/*) grep -Eq '^[[:space:]]*(psk|password)=' "$f" && rm -f "$f" ;;
        *)
          awk -v ifc="$i" '
            function starts(l) { return l ~ /^[[:space:]]*(auto|allow-[a-z]+|iface|source|source-directory|mapping)[[:space:]]/ }
            { if (starts($0)) skip = ($0 ~ "^[[:space:]]*(auto|allow-[a-z]+|iface)[[:space:]]+" ifc "([[:space:]]|$)")
              if (skip) next
              print }' "$f" >"$f.nuit-cloud.new" && cat "$f.nuit-cloud.new" >"$f"; rm -f "$f.nuit-cloud.new" ;;
      esac
    done
  done
  if [ "$nm" = 1 ]; then nm_wifi_forget || return 1; fi
  command -v rfkill >/dev/null 2>&1 && rfkill block wifi 2>/dev/null || true
  echo "  wireless interfaces ($(echo $ifs)) are off, nothing remembers the network, and the platform answers over $dev"
}

# ─── The platform's SSH login ──────────────────────────────────────────────────────────────────────────────────────────────────────
# Keeps the platform's SSH public keys authorised for the login the platform uses, $NC_USER. The account is never created (MANUAL if it
# is missing), and the directory and file keep the owner and modes sshd insists on. Public keys only; nothing secret passes through,
# and no key body is ever printed. Two forms, from the signed task:
#
#   NCS_LOGIN_KEYS (the key registry, nuit-cloud/nuit-cloud#92): 1 to 64 words `<id>=<base64>`, each an ssh-ed25519 key. Each is
#     written as the line `ssh-ed25519 <base64> nuit-cloud:<id>`; that trailing comment marks a line as the platform's. The marked
#     lines are kept equal to the list: a missing key is added, a marked line whose id or key is no longer listed is removed (how a
#     revocation lands), and an unmarked line holding a listed key is adopted (rewritten as its marked line, in place). Every other
#     line is left exactly as it was. The new file is written beside the old and renamed over it, so no moment has a partial file.
#   NCS_PLATFORM_SSH_KEY (an older platform): one key line, added if missing; nothing is ever removed.
login_home() { getent passwd "$NC_USER" 2>/dev/null | cut -d: -f6; }
login_key_ok() { # the key's body (type and base64) is already authorised
  home="$(login_home)"; [ -n "$home" ] || return 1
  body="$(printf '%s' "$NCS_PLATFORM_SSH_KEY" | awk '{print $1" "$2}')"
  [ -f "$home/.ssh/authorized_keys" ] && awk -v b="$body" '{ if (($1" "$2)==b) f=1 } END { exit f?0:1 }' "$home/.ssh/authorized_keys"
}
# login_keys_valid: NCS_LOGIN_KEYS holds 1 to 64 `<id>=<ssh-ed25519 base64>` words with unique ids and unique keys (checked again here,
# as strictly as the agent checked the task). The character check comes first, so word splitting below can never glob.
login_keys_valid() {
  case "${NCS_LOGIN_KEYS:-}" in '' | *[!a-zA-Z0-9+/=\ -]*) return 1 ;; esac
  lk_n=0
  for lk_w in $NCS_LOGIN_KEYS; do
    printf '%s\n' "$lk_w" | grep -Eq '^[a-z0-9][a-z0-9-]{0,39}=AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$' || return 1
    lk_n=$((lk_n + 1))
  done
  [ "$lk_n" -ge 1 ] && [ "$lk_n" -le 64 ] || return 1
  [ "$(printf '%s\n' $NCS_LOGIN_KEYS | cut -d= -f1 | sort -u | wc -l | tr -d ' ')" = "$lk_n" ] \
    && [ "$(printf '%s\n' $NCS_LOGIN_KEYS | cut -d= -f2 | sort -u | wc -l | tr -d ' ')" = "$lk_n" ]
}
# LOGIN_SYNC_AWK reads an authorized_keys file and the list (-v keys), and prints `<add> <remove> <adopt> <unmanaged>`; with -v out=<file>
# it also writes the file as it should be. A marked line is exactly three fields: a key type, the base64, `nuit-cloud:<id>`. It holds no
# dollar-brace, percent or doubled dollar, because systemd expands those in a transient unit's command line (a test checks).
LOGIN_SYNC_AWK='
function emit(line) { if (out != "") print line > out }
BEGIN {
  n = split(keys, ks, " ")
  for (i = 1; i <= n; i++) { eq = index(ks[i], "="); id = substr(ks[i], 1, eq - 1); ids[i] = id; body[id] = substr(ks[i], eq + 1); byBody[body[id]] = id }
  add = 0; rem = 0; adopt = 0; unmanaged = 0
}
NF == 3 && $1 ~ /^(ssh|ecdsa|sk)-/ && $3 ~ /^nuit-cloud:[a-z0-9][a-z0-9-]*$/ {
  id = substr($3, 12)
  if ((id in body) && $1 == "ssh-ed25519" && $2 == body[id] && !(id in have)) { have[id] = 1; emit($0) } else rem++
  next
}
NF >= 2 && $1 == "ssh-ed25519" && ($2 in byBody) {
  id = byBody[$2]; adopt++
  if (!(id in have)) { have[id] = 1; emit("ssh-ed25519 " $2 " nuit-cloud:" id) }
  next
}
{ if ($0 !~ /^[ \t]*(#|$)/) unmanaged++; emit($0) }
END {
  for (i = 1; i <= n; i++) if (!(ids[i] in have)) { add++; emit("ssh-ed25519 " body[ids[i]] " nuit-cloud:" ids[i]) }
  if (out != "") close(out)
  print add, rem, adopt, unmanaged
}'
login_counts() { # what keeping in step would do, changing nothing
  lk_f="$(login_home)/.ssh/authorized_keys"; [ -f "$lk_f" ] || lk_f=/dev/null
  awk -v keys="$NCS_LOGIN_KEYS" -v out= "$LOGIN_SYNC_AWK" "$lk_f"
}
f_ncs_login_ok() {
  if [ -n "${NCS_LOGIN_KEYS+set}" ]; then
    login_keys_valid || { [ "${MODE:-}" != check ] || echo "  the task's login keys are not usable (1 to 64 ssh-ed25519 keys, unique ids and keys)"; return 1; }
    f_user_ok || return 1
    lk_c="$(login_counts)" || return 1
    set -- $lk_c
    [ "$1" = 0 ] && [ "$2" = 0 ] && [ "$3" = 0 ] && return 0
    [ "${MODE:-}" != check ] || echo "  the platform's keys are not in step: $1 to add, $2 to remove, $3 to adopt; $4 unmanaged line(s) left alone"
    return 1
  fi
  [ -n "${NCS_PLATFORM_SSH_KEY:-}" ] && f_user_ok && login_key_ok
}
# The agent's service is sandboxed (ProtectHome=read-only), so the write is done by a transient systemd unit, which is not: it
# inherits nothing from the agent's mount namespace. Without systemd (and in tests) it runs directly.
LOGIN_WRITE='home="$1"; user="$2"; grp="$3"; key="$4"; dir="$home/.ssh"; file="$dir/authorized_keys"
mkdir -p "$dir" || exit 1; chmod 700 "$dir" || exit 1
[ -f "$file" ] || : >"$file" || exit 1
body="$(printf "%s" "$key" | awk "{print \$1\" \"\$2}")"
if ! awk -v b="$body" "{ if ((\$1\" \"\$2)==b) f=1 } END { exit f?0:1 }" "$file"; then
  if [ -s "$file" ] && [ "$(tail -c1 "$file" | wc -l | tr -d " ")" = 0 ]; then echo >>"$file" || exit 1; fi
  printf "%s\n" "$key" >>"$file" || exit 1
fi
chmod 600 "$file" || exit 1
chown "$user:$grp" "$dir" "$file" 2>/dev/null || [ -n "${ROOT:-}" ]'
# LOGIN_SYNC keeps the registry's keys in step: the new file is written in the same directory (so the rename is atomic), given mode 600
# and the account as owner, and only then renamed over the old one; on any failure the old file stays and the temporary one goes. It
# prints the counts. Like LOGIN_SYNC_AWK it holds no dollar-brace, percent or doubled dollar (systemd would expand them).
LOGIN_SYNC='home="$1"; user="$2"; grp="$3"; keys="$4"; prog="$5"; dir="$home/.ssh"; file="$dir/authorized_keys"
[ ! -L "$dir" ] || { echo "  $dir is a symbolic link: left to a person" >&2; exit 1; }
[ ! -d "$file" ] || { echo "  $file is a directory: left to a person" >&2; exit 1; }
mkdir -p "$dir" || exit 1; chmod 700 "$dir" || exit 1
chown "$user:$grp" "$dir" 2>/dev/null || [ -n "$ROOT" ] || exit 1
src="$file"; [ -f "$file" ] || src=/dev/null
tmp="$(mktemp "$dir/.authorized_keys.nuit-cloud.XXXXXX")" || exit 1
if counts="$(awk -v keys="$keys" -v out="$tmp" "$prog" "$src")" && chmod 600 "$tmp" && { chown "$user:$grp" "$tmp" 2>/dev/null || [ -n "$ROOT" ]; } && mv -f "$tmp" "$file"; then
  echo "$counts"
else
  rm -f "$tmp"; exit 1
fi'
f_ncs_login_do() {
  if [ -n "${NCS_LOGIN_KEYS+set}" ]; then
    login_keys_valid || { echo "  the task's login keys are not usable (1 to 64 ssh-ed25519 keys, unique ids and keys): nothing was changed" >&2; return 3; }
    f_user_ok || { echo "  the account $NC_USER does not exist: create it first (adduser $NC_USER), then run this again" >&2; return 3; }
    home="$(login_home)"; grp="$(id -gn "$NC_USER" 2>/dev/null || echo "$NC_USER")"
    if [ -z "${ROOT:-}" ] && [ -d /run/systemd/system ] && command -v systemd-run >/dev/null 2>&1; then
      lk_c="$(systemd-run --quiet --wait --collect --pipe /bin/sh -c "$LOGIN_SYNC" sh "$home" "$NC_USER" "$grp" "$NCS_LOGIN_KEYS" "$LOGIN_SYNC_AWK")" || return 1
    else
      lk_c="$(sh -c "$LOGIN_SYNC" sh "$home" "$NC_USER" "$grp" "$NCS_LOGIN_KEYS" "$LOGIN_SYNC_AWK")" || return 1
    fi
    set -- $lk_c
    echo "  the platform's keys are in step for $NC_USER: $1 added, $2 removed, $3 adopted; $4 unmanaged line(s) left alone"
    return 0
  fi
  case "${NCS_PLATFORM_SSH_KEY:-}" in ssh-ed25519\ *) ;; *) echo "  the task carries no ssh-ed25519 public key" >&2; return 3 ;; esac
  case "$NCS_PLATFORM_SSH_KEY" in *'
'*) echo "  the key must be a single line" >&2; return 3 ;; esac
  f_user_ok || { echo "  the account $NC_USER does not exist: create it first (adduser $NC_USER), then run this again" >&2; return 3; }
  home="$(login_home)"; grp="$(id -gn "$NC_USER" 2>/dev/null || echo "$NC_USER")"
  if [ -z "${ROOT:-}" ] && [ -d /run/systemd/system ] && command -v systemd-run >/dev/null 2>&1; then
    systemd-run --quiet --wait --collect --pipe /bin/sh -c "$LOGIN_WRITE" sh "$home" "$NC_USER" "$grp" "$NCS_PLATFORM_SSH_KEY" || return 1
  else
    sh -c "$LOGIN_WRITE" sh "$home" "$NC_USER" "$grp" "$NCS_PLATFORM_SSH_KEY" || return 1
  fi
  echo "  the platform's key is authorised for $NC_USER (other keys left as they were)"
}

# ─── A baseline firewall that leaves the platform's ports open and nothing else ───────────────────────────────────────────────────
# One nftables table (`inet nuit_cloud`) with an INPUT chain that drops by default and accepts: loopback, the container bridges (pods keep
# the host as their gateway and resolver, as before), replies to what the machine started, ICMP, DHCP, SSH from the platform's own
# ranges (NCS_FIREWALL_SSH_FROM, default the IPv4 private ranges; over IPv6 only from IPv6 ranges it names) and the TCP ports the task names (NCS_FIREWALL_TCP, e.g. 80 443 on a machine
# that serves routes; open to anyone).
# A machine forwards traffic only for its own containers (nuit-cloud/nuit-cloud#202). Every Nuit Cloud Server has ip_forward on (pods
# need it) and an address on more than one network (the tenant VLAN <if>.5, the management VLAN <if>.31), so without this anything on
# one network that routed the other via this machine would be forwarded across, past the router's rules between them. The forward
# chain is therefore always there: replies to what was let through, and anything coming in from or going out to a container bridge
# (FW_BRIDGES: ocisaas0, cni0, docker0, Docker's br-*, Wings' pterodactyl0), are accepted, so a pod's published ports (DNATed on
# arrival, then out to a bridge) and the pods' own traffic out are unaffected; everything else forwarded (one of the machine's own
# interfaces to another) is logged (prefix `nc-host_route `, rate-limited), counted as `host_route` and dropped, always, whatever the
# pod mode: nothing legitimate on a Nuit Cloud Server routes between its physical or VLAN interfaces. Nothing here isolates tenants'
# pods from each other (that is its own design, issue #91).
# Pod rules (nuit-cloud/nuit-cloud#91), only when the task names them (NCS_FIREWALL_POD_MODE; without it the ruleset is exactly the above):
# INPUT from the bridges takes DNS, DHCP and ICMP and counts the rest as `pod_input`; the forward chain, ahead of its bridge accepts, lets
# pods reach their own range (10.89.0.0/16) and what NCS_FIREWALL_POD_ALLOW names, counts the rest of the private ranges as
# `pod_private`, and lets only NCS_FIREWALL_ADMIN_FROM reach the platform services' admin ports (DNATed from
# NCS_FIREWALL_ADMIN_TARGETS : NCS_FIREWALL_ADMIN_PORTS), counting the rest as `admin_other`. In `observe` mode every one of those is
# logged (prefix `nc-<counter> `, rate-limited) and counted but still accepted, so nothing that passes today stops passing; in `enforce`
# mode it is dropped. The internet is never touched. The mode is written in the file's header (`# pod-mode: ...`), which the agent's
# `firewall` observation reads (with every counter, `host_route` included).
# Like the SSH change, this can lock everyone out, so: the rules are syntax-checked first; a timer (nuit-cloud-firewall-rollback) that
# deletes the table is armed before anything is loaded; after loading, sshd must still be listening; and the timer is left ARMED
# until the platform has tested from outside (SSH reachable, the open ports not blocked, a port nobody opened dropped) and sent
# `firewall-confirm`. If that test fails or never happens, the firewall removes itself. The rules are reloaded at boot by a unit.
FW_TABLE="${FW_TABLE:-nuit_cloud}"
FW_RULES="${FW_RULES:-/etc/nuit-cloud/firewall.nft}"
FW_UNIT="${FW_UNIT:-/etc/systemd/system/nuit-cloud-firewall.service}"
FW_CONFIRM_SECONDS="${NCS_FIREWALL_CONFIRM_SECONDS:-600}"
FW_DEFAULT_SSH_FROM="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16"

fw_words() { printf '%s' "$1" | tr ',' ' '; }
fw_ports() { fw_words "${NCS_FIREWALL_TCP:-}" | tr -s ' ' '\n' | grep -v '^$' | sort -n -u | tr '\n' ' '; }
fw_ssh_from() { v="$(fw_words "${NCS_FIREWALL_SSH_FROM:-}")"; [ -n "$v" ] || v="$FW_DEFAULT_SSH_FROM"; printf '%s' "$v" | tr -s ' ' '\n' | grep -v '^$' | sort -u | tr '\n' ' '; }
FW_BRIDGES='{ "ocisaas0", "cni0", "docker0", "br-*", "pterodactyl0" }'
FW_POD_RANGE="$POD_RANGE"
FW_PRIVATE="10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16"
fw_list() { fw_words "$1" | tr -s ' ' '\n' | grep -v '^$' | sort -u | tr '\n' ' '; }
fw_ipv4_ok() { printf '%s' "$1" | grep -Eq '^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$'; }
fw_net_ok() { case "$1" in */*) fw_ipv4_ok "${1%/*}" && printf '%s' "${1#*/}" | grep -Eq '^(3[0-2]|[12]?[0-9])$';; *) fw_ipv4_ok "$1";; esac; }
fw_port_ok() { printf '%s' "$1" | grep -Eq '^[1-9][0-9]{0,4}$' && [ "$1" -le 65535 ]; }
fw_allow_ok() { case "$1" in *:*) fw_net_ok "${1%:*}" && fw_port_ok "${1##*:}";; *) fw_net_ok "$1";; esac; }
# a comma list of at most $2 entries (at least $3), only digits, dots, slashes and colons: nothing a shell or nft could read as more
fw_csv_ok() {
  case "$1" in *[!0-9./:,]*|,*|*,|*,,*) return 1;; esac
  fw_n="$(printf '%s' "$1" | tr ',' '\n' | grep -c .)" || true
  [ "$fw_n" -le "$2" ] && [ "$fw_n" -ge "$3" ]
}
fw_pod_inputs_ok() {
  fw_m="${NCS_FIREWALL_POD_MODE:-}"; fw_a="${NCS_FIREWALL_POD_ALLOW:-}"
  fw_t="${NCS_FIREWALL_ADMIN_TARGETS:-}"; fw_ap="${NCS_FIREWALL_ADMIN_PORTS:-}"; fw_af="${NCS_FIREWALL_ADMIN_FROM:-}"
  if [ -z "$fw_m" ]; then [ -z "$fw_a$fw_t$fw_ap$fw_af" ]; return; fi
  case "$fw_m" in observe|enforce) ;; *) return 1;; esac
  fw_csv_ok "$fw_a" 32 0 || return 1
  for fw_e in $(fw_list "$fw_a"); do fw_allow_ok "$fw_e" || return 1; done
  [ -n "$fw_t$fw_ap$fw_af" ] || return 0
  fw_csv_ok "$fw_t" 16 1 && fw_csv_ok "$fw_ap" 8 1 && fw_csv_ok "$fw_af" 16 1 || return 1
  for fw_e in $(fw_list "$fw_t"); do fw_ipv4_ok "$fw_e" || return 1; done
  for fw_e in $(fw_list "$fw_ap"); do fw_port_ok "$fw_e" || return 1; done
  for fw_e in $(fw_list "$fw_af"); do fw_net_ok "$fw_e" || return 1; done
}
fw_inputs_ok() {
  for pt in $(fw_ports); do printf '%s' "$pt" | grep -Eq '^[0-9]{1,5}$' && [ "$pt" -ge 1 ] && [ "$pt" -le 65535 ] || return 1; done
  for c in $(fw_ssh_from); do printf '%s' "$c" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$' || return 1; done
  fw_pod_inputs_ok
}
fw_set() { fw_list "$1" | sed 's/ *$//; s/ /, /g'; } # a sorted, de-duplicated nft set body
fw_ports_set() { fw_words "$1" | tr -s ' ' '\n' | grep -v '^$' | sort -n -u | tr '\n' ' ' | sed 's/ *$//; s/ /, /g'; }
# one counted rule: `<match>` logged (at most 10 a minute, the log rule has no verdict so the count and verdict below still apply to every
# packet) and counted under <counter>; accepted in observe mode, dropped in enforce mode
fw_counted() {
  fw_verdict=accept; [ "$NCS_FIREWALL_POD_MODE" != enforce ] || fw_verdict=drop
  echo "    $2 limit rate 10/minute log prefix \"nc-$1 \""
  echo "    $2 counter name $1 $fw_verdict"
}
fw_render_pod_input() {
  echo "    iifname $FW_BRIDGES udp dport { 53, 67 } accept"
  echo "    iifname $FW_BRIDGES tcp dport 53 accept"
  echo "    iifname $FW_BRIDGES meta l4proto { icmp, ipv6-icmp } accept"
  fw_counted pod_input "iifname $FW_BRIDGES"
}
fw_render_forward() {
  echo "  chain forward {"
  echo "    type filter hook forward priority 0; policy accept;"
  echo "    ct state established,related accept"
  if [ -n "${NCS_FIREWALL_POD_MODE:-}" ]; then
    if [ -n "${NCS_FIREWALL_ADMIN_TARGETS:-}" ]; then
      fw_admin="ct status dnat ct original ip daddr { $(fw_set "$NCS_FIREWALL_ADMIN_TARGETS") } ct original proto-dst { $(fw_ports_set "$NCS_FIREWALL_ADMIN_PORTS") }"
      echo "    $fw_admin ip saddr { $(fw_set "$NCS_FIREWALL_ADMIN_FROM") } accept"
      fw_counted admin_other "$fw_admin"
    fi
    echo "    iifname $FW_BRIDGES ip daddr $FW_POD_RANGE accept"
    # Containers on this machine talking to each other (Docker's own networks, a pod reaching a service published on this node): in on a bridge
    # and out on a bridge never leaves the machine. After the admin rules, so a local pod still cannot reach the platform services' admin ports.
    echo "    iifname $FW_BRIDGES oifname $FW_BRIDGES accept"
    for fw_e in $(fw_list "${NCS_FIREWALL_POD_ALLOW:-}"); do
      case "$fw_e" in
        *:*) echo "    iifname $FW_BRIDGES ip daddr ${fw_e%:*} meta l4proto { tcp, udp } th dport ${fw_e##*:} accept";;
        *) echo "    iifname $FW_BRIDGES ip daddr $fw_e accept";;
      esac
    done
    fw_counted pod_private "iifname $FW_BRIDGES ip daddr { $FW_PRIVATE }"
  fi
  # The machine forwards only for its own containers: from a bridge (pods out), to a bridge (published ports, DNATed on arrival). After the
  # pod rules, so they see pod traffic first. The rest, one of the machine's own interfaces to another, is dropped in every pod mode.
  echo "    iifname $FW_BRIDGES accept"
  echo "    oifname $FW_BRIDGES accept"
  echo "    limit rate 10/minute log prefix \"nc-host_route \""
  echo "    counter name host_route drop"
  echo "  }"
}
fw_render() { # the ruleset on stdout
  # SSH sources by family (nuit-cloud/nuit-cloud#202): an IPv4 rule for the IPv4 ranges, and an IPv6 rule only when the task names IPv6
  # ranges. Before 0.4.22 the IPv6 private and link-local ranges were always admitted, so a neighbour on any of the machine's networks
  # could reach SSH over IPv6 whatever the setting said.
  v4="$(fw_ssh_from | tr ' ' '\n' | grep -v ':' | grep -v '^$' | tr '\n' ',' | sed 's/,$//')"
  v6="$(fw_ssh_from | tr ' ' '\n' | grep ':' | tr '\n' ',' | sed 's/,$//')"
  fw_pods="${NCS_FIREWALL_POD_MODE:-}"
  echo "# Written by the nuit-cloud agent (profile nuit-cloud-firewall). Edit the task, not this file."
  [ -z "$fw_pods" ] || echo "# pod-mode: $fw_pods"
  echo "table inet $FW_TABLE"
  echo "delete table inet $FW_TABLE"
  echo "table inet $FW_TABLE {"
  fw_counters=host_route; [ -z "$fw_pods" ] || fw_counters="pod_input pod_private admin_other host_route"
  for c in $fw_counters; do echo "  counter $c {"; echo "  }"; done
  echo "  chain input {"
  echo "    type filter hook input priority 0; policy drop;"
  echo "    iif lo accept"
  if [ -n "$fw_pods" ]; then
    echo "    ct state established,related accept"
    fw_render_pod_input
  else
    echo "    iifname $FW_BRIDGES accept"
    echo "    ct state established,related accept"
  fi
  echo "    ct state invalid drop"
  echo "    ip protocol icmp accept"
  echo "    ip6 nexthdr icmpv6 accept"
  echo "    udp dport 68 accept"
  [ -z "$v4" ] || echo "    tcp dport 22 ip saddr { $v4 } accept"
  [ -z "$v6" ] || echo "    tcp dport 22 ip6 saddr { $v6 } accept"
  ports="$(fw_ports | sed 's/ *$//' | tr -s ' ' ',')"
  [ -z "$ports" ] || echo "    tcp dport { $ports } accept"
  echo "  }"
  fw_render_forward
  echo "}"
}
fw_loaded() { nft list table inet "$FW_TABLE" >/dev/null 2>&1; }
f_ncs_firewall_ok() {
  [ -f "$(p "$FW_RULES")" ] && fw_inputs_ok && [ "$(fw_render)" = "$(cat "$(p "$FW_RULES")")" ] && fw_loaded && systemctl is-enabled --quiet nuit-cloud-firewall 2>/dev/null
}
f_ncs_firewall_do() {
  fw_inputs_ok || { echo "  the task's ports, ranges or pod rules are not valid (ports 1-65535, ranges like 10.0.0.0/8, pod mode observe or enforce, at most 32 allowed destinations; admin targets, ports and sources all given or none)" >&2; return 3; }
  command -v systemd-run >/dev/null 2>&1 || { echo "  systemd-run is needed for the safety timer" >&2; return 3; }
  if ! command -v nft >/dev/null 2>&1; then apt-get install -y -qq nftables >/dev/null 2>&1 || true; fi
  command -v nft >/dev/null 2>&1 || { echo "  nftables is not installed and could not be installed" >&2; return 3; }
  port="$(sshd_effective port)"; port="${port:-22}"
  [ "$port" = 22 ] || { echo "  sshd listens on port $port, not 22: the baseline only opens 22, so set it up by hand" >&2; return 3; }
  d="$(p "$ADDR_DIR")/firewall"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
  rules="$(p "$FW_RULES")"; mkdir -p "$(dirname "$rules")"
  [ -f "$rules" ] && cp -p "$rules" "$d/previous-rules"
  fw_render >"$d/new.nft"
  nft -c -f "$d/new.nft" 2>"$d/check.out" || { echo "  nft rejected the rules ($(tr '\n' ' ' <"$d/check.out" | cut -c1-160)): nothing was changed" >&2; return 1; }
  cat >"$d/rollback.sh" <<ROLLBACK
#!/bin/sh
# Take the firewall away again. Run by the safety timer, or at once if the change could not be proved to work.
PATH="\$PATH:/usr/local/sbin:/usr/sbin:/sbin"
echo "nuit-cloud: removing the firewall"
nft delete table inet $FW_TABLE 2>/dev/null
systemctl disable nuit-cloud-firewall 2>/dev/null
if [ -f "$d/previous-rules" ]; then cp -p "$d/previous-rules" "$rules"; else rm -f "$rules"; fi
rm -f "$d/armed"
exit 0
ROLLBACK
  chmod 700 "$d/rollback.sh"
  systemd-run --quiet --unit=nuit-cloud-firewall-rollback --collect --on-active="${FW_CONFIRM_SECONDS}s" /bin/sh "$d/rollback.sh" || { echo "  could not arm the safety timer; nothing was changed" >&2; return 1; }
  : >"$d/armed"
  cp "$d/new.nft" "$rules"; chmod 644 "$rules"
  unit="$(p "$FW_UNIT")"; mkdir -p "$(dirname "$unit")"
  cat >"$unit" <<UNIT
[Unit]
Description=Nuit Cloud baseline firewall
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f $FW_RULES

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload 2>/dev/null || true
  if ! nft -f "$rules"; then sh "$d/rollback.sh"; echo "  nft could not load the rules, so they were taken away" >&2; return 1; fi
  fw_loaded || { sh "$d/rollback.sh"; echo "  the table is not there after loading, so the change was taken away" >&2; return 1; }
  ss -ltnH 2>/dev/null | awk '{print $4}' | grep -q ":22\$" || { sh "$d/rollback.sh"; echo "  sshd is not listening on port 22, so the firewall was taken away" >&2; return 1; }
  systemctl enable nuit-cloud-firewall >/dev/null 2>&1 || true
  echo "  the firewall is loaded: SSH from $(fw_ssh_from)${NCS_FIREWALL_TCP:+, TCP $(fw_ports)}, nothing else inbound${NCS_FIREWALL_POD_MODE:+; pod rules in $NCS_FIREWALL_POD_MODE mode}. Waiting for the platform to test from outside and confirm within ${FW_CONFIRM_SECONDS}s; otherwise it is removed."
}

# ─── Weekly housekeeping ────────────────────────────────────────────────────────────────────────────────────────────────────────
# A systemd timer (a minimal Debian has no cron) that once a week empties the apt package cache, drops packages nothing needs and trims
# the journal to JOURNAL_MAX. It removes nothing a running service uses; container images belong to the container runtime's own cleanup.
f_ncs_housekeeping_ok() { [ -e "$(p /etc/systemd/system/nuit-cloud-housekeeping.timer)" ] && [ -e "$(p /etc/systemd/system/nuit-cloud-housekeeping.service)" ]; }
f_ncs_housekeeping_do() {
  write_if_missing /etc/systemd/system/nuit-cloud-housekeeping.service <<UNIT
[Unit]
Description=Nuit Cloud weekly housekeeping

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'apt-get clean; apt-get -y -qq autoremove --purge; journalctl --vacuum-size=${JOURNAL_MAX}'
UNIT
  write_if_missing /etc/systemd/system/nuit-cloud-housekeeping.timer <<'UNIT'
[Unit]
Description=Weekly Nuit Cloud housekeeping

[Timer]
OnCalendar=weekly
Persistent=true
RandomizedDelaySec=1h

[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable --now nuit-cloud-housekeeping.timer
}

# A laptop shut on a shelf is a server whose lid switch suspends it: systemd's default is to sleep when the lid closes (and on idle with no one logged in on some installs), and a suspended
# machine answers nothing (a laptop that held a Pi-hole went dark this way, and its agent, its checks and its DNS went with it). On a laptop this stops every sleep: the lid, idle and the sleep
# keys are ignored and the sleep targets are masked so nothing else can suspend it either. A machine that is not a laptop is already as it should be.
NCS_LID_CONF=/etc/systemd/logind.conf.d/10-nuit-cloud-lid.conf
ncs_is_laptop() {
  t="$(cat "$(p /sys/class/dmi/id/chassis_type)" 2>/dev/null || true)"
  case "$t" in 8|9|10|14|30|31|32) return 0;; esac   # portable, laptop, notebook, sub-notebook, tablet, convertible, detachable
  for b in "$(p /sys/class/power_supply)"/BAT*; do [ -e "$b" ] && return 0; done
  return 1
}
f_ncs_laptop_awake_ok() {
  ncs_is_laptop || return 0
  c="$(p "$NCS_LID_CONF")"
  [ -e "$c" ] || return 1
  for line in HandleLidSwitch=ignore HandleLidSwitchExternalPower=ignore HandleLidSwitchDocked=ignore IdleAction=ignore; do grep -qx "$line" "$c" || return 1; done
  for t in sleep suspend hibernate hybrid-sleep; do [ "$(systemctl is-enabled "$t.target" 2>/dev/null || true)" = masked ] || return 1; done
  return 0
}
f_ncs_laptop_awake_do() {
  mkdir -p "$(dirname "$(p "$NCS_LID_CONF")")"
  cat >"$(p "$NCS_LID_CONF")" <<'CONF'
# Written by nuit-cloud (the ncs_laptop_awake feature): a laptop used as a server must not sleep, whatever its lid or its idle time.
[Login]
HandleLidSwitch=ignore
HandleLidSwitchExternalPower=ignore
HandleLidSwitchDocked=ignore
HandleSuspendKey=ignore
HandleHibernateKey=ignore
IdleAction=ignore
CONF
  systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target
  # logind reads its configuration again on SIGHUP, without ending anyone's session
  systemctl kill -s HUP systemd-logind.service >/dev/null 2>&1 || true
}

# ─── Working name resolution for a machine with a static address ──────────────────────────────────────────────────────────────────────────
# A machine that took its resolvers from DHCP and was then given a static address keeps the file dhcpcd wrote, naming whatever DHCP offered
# that day (found 6 Nov 2026: every machine still listed two Pi-holes that had been removed, so none could resolve a name). The platform
# names the resolvers (NCS_DNS_SERVERS, one to three IPv4 addresses, taken from its own setting and never from a request) and this makes
# /etc/resolv.conf list exactly those, in that order. A `domain`/`search` line already there is kept. The same servers go in
# resolv.conf.head, which dhcpcd puts first whenever it writes the file again, so a later lease cannot put the dead ones back in front.
# A resolv.conf that is a symlink (systemd-resolved) is somebody else's to manage: left to a person.
# Where NetworkManager writes resolv.conf (Raspberry Pi OS, nuit-cloud/nuit-cloud#134) the list goes in its own configuration instead, as the
# global DNS that stands for every connection: a file written by hand would last only until the next lease.
NCS_RESOLV_CONF="${NCS_RESOLV_CONF:-/etc/resolv.conf}"
resolver_words() { printf '%s' "${NCS_DNS_SERVERS:-}" | tr ',' ' ' | tr -s ' ' '\n' | grep -v '^$'; }
resolvers_valid() {
  n=0
  for a in $(resolver_words); do
    printf '%s' "$a" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || return 1
    n=$((n + 1))
  done
  [ "$n" -ge 1 ] && [ "$n" -le 3 ]
}
resolvers_current() { awk '$1=="nameserver" {print $2}' "$(p "$NCS_RESOLV_CONF")" 2>/dev/null; }
# NetworkManager writes resolv.conf, unless its configuration says it does not, or the file is another program's link
nm_writes_resolv() {
  nm_active || return 1
  case "$(readlink "$(p "$NCS_RESOLV_CONF")" 2>/dev/null)" in ''|*/run/NetworkManager/*) ;; *) return 1 ;; esac
  ! NetworkManager --print-config 2>/dev/null | grep -Eq '^[[:space:]]*(dns=none|rc-manager=unmanaged)[[:space:]]*$'
}
nm_dns_servers() { awk -F= '$1 == "servers" {print $2}' "$(p "$NM_DNS_FILE")" 2>/dev/null; }
nm_resolvers_do() {
  f="$(p "$NM_DNS_FILE")"; keep=""
  for w in $(awk '$1=="domain" || $1=="search" {$1 = ""; print}' "$(p "$NCS_RESOLV_CONF")" 2>/dev/null); do if nm_is_domain "$w"; then keep="$keep${keep:+,}$w"; fi; done
  mkdir -p "$(dirname "$f")"
  rm -f "$f.nuit-old"; [ ! -f "$f" ] || cp -p "$f" "$f.nuit-old" || return 1
  {
    echo "# Written by nuit-cloud (the ncs_resolvers feature): the platform's resolvers, for every connection."
    echo "[global-dns]"
    [ -z "$keep" ] || echo "searches=$keep"
    echo ""
    echo "[global-dns-domain-*]"
    echo "servers=$(resolver_words | tr '\n' ',' | sed 's/,$//')"
  } >"$f.nuit-new" && chmod 644 "$f.nuit-new" && mv "$f.nuit-new" "$f" || return 1
  if nmcli general reload >/dev/null 2>&1; then
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      if [ "$(resolvers_current)" = "$(resolver_words)" ]; then
        rm -f "$f.nuit-old"; echo "  resolvers set to: $(resolver_words | tr '\n' ' ')(in NetworkManager's configuration)"; return 0
      fi
      sleep 1
    done
  fi
  if [ -f "$f.nuit-old" ]; then mv "$f.nuit-old" "$f"; else rm -f "$f"; fi
  nmcli general reload >/dev/null 2>&1 || true
  echo "  NetworkManager did not put the platform's resolvers in $NCS_RESOLV_CONF, so its configuration was put back" >&2
  return 1
}
f_ncs_resolvers_ok() {
  [ -n "${NCS_DNS_SERVERS:-}" ] || return 0   # nothing is asked: there is nothing to be out of line with
  resolvers_valid || return 1
  if nm_writes_resolv; then [ "$(nm_dns_servers)" = "$(resolver_words | tr '\n' ',' | sed 's/,$//')" ] || return 1; fi
  [ "$(resolvers_current)" = "$(resolver_words)" ]
}
f_ncs_resolvers_do() {
  resolvers_valid || { echo "  the task carries no usable resolver list (one to three IPv4 addresses)" >&2; return 3; }
  if nm_writes_resolv; then nm_resolvers_do; return; fi
  f="$(p "$NCS_RESOLV_CONF")"
  if [ -L "$f" ]; then echo "  $NCS_RESOLV_CONF is a symlink (systemd-resolved?): set its resolvers where it is managed, then run this again" >&2; return 3; fi
  mkdir -p "$(dirname "$f")"
  keep="$(awk '$1=="domain" || $1=="search"' "$f" 2>/dev/null || true)"
  names="$(resolver_words | sed 's/^/nameserver /')"
  tmp="$f.nuit-cloud.$$"
  { echo "# Written by nuit-cloud (the ncs_resolvers feature): the platform's resolvers."; [ -z "$keep" ] || echo "$keep"; echo "$names"; } >"$tmp" && chmod 644 "$tmp" && mv "$tmp" "$f" || return 1
  { echo "# Written by nuit-cloud (the ncs_resolvers feature): kept first when dhcpcd writes resolv.conf again."; echo "$names"; } >"$f.head" || return 1
  echo "  resolvers set to: $(resolver_words | tr '\n' ' ')"
}

# ─── Services a Control Plane Server runs for the platform (the nuit-cloud-control-plane profile; docs/control-plane/control-plane-services.md) ───
# The scheduler (Ofelia and the sweep scripts), the agent's https front (Debian's nginx forwarding only /api/agent/) and a dyndns probe, each
# a NATIVE systemd service (no container engine) that starts at boot with no platform. The signed task names the services and the bundle
# (NCS_CP_BUNDLE_VERSION, NCS_CP_BUNDLE_SHA256) that holds Ofelia, the scheduler's scripts and configuration and the probe's script; the AGENT has
# already downloaded it, checked its checksum and unpacked it to <NCS_CP_INSTALL_DIR>/<version>/, and has written the secrets to root-only files
# under NCS_CP_CONFIG_DIR (scheduler.env, probe.env, tls/cert.pem, tls/key.pem) and a `revision` file. It tells these features only where those
# are (NCS_CP_CONFIG_DIR, NCS_CP_INSTALL_DIR), which revision it fetched (NCS_CP_REVISION) and the NAMES of secrets the platform did not have
# (NCS_CP_MISSING). Nothing here reads those files out loud: a feature never prints or copies an env file or a key; a unit points at it with
# EnvironmentFile= (read by systemd as root before the service drops its privileges) and nginx reads its own certificate and key.
# `applied-<service>` (the revision and bundle a service was last started under) is how a changed configuration is told from an unchanged one.
# `current` (a symlink to the unpacked version in use) is switched atomically; `previous` keeps the one before for rollback; older ones are deleted.
cp_dir() { printf '%s' "${NCS_CP_CONFIG_DIR:-/etc/nuit-cloud/control-plane}"; }
cp_install() { printf '%s' "${NCS_CP_INSTALL_DIR:-/opt/nuit-cloud/control-plane}"; }
cp_unit_file() { p "/etc/systemd/system/nuit-cloud-cp-$1.service"; }
cp_wants() { case " ${NCS_CP_SERVICES:-} " in *" $1 "*) return 0 ;; esac; return 1; }
cp_secret_name() {
  case "$1" in
    scheduler) echo control-plane/scheduler ;;
    tls-front) echo control-plane/agent-tls ;;
    probe) echo control-plane/probe ;;
  esac
}
cp_is_missing() { case " ${NCS_CP_MISSING:-} " in *" $(cp_secret_name "$1") "*) return 0 ;; esac; return 1; }
cp_revision_on_disk() { cat "$(cp_dir)/revision" 2>/dev/null || true; }
cp_applied() { cat "$(cp_dir)/applied-$1" 2>/dev/null || true; }
cp_marker() { # what a service was started under: the revision, and for the bundle's services the bundle too
  if [ "$1" = tls-front ]; then printf '%s' "${NCS_CP_REVISION:-}"; else printf '%s %s' "${NCS_CP_REVISION:-}" "${NCS_CP_BUNDLE_SHA256:-}"; fi
}
cp_bundle_valid() {
  printf '%s' "${NCS_CP_BUNDLE_VERSION:-}" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$' && printf '%s' "${NCS_CP_BUNDLE_SHA256:-}" | grep -Eq '^[0-9a-f]{64}$'
}
# `current` is the signed bundle: its VERSION and the checksum the agent recorded when it unpacked it are the task's
cp_bundle_current() {
  d="$(cp_install)/current"
  [ -d "$d" ] && [ "$(cat "$d/VERSION" 2>/dev/null || true)" = "$NCS_CP_BUNDLE_VERSION" ] && [ "$(cat "$d/.bundle-sha256" 2>/dev/null || true)" = "$NCS_CP_BUNDLE_SHA256" ]
}
cp_bundle_unpacked() {
  d="$(cp_install)/$NCS_CP_BUNDLE_VERSION"
  [ -d "$d" ] && [ "$(cat "$d/.bundle-sha256" 2>/dev/null || true)" = "$NCS_CP_BUNDLE_SHA256" ] && [ "$(cat "$d/VERSION" 2>/dev/null || true)" = "$NCS_CP_BUNDLE_VERSION" ]
}
# cp_symlink_swap <target> <link>: point <link> at <target> atomically (a symlink made beside it, then renamed over it)
cp_symlink_swap() {
  rm -f "$2.nuit-new"
  ln -s "$1" "$2.nuit-new" || return 1
  if mv -T "$2.nuit-new" "$2" 2>/dev/null; then return 0; fi
  mv -fh "$2.nuit-new" "$2" 2>/dev/null && return 0
  rm -f "$2.nuit-new"; return 1
}
# Make `current` the signed version (keeping the one it was as `previous`) and delete every other unpacked version.
cp_bundle_switch() {
  inst="$(cp_install)"
  cp_bundle_unpacked || { echo "  the bundle $NCS_CP_BUNDLE_VERSION is not unpacked under $inst (the agent does that when it applies)" >&2; return 1; }
  old="$(readlink "$inst/current" 2>/dev/null || true)"
  if [ "$old" != "$NCS_CP_BUNDLE_VERSION" ]; then
    if [ -n "$old" ] && [ -d "$inst/$old" ]; then cp_symlink_swap "$old" "$inst/previous" || return 1; fi
    cp_symlink_swap "$NCS_CP_BUNDLE_VERSION" "$inst/current" || return 1
  fi
  keep1="$(readlink "$inst/current" 2>/dev/null || true)"; keep2="$(readlink "$inst/previous" 2>/dev/null || true)"
  for dd in "$inst"/*; do
    [ -d "$dd" ] && [ ! -L "$dd" ] || continue
    bb="$(basename "$dd")"
    [ "$bb" = "$keep1" ] || [ "$bb" = "$keep2" ] || rm -rf "$dd"
  done
  return 0
}
cp_user_ok() { id -u "$1" >/dev/null 2>&1; }
cp_user_make() { cp_user_ok "$1" || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$1"; }
cp_pkgs_ok() { for pk in "$@"; do dpkg -s "$pk" >/dev/null 2>&1 || return 1; done; }
cp_pkgs_do() { cp_pkgs_ok "$@" && return 0; net_resolves || return 3; apt-get update -qq && apt-get install -y -qq "$@"; }
# cp_put <file> <mode>: content on stdin; replaces the file (via a temp file beside it) only if it differs; returns 10 when it did
cp_put() {
  cp_f="$1"; cp_mode="$2"; mkdir -p "$(dirname "$cp_f")"
  cat >"$cp_f.nuit-new" || { rm -f "$cp_f.nuit-new"; return 1; }
  if [ -f "$cp_f" ] && cmp -s "$cp_f.nuit-new" "$cp_f"; then rm -f "$cp_f.nuit-new"; return 0; fi
  chmod "$cp_mode" "$cp_f.nuit-new" && mv "$cp_f.nuit-new" "$cp_f" || return 1
  return 10
}

# What a unit must not be able to do: gain privileges, write anywhere but its own state, see home directories or devices, change the kernel,
# or open anything but IP and local sockets. No capabilities at all.
cp_hardening() {
  cat <<HARD
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
HARD
}

cp_render_scheduler() {
  cat <<UNIT
# Written by nuit-cloud (the ncs_cp_scheduler feature). Starts at boot, with no platform.
[Unit]
Description=Nuit Cloud control plane: scheduler (Ofelia)
After=network-online.target
Wants=network-online.target

[Service]
User=ncs-scheduler
EnvironmentFile=$(cp_dir)/scheduler.env
Environment=HOME=/tmp
ExecStart=$(cp_install)/current/ofelia daemon --config /etc/ofelia/config.ini
Restart=always
RestartSec=10
$(cp_hardening)
MemoryMax=128M
TasksMax=64

[Install]
WantedBy=multi-user.target
UNIT
}

cp_render_probe() {
  cat <<UNIT
# Written by nuit-cloud (the ncs_cp_probe feature). Starts at boot, with no platform.
[Unit]
Description=Nuit Cloud control plane: dyndns probe
After=network-online.target
Wants=network-online.target

[Service]
User=ncs-probe
EnvironmentFile=$(cp_dir)/probe.env
StateDirectory=nuit-cloud-probe
StateDirectoryMode=0700
Environment=TOKEN_STATE_FILE=/var/lib/nuit-cloud-probe/update-token
Environment=PROBE_VERSION=$NCS_CP_BUNDLE_VERSION
Environment=HOME=/tmp
ExecStart=/bin/sh $(cp_install)/current/probe/probe.sh
Restart=always
RestartSec=10
$(cp_hardening)
MemoryMax=64M
TasksMax=32

[Install]
WantedBy=multi-user.target
UNIT
}

# The scripts and configuration of the scheduler go to /etc/ofelia, where config.ini says they are (`sh /etc/ofelia/<name>.sh`).
cp_ofelia_etc() { p /etc/ofelia; }
cp_ofelia_src() { printf '%s' "$(cp_install)/current/scheduler"; }
cp_ofelia_files_ok() {
  src="$(cp_ofelia_src)"; [ -d "$src" ] || return 1
  for ff in "$src"/*; do [ -f "$ff" ] || continue; cmp -s "$ff" "$(cp_ofelia_etc)/$(basename "$ff")" || return 1; done
  return 0
}
# returns 10 when it changed something
cp_ofelia_files_do() {
  src="$(cp_ofelia_src)"; changed_any=0; mkdir -p "$(cp_ofelia_etc)" && chmod 755 "$(cp_ofelia_etc)" || return 1
  for ff in "$src"/*; do
    [ -f "$ff" ] || continue
    cp_rc=0; cp_put "$(cp_ofelia_etc)/$(basename "$ff")" 644 <"$ff" || cp_rc=$?
    [ "$cp_rc" = 10 ] && changed_any=1
    [ "$cp_rc" = 0 ] || [ "$cp_rc" = 10 ] || return 1
  done
  [ "$changed_any" = 1 ] && return 10
  return 0
}

# cp_bundle_service_ok <service> <user> <render function> <env file name> <packages...>
cp_bundle_service_ok() {
  svc="$1"; user="$2"; render="$3"; envfile="$4"; shift 4
  cp_wants "$svc" || return 0
  cp_bundle_valid || return 1
  if cp_is_missing "$svc"; then return 1; fi
  [ -n "${NCS_CP_REVISION:-}" ] && [ "$(cp_revision_on_disk)" = "$NCS_CP_REVISION" ] || return 1
  [ -s "$(cp_dir)/$envfile" ] || return 1
  cp_user_ok "$user" || return 1
  cp_pkgs_ok "$@" || return 1
  cp_bundle_current || return 1
  if [ "$svc" = scheduler ]; then cp_ofelia_files_ok || return 1; fi
  "$render" | cmp -s - "$(cp_unit_file "$svc")" || return 1
  systemctl is-enabled --quiet "nuit-cloud-cp-$svc.service" || return 1
  systemctl is-active --quiet "nuit-cloud-cp-$svc.service" || return 1
  [ "$(cp_applied "$svc")" = "$(cp_marker "$svc")" ]
}

cp_bundle_service_do() { # same arguments
  svc="$1"; user="$2"; render="$3"; envfile="$4"; shift 4
  unit="nuit-cloud-cp-$svc.service"; changed=0; unit_changed=0
  cp_wants "$svc" || return 0
  cp_bundle_valid || { echo "  the task carries no usable bundle (version and sha256)" >&2; return 3; }
  if cp_is_missing "$svc"; then
    echo "  the platform has no usable secret for $svc yet ($(cp_secret_name "$svc")): put it there, then apply this again" >&2
    return 3
  fi
  [ -n "${NCS_CP_REVISION:-}" ] || { echo "  the task carries no configuration revision" >&2; return 3; }
  { [ "$(cp_revision_on_disk)" = "$NCS_CP_REVISION" ] && [ -s "$(cp_dir)/$envfile" ]; } || { echo "  the configuration for $svc is not written (the agent writes it when it applies)" >&2; return 1; }
  cp_rc=0; cp_pkgs_do "$@" || cp_rc=$?; [ "$cp_rc" = 0 ] || return "$cp_rc"
  cp_user_make "$user" || return 1
  was="$(readlink "$(cp_install)/current" 2>/dev/null || true)"
  cp_bundle_switch || return 1
  [ "$was" = "$NCS_CP_BUNDLE_VERSION" ] || changed=1
  if [ "$svc" = scheduler ]; then
    cp_rc=0; cp_ofelia_files_do || cp_rc=$?
    [ "$cp_rc" = 10 ] && changed=1
    [ "$cp_rc" = 0 ] || [ "$cp_rc" = 10 ] || return 1
  fi
  cp_rc=0; "$render" | cp_put "$(cp_unit_file "$svc")" 644 || cp_rc=$?
  if [ "$cp_rc" = 10 ]; then changed=1; unit_changed=1; elif [ "$cp_rc" != 0 ]; then return 1; fi
  if [ "$unit_changed" = 1 ]; then systemctl daemon-reload || return 1; fi
  systemctl enable "$unit" >/dev/null 2>&1 || return 1
  if [ "$changed" = 1 ] || [ "$(cp_applied "$svc")" != "$(cp_marker "$svc")" ] || ! systemctl is-active --quiet "$unit"; then
    systemctl restart "$unit" || return 1
  fi
  n=0
  while [ "$n" -lt "${NCS_CP_START_WAIT_SECONDS:-10}" ]; do systemctl is-active --quiet "$unit" && break; n=$((n + 1)); sleep 1; done
  systemctl is-active --quiet "$unit" || { echo "  $unit did not stay up (journalctl -u $unit says why)" >&2; return 1; }
  cp_marker "$svc" >"$(cp_dir)/applied-$svc.nuit-new" && mv "$(cp_dir)/applied-$svc.nuit-new" "$(cp_dir)/applied-$svc" || return 1
  echo "  $svc runs from bundle $NCS_CP_BUNDLE_VERSION (unit $unit, enabled at boot)"
}

f_ncs_cp_scheduler_ok() { cp_bundle_service_ok scheduler ncs-scheduler cp_render_scheduler scheduler.env curl ca-certificates; }
f_ncs_cp_scheduler_do() { cp_bundle_service_do scheduler ncs-scheduler cp_render_scheduler scheduler.env curl ca-certificates; }
f_ncs_cp_probe_ok() { cp_bundle_service_ok probe ncs-probe cp_render_probe probe.env curl ca-certificates; }
f_ncs_cp_probe_do() { cp_bundle_service_do probe ncs-probe cp_render_probe probe.env curl ca-certificates; }

# ─── The agent's https front: Debian's own nginx ───────────────────────────────────────────────────────────────────────────────────────────
# Listens on 8443 only and forwards ONLY /api/agent/ to the platform (NCS_CP_TLS_UPSTREAM), 404 for everything else; the certificate and key are the
# files the agent wrote (nginx's master reads the key as root). Modest hardening by a drop-in: only what is known safe for Debian's stock unit.
cp_ngx_conf_file() { p /etc/nginx/conf.d/nuit-cloud-agent-front.conf; }
cp_ngx_default_site() { p /etc/nginx/sites-enabled/default; }
cp_ngx_dropin_file() { p /etc/systemd/system/nginx.service.d/10-nuit-cloud.conf; }
cp_nginx_conf() {
  cat <<CONF
# Written by nuit-cloud (the ncs_cp_tls_front feature). Forwards ONLY /api/agent/ to the platform; everything else is 404.
server {
  listen 8443 ssl;
  server_name agent.ops.nuitcloud.com;
  ssl_certificate     $(cp_dir)/tls/cert.pem;
  ssl_certificate_key $(cp_dir)/tls/key.pem;
  ssl_protocols TLSv1.2 TLSv1.3;
  client_max_body_size 1m;
  location /api/agent/ {
    proxy_pass http://$NCS_CP_TLS_UPSTREAM;
    proxy_set_header Host agent.ops.nuitcloud.com;
    proxy_set_header X-Forwarded-For \$remote_addr;
    proxy_read_timeout 60s;
  }
  location / { return 404; }
}
CONF
}
cp_nginx_dropin() {
  cat <<DROP
# Written by nuit-cloud (the ncs_cp_tls_front feature): modest limits on Debian's nginx, nothing that could stop it starting.
[Service]
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
MemoryMax=64M
TasksMax=64
DROP
}
f_ncs_cp_tls_front_ok() {
  cp_wants tls-front || return 0
  if cp_is_missing tls-front; then return 1; fi
  [ -n "${NCS_CP_REVISION:-}" ] && [ "$(cp_revision_on_disk)" = "$NCS_CP_REVISION" ] || return 1
  [ -s "$(cp_dir)/tls/cert.pem" ] && [ -s "$(cp_dir)/tls/key.pem" ] || return 1
  [ -n "${NCS_CP_TLS_UPSTREAM:-}" ] || return 1
  dpkg -s nginx >/dev/null 2>&1 || return 1
  [ ! -e "$(cp_ngx_default_site)" ] || return 1
  cp_nginx_conf | cmp -s - "$(cp_ngx_conf_file)" || return 1
  cp_nginx_dropin | cmp -s - "$(cp_ngx_dropin_file)" || return 1
  systemctl is-enabled --quiet nginx.service || return 1
  systemctl is-active --quiet nginx.service || return 1
  [ "$(cp_applied tls-front)" = "$(cp_marker tls-front)" ]
}
f_ncs_cp_tls_front_do() {
  cp_wants tls-front || return 0
  if cp_is_missing tls-front; then
    echo "  the platform has no usable secret for tls-front yet ($(cp_secret_name tls-front)): put it there, then apply this again" >&2
    return 3
  fi
  [ -n "${NCS_CP_REVISION:-}" ] || { echo "  the task carries no configuration revision" >&2; return 3; }
  { [ "$(cp_revision_on_disk)" = "$NCS_CP_REVISION" ] && [ -s "$(cp_dir)/tls/cert.pem" ] && [ -s "$(cp_dir)/tls/key.pem" ]; } || { echo "  the certificate and key are not written (the agent writes them when it applies)" >&2; return 1; }
  [ -n "${NCS_CP_TLS_UPSTREAM:-}" ] || { echo "  the platform has not said where the https front forwards /api/agent/ to (tlsFront.upstream)" >&2; return 3; }
  changed=0; unit_changed=0
  if ! dpkg -s nginx >/dev/null 2>&1; then
    net_resolves || return 3
    # the package starts nginx on install, with Debian's default site on port 80: say no to that start, and take the site out before it ever runs
    rcd="$(p /usr/sbin/policy-rc.d)"; made=0
    if [ ! -e "$rcd" ]; then mkdir -p "$(dirname "$rcd")" && printf '#!/bin/sh\nexit 101\n' >"$rcd" && chmod 755 "$rcd" && made=1; fi
    cp_rc=0; { apt-get update -qq && apt-get install -y -qq nginx; } || cp_rc=$?
    if [ "$made" = 1 ]; then rm -f "$rcd"; fi
    [ "$cp_rc" = 0 ] || return "$cp_rc"
    changed=1
  fi
  if [ -e "$(cp_ngx_default_site)" ] || [ -L "$(cp_ngx_default_site)" ]; then rm -f "$(cp_ngx_default_site)" || return 1; changed=1; fi
  cp_rc=0; cp_nginx_dropin | cp_put "$(cp_ngx_dropin_file)" 644 || cp_rc=$?
  if [ "$cp_rc" = 10 ]; then unit_changed=1; elif [ "$cp_rc" != 0 ]; then return 1; fi
  if [ "$unit_changed" = 1 ]; then systemctl daemon-reload || return 1; fi
  conf="$(cp_ngx_conf_file)"; backup=""
  if [ -f "$conf" ]; then backup="$conf.nuit-old"; cp "$conf" "$backup" || return 1; fi
  cp_rc=0; cp_nginx_conf | cp_put "$conf" 644 || cp_rc=$?
  if [ "$cp_rc" = 10 ]; then changed=1; elif [ "$cp_rc" != 0 ]; then return 1; fi
  # nothing is reloaded or restarted before nginx itself says the configuration is good; a bad one is taken out again
  if ! out="$(nginx -t 2>&1)"; then
    if [ -n "$backup" ]; then mv "$backup" "$conf"; else rm -f "$conf"; fi
    echo "  nginx -t refused the configuration, so it was not applied (and the old one was put back): $(printf '%s' "$out" | head -n 1 | cut -c1-200)" >&2
    return 1
  fi
  [ -z "$backup" ] || rm -f "$backup"
  systemctl enable nginx.service >/dev/null 2>&1 || return 1
  if [ "$unit_changed" = 1 ] || ! systemctl is-active --quiet nginx.service; then
    systemctl restart nginx.service || return 1
  elif [ "$changed" = 1 ] || [ "$(cp_applied tls-front)" != "$(cp_marker tls-front)" ]; then
    systemctl reload nginx.service || return 1
  fi
  systemctl is-active --quiet nginx.service || { echo "  nginx did not stay up (journalctl -u nginx says why)" >&2; return 1; }
  cp_marker tls-front >"$(cp_dir)/applied-tls-front.nuit-new" && mv "$(cp_dir)/applied-tls-front.nuit-new" "$(cp_dir)/applied-tls-front" || return 1
  echo "  nginx forwards /api/agent/ on port 8443 to $NCS_CP_TLS_UPSTREAM"
}

# ─── No way to root for the platform's login (the nuit-cloud-no-root profile; nuit-cloud/nuit-cloud#134) ──────────────────────────────────────
# The last set-up step of a Control Plane Server built from a stock image, where the login account ($NC_USER) is an administrator. The owner's
# rule (31 Dec 2026): nobody can ever log in as root, $NC_USER has no way to become root, and the only repair for a machine the platform cannot
# reach is to reinstall it. The agent runs as root from systemd and needs none of this. There is NO UNDO and NO OVERRIDE: after it a mistake
# costs a reinstall, so it refuses (MANUAL, nothing changed, every unmet condition named) until everything the machine can see of its own
# set-up is in place, is not waiting for a confirmation, and has survived a restart. The platform checks the rest before it signs the task.
# What it closes:
#   * the groups that amount to root (NR_GROUPS): sudo (sudoers, and polkit's administrators), netdev (NetworkManager's polkit rule lets a
#     member at the console change the network without a password), and those that give root by a socket, a device or a file;
#   * cloud-init's own sudoers file for the account, and cloud-init itself (cloud-init.disabled), which could make the account an administrator
#     again if it ever took the machine for a new one. Any other rule is somebody's decision: it is named and left to a person;
#   * processes that are still running with the old groups (a session keeps those it logged in with, and sudo believes them): ended, last.
# The account, its keys and its password stay as they are: SSH as $NC_USER keeps working.
# The agent passes NCS_MANAGEMENT_ADDRESS and its VLAN, as for ncs_address: the address the machine must have for good.
NR_GROUPS="sudo admin wheel netdev root staff docker disk shadow lxd incus incus-admin libvirt"
NR_AGENT_BIN="${NR_AGENT_BIN:-/usr/local/bin/nuit-cloud-agent}"
NR_AGENT_UNIT=/etc/systemd/system/nuit-cloud-agent.service
NR_CI_SUDOERS=/etc/sudoers.d/90-cloud-init-users
NR_CI_DISABLED=/etc/cloud/cloud-init.disabled

nr_in() { case " $2 " in *" $1 "*) return 0 ;; esac; return 1; }   # nr_in <word> <words>
nr_groups() { id -nG "$NC_USER" 2>/dev/null; }                      # from the group database, not a session
nr_root_groups() { for _g in $(nr_groups); do ! nr_in "$_g" "$NR_GROUPS" || printf '%s ' "$_g"; done; }
nr_kept_groups() { for _g in $(nr_groups); do nr_in "$_g" "$NR_GROUPS" || printf '%s ' "$_g"; done; }
nr_root_locked() { awk -F: '$1 == "root" {f = 1; if ($2 !~ /^[!*]/) f = 0} END {exit !f}' "$(p /etc/shadow)" 2>/dev/null; }
nr_cloud_init() { command -v cloud-init >/dev/null 2>&1 || [ -d "$(p /etc/cloud)" ]; }

# nr_sudoers_grants <file>: succeeds when a rule (or a user alias) in it names the account, its uid, ALL, or a group it keeps. The rules
# of the groups it leaves are not named here. It reads only what a rule starts with (its users); sudo itself has the last word afterwards.
nr_sudoers_grants() {
  awk -v u="$NC_USER" -v id="$(id -u "$NC_USER" 2>/dev/null)" -v gs="$(nr_kept_groups)" -v gids="$(nr_kept_gids)" '
    BEGIN { bad[u] = bad["#" id] = bad["ALL"] = 1; n = split(gs, g, " "); for (i = 1; i <= n; i++) bad["%" g[i]] = 1; n = split(gids, g, " "); for (i = 1; i <= n; i++) bad["%#" g[i]] = 1 }
    { l = l $0; if (sub(/\\$/, "", l)) next; s = l; l = ""
      if (s ~ /^[ \t]*#[^0-9]/ || s ~ /^[ \t]*#?$/ || s ~ /^[ \t]*(@include|Defaults|Cmnd_Alias|Cmd_Alias|Host_Alias|Runas_Alias)/) next
      if (s ~ /^[ \t]*User_Alias[ \t]/) { sub(/^[ \t]*User_Alias[ \t]+/, "", s); gsub(/[A-Z][A-Z0-9_]*[ \t]*=/, " ", s); gsub(/[:,]/, " ", s); users = s }
      else { if (!index(s, "=")) next; s = substr(s, 1, index(s, "=") - 1); gsub(/[ \t]*,[ \t]*/, ",", s); split(s, w, " "); users = w[1]; gsub(/,/, " ", users) }
      gsub(/["!]/, "", users); n = split(users, w, " "); for (i = 1; i <= n; i++) if (w[i] in bad) hit = 1 }
    END { exit !hit }' "$1"
}
nr_kept_gids() { for _g in $(nr_kept_groups); do getent group "$_g" 2>/dev/null | cut -d: -f3 | tr '\n' ' '; done; }
# cloud-init's file, with rules for this account and nobody else: the only sudoers file this removes
nr_ci_sudoers_ours() {
  _cf="$(p "$NR_CI_SUDOERS")"
  [ -f "$_cf" ] && [ ! -L "$_cf" ] && head -n 1 "$_cf" | grep -q '^# Created by cloud-init' \
    && awk -v u="$NC_USER" '/^[ \t]*(#.*)?$/ {next} $1 != u {o = 1} END {exit o}' "$_cf"
}
nr_sudoers_strays() { # the sudoers files that give the account something and are not cloud-init's own
  for _sf in "$(p /etc/sudoers)" "$(p /etc/sudoers.d)"/*; do
    [ -f "$_sf" ] || continue
    [ "$_sf" != "$(p "$NR_CI_SUDOERS")" ] || ! nr_ci_sudoers_ours || continue
    ! nr_sudoers_grants "$_sf" || printf '%s\n' "$_sf"
  done
}
# polkit's rules are programs, so this reads what they name: a rule file that names the account, or a group in the list given, is a route
nr_polkit_routes() { # nr_polkit_routes <groups>
  for _pd in /etc/polkit-1 /run/polkit-1 /usr/local/share/polkit-1 /usr/share/polkit-1/rules.d /var/lib/polkit-1; do
    [ -d "$(p "$_pd")" ] || continue
    find "$(p "$_pd")" -type f \( -name '*.rules' -o -name '*.pkla' -o -name '*.conf' \) 2>/dev/null
  done | while IFS= read -r _pf; do
    sed 's|^[[:space:]]*//.*||' "$_pf" 2>/dev/null | grep -Eo "unix-(user|group):[A-Za-z0-9_.-]+|isInGroup[[:space:]]*\([[:space:]]*[\"'][^\"']+|subject\.user[[:space:]]*={2,3}[[:space:]]*[\"'][^\"']+" \
      | sed "s/^unix-user:/u /; s/^unix-group:/g /; s/^isInGroup[^\"']*[\"']/g /; s/^subject.user[^\"']*[\"']/u /" \
      | while read -r _pk _pn; do
          if [ "$_pk" = u ]; then [ "$_pn" != "$NC_USER" ] && [ "$_pn" != "$(id -u "$NC_USER" 2>/dev/null)" ]; else ! nr_in "$_pn" "$1"; fi || { printf '%s\n' "$_pf"; break; }
        done
  done
}
# a group's own password (newgrp) or its administrators (gpasswd) are ways back into it: which of NR_GROUPS have either for the account
nr_gshadow_routes() {
  awk -F: -v gs="$NR_GROUPS" -v u="$NC_USER" 'BEGIN {n = split(gs, g, " "); for (i = 1; i <= n; i++) want[g[i]] = 1}
    ($1 in want) && (($2 != "" && $2 !~ /^[!*]/) || index("," $3 ",", "," u ",")) {print $1}' "$(p /etc/gshadow)" 2>/dev/null
}
# the account's processes that still hold one of NR_GROUPS (by number); a dead one nobody has collected yet (a zombie) still lists its groups, but can do nothing
nr_stale_pids() {
  _ng="$(for _g in $NR_GROUPS; do getent group "$_g" 2>/dev/null | cut -d: -f3; done | tr '\n' ' ')"
  _nu="$(id -u "$NC_USER" 2>/dev/null)"; [ -n "$_nu" ] || return 0
  for _st in "$(p /proc)"/[0-9]*/status; do
    awk -v u="$_nu" -v gs="$_ng" 'BEGIN {n = split(gs, g, " "); for (i = 1; i <= n; i++) bad[g[i]] = 1}
      $1 == "Pid:" {pid = $2} $1 == "Uid:" {mine = ($2 == u)} $1 == "Gid:" || $1 == "Groups:" {for (i = 2; i <= NF; i++) if ($i in bad) hit = 1}
      $1 == "State:" {dead = ($2 == "Z" || $2 == "X")}
      END {if (mine && hit && !dead) print pid}' "$_st" 2>/dev/null || true
  done
}
nr_sudo_closed() { # sudo's own answer
  command -v sudo >/dev/null 2>&1 || return 0
  LC_ALL=C sudo -n -l -U "$NC_USER" 2>&1 | grep -q "^User $NC_USER is not allowed to run sudo"
}

# nr_routes: every way to root the account still has, one line each; nothing when there is none
nr_routes() {
  [ "$(id -u "$NC_USER" 2>/dev/null)" != 0 ] || echo "$NC_USER is uid 0"
  nr_root_locked || echo "root has a password (or no entry in /etc/shadow)"
  _r="$(nr_root_groups)"; [ -z "$_r" ] || echo "$NC_USER is in: $_r"
  nr_sudo_closed || echo "sudo still allows $NC_USER something (sudo -l -U $NC_USER says what)"
  _r="$(nr_polkit_routes "$(nr_groups)" | sort -u | tr '\n' ' ')"; [ -z "$_r" ] || echo "polkit rules name $NC_USER or a group it is in: $_r"
  _r="$(nr_gshadow_routes | tr '\n' ' ')"; [ -z "$_r" ] || echo "a group password or administrator lets $NC_USER into: $_r"
  [ ! -e "$(p /etc/doas.conf)" ] || echo "doas is configured (/etc/doas.conf)"
  ! nr_cloud_init || [ -e "$(p "$NR_CI_DISABLED")" ] || echo "cloud-init is not disabled"
  _r="$(nr_stale_pids | tr '\n' ' ')"; [ -z "$_r" ] || echo "processes of $NC_USER still hold its old groups: $_r"
}

# nr_unmet: what is not in place yet, one line each. Everything that can refuse is here, before the first change.
nr_unmet() {
  id "$NC_USER" >/dev/null 2>&1 || { echo "there is no account $NC_USER"; return 0; }
  # a Control Plane Server whose services run
  _any=0
  for _s in scheduler probe tls-front; do
    _u="nuit-cloud-cp-$_s.service"; [ "$_s" != tls-front ] || _u=nginx.service
    if [ -e "$(cp_dir)/applied-$_s" ]; then
      _any=1
      systemctl is-active --quiet "$_u" 2>/dev/null && systemctl is-enabled --quiet "$_u" 2>/dev/null || echo "the $_s service is not running, or does not start at boot ($_u)"
    elif [ "$_s" != tls-front ] && [ -e "$(cp_unit_file "$_s")" ]; then _any=1; echo "the $_s service was started but not finished (apply the services again)"; fi
  done
  [ "$_any" = 1 ] || echo "none of the platform's own services is set up: this is for a Control Plane Server, after its services"
  # the network it will be reached by, for good
  f_ncs_wired_ok || echo "no wired connection is up"
  f_ncs_address_ok || echo "it does not use its management address (${NCS_MANAGEMENT_ADDRESS:-none given}) permanently"
  f_ncs_wifi_off_ok || echo "Wi-Fi is not off, or its network is still saved"
  _a="$(find "$(p "$ADDR_DIR")" -name armed 2>/dev/null | tr '\n' ' ')"
  [ -z "$_a" ] || echo "a network, SSH or firewall change is still waiting for its confirmation: $_a"
  { [ -f "$(p "$FW_RULES")" ] && fw_loaded && systemctl is-enabled --quiet nuit-cloud-firewall 2>/dev/null; } || echo "the baseline firewall is not loaded, or does not start at boot"
  # the way in that stays
  f_ncs_ssh_ok && [ "$(sshd_effective permitrootlogin)" = no ] || echo "SSH still accepts passwords or root"
  _h="$(login_home)"
  [ -n "$_h" ] && grep -Eq '^[^#]*(ssh-|ecdsa-|sk-)[a-z0-9@.-]+ +AAAA' "$_h/.ssh/authorized_keys" 2>/dev/null || echo "$NC_USER has no SSH key to log in with"
  for _g in $(sshd -T 2>/dev/null | awk 'tolower($1) == "allowgroups" {for (i = 2; i <= NF; i++) print $i}'); do
    ! nr_in "$_g" "$(nr_root_groups)" || echo "SSH admits $NC_USER by the group $_g, which it would leave (AllowGroups)"
  done
  # the agent, the only thing that can change the machine afterwards
  systemctl is-active --quiet nuit-cloud-agent.service 2>/dev/null && systemctl is-enabled --quiet nuit-cloud-agent.service 2>/dev/null || echo "the agent's service is not running, or does not start at boot"
  _sj="$(dirname "$(p "$ADDR_DIR")")/state.json"
  if [ ! -s "$_sj" ]; then echo "the agent's state is not there: the machine is not enrolled"
  elif grep -q '"pendingUpdate"[[:space:]]*:' "$_sj"; then echo "an update of the agent is not confirmed yet"; fi
  # what this feature does not close itself
  nr_root_locked || echo "root has a password: root must be locked (nothing here locks it)"
  ! nr_in "$(id -gn "$NC_USER" 2>/dev/null)" "$NR_GROUPS" || echo "the primary group of $NC_USER is $(id -gn "$NC_USER")"
  if command -v sudo >/dev/null 2>&1; then
    command -v visudo >/dev/null 2>&1 && visudo -c >/dev/null 2>&1 || echo "the sudoers files are not valid as they stand (visudo -c)"
    _r="$(nr_sudoers_strays | tr '\n' ' ')"; [ -z "$_r" ] || echo "other sudoers rules give $NC_USER something: $_r"
  fi
  _r="$(nr_polkit_routes "$(nr_kept_groups)" | sort -u | tr '\n' ' ')"; [ -z "$_r" ] || echo "polkit rules name $NC_USER or a group it keeps: $_r"
  _r="$(nr_gshadow_routes | tr '\n' ' ')"; [ -z "$_r" ] || echo "a group password or administrator lets $NC_USER into: $_r"
  [ ! -e "$(p /etc/doas.conf)" ] || echo "doas is configured (/etc/doas.conf)"
  # restarted since all of it was put in place (a Pi has no clock of its own: btime follows the clock once it is right)
  _bt="$(awk '$1 == "btime" {print $2}' "$(p /proc/stat)" 2>/dev/null)"; _nw=0; _nf=""
  for _f in "$(p "$ADDR_STATIC_FILE")" "$(p /etc/network/interfaces)" "$(p /etc/NetworkManager/system-connections)"/* "$(p /etc/NetworkManager/conf.d)"/* "$(p /etc/netplan)"/* \
    "$(p "$SSH_DROPIN")" "$(p "$FW_RULES")" "$(p "$FW_UNIT")" "$(cp_unit_file scheduler)" "$(cp_unit_file probe)" "$(cp_ngx_conf_file)" "$(cp_ngx_dropin_file)" "$(cp_dir)"/applied-* \
    "$(p "$NR_AGENT_BIN")" "$(p "$NR_AGENT_UNIT")"; do
    [ -f "$_f" ] || continue
    _m="$(stat -c %Y "$_f" 2>/dev/null || stat -f %m "$_f" 2>/dev/null)"; [ -n "$_m" ] || continue
    [ "$_m" -le "$_nw" ] || { _nw="$_m"; _nf="$_f"; }
  done
  printf '%s' "$_bt" | grep -Eq '^[0-9]+$' && [ "$_bt" -gt "$_nw" ] || echo "it has not restarted since it was set up (last changed: ${_nf:-unknown}): restart it, then run this again"
}

f_ncs_no_root_ok() { id "$NC_USER" >/dev/null 2>&1 && [ -z "$(nr_routes)" ]; }
f_ncs_no_root_do() {
  unmet="$(nr_unmet)"
  if [ -n "$unmet" ]; then
    echo "  nothing was changed: the machine is not fully set up, and this cannot be undone" >&2
    printf '%s\n' "$unmet" | sed 's/^/  - /' >&2
    return 3
  fi
  # 1. cloud-init first: its sudoers file goes only if sudo is content without it, and it never runs its first boot again
  cs="$(p "$NR_CI_SUDOERS")"
  if nr_ci_sudoers_ours; then
    keep="$(p "$ADDR_DIR")/90-cloud-init-users.nuit-old"; mkdir -p "$(p "$ADDR_DIR")"
    mv "$cs" "$keep" || return 1
    if command -v visudo >/dev/null 2>&1 && ! visudo -c >/dev/null 2>&1; then mv "$keep" "$cs"; echo "  sudoers is not valid without $NR_CI_SUDOERS, so it was put back and nothing else was changed" >&2; return 1; fi
    rm -f "$keep"
  fi
  if nr_cloud_init && [ ! -e "$(p "$NR_CI_DISABLED")" ]; then
    mkdir -p "$(p /etc/cloud)" && echo "# Written by nuit-cloud (the ncs_no_root feature): the machine is set up; first boot must not run again." >"$(p "$NR_CI_DISABLED")" || return 1
  fi
  # 2. the groups
  left="$(nr_root_groups)"
  for g in $left; do gpasswd -d "$NC_USER" "$g" >/dev/null 2>&1 || { echo "  could not take $NC_USER out of the group $g" >&2; return 1; }; done
  # 3. what still runs with them: its sessions, then anything that outlives them
  if [ -n "$(nr_stale_pids)" ]; then
    loginctl terminate-user "$NC_USER" >/dev/null 2>&1 || true
    for _ in 1 2 3 4 5; do [ -n "$(nr_stale_pids)" ] || break; sleep 1; done
    for pid in $(nr_stale_pids); do kill -KILL "$pid" 2>/dev/null || true; done
    for _ in 1 2 3; do [ -n "$(nr_stale_pids)" ] || break; sleep 1; done
  fi
  # 4. nothing is left
  routes="$(nr_routes)"
  if [ -n "$routes" ]; then echo "  a way to root is left:" >&2; printf '%s\n' "$routes" | sed 's/^/  - /' >&2; return 1; fi
  echo "  $NC_USER can no longer become root (left the groups: ${left:-none}); it still logs in over SSH with its key. Only the agent changes this machine now."
}

# ─── The Ingress Service: the platform's routes in nginx (the nuit-cloud-ingress profile; nuit-cloud/nuit-cloud#184) ──────────────────────
# nginx reads its site files from NCS_INGRESS_CONF_DIR and the routes' certificates from directories below NCS_INGRESS_CERT_ROOT. It is either
# a container (NCS_INGRESS_CONTAINER names it, `nuit-nginx` on a Docker host) or, when NCS_INGRESS_CONTAINER is the word `host`, Debian's own
# nginx package on the machine itself (a Nuit Container Service machine has no Docker). Those three and the revision (NCS_INGRESS_REVISION)
# come from the signed task. For an apply the AGENT has already read the content with its own credential, computed its revision again (it
# must be the signed one) and staged it in a root-only directory on tmpfs (NCS_INGRESS_STAGE: sites.list, sites/<file>, certs.list
# "<n> <dir>", certs/<n>/{fullchain,privkey}.pem). ingress-apply.sh writes it: it backs up our files, writes the certificates and site files
# (each via a temporary file and a rename, owned like the directory it is in), removes the platform's site files that are no longer wanted
# (never anything else), runs `nginx -t` (in the container, or on the machine), puts every previous file back if nginx refuses, and otherwise
# reloads nginx and records the revision. Nothing here prints a certificate or a key; they are only ever copied from the stage. A container
# is checked as running, never started or rebuilt. With `host` the feature keeps the package itself: it installs nginx when it is missing
# (without letting the package start it with Debian's default site), makes the two directories, takes out Debian's default site (its
# default_server would make nginx refuse the platform's own), writes one include file in /etc/nginx/conf.d that names the site directory,
# and enables and starts nginx.
# The agent's own service may not write under /home (ProtectHome=read-only), so the writers run as a transient systemd unit (as ncs_login
# does); without systemd, and in tests, they run directly.
ING_STATE="${NCS_INGRESS_STATE_DIR:-/var/lib/nuit-cloud/ingress}"
ING_INCLUDE=/etc/nginx/conf.d/nuit-cloud-ingress.conf
ING_DEFAULT_SITE=/etc/nginx/sites-enabled/default
ing_path_ok() { # an absolute, clean directory of plain names (as the agent checks it)
  printf '%s' "$1" | grep -Eq '^(/[A-Za-z0-9_-][A-Za-z0-9._-]{0,127})+$' && [ "${#1}" -le 255 ]
}
ing_inputs_ok() {
  printf '%s' "${NCS_INGRESS_REVISION:-}" | grep -Eq '^[0-9a-f]{64}$' || return 1
  printf '%s' "${NCS_INGRESS_CONTAINER:-}" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$' || return 1
  ing_path_ok "${NCS_INGRESS_CONF_DIR:-}" && ing_path_ok "${NCS_INGRESS_CERT_ROOT:-}" || return 1
  case "$NCS_INGRESS_CONF_DIR/" in "$NCS_INGRESS_CERT_ROOT/"*) return 1 ;; esac
  case "$NCS_INGRESS_CERT_ROOT/" in "$NCS_INGRESS_CONF_DIR/"*) return 1 ;; esac
  return 0
}
ing_settings() { printf 'conf-dir=%s\ncert-root=%s\ncontainer=%s\n' "$NCS_INGRESS_CONF_DIR" "$NCS_INGRESS_CERT_ROOT" "$NCS_INGRESS_CONTAINER"; }
ing_host() { [ "$NCS_INGRESS_CONTAINER" = host ]; }
ing_running() {
  if ing_host; then systemctl is-active --quiet nginx; return; fi
  [ "$(docker inspect --format '{{.State.Running}}' "$NCS_INGRESS_CONTAINER" 2>/dev/null)" = true ]
}
# ing_privileged <script> <arg>...: run a writer as a transient systemd unit on a real machine (outside the agent's ProtectHome), else directly
ing_privileged() {
  if [ -z "${ROOT:-}" ] && [ -d /run/systemd/system ] && command -v systemd-run >/dev/null 2>&1; then
    systemd-run --quiet --wait --collect --pipe /bin/sh "$@"
  else
    sh "$@"
  fi
}
ing_include() {
  cat <<INC
# Managed by the nuit-cloud agent (the ncs_ingress feature): the Ingress Service's site files. Changes made here are replaced.
include $NCS_INGRESS_CONF_DIR/*.conf;
INC
}
# Debian's default site is enabled: the package's link to sites-available/default (relative or absolute), and nothing else
ing_default_site_on() {
  l="$(p "$ING_DEFAULT_SITE")"
  [ -L "$l" ] || return 1
  case "$(readlink "$l")" in ../sites-available/default | /etc/nginx/sites-available/default) return 0 ;; esac
  return 1
}
ing_host_base_ok() {
  dpkg -s nginx >/dev/null 2>&1 || return 1
  ing_include | cmp -s - "$(p "$ING_INCLUDE")" || return 1
  ! ing_default_site_on || return 1
  systemctl is-enabled --quiet nginx && systemctl is-active --quiet nginx
}
# the role's base on a machine whose nginx is Debian's: package, directories, no default site, the include file, enabled and started. It
# stays when nginx -t later refuses the site files (only those are put back); ingress-apply.sh reloads (or starts) nginx once nginx -t accepts.
ING_MKDIRS='for d; do
  if [ -L "$d" ] || { [ -e "$d" ] && [ ! -d "$d" ]; }; then echo "  $d is there but is not a directory; the agent writes only into real directories" >&2; exit 1; fi
  [ -d "$d" ] && continue
  mkdir -p "$d" && chmod 755 "$d" || { echo "  could not make $d" >&2; exit 1; }
done'
ing_host_base() {
  if ! dpkg -s nginx >/dev/null 2>&1; then
    net_resolves || return 3
    # the package starts nginx on install, with Debian's default site on port 80: say no to that start (as the control plane's front does)
    rcd="$(p /usr/sbin/policy-rc.d)"; made=0
    if [ ! -e "$rcd" ]; then mkdir -p "$(dirname "$rcd")" && printf '#!/bin/sh\nexit 101\n' >"$rcd" && chmod 755 "$rcd" && made=1; fi
    ib_rc=0; out="$( { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx; } 2>&1)" || ib_rc=$?
    if [ "$made" = 1 ]; then rm -f "$rcd"; fi
    if [ "$ib_rc" != 0 ]; then
      echo "  could not install nginx: $(printf '%s\n' "$out" | grep -v '^[[:space:]]*$' | tail -n 1 | cut -c1-300)" >&2
      return 1
    fi
    echo "  installed Debian's nginx"
  fi
  ing_privileged -c "$ING_MKDIRS" sh "$(p "$NCS_INGRESS_CONF_DIR")" "$(p "$NCS_INGRESS_CERT_ROOT")" || return 1
  l="$(p "$ING_DEFAULT_SITE")"
  if ing_default_site_on; then
    rm -f "$l" || { echo "  could not take out Debian's default site ($ING_DEFAULT_SITE)" >&2; return 1; }
    echo "  Debian's default site is no longer enabled"
  elif [ -e "$l" ] || [ -L "$l" ]; then
    echo "  $ING_DEFAULT_SITE is not Debian's link to its default site, so it was left alone (a default_server in it makes nginx refuse the platform's)"
  fi
  ib_rc=0; ing_include | cp_put "$(p "$ING_INCLUDE")" 644 || ib_rc=$?
  if [ "$ib_rc" = 10 ]; then echo "  $ING_INCLUDE names $NCS_INGRESS_CONF_DIR"
  elif [ "$ib_rc" != 0 ]; then echo "  could not write $ING_INCLUDE" >&2; return 1; fi
  systemctl enable nginx >/dev/null 2>&1 || { echo "  could not enable nginx" >&2; return 1; }
  # an nginx that will not start with the site files it has now is started again once nginx -t accepts the new ones (ingress-apply.sh)
  if ! systemctl is-active --quiet nginx && ! systemctl start nginx >/dev/null 2>&1; then
    echo "  nginx did not start with the site files it has now; it is started again after nginx -t accepts the new ones"
  fi
  return 0
}
ing_staged() {
  [ -n "$1" ] && [ -d "$1" ] && [ "$(cat "$1/revision" 2>/dev/null || true)" = "$NCS_INGRESS_REVISION" ]
}
# in step: the revision and settings recorded, and (host) the base kept and nginx listening exactly where the installed site files say, when
# they name an address (ingress-listens.sh, the check ingress-apply.sh makes after its reload, here once and read-only). A recorded revision
# alone is not enough: another configuration on the machine can make nginx answer on every address, or another one, after the apply. That
# check's one-line reason is said, and the apply then writes the same revision again and fails, naming the culprits, if that does not fix it.
f_ncs_ingress_ok() {
  ing_inputs_ok || return 1
  [ "$(cat "$(p "$ING_STATE")/revision" 2>/dev/null || true)" = "$NCS_INGRESS_REVISION" ] || return 1
  [ "$(cat "$(p "$ING_STATE")/settings" 2>/dev/null || true)" = "$(ing_settings)" ] || return 1
  if ing_host; then
    ing_host_base_ok || return 1
    sh "$here/ingress-listens.sh" check "$(p "$NCS_INGRESS_CONF_DIR")" 1 brief
  else
    ing_running
  fi
}
f_ncs_ingress_do() {
  ing_inputs_ok || { echo "  the task carries no usable ingress settings (revision, confDir, certRoot, container)" >&2; return 1; }
  st="${NCS_INGRESS_STAGE:-}"
  if ing_host; then
    # nothing is installed or changed for a revision the agent has not staged
    ing_staged "$st" || { echo "  the ingress configuration for this revision was not fetched (the agent fetches it when it applies)" >&2; return 1; }
    # an address the site files listen on that is not on the machine yet is MANUAL, before nginx is installed or anything is changed
    ing_rc=0
    sh "$here/ingress-apply.sh" "${ROOT:-}" "$st" "$NCS_INGRESS_CONF_DIR" "$NCS_INGRESS_CERT_ROOT" "$NCS_INGRESS_CONTAINER" "$NCS_INGRESS_REVISION" "$ING_STATE" addresses || ing_rc=$?
    [ "$ing_rc" = 0 ] || { [ "$ing_rc" = 3 ] && return 3; return 1; }
    ing_rc=0; ing_host_base || ing_rc=$?
    [ "$ing_rc" = 0 ] || return "$ing_rc"
  elif ! ing_running; then
    echo "  the nginx container $NCS_INGRESS_CONTAINER is not running: start it (the platform does not start or rebuild it), then apply this again. Nothing was changed." >&2
    return 3
  fi
  ing_staged "$st" || { echo "  the ingress configuration for this revision was not fetched (the agent fetches it when it applies)" >&2; return 1; }
  cp "$here/ingress-apply.sh" "$st/apply.sh" && cp "$here/ingress-listens.sh" "$st/ingress-listens.sh" && chmod 700 "$st/apply.sh" "$st/ingress-listens.sh" || return 1
  ing_rc=0
  ing_privileged "$st/apply.sh" "${ROOT:-}" "$st" "$NCS_INGRESS_CONF_DIR" "$NCS_INGRESS_CERT_ROOT" "$NCS_INGRESS_CONTAINER" "$NCS_INGRESS_REVISION" "$ING_STATE" || ing_rc=$?
  # 3 (an address not on the machine yet) is MANUAL; any other failure is FAILED
  [ "$ing_rc" = 0 ] || { [ "$ing_rc" = 3 ] && return 3; return 1; }
  if ing_host && ! ing_running; then echo "  nginx did not stay up (journalctl -u nginx says why)" >&2; return 1; fi
  case "${NCS_INGRESS_PROBLEMS:-0}" in 0|'') ;; *) echo "  the platform left out ${NCS_INGRESS_PROBLEMS} route(s) it could not render (the portal names them)" ;; esac
  return 0
}

# ─── Docker for the platform's own services, beside the runtime (the nuit-platform-services profile; nuit-cloud/nuit-cloud#251) ─────────
# A Nuit Cloud Server that runs the Nuit Container Service can also run Nuit Platform Services, the platform's own services, in Docker,
# driven by container-management's SSH+Docker connector logged in as the platform's login ($NC_USER). The two share the machine safely only
# as follows (the research on #251, "Docker beside oci-saas"), in this order:
# 1. The runtime's containerd must already run from its own directory (oci_saas_runtime): Debian's docker.io pulls in Debian's containerd
#    (1.7), which ships /usr/bin/containerd, and must never replace the runtime's pinned 2.x. Until then nothing is done. Only Debian's
#    docker.io is used: a machine with Docker CE's packages (docker-ce, containerd.io) is left to a person.
# 2. ip_forward is persisted in /etc/sysctl.d and set before Docker is installed. Docker 26 sets the FORWARD policy to DROP when it is the one
#    that turns ip_forward on (`ip-forward-no-drop` is Docker 28+ only, so it is not used).
# 3. docker.io is installed without the package starting it (policy-rc.d), so Docker first starts with this feature's configuration.
# 4. /etc/docker/daemon.json is this feature's alone: any other content is drift, and the apply keeps a copy (daemon.json.nuit-replaced) and
#    writes its own. The log cap as elsewhere; the default bridge and the address pools in PLATFORM_DOCKER_NET (172.30/16), a range never
#    routed and clear of the pods' 10.89/16, the tenant VLAN 10.20/16, the networks 10.30-10.32 and 10.10.10/24; published ports on
#    127.0.0.1 unless a container names its address; Docker's own iptables rules (not the nftables backend); every container under
#    PSD_SLICE through systemd's cgroup driver; live-restore, so a restart of dockerd leaves the containers running.
# 5. Docker is enabled and started (restarted when daemon.json changed while it ran).
# 6. containerd-ocisaas is restarted once after Docker (re)starts here, so the runtime's firewall.sh, which runs after containerd starts and
#    only when Docker's DOCKER-USER chain exists, adds its ocisaas0 rules there after Docker's. Only containerd restarts: running pods keep
#    running. A drop-in orders containerd-ocisaas after docker.service at boot, so this holds after a reboot too. Afterwards the runtime
#    must be active again and still on its own containerd, or the apply fails.
# Also: PSD_SLICE caps the platform's containers' memory together (MemoryMax from NCS_PLATFORM_DOCKER_MEMORY_MAX, a systemd size such as 6G;
# the agent refuses the profile without it), written before Docker starts; and $NC_USER is in the docker group, so the connector runs
# `docker` without sudo. That is root-equivalent, which the owner accepted (decision 4 on #251).
# Out of scope, decided to be done with every firewall policy together at the end: the host firewall's split of Docker's bridges from the
# pods' (ncs_firewall's FW_BRIDGES still takes docker0 and br-* as container bridges), DOCKER-USER rules that drop traffic to the platform
# services network that did not arrive on its VLAN, and pods' path to platform containers.
PSD_SLICE=nuit-platform-services.slice
PSD_SLICE_FILE="/etc/systemd/system/$PSD_SLICE"
PSD_SYSCTL=/etc/sysctl.d/60-nuit-cloud-ip-forward.conf
PSD_DAEMON=/etc/docker/daemon.json
PSD_DROPIN=/etc/systemd/system/containerd-ocisaas.service.d/30-nuit-after-docker.conf
# the default bridge and the address pools, inside PLATFORM_DOCKER_NET (a /16, defined once beside ncs_platform_vlan, which throws it in
# table 132): its first /24 for the bridge, its upper half for the pools
PSD_NET16="${PLATFORM_DOCKER_NET%.0.0/16}"
PSD_BIP="$PSD_NET16.0.1/24"
PSD_POOL="$PSD_NET16.128.0/17"
PSD_POD_BRIDGE=ocisaas0
PSD_MANAGED='Managed by the nuit-cloud agent (ncs_platform_docker, nuit-cloud/nuit-cloud#251)'

# psd_bytes <size>: a systemd size (a whole number, then K, M, G or T, powers of 1024) in bytes, as `systemctl show` prints MemoryMax
psd_bytes() { printf '%s' "$1" | awk '{n = $0; m = 1; s = substr(n, length(n)); if (s ~ /[KMGT]/) {n = substr(n, 1, length(n) - 1); m = 1024 ^ index("KMGT", s)} printf "%.0f\n", n * m}'; }
# the memory cap as the agent checks it: a systemd size of at least 256M
psd_inputs_ok() {
  printf '%s' "${NCS_PLATFORM_DOCKER_MEMORY_MAX:-}" | grep -Eq '^[1-9][0-9]{0,14}[KMGT]?$' || return 1
  [ "$(psd_bytes "$NCS_PLATFORM_DOCKER_MEMORY_MAX" | awk '{print ($0 >= 268435456)}')" = 1 ]
}
psd_sysctl() { printf '# %s: Docker never sets FORWARD to DROP when ip_forward is on before it starts.\nnet.ipv4.ip_forward = 1\n' "$PSD_MANAGED"; }
psd_slice() {
  printf '# %s: the platform'"'"'s containers in Docker, their memory capped together.\n' "$PSD_MANAGED"
  printf '[Unit]\nDescription=Nuit Platform Services (the platform'"'"'s own containers in Docker)\n\n[Slice]\nMemoryAccounting=yes\nMemoryMax=%s\n' "$NCS_PLATFORM_DOCKER_MEMORY_MAX"
}
psd_dropin() { printf '# %s: the runtime'"'"'s firewall.sh adds its DOCKER-USER rules after Docker'"'"'s.\n[Unit]\nAfter=docker.service\n' "$PSD_MANAGED"; }
psd_daemon_json() {
  cat <<JSON
{
  "log-driver": "json-file",
  "log-opts": { "max-size": "$LOG_MAX_SIZE", "max-file": "$LOG_MAX_FILE" },
  "bip": "$PSD_BIP",
  "default-address-pools": [ { "base": "$PSD_POOL", "size": 24 } ],
  "ip": "127.0.0.1",
  "iptables": true,
  "exec-opts": [ "native.cgroupdriver=systemd" ],
  "cgroup-parent": "$PSD_SLICE",
  "live-restore": true
}
JSON
}
# psd_same <file> <render function>: the file is exactly what the function writes
psd_same() { _ps_f="$(p "$1")"; [ -f "$_ps_f" ] && "$2" | cmp -s - "$_ps_f"; }
psd_forwarding() { [ "$(cat "$(p /proc/sys/net/ipv4/ip_forward)" 2>/dev/null)" = 1 ]; }
# the slice's MemoryMax as systemd holds it now (the file read by a daemon-reload), when systemd says a number
psd_memmax_live_ok() {
  _pm="$(systemctl show -p MemoryMax --value "$PSD_SLICE" 2>/dev/null)" || _pm=
  case "$_pm" in '' ) return 0 ;; *[!0-9]*) return 1 ;; esac
  [ "$_pm" = "$(psd_bytes "$NCS_PLATFORM_DOCKER_MEMORY_MAX")" ]
}
# the runtime's two rules in Docker's DOCKER-USER chain (firewall.sh's, oci-saas packaging/dedicated); a machine with no iptables has neither
psd_docker_user_ok() {
  command -v iptables >/dev/null 2>&1 || return 0
  iptables -w 5 -nL DOCKER-USER >/dev/null 2>&1 || return 1
  for _pd in -i -o; do iptables -w 5 -C DOCKER-USER "$_pd" "$PSD_POD_BRIDGE" -j ACCEPT >/dev/null 2>&1 || return 1; done
}
# psd_foreign -> a Docker CE package installed here, or nothing
psd_foreign() { for _pk in docker-ce containerd.io; do if dpkg -s "$_pk" >/dev/null 2>&1; then echo "$_pk"; return 0; fi; done; }
# psd_runtime_ready: the runtime is running, and from its own containerd; says why not
psd_runtime_ready() {
  if ! ocisaas_running; then
    echo "  the Nuit Container Service runtime is not running here: this profile adds Docker beside it, so apply nuit-container-service first" >&2; return 1
  fi
  _pw="$(ocisaas_containerd_why)"
  [ -n "$_pw" ] || return 0
  echo "  refused: the runtime's containerd is not in its own directory yet ($_pw), and Docker's containerd package would replace it. Apply nuit-container-service first: it moves the runtime's containerd to $OCISAAS_CONTAINERD_DIR. Nothing was changed" >&2
  return 1
}

f_ncs_platform_docker_ok() {
  psd_inputs_ok || { echo "  the platform's memory cap for its containers (NCS_PLATFORM_DOCKER_MEMORY_MAX) was not given, or is not a size of at least 256M" >&2; return 1; }
  psd_runtime_ready || return 1
  _pf="$(psd_foreign)"; [ -z "$_pf" ] || { echo "  Docker CE's $_pf is installed here: this profile uses Debian's docker.io only" >&2; return 1; }
  _pok=0
  { psd_same "$PSD_SYSCTL" psd_sysctl && psd_forwarding; } || { echo "  ip_forward is not on, or not persisted in $PSD_SYSCTL" >&2; _pok=1; }
  { psd_same "$PSD_SLICE_FILE" psd_slice && psd_memmax_live_ok; } || { echo "  $PSD_SLICE is not capped at MemoryMax=$NCS_PLATFORM_DOCKER_MEMORY_MAX" >&2; _pok=1; }
  psd_same "$PSD_DROPIN" psd_dropin || { echo "  containerd-ocisaas is not ordered after docker.service ($PSD_DROPIN)" >&2; _pok=1; }
  dpkg -s docker.io >/dev/null 2>&1 || { echo "  Debian's docker.io is not installed" >&2; _pok=1; }
  if [ -e "$(p "$PSD_DAEMON")" ] && ! psd_same "$PSD_DAEMON" psd_daemon_json; then
    echo "  $PSD_DAEMON differs from this profile's (the profile owns it): applying it replaces the file, keeping a copy as $PSD_DAEMON.nuit-replaced, and restarts Docker" >&2; _pok=1
  elif [ ! -e "$(p "$PSD_DAEMON")" ]; then echo "  $PSD_DAEMON is missing" >&2; _pok=1; fi
  { systemctl is-enabled --quiet docker && systemctl is-active --quiet docker; } || { echo "  docker is not enabled and running" >&2; _pok=1; }
  f_docker_group_ok || { echo "  $NC_USER is not in the docker group" >&2; _pok=1; }
  if [ "$_pok" = 0 ] && ! psd_docker_user_ok; then echo "  the runtime's rules for $PSD_POD_BRIDGE are not in Docker's DOCKER-USER chain: applying this restarts containerd-ocisaas (running pods keep running)" >&2; _pok=1; fi
  return "$_pok"
}

f_ncs_platform_docker_do() {
  psd_inputs_ok || { echo "  the platform's memory cap for its containers was not given, or is not a size of at least 256M: apply this profile from the portal, which gives it" >&2; return 3; }
  # 1. the runtime's containerd in its own directory, and no Docker CE
  psd_runtime_ready || return 3
  _pf="$(psd_foreign)"; [ -z "$_pf" ] || { echo "  Docker CE's $_pf is installed here: this profile uses Debian's docker.io only, so a person has to remove Docker CE first. Nothing was changed" >&2; return 3; }
  id "$NC_USER" >/dev/null 2>&1 || { echo "  the platform's login $NC_USER does not exist here" >&2; return 3; }
  # 2. ip_forward, persisted and on, before Docker exists
  _prc=0; psd_sysctl | cp_put "$(p "$PSD_SYSCTL")" 644 || _prc=$?
  [ "$_prc" = 0 ] || [ "$_prc" = 10 ] || { echo "  could not write $PSD_SYSCTL" >&2; return 1; }
  psd_forwarding || sysctl -q -w net.ipv4.ip_forward=1 >/dev/null || { echo "  could not turn ip_forward on" >&2; return 1; }
  # the slice and the boot order, before Docker can start a container
  _preload=0
  for _pu in "$PSD_SLICE_FILE:psd_slice" "$PSD_DROPIN:psd_dropin"; do
    _prc=0; "${_pu#*:}" | cp_put "$(p "${_pu%%:*}")" 644 || _prc=$?
    case "$_prc" in 0) ;; 10) _preload=1 ;; *) echo "  could not write ${_pu%%:*}" >&2; return 1 ;; esac
  done
  if [ "$_preload" = 1 ] || ! psd_memmax_live_ok; then systemctl daemon-reload || return 1; fi
  # 3. Debian's docker.io, which must not start before its configuration is written
  if ! dpkg -s docker.io >/dev/null 2>&1; then
    net_resolves || return 3
    rcd="$(p /usr/sbin/policy-rc.d)"; made=0
    if [ ! -e "$rcd" ]; then mkdir -p "$(dirname "$rcd")" && printf '#!/bin/sh\nexit 101\n' >"$rcd" && chmod 755 "$rcd" && made=1; fi
    _prc=0; _pout="$( { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io; } 2>&1)" || _prc=$?
    if [ "$made" = 1 ]; then rm -f "$rcd"; fi
    if [ "$_prc" != 0 ]; then echo "  could not install docker.io: $(printf '%s\n' "$_pout" | grep -v '^[[:space:]]*$' | tail -n 1 | cut -c1-300)" >&2; return 1; fi
    echo "  installed Debian's docker.io"
    _pw="$(ocisaas_containerd_why)"
    [ -z "$_pw" ] || { echo "  after docker.io was installed the runtime's containerd is not what it was: $_pw. Docker was not started" >&2; return 1; }
  fi
  # 4. daemon.json, this feature's alone; checked by dockerd before it is put in place, when it can (--validate, Docker 23 and later)
  _pchanged=0
  if ! psd_same "$PSD_DAEMON" psd_daemon_json; then
    _pj="$(p "$PSD_DAEMON")"; mkdir -p "$(dirname "$_pj")"
    psd_daemon_json >"$_pj.nuit-new" || { rm -f "$_pj.nuit-new"; return 1; }
    if command -v dockerd >/dev/null 2>&1 && dockerd --help 2>/dev/null | grep -q -- '--validate' && ! _pout="$(dockerd --validate --config-file "$_pj.nuit-new" 2>&1)"; then
      rm -f "$_pj.nuit-new"; echo "  dockerd does not accept the configuration: $(printf '%s\n' "$_pout" | tail -n 1 | cut -c1-300)" >&2; return 1
    fi
    if [ -e "$_pj" ]; then cp -p "$_pj" "$_pj.nuit-replaced" && echo "  $PSD_DAEMON was replaced; what it held is kept in $PSD_DAEMON.nuit-replaced"; fi
    chmod 644 "$_pj.nuit-new" && mv "$_pj.nuit-new" "$_pj" || return 1
    _pchanged=1
  fi
  # 5. Docker on, with that configuration
  _pstarted=0
  systemctl enable docker >/dev/null 2>&1 || { echo "  could not enable docker" >&2; return 1; }
  if ! systemctl is-active --quiet docker; then
    systemctl start docker || { echo "  docker did not start (journalctl -u docker)" >&2; return 1; }
    _pstarted=1
  elif [ "$_pchanged" = 1 ]; then
    echo "  restarting docker for its new configuration (live-restore keeps its containers running; a changed bridge, pool or cgroup parent applies to new networks and containers)"
    systemctl restart docker || { echo "  docker did not restart (journalctl -u docker)" >&2; return 1; }
    _pstarted=1
  fi
  # the platform's login drives docker without sudo
  f_docker_group_ok || usermod -aG docker "$NC_USER" || { echo "  could not add $NC_USER to the docker group" >&2; return 1; }
  # 6. the runtime's DOCKER-USER rules after Docker's: containerd-ocisaas restarted once
  if [ "$_pstarted" = 1 ] || ! psd_docker_user_ok; then
    echo "  restarting containerd-ocisaas so its firewall rules follow Docker's: only containerd restarts, running pods keep running"
    systemctl restart containerd-ocisaas
    ocisaas_runtime_up || { echo "  containerd-ocisaas did not come back after the restart (journalctl -u containerd-ocisaas)" >&2; return 1; }
  fi
  _pw="$(ocisaas_containerd_why)"
  [ -z "$_pw" ] || { echo "  the runtime's containerd is no longer its own: $_pw" >&2; return 1; }
  psd_docker_user_ok || { echo "  the runtime's rules for $PSD_POD_BRIDGE are still not in Docker's DOCKER-USER chain (its firewall.sh, run when containerd-ocisaas starts)" >&2; return 1; }
  return 0
}
