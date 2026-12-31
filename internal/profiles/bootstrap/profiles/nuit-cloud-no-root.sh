# The last set-up step of a Control Plane Server: the platform's login can no longer become root by any route, so nobody can. Only the agent
# (root, from systemd) changes the machine afterwards, and the repair for one the platform cannot reach is to reinstall it. Refused, with
# nothing changed, until the machine is fully set up and has restarted since. No override, no undo. See `ncs_no_root` in features.sh.
PROFILE_FEATURES="ncs_no_root"
