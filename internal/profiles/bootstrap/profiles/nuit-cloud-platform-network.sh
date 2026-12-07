# Puts the machine on the platform services network (nuit-cloud/nuit-cloud#251): a second VLAN, beside the tenant VLAN, with a static
# address of its own, its own routing table and its own mark, and no pod rules. Its own profile, never part of a base, applied on purpose
# from the portal with the network's id, address, prefix and gateway in the signed task (the agent passes them as NCS_PSN_ID,
# NCS_PSN_ADDRESS, NCS_PSN_PREFIX and NCS_PSN_GATEWAY; without them the profile does nothing). See `ncs_platform_vlan` in features.sh.
# The VLAN is assumed to be carried to the machine's port (tagged) already: that is a decision about the network made elsewhere.
PROFILE_FEATURES="ncs_platform_vlan"
