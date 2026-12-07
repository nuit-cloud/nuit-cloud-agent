# Docker for Nuit Platform Services (the platform's own services) on a Nuit Cloud Server that also runs the Nuit Container Service
# (nuit-cloud/nuit-cloud#251): Debian's docker.io beside the runtime, with a configuration that keeps the two apart (its own containerd,
# ip_forward persisted first, daemon.json owned by the agent, the containers' memory capped in a slice of their own) and the platform's
# login in the docker group. Its own profile, never part of a base, applied on purpose from the portal with the memory cap in the signed
# task (the agent passes it as NCS_PLATFORM_DOCKER_MEMORY_MAX; without it the profile does nothing). Refused until the runtime's
# containerd runs from its own directory. See `ncs_platform_docker` in features.sh.
PROFILE_FEATURES="ncs_platform_docker"
