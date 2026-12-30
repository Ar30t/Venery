"""Shared runtime constants."""

from penthound.config import Config


HOST_GATEWAY_HOSTNAME = "host.docker.internal"
TOOL_SERVER_PORT = 48081
CAIDO_PORT = 48080


def get_host_gateway_hostname() -> str:
    backend = Config.get("penthound_runtime_backend") or "docker"
    if backend == "kubernetes":
        return Config.get("penthound_k8s_host_gateway") or HOST_GATEWAY_HOSTNAME
    return HOST_GATEWAY_HOSTNAME
