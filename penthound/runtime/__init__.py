import threading

from penthound.config import Config

from .runtime import AbstractRuntime


class SandboxInitializationError(Exception):
    """Raised when sandbox initialization fails (e.g., Docker issues)."""

    def __init__(self, message: str, details: str | None = None):
        super().__init__(message)
        self.message = message
        self.details = details


class SandboxUnavailableError(Exception):
    """Raised when the sandbox container/pod or tool server is no longer reachable."""

    DEFAULT_MESSAGE = (
        "Sandbox is no longer reachable (container/pod terminated or tool server down)."
    )

    def __init__(self, message: str | None = None):
        self.message = message or self.DEFAULT_MESSAGE
        super().__init__(self.message)


_DEFAULT_RUNTIME_KEY = "__default__"

_runtimes: dict[str, AbstractRuntime] = {}
_runtimes_lock = threading.Lock()


def _resolve_scan_key(scan_id: str | None) -> str:
    if scan_id is not None:
        return scan_id

    from penthound.tools.context import get_current_scan_id

    return get_current_scan_id() or _DEFAULT_RUNTIME_KEY


def _create_runtime() -> AbstractRuntime:
    runtime_backend = Config.get("penthound_runtime_backend")

    if runtime_backend == "docker":
        from .docker_runtime import DockerRuntime

        return DockerRuntime()

    if runtime_backend == "kubernetes":
        from .kubernetes_runtime import KubernetesRuntime

        return KubernetesRuntime()

    raise ValueError(
        f"Unsupported runtime backend: {runtime_backend}. "
        "Supported values: 'docker', 'kubernetes'."
    )


def get_runtime(scan_id: str | None = None) -> AbstractRuntime:
    """Return the runtime for a scan, creating one per scan on first use.

    ``scan_id`` is resolved from the argument, then the ``current_scan_id``
    ContextVar, falling back to a shared default key. Each scan gets its own
    runtime instance so concurrent scans do not clobber each other's sandbox
    state (container/pod, ports, tokens).
    """
    key = _resolve_scan_key(scan_id)

    with _runtimes_lock:
        runtime = _runtimes.get(key)
        if runtime is not None:
            return runtime

    # Create outside the lock (constructor may do blocking I/O), then store.
    runtime = _create_runtime()
    with _runtimes_lock:
        existing = _runtimes.get(key)
        if existing is not None:
            return existing
        _runtimes[key] = runtime
        return runtime


def has_live_sandbox(scan_id: str) -> bool:
    """True if this scan's sandbox (pod/container) is still alive and reusable.

    Backend-dispatched probe used by scan resume at startup. Never creates a
    sandbox and never raises — returns False on any error so the caller falls
    back to failing the interrupted scan.
    """
    backend = Config.get("penthound_runtime_backend") or "docker"
    try:
        if backend == "docker":
            from .docker_runtime import DockerRuntime

            return DockerRuntime.has_live_sandbox(scan_id)
        if backend == "kubernetes":
            from .kubernetes_runtime import KubernetesRuntime

            return KubernetesRuntime.has_live_sandbox(scan_id)
    except Exception:  # noqa: BLE001
        return False
    return False


def cleanup_runtime(scan_id: str | None = None) -> None:
    """Tear down the runtime for a single scan (leaving other scans intact)."""
    key = _resolve_scan_key(scan_id)

    with _runtimes_lock:
        runtime = _runtimes.pop(key, None)

    if runtime is not None:
        runtime.cleanup()


def cleanup_all_runtimes() -> None:
    """Tear down every runtime (e.g. on process shutdown)."""
    with _runtimes_lock:
        runtimes = list(_runtimes.values())
        _runtimes.clear()

    for runtime in runtimes:
        runtime.cleanup()


__all__ = [
    "AbstractRuntime",
    "SandboxInitializationError",
    "SandboxUnavailableError",
    "cleanup_all_runtimes",
    "cleanup_runtime",
    "get_runtime",
    "has_live_sandbox",
]
