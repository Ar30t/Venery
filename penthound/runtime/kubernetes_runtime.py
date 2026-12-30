"""Kubernetes-native sandbox runtime: one Pod + Service per scan."""

from __future__ import annotations

import contextlib
import io
import logging
import re
import secrets
import tarfile
import time
from pathlib import Path
from typing import Any, cast

import httpx

from penthound.config import Config

from . import SandboxInitializationError
from .connector_wg import build_connector_wg
from .constants import CAIDO_PORT, HOST_GATEWAY_HOSTNAME, TOOL_SERVER_PORT
from .runtime import AbstractRuntime, SandboxInfo


logger = logging.getLogger(__name__)

POD_LABEL = "app.kubernetes.io/component"
POD_LABEL_VALUE = "penthound-sandbox"
SCAN_LABEL = "penthound-scan-id"
MANAGED_BY_LABEL = "app.kubernetes.io/managed-by"
MANAGED_BY_VALUE = "penthound"

# Source tar is streamed into the sandbox over the exec WebSocket in frames this
# size. Writing a whole multi-megabyte repo as one frame (and never reading the
# return channel) backs the socket up until the apiserver drops it — the
# "socket is already closed" failure on large repos. Small, pumped chunks fix it.
STDIN_CHUNK_BYTES = 256 * 1024


def _require_kubernetes() -> Any:
    try:
        from kubernetes import client, config
        from kubernetes.client.rest import ApiException
    except ImportError as e:
        raise SandboxInitializationError(
            "Kubernetes client not installed",
            "Install with: uv sync --extra kubernetes",
        ) from e
    return client, config, ApiException


def _sanitize_k8s_name(scan_id: str) -> str:
    base = re.sub(r"[^a-z0-9-]", "-", scan_id.lower()).strip("-")
    name = f"penthound-scan-{base}" if base else "penthound-scan"
    return name[:63].rstrip("-")


def _parse_node_selector(raw: str | None) -> dict[str, str] | None:
    """Parse a 'key=value[,key=value...]' string into a nodeSelector dict.

    Returns None when unset/empty so the pod spec omits nodeSelector entirely.
    """
    if not raw:
        return None
    selector: dict[str, str] = {}
    for pair in raw.split(","):
        key, sep, value = pair.strip().partition("=")
        key = key.strip()
        if key and sep:
            selector[key] = value.strip()
    return selector or None


class KubernetesRuntime(AbstractRuntime):
    def __init__(self) -> None:
        client_mod, config_mod, self._api_exception = _require_kubernetes()
        self._client_mod = client_mod

        try:
            config_mod.load_incluster_config()
        except config_mod.ConfigException:
            try:
                config_mod.load_kube_config()
            except config_mod.ConfigException as e:
                raise SandboxInitializationError(
                    "Kubernetes is not available",
                    "Run in-cluster or configure kubeconfig for API access.",
                ) from e

        self._core = client_mod.CoreV1Api()
        self._namespace = Config.get("penthound_k8s_namespace") or _in_cluster_namespace()
        self._sandbox_sa = Config.get("penthound_k8s_sandbox_service_account")
        self._host_gateway_ip = Config.get("penthound_k8s_host_gateway_ip")
        self._pod_grace = int(Config.get("penthound_k8s_pod_termination_grace") or "30")
        self._node_selector = _parse_node_selector(Config.get("penthound_k8s_node_selector"))

        self._scan_pod_name: str | None = None
        self._scan_service_name: str | None = None
        self._tool_server_token: str | None = None
        self._scan_id: str | None = None
        self._connector_id: str | None = None  # cross-account relay
        self._connector_wg: Any = None  # ConnectorWG for the current sandbox, if any

    @staticmethod
    def verify_available() -> None:
        runtime = KubernetesRuntime()
        try:
            runtime._core.list_namespaced_pod(
                namespace=runtime._namespace,
                limit=1,
            )
        except runtime._api_exception as e:
            raise RuntimeError(f"Kubernetes API unavailable: {e.reason}") from e

    @staticmethod
    def has_live_sandbox(scan_id: str) -> bool:
        """True if a sandbox pod for this scan is still Running/Pending.

        Used at startup to decide whether an interrupted scan can be resumed
        (its sandbox survived the control-plane restart) or must be failed.
        Probe only — never creates a pod. Reuses the label lookup from
        ``_get_or_create_pod``.
        """
        try:
            runtime = KubernetesRuntime()
            pods = runtime._core.list_namespaced_pod(
                namespace=runtime._namespace,
                label_selector=f"{SCAN_LABEL}={scan_id}",
            )
        except Exception:  # noqa: BLE001
            return False
        # A pod mid-deletion keeps phase=Running until the grace period expires; its
        # deletion_timestamp is set. Treat it as NOT live so we don't try to resume
        # onto a doomed sandbox.
        return any(
            pod.status
            and pod.status.phase in ("Running", "Pending")
            and (pod.metadata is None or pod.metadata.deletion_timestamp is None)
            for pod in pods.items
        )

    def _get_scan_id(self, agent_id: str) -> str:
        try:
            from penthound.tools.context import get_current_scan_id

            scan_id = get_current_scan_id()
            if scan_id:
                return scan_id
        except ImportError:
            pass
        try:
            from penthound.telemetry.tracer import get_global_tracer

            tracer = get_global_tracer()
            if tracer and tracer.scan_config:
                return str(tracer.scan_config.get("scan_id", "default-scan"))
        except (ImportError, AttributeError):
            pass
        return f"scan-{agent_id.split('-', maxsplit=1)[0]}"

    def _resource_names(self, scan_id: str) -> tuple[str, str]:
        name = _sanitize_k8s_name(scan_id)
        return name, name

    def _tool_server_url(self, service_name: str) -> str:
        return f"http://{service_name}.{self._namespace}.svc.cluster.local:{TOOL_SERVER_PORT}"

    def _wait_for_tool_server(self, health_url: str, max_retries: int = 30, timeout: int = 5) -> None:
        time.sleep(5)
        for attempt in range(max_retries):
            try:
                with httpx.Client(trust_env=False, timeout=timeout) as client:
                    response = client.get(health_url)
                    if response.status_code == 200:
                        data = response.json()
                        if data.get("status") == "healthy":
                            return
            except (httpx.ConnectError, httpx.TimeoutException, httpx.RequestError):
                pass
            time.sleep(min(2**attempt * 0.5, 5))

        raise SandboxInitializationError(
            "Tool server failed to start",
            "Sandbox Pod initialization timed out. Check Pod events and image pull.",
        )

    def _delete_existing(
        self,
        pod_name: str,
        service_name: str,
        *,
        grace_period_seconds: int = 0,
    ) -> None:
        with contextlib.suppress(self._api_exception):
            self._core.delete_namespaced_pod(
                name=pod_name,
                namespace=self._namespace,
                grace_period_seconds=grace_period_seconds,
                propagation_policy="Foreground",
            )
        with contextlib.suppress(self._api_exception):
            self._core.delete_namespaced_service(
                name=service_name,
                namespace=self._namespace,
            )
        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                self._core.read_namespaced_pod(name=pod_name, namespace=self._namespace)
            except self._api_exception as e:
                if e.status == 404:
                    break
            time.sleep(1)

    def _program_hub_peer(self, public_key: str, overlay_ip: str) -> None:
        """Best-effort: register this sandbox as a WireGuard peer on the hub pod.

        Needs a deployed ``penthound-hub`` in the same namespace; if absent, logs and
        returns (the tunnel simply won't establish). A hub-side reconciler that watches
        the connector registry could replace this exec later.
        """
        try:
            pods = self._core.list_namespaced_pod(
                namespace=self._namespace,
                label_selector="app.kubernetes.io/name=penthound-hub",
            )
            if not pods.items:
                logger.warning(
                    "connector: no penthound-hub pod in %s — sandbox tunnel won't establish",
                    self._namespace,
                )
                return
            from kubernetes.stream import stream

            stream(
                self._core.connect_get_namespaced_pod_exec,
                pods.items[0].metadata.name,
                self._namespace,
                container="wireguard",
                command=["wg", "set", "wg0", "peer", public_key,
                         "allowed-ips", f"{overlay_ip}/32"],
                stderr=True, stdin=False, stdout=True, tty=False,
            )
            logger.info("connector: programmed hub peer %s… (%s/32)", public_key[:12], overlay_ip)
        except Exception:  # noqa: BLE001 — best-effort; a failed peer just means no tunnel
            logger.warning("connector: failed to program hub peer", exc_info=True)

    def _build_pod_spec(
        self,
        pod_name: str,
        scan_id: str,
        image_name: str,
        token: str,
    ) -> Any:
        client = self._client_mod
        execution_timeout = Config.get("penthound_sandbox_execution_timeout") or "120"
        host_gateway = Config.get("penthound_k8s_host_gateway") or HOST_GATEWAY_HOSTNAME

        env = [
            client.V1EnvVar(name="PYTHONUNBUFFERED", value="1"),
            client.V1EnvVar(name="TOOL_SERVER_PORT", value=str(TOOL_SERVER_PORT)),
            client.V1EnvVar(name="TOOL_SERVER_TOKEN", value=token),
            client.V1EnvVar(
                name="PENTHOUND_SANDBOX_EXECUTION_TIMEOUT",
                value=str(execution_timeout),
            ),
            client.V1EnvVar(name="HOST_GATEWAY", value=host_gateway),
        ]
        # Cross-account relay: the entrypoint reads these to bring up wg0 (kernel WG,
        # NET_ADMIN already granted below). No-op env when no connector is selected.
        # getattr guard: some tests build the spec via object.__new__ (no __init__).
        connector_wg = getattr(self, "_connector_wg", None)
        if connector_wg is not None:
            env.extend(
                client.V1EnvVar(name=k, value=v)
                for k, v in connector_wg.env.items()
            )

        host_aliases = None
        if self._host_gateway_ip:
            host_aliases = [
                client.V1HostAlias(
                    ip=self._host_gateway_ip,
                    hostnames=[host_gateway, "host.docker.internal"],
                )
            ]

        security_context = client.V1SecurityContext(
            capabilities=client.V1Capabilities(add=["NET_ADMIN", "NET_RAW"]),
        )
        # Probe the tool server's unauthenticated /health so the pod's liveness is
        # tied to the *tool server*, not just the entrypoint/Caido. Without this a
        # crashed tool server leaves a zombie pod stuck in Running (Caido keeps PID 1
        # alive) that the web side sees as reachable — producing "sandbox lost but
        # still running". With restart_policy=Never a liveness failure kills the
        # container and flips the pod to Failed: an honest, detectable signal.
        health_probe_action = client.V1HTTPGetAction(
            path="/health", port=TOOL_SERVER_PORT
        )
        # startupProbe gives the entrypoint (Caido bring-up + tool server launch)
        # up to ~150s before liveness starts, so slow boots aren't killed.
        startup_probe = client.V1Probe(
            http_get=health_probe_action,
            period_seconds=5,
            failure_threshold=30,
            timeout_seconds=3,
        )
        liveness_probe = client.V1Probe(
            http_get=health_probe_action,
            period_seconds=15,
            failure_threshold=3,
            timeout_seconds=5,
        )
        container = client.V1Container(
            name="sandbox",
            image=image_name,
            # Pass "sleep infinity" as args (Docker CMD), NOT command (Docker
            # ENTRYPOINT). Setting `command` here would override the image's
            # docker-entrypoint.sh, which is what starts Caido + the tool server;
            # the pod would then run as an empty shell with nothing on the tool
            # server port. `args` preserves the entrypoint, which ends in
            # `exec "$@"` to run this sleep.
            args=["sleep", "infinity"],
            env=env,
            ports=[
                client.V1ContainerPort(container_port=TOOL_SERVER_PORT, name="tool-server"),
                client.V1ContainerPort(container_port=CAIDO_PORT, name="caido"),
            ],
            security_context=security_context,
            startup_probe=startup_probe,
            liveness_probe=liveness_probe,
            tty=True,
        )

        pod_spec = client.V1PodSpec(
            containers=[container],
            restart_policy="Never",
            hostname=pod_name,
            host_aliases=host_aliases,
        )
        if self._sandbox_sa:
            pod_spec.service_account_name = self._sandbox_sa
        if self._node_selector:
            pod_spec.node_selector = self._node_selector

        return client.V1Pod(
            api_version="v1",
            kind="Pod",
            metadata=client.V1ObjectMeta(
                name=pod_name,
                labels={
                    SCAN_LABEL: scan_id,
                    POD_LABEL: POD_LABEL_VALUE,
                    MANAGED_BY_LABEL: MANAGED_BY_VALUE,
                },
            ),
            spec=pod_spec,
        )

    def _build_service(self, service_name: str, scan_id: str, pod_name: str, pod_uid: str) -> Any:
        client = self._client_mod
        return client.V1Service(
            api_version="v1",
            kind="Service",
            metadata=client.V1ObjectMeta(
                name=service_name,
                labels={
                    SCAN_LABEL: scan_id,
                    POD_LABEL: POD_LABEL_VALUE,
                    MANAGED_BY_LABEL: MANAGED_BY_VALUE,
                },
                # Tie the Service's lifecycle to the Pod so Kubernetes garbage-collects
                # it whenever the Pod goes away — including paths that never reach
                # cleanup() (control-plane restart, node scale-down, eviction, OOM).
                owner_references=[
                    client.V1OwnerReference(
                        api_version="v1",
                        kind="Pod",
                        name=pod_name,
                        uid=pod_uid,
                        controller=True,
                        block_owner_deletion=False,
                    ),
                ],
            ),
            spec=client.V1ServiceSpec(
                selector={SCAN_LABEL: scan_id, POD_LABEL: POD_LABEL_VALUE},
                ports=[
                    client.V1ServicePort(
                        name="tool-server",
                        port=TOOL_SERVER_PORT,
                        target_port=TOOL_SERVER_PORT,
                    ),
                    client.V1ServicePort(
                        name="caido",
                        port=CAIDO_PORT,
                        target_port=CAIDO_PORT,
                    ),
                ],
            ),
        )

    def _wait_for_pod_running(self, pod_name: str, timeout: int = 300) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            pod = self._core.read_namespaced_pod(name=pod_name, namespace=self._namespace)
            phase = pod.status.phase
            if phase == "Running":
                return
            if phase == "Failed":
                raise SandboxInitializationError(
                    "Sandbox Pod failed",
                    pod.status.message or "See kubectl describe pod.",
                )
            time.sleep(2)
        raise SandboxInitializationError(
            "Sandbox Pod did not become ready",
            f"Pod {pod_name} not Running within {timeout}s.",
        )

    def _create_pod_and_service(self, scan_id: str) -> tuple[str, str]:
        image_name = Config.get("penthound_image")
        if not image_name:
            raise ValueError("PENTHOUND_IMAGE must be configured")

        pod_name, service_name = self._resource_names(scan_id)
        self._delete_existing(pod_name, service_name)

        token = secrets.token_urlsafe(32)
        self._tool_server_token = token

        try:
            created_pod = self._core.create_namespaced_pod(
                namespace=self._namespace,
                body=self._build_pod_spec(pod_name, scan_id, image_name, token),
            )
            self._core.create_namespaced_service(
                namespace=self._namespace,
                body=self._build_service(
                    service_name, scan_id, pod_name, created_pod.metadata.uid,
                ),
            )
        except self._api_exception as e:
            self._delete_existing(pod_name, service_name)
            raise SandboxInitializationError(
                "Failed to create sandbox Pod",
                e.body or str(e),
            ) from e

        self._wait_for_pod_running(pod_name)
        health_url = f"{self._tool_server_url(service_name)}/health"
        self._wait_for_tool_server(health_url)

        self._scan_pod_name = pod_name
        self._scan_service_name = service_name
        self._scan_id = scan_id
        return pod_name, service_name

    def _get_or_create_pod(self, scan_id: str) -> tuple[str, str]:
        if self._scan_pod_name and self._scan_service_name and self._scan_id == scan_id:
            try:
                pod = self._core.read_namespaced_pod(
                    name=self._scan_pod_name,
                    namespace=self._namespace,
                )
                if pod.status.phase == "Running":
                    return self._scan_pod_name, self._scan_service_name
            except self._api_exception:
                self._scan_pod_name = None
                self._scan_service_name = None

        label = f"{SCAN_LABEL}={scan_id}"
        pods = self._core.list_namespaced_pod(
            namespace=self._namespace,
            label_selector=label,
        )
        for pod in pods.items:
            if pod.metadata.name and pod.status.phase in ("Running", "Pending"):
                self._recover_pod_state(pod, scan_id)
                return cast("str", self._scan_pod_name), cast("str", self._scan_service_name)

        return self._create_pod_and_service(scan_id)

    def _recover_pod_state(self, pod: Any, scan_id: str) -> None:
        pod_name = pod.metadata.name
        _, service_name = self._resource_names(scan_id)
        self._scan_pod_name = pod_name
        self._scan_service_name = service_name
        self._scan_id = scan_id
        if pod.spec and pod.spec.containers:
            for c in pod.spec.containers:
                if c.env:
                    for env_var in c.env:
                        if env_var.name == "TOOL_SERVER_TOKEN" and env_var.value:
                            self._tool_server_token = env_var.value

    def _copy_local_directory_to_pod(
        self,
        pod_name: str,
        local_path: str,
        target_name: str | None = None,
    ) -> None:
        """Stream a local directory into the sandbox pod's /workspace via ``tar xf -``.

        Failures here used to be swallowed at debug level, so a failed copy left the
        agent with an EMPTY /workspace and surfaced to the user as "unable to fetch
        github repo code" with no error anywhere above DEBUG. We now fail loudly AND
        verify the extraction actually landed: tar-over-exec does not report its own
        exit status over the websocket, so we confirm the target directory is present
        and non-empty rather than trusting the transfer blindly.
        """
        from kubernetes.stream import stream

        local_path_obj = Path(local_path).resolve()
        if not local_path_obj.exists() or not local_path_obj.is_dir():
            raise RuntimeError(
                f"Cannot copy sources into sandbox: {local_path} is missing or not a directory"
            )

        tar_buffer = io.BytesIO()
        file_count = 0
        # gzip the stream so a large repo isn't shipped uncompressed over the exec
        # WebSocket — a smaller payload transfers faster and gives more headroom.
        with tarfile.open(fileobj=tar_buffer, mode="w:gz") as tar:
            for item in local_path_obj.rglob("*"):
                if item.is_file():
                    rel_path = item.relative_to(local_path_obj)
                    arcname = Path(target_name) / rel_path if target_name else rel_path
                    tar.add(item, arcname=arcname)
                    file_count += 1
        if file_count == 0:
            raise RuntimeError(
                f"Cannot copy sources into sandbox: no files under {local_path}"
            )

        payload = tar_buffer.getvalue()
        try:
            resp = stream(
                self._core.connect_get_namespaced_pod_exec,
                pod_name,
                self._namespace,
                command=["tar", "xzf", "-", "-C", "/workspace"],
                stderr=True,
                stdin=True,
                stdout=True,
                tty=False,
                _preload_content=False,
            )
            stderr_text = self._stream_stdin_chunked(resp, payload)
            resp.close()
        except Exception as exc:
            raise RuntimeError(
                f"Failed to stream {file_count} source file(s) into sandbox pod {pod_name}: {exc}"
            ) from exc
        if stderr_text.strip():
            logger.warning(
                "tar extraction into sandbox pod %s reported: %s",
                pod_name,
                stderr_text.strip()[:500],
            )

        # chown is best-effort — a failure loses ownership, not the code itself.
        try:
            stream(
                self._core.connect_get_namespaced_pod_exec,
                pod_name,
                self._namespace,
                command=["chown", "-R", "pentester:pentester", "/workspace"],
                stderr=True,
                stdin=False,
                stdout=True,
                tty=False,
            )
        except Exception:  # noqa: BLE001
            logger.warning("chown of /workspace failed in sandbox pod %s", pod_name, exc_info=True)

        # Verify the extraction landed. tar-over-exec swallows its own exit code, so an
        # empty listing here means the copy silently failed — fail the scan instead of
        # analyzing an empty workspace.
        check_target = f"/workspace/{target_name}" if target_name else "/workspace"
        try:
            listing = stream(
                self._core.connect_get_namespaced_pod_exec,
                pod_name,
                self._namespace,
                command=["sh", "-c", f'ls -A "{check_target}" 2>/dev/null | head -1'],
                stderr=True,
                stdin=False,
                stdout=True,
                tty=False,
            )
        except Exception as exc:
            raise RuntimeError(
                f"Could not verify sources in sandbox pod {pod_name} at {check_target}: {exc}"
            ) from exc
        if not (listing or "").strip():
            raise RuntimeError(
                f"Source copy into sandbox pod {pod_name} left {check_target} empty; the tar "
                f"extraction failed (no code for the agent). Check the image has tar and "
                f"/workspace is writable."
            )

    @staticmethod
    def _stream_stdin_chunked(resp: Any, payload: bytes) -> str:
        """Write ``payload`` to an exec stream's stdin in pumped chunks.

        The kubernetes client's ``stream`` is a single WebSocket. Writing a large
        payload in one shot without ever reading the return channel lets the
        apiserver's stdout/stderr/keepalive frames back up until TCP backpressure
        makes it drop the connection ("socket is already closed"). Chunking the
        write and calling ``update()`` between chunks keeps both directions drained,
        so a 5000-file repo streams as reliably as a tiny one. Returns any stderr
        the remote ``tar`` emitted while we were writing.
        """
        view = memoryview(payload)
        total = len(view)
        offset = 0
        stderr_parts: list[str] = []

        def _drain() -> None:
            # Non-blocking pump: read whatever the kubelet has sent so the socket's
            # receive buffer stays clear (unread frames are what stall the send).
            # stdout is discarded; stderr is kept for error reporting.
            resp.update(timeout=0)
            if resp.peek_stderr():
                stderr_parts.append(resp.read_stderr())
            if resp.peek_stdout():
                resp.read_stdout()

        while offset < total:
            if not resp.is_open():
                raise RuntimeError(
                    f"sandbox exec stream closed mid-transfer after {offset}/{total} bytes"
                )
            _drain()
            end = min(offset + STDIN_CHUNK_BYTES, total)
            resp.write_stdin(bytes(view[offset:end]))
            offset = end

        # Let tar consume the tail and surface any error before the caller closes.
        for _ in range(10):
            if not resp.is_open():
                break
            _drain()
        return "".join(stderr_parts)

    async def create_sandbox(
        self,
        agent_id: str,
        existing_token: str | None = None,
        local_sources: list[dict[str, str]] | None = None,
        connector_id: str | None = None,
    ) -> SandboxInfo:
        self._connector_id = connector_id
        scan_id = self._get_scan_id(agent_id)
        # Cross-account relay: mint the sandbox's WireGuard env + register it as a peer
        # on the hub BEFORE the pod is built, so wg0 can hand-shake on startup. Absent a
        # configured hub, build_connector_wg returns None and the scan runs unrelayed.
        self._connector_wg = None
        if connector_id:
            self._connector_wg = build_connector_wg(connector_id, scan_id)
            if self._connector_wg is not None:
                self._program_hub_peer(
                    self._connector_wg.public_key, self._connector_wg.overlay_ip
                )
            else:
                logger.warning(
                    "connector %s: hub not configured "
                    "(penthound_connector_hub_endpoint/_pubkey) — scan runs without the relay",
                    connector_id,
                )
        pod_name, service_name = self._get_or_create_pod(scan_id)

        source_copied_key = f"_source_copied_{scan_id}"
        if local_sources and not hasattr(self, source_copied_key):
            for index, source in enumerate(local_sources, start=1):
                source_path = source.get("source_path")
                if not source_path:
                    continue
                target_name = (
                    source.get("workspace_subdir") or Path(source_path).name or f"target_{index}"
                )
                self._copy_local_directory_to_pod(pod_name, source_path, target_name)
            setattr(self, source_copied_key, True)

        token = existing_token or self._tool_server_token
        if token is None:
            raise RuntimeError("Tool server not initialized")

        api_url = self._tool_server_url(service_name)
        await self._register_agent(api_url, agent_id, token)

        return {
            "workspace_id": pod_name,
            "api_url": api_url,
            "auth_token": token,
            "tool_server_port": TOOL_SERVER_PORT,
            "caido_port": CAIDO_PORT,
            "agent_id": agent_id,
        }

    async def _register_agent(self, api_url: str, agent_id: str, token: str) -> None:
        try:
            async with httpx.AsyncClient(trust_env=False) as client:
                response = await client.post(
                    f"{api_url}/register_agent",
                    params={"agent_id": agent_id},
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=30,
                )
                response.raise_for_status()
        except httpx.RequestError:
            pass

    async def get_sandbox_url(self, workspace_id: str, port: int) -> str:
        try:
            self._core.read_namespaced_pod(name=workspace_id, namespace=self._namespace)
        except self._api_exception as e:
            if e.status == 404:
                raise ValueError(f"Pod {workspace_id} not found.") from e
            raise
        svc = workspace_id
        if self._scan_service_name:
            svc = self._scan_service_name
        return f"http://{svc}.{self._namespace}.svc.cluster.local:{port}"

    async def destroy_sandbox(self, workspace_id: str) -> None:
        service_name = self._scan_service_name or workspace_id
        self._delete_existing(workspace_id, service_name)
        self._scan_pod_name = None
        self._scan_service_name = None
        self._tool_server_token = None
        self._scan_id = None

    def cleanup(self) -> None:
        if not self._scan_pod_name:
            return
        pod_name = self._scan_pod_name
        service_name = self._scan_service_name or pod_name
        self._scan_pod_name = None
        self._scan_service_name = None
        self._tool_server_token = None
        self._scan_id = None
        self._delete_existing(
            pod_name,
            service_name,
            grace_period_seconds=self._pod_grace,
        )


def _in_cluster_namespace() -> str:
    path = Path("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    return "default"
