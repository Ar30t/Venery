"""Tests for Kubernetes runtime helpers."""

from __future__ import annotations

import io
import os
import tarfile
from unittest.mock import MagicMock

import pytest

from penthound.runtime.kubernetes_runtime import (
    SCAN_LABEL,
    STDIN_CHUNK_BYTES,
    KubernetesRuntime,
    _parse_node_selector,
    _sanitize_k8s_name,
)


def test_sanitize_k8s_name_lowercases_and_replaces_invalid_chars() -> None:
    assert _sanitize_k8s_name("Example.COM_abc") == "penthound-scan-example-com-abc"


def test_sanitize_k8s_name_truncates_to_63_chars() -> None:
    long_id = "a" * 80
    name = _sanitize_k8s_name(long_id)
    assert len(name) <= 63
    assert name.startswith("penthound-scan-")


def test_build_service_sets_pod_owner_reference() -> None:
    """The sandbox Service must be owned by its Pod so K8s GC removes it whenever
    the Pod dies — even on paths that never reach cleanup() (control-plane restart,
    node scale-down, eviction). Regression test for orphaned sandbox Services."""
    k8s_client = pytest.importorskip("kubernetes.client")

    runtime = object.__new__(KubernetesRuntime)
    runtime._client_mod = k8s_client

    svc = runtime._build_service("penthound-scan-abc", "abc", "penthound-scan-abc", "uid-123")

    owners = svc.metadata.owner_references
    assert owners is not None
    assert len(owners) == 1
    owner = owners[0]
    assert owner.kind == "Pod"
    assert owner.name == "penthound-scan-abc"
    assert owner.uid == "uid-123"
    assert owner.controller is True
    assert svc.metadata.labels[SCAN_LABEL] == "abc"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            "eks.amazonaws.com/nodegroup=dev-venery",
            {"eks.amazonaws.com/nodegroup": "dev-venery"},
        ),
        ("k1=v1, k2=v2", {"k1": "v1", "k2": "v2"}),
        ("key=", {"key": ""}),
        (None, None),
        ("", None),
        ("garbage", None),
    ],
)
def test_parse_node_selector(raw: str | None, expected: dict[str, str] | None) -> None:
    assert _parse_node_selector(raw) == expected


def test_build_pod_spec_applies_node_selector() -> None:
    """A configured PENTHOUND_K8S_NODE_SELECTOR must pin sandbox pods to those nodes."""
    k8s_client = pytest.importorskip("kubernetes.client")
    runtime = object.__new__(KubernetesRuntime)
    runtime._client_mod = k8s_client
    runtime._host_gateway_ip = None
    runtime._sandbox_sa = None
    runtime._node_selector = {"eks.amazonaws.com/nodegroup": "dev-venery"}

    pod = runtime._build_pod_spec("penthound-scan-abc", "abc", "img:0.1.0", "tok")
    assert pod.spec.node_selector == {"eks.amazonaws.com/nodegroup": "dev-venery"}


def test_build_pod_spec_omits_node_selector_when_unset() -> None:
    k8s_client = pytest.importorskip("kubernetes.client")
    runtime = object.__new__(KubernetesRuntime)
    runtime._client_mod = k8s_client
    runtime._host_gateway_ip = None
    runtime._sandbox_sa = None
    runtime._node_selector = None

    pod = runtime._build_pod_spec("penthound-scan-abc", "abc", "img:0.1.0", "tok")
    assert pod.spec.node_selector is None


@pytest.mark.parametrize(
    ("backend", "gateway_env", "expected"),
    [
        ("kubernetes", "k8s-gateway", "k8s-gateway"),
        ("docker", None, "host.docker.internal"),
    ],
)
def test_get_host_gateway_hostname(
    monkeypatch: pytest.MonkeyPatch,
    backend: str,
    gateway_env: str | None,
    expected: str,
) -> None:
    from penthound.runtime.constants import get_host_gateway_hostname

    monkeypatch.setenv("PENTHOUND_RUNTIME_BACKEND", backend)
    if gateway_env:
        monkeypatch.setenv("PENTHOUND_K8S_HOST_GATEWAY", gateway_env)
    else:
        monkeypatch.delenv("PENTHOUND_K8S_HOST_GATEWAY", raising=False)
    assert get_host_gateway_hostname() == expected


# ── Source copy into the sandbox: fail loudly + verify the extraction landed ──
# A silently-swallowed copy failure used to leave the agent with an empty /workspace,
# surfacing to the user as "unable to fetch github repo code" with no error.


class _FakeExecStream:
    """Stand-in for the kubernetes WSClient transfer channel.

    Mirrors the contract ``_stream_stdin_chunked`` relies on: ``is_open``,
    ``update``, ``peek_/read_stdout``, ``peek_/read_stderr``, ``write_stdin``,
    ``close`` — and can simulate the apiserver dropping the socket part-way
    through a large transfer (the "socket is already closed" bug)."""

    def __init__(self, *, stderr: str = "", close_after: int | None = None) -> None:
        self.chunks: list[bytes] = []
        self._stderr = stderr
        self._stderr_read = False
        self._close_after = close_after
        self.closed = False

    def is_open(self) -> bool:
        return not self.closed

    def update(self, timeout: float = 0) -> None:  # noqa: ARG002 - mirrors WSClient
        return None

    def peek_stdout(self) -> str:
        return ""

    def read_stdout(self) -> str:
        return ""

    def peek_stderr(self) -> str:
        return "" if self._stderr_read else self._stderr

    def read_stderr(self) -> str:
        self._stderr_read = True
        return self._stderr

    def write_stdin(self, data: bytes) -> None:
        self.chunks.append(bytes(data))
        if self._close_after is not None and len(self.chunks) >= self._close_after:
            self.closed = True  # apiserver dropped the exec stream mid-transfer

    def close(self) -> None:
        self.closed = True

    @property
    def bytes_written(self) -> int:
        return sum(len(c) for c in self.chunks)


def _fake_stream(
    ls_result: str,
    *,
    streams: list[_FakeExecStream] | None = None,
    tar_stderr: str = "",
    close_after: int | None = None,
):
    """Stand in for kubernetes.stream.stream. The tar transfer (_preload_content=False)
    returns a _FakeExecStream; the chown + verify `ls` return strings. Any created
    transfer stream is appended to ``streams`` so a test can inspect what was sent."""

    def fake(func, name, namespace, *, command, _preload_content=True, **_kw):
        if not _preload_content:
            stream = _FakeExecStream(stderr=tar_stderr, close_after=close_after)
            if streams is not None:
                streams.append(stream)
            return stream  # the `tar xzf -` transfer channel
        if command[:1] == ["chown"]:
            return ""
        return ls_result  # the verification `ls -A`

    return fake


def _runtime_for_copy() -> KubernetesRuntime:
    runtime = object.__new__(KubernetesRuntime)
    runtime._core = MagicMock()
    runtime._namespace = "venery"
    return runtime


def test_copy_raises_when_workspace_empty_after_extract(tmp_path, monkeypatch) -> None:
    pytest.importorskip("kubernetes.stream")
    src = tmp_path / "repo"
    src.mkdir()
    (src / "main.py").write_text("print('x')\n")
    monkeypatch.setattr("kubernetes.stream.stream", _fake_stream(""))  # ls finds nothing

    with pytest.raises(RuntimeError, match="empty"):
        _runtime_for_copy()._copy_local_directory_to_pod("pod-x", str(src), "repo")


def test_copy_succeeds_when_workspace_nonempty(tmp_path, monkeypatch) -> None:
    pytest.importorskip("kubernetes.stream")
    src = tmp_path / "repo"
    src.mkdir()
    (src / "main.py").write_text("print('x')\n")
    monkeypatch.setattr("kubernetes.stream.stream", _fake_stream("repo\n"))  # ls finds files

    _runtime_for_copy()._copy_local_directory_to_pod("pod-x", str(src), "repo")  # no raise


def test_copy_raises_when_no_source_files(tmp_path, monkeypatch) -> None:
    pytest.importorskip("kubernetes.stream")
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setattr("kubernetes.stream.stream", _fake_stream("x"))

    with pytest.raises(RuntimeError, match="no files"):
        _runtime_for_copy()._copy_local_directory_to_pod("pod-x", str(empty), "repo")


def test_copy_raises_when_source_missing(tmp_path, monkeypatch) -> None:
    pytest.importorskip("kubernetes.stream")
    monkeypatch.setattr("kubernetes.stream.stream", _fake_stream("x"))

    with pytest.raises(RuntimeError, match="missing or not a directory"):
        _runtime_for_copy()._copy_local_directory_to_pod("pod-x", str(tmp_path / "nope"), "repo")


# ── Large-repo streaming: chunk the stdin + pump the socket ──
# A single monolithic write_stdin of a big repo backed the exec WebSocket up until
# the apiserver dropped it ("socket is already closed"). We now stream in frames.


def test_copy_streams_large_repo_in_chunks(tmp_path, monkeypatch) -> None:
    pytest.importorskip("kubernetes.stream")
    src = tmp_path / "repo"
    src.mkdir()
    # Random (incompressible) content > one frame, so the gzip payload still spans
    # several write_stdin calls rather than a single giant frame.
    (src / "big.bin").write_bytes(os.urandom(STDIN_CHUNK_BYTES * 3))
    (src / "main.py").write_text("print('x')\n")
    streams: list[_FakeExecStream] = []
    monkeypatch.setattr("kubernetes.stream.stream", _fake_stream("repo\n", streams=streams))

    _runtime_for_copy()._copy_local_directory_to_pod("pod-x", str(src), "repo")

    assert len(streams) == 1
    transfer = streams[0]
    assert len(transfer.chunks) >= 2  # chunked, not one oversized frame
    assert transfer.closed  # resp.close() was called
    # The concatenated stdin must be a valid gzip tar carrying the sources.
    with tarfile.open(fileobj=io.BytesIO(b"".join(transfer.chunks)), mode="r:gz") as tar:
        names = set(tar.getnames())
    assert {"repo/main.py", "repo/big.bin"} <= names


def test_copy_raises_when_stream_closes_midtransfer(tmp_path, monkeypatch) -> None:
    pytest.importorskip("kubernetes.stream")
    src = tmp_path / "repo"
    src.mkdir()
    (src / "big.bin").write_bytes(os.urandom(STDIN_CHUNK_BYTES * 3))
    streams: list[_FakeExecStream] = []
    monkeypatch.setattr(
        "kubernetes.stream.stream",
        _fake_stream("repo\n", streams=streams, close_after=1),
    )

    # Socket drops after the first frame → fail loudly instead of leaving a
    # half-populated workspace.
    with pytest.raises(RuntimeError, match="closed mid-transfer"):
        _runtime_for_copy()._copy_local_directory_to_pod("pod-x", str(src), "repo")
