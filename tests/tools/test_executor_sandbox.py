"""Tests for sandbox fail-fast behavior in the tool executor."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from penthound.runtime import SandboxUnavailableError
from penthound.tools.executor import execute_tool_with_validation


def _agent_state() -> SimpleNamespace:
    return SimpleNamespace(
        agent_id="agent_test01",
        sandbox_id="dead-container-id",
        sandbox_token="test-token",
        sandbox_info={"tool_server_port": 18080},
    )


def _mock_tracer(status: str) -> MagicMock:
    tracer = MagicMock()
    tracer.run_metadata = {"status": status}
    return tracer


@pytest.mark.asyncio
async def test_execute_tool_sandbox_unavailable_on_connect_error() -> None:
    mock_runtime = MagicMock()
    mock_runtime.get_sandbox_url = AsyncMock(return_value="http://127.0.0.1:18080")

    with (
        patch("penthound.tools.executor.get_runtime", return_value=mock_runtime),
        patch(
            "penthound.telemetry.tracer.get_global_tracer",
            return_value=_mock_tracer("running"),
        ),
        patch("penthound.tools.executor.should_execute_in_sandbox", return_value=True),
        patch("penthound.tools.executor.get_tool_names", return_value={"terminal_execute"}),
        patch("penthound.tools.executor.get_tool_param_schema", return_value=None),
        patch("penthound.tools.executor.convert_arguments", side_effect=lambda _f, k: k),
        patch("penthound.tools.executor.httpx.AsyncClient") as mock_client_cls,
    ):
        mock_client = AsyncMock()
        mock_client.__aenter__.return_value = mock_client
        mock_client.__aexit__.return_value = None
        mock_client.post.side_effect = httpx.ConnectError("Connection refused")
        mock_client_cls.return_value = mock_client

        with pytest.raises(SandboxUnavailableError):
            await execute_tool_with_validation(
                "terminal_execute",
                _agent_state(),
                command="id",
            )


@pytest.mark.asyncio
async def test_execute_tool_soft_error_when_scan_stopped() -> None:
    mock_runtime = MagicMock()
    mock_runtime.get_sandbox_url = AsyncMock(return_value="http://127.0.0.1:18080")

    with (
        patch("penthound.tools.executor.get_runtime", return_value=mock_runtime),
        patch(
            "penthound.telemetry.tracer.get_global_tracer",
            return_value=_mock_tracer("stopped"),
        ),
        patch("penthound.tools.executor.should_execute_in_sandbox", return_value=True),
        patch("penthound.tools.executor.get_tool_names", return_value={"terminal_execute"}),
        patch("penthound.tools.executor.get_tool_param_schema", return_value=None),
        patch("penthound.tools.executor.convert_arguments", side_effect=lambda _f, k: k),
        patch("penthound.tools.executor.httpx.AsyncClient") as mock_client_cls,
    ):
        mock_client = AsyncMock()
        mock_client.__aenter__.return_value = mock_client
        mock_client.__aexit__.return_value = None
        mock_client.post.side_effect = httpx.ConnectError("Connection refused")
        mock_client_cls.return_value = mock_client

        result = await execute_tool_with_validation(
            "terminal_execute",
            _agent_state(),
            command="id",
        )

    assert isinstance(result, str)
    assert result.startswith("Error executing terminal_execute:")
    assert "ConnectError" in result or "Connection refused" in result


@pytest.mark.asyncio
async def test_get_sandbox_url_not_found_raises() -> None:
    mock_runtime = MagicMock()
    mock_runtime.get_sandbox_url = AsyncMock(
        side_effect=ValueError("Container dead-container-id not found.")
    )

    with (
        patch("penthound.tools.executor.get_runtime", return_value=mock_runtime),
        patch(
            "penthound.telemetry.tracer.get_global_tracer",
            return_value=_mock_tracer("running"),
        ),
        patch("penthound.tools.executor.should_execute_in_sandbox", return_value=True),
        patch("penthound.tools.executor.get_tool_names", return_value={"terminal_execute"}),
        patch("penthound.tools.executor.get_tool_param_schema", return_value=None),
        patch("penthound.tools.executor.convert_arguments", side_effect=lambda _f, k: k),
    ):
        with pytest.raises(SandboxUnavailableError):
            await execute_tool_with_validation(
                "terminal_execute",
                _agent_state(),
                command="id",
            )
