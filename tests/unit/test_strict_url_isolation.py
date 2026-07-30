import asyncio
import json
from unittest.mock import AsyncMock, patch

import pytest

from bridge_mcp_ghidra import (
    debugger as legacy_debugger,
    discovery,
    dispatch,
    isolation,
    state,
    transport,
)
from bridge_mcp_ghidra import static_tools as bridge


STRICT_URL = "http://127.0.0.1:18089"
STRICT_PROJECT = "GhidraMCP-Qualification"


@pytest.fixture(autouse=True)
def _strict_environment(monkeypatch):
    previous = (
        state._active_tcp,
        state._active_socket,
        state._transport_mode,
        state._connected_project,
    )
    monkeypatch.setenv("GHIDRA_MCP_STRICT_URL", "1")
    monkeypatch.setenv("GHIDRA_MCP_URL", STRICT_URL)
    monkeypatch.setenv(
        "GHIDRA_MCP_EXPECT_PROJECT",
        STRICT_PROJECT,
    )
    state._active_tcp = None
    state._active_socket = None
    state._transport_mode = "none"
    state._connected_project = None
    yield
    (
        state._active_tcp,
        state._active_socket,
        state._transport_mode,
        state._connected_project,
    ) = previous


def _instance_info(project=STRICT_PROJECT, pid=4242):
    return json.dumps(
        {
            "data": {
                "project": project,
                "pid": pid,
                "programs": [],
            }
        }
    )


def test_discovery_is_completely_bypassed_in_strict_mode():
    with (
        patch.object(
            discovery.transport,
            "get_socket_dir_candidates",
            side_effect=AssertionError(
                "UDS discovery must not run"),
        ),
        patch.object(
            discovery.http.client,
            "HTTPConnection",
            side_effect=AssertionError(
                "TCP range probing must not run"),
        ),
    ):
        assert discovery.discover_instances() == []
        assert list(discovery._iter_tcp_instances()) == []
        assert discovery._scan_tcp_for_project(
            STRICT_PROJECT) is None


def test_list_instances_queries_only_the_strict_url():
    with (
        patch.object(
            bridge.discovery,
            "discover_instances",
            side_effect=AssertionError(
                "discovery must not run"),
        ),
        patch.object(
            bridge.transport,
            "tcp_request",
            return_value=(
                _instance_info(),
                200,
            ),
        ) as request,
    ):
        result = json.loads(
            bridge.list_instances())

    assert result["strict_isolation"] is True
    assert result["instances"][0]["url"] == STRICT_URL
    assert result["instances"][0]["project"] == STRICT_PROJECT
    assert request.call_args.args[:3] == (
        STRICT_URL,
        "GET",
        "/mcp/instance_info",
    )


def test_connect_instance_never_discovers_or_falls_back():
    with (
        patch.object(
            bridge.discovery,
            "discover_instances",
            side_effect=AssertionError(
                "discovery must not run"),
        ),
        patch.object(
            bridge.transport,
            "tcp_request",
            return_value=(
                _instance_info(),
                200,
            ),
        ),
        patch.object(
            bridge.registry,
            "_fetch_and_register_schema",
            return_value=22,
        ),
        patch.object(
            bridge.registry,
            "_notify_tools_changed",
            new=AsyncMock(),
        ),
    ):
        result = json.loads(
            asyncio.run(
                bridge.connect_instance(
                    STRICT_PROJECT)))

    assert result["connected"] is True
    assert result["strict_isolation"] is True
    assert result["url"] == STRICT_URL
    assert state._active_tcp == STRICT_URL
    assert state._active_socket is None
    assert state._transport_mode == "tcp"


def test_strict_project_mismatch_fails_before_schema_fetch():
    with (
        patch.object(
            bridge.transport,
            "tcp_request",
            return_value=(
                _instance_info(project="WrongProject"),
                200,
            ),
        ),
        patch.object(
            bridge.registry,
            "_fetch_and_register_schema",
        ) as schema,
    ):
        result = json.loads(
            asyncio.run(
                bridge.connect_instance(
                    STRICT_PROJECT)))

    assert "mismatch" in result["error"].lower()
    assert result["strict_isolation"] is True
    schema.assert_not_called()
    assert state._transport_mode == "none"


def test_strict_mode_requires_exact_expected_project(
    monkeypatch,
):
    monkeypatch.delenv(
        "GHIDRA_MCP_EXPECT_PROJECT")
    with pytest.raises(
        isolation.StrictIsolationError,
        match="requires GHIDRA_MCP_EXPECT_PROJECT",
    ):
        isolation.expected_project()


def test_active_tcp_discovery_revalidates_strict_project():
    state._transport_mode = "tcp"
    state._active_tcp = STRICT_URL
    with (
        patch.object(
            discovery,
            "fetch_strict_instance_info",
            side_effect=isolation.StrictIsolationError(
                "project mismatch"),
        ) as strict_info,
        patch.object(
            discovery.transport,
            "tcp_request",
            side_effect=AssertionError(
                "strict discovery must not use fallback queries"),
        ),
    ):
        assert (
            discovery.discover_active_tcp_instance()
            is None
        )
    strict_info.assert_called_once_with(
        STRICT_URL,
        timeout=5,
    )


def test_strict_mode_hard_disables_legacy_debugger_proxy():
    probe = AsyncMock()
    assert legacy_debugger._debugger_enabled(
        url="http://127.0.0.1:8099",
        platform="win32",
        override="1",
        auth_token="qualification-token",
        probe=probe,
    ) is False
    probe.assert_not_called()

    with patch.object(
        legacy_debugger.http.client,
        "HTTPConnection",
        side_effect=AssertionError(
            "legacy debugger HTTP must not run"),
    ):
        result = json.loads(
            legacy_debugger._debugger_request(
                "GET",
                "/debugger/status",
            )
        )
    assert "disabled" in result["error"].lower()


def test_auto_connect_uses_only_strict_url():
    with (
        patch.object(
            bridge.discovery,
            "discover_instances",
            side_effect=AssertionError(
                "discovery must not run"),
        ),
        patch.object(
            isolation,
            "fetch_strict_instance_info",
            return_value={
                "project": STRICT_PROJECT,
                "pid": 4242,
            },
        ),
        patch.object(
            bridge.registry,
            "_fetch_and_register_schema",
            return_value=22,
        ),
    ):
        bridge._auto_connect()

    assert state._active_tcp == STRICT_URL
    assert state._transport_mode == "tcp"
    assert state._connected_project == STRICT_PROJECT


def test_reconnect_uses_strict_url_without_discovery():
    state._connected_project = STRICT_PROJECT
    with (
        patch.object(
            dispatch.discovery,
            "discover_instances",
            side_effect=AssertionError(
                "discovery must not run"),
        ),
        patch.object(
            dispatch.isolation,
            "fetch_strict_instance_info",
            return_value={
                "project": STRICT_PROJECT,
                "pid": 4242,
            },
        ),
        patch.object(
            dispatch.registry,
            "_fetch_and_register_schema",
            return_value=22,
        ),
    ):
        assert dispatch._try_reconnect() is True

    assert state._active_tcp == STRICT_URL
    assert state._active_socket is None
    assert state._transport_mode == "tcp"


def test_strict_mode_rejects_missing_or_non_loopback_url(
    monkeypatch,
):
    monkeypatch.delenv("GHIDRA_MCP_URL")
    with pytest.raises(
        isolation.StrictIsolationError):
        isolation.strict_server_url()

    for invalid in (
        "http://example.com:18089",
        "http://localhost:18089",
        "http://127.0.0.1",
        "http://127.0.0.1:0",
        "http://user@127.0.0.1:18089",
        "http://127.0.0.1:18089/not-root",
        "http://127.0.0.1:18089/?query=1",
        "http://127.0.0.1:18089/#fragment",
    ):
        monkeypatch.setenv(
            "GHIDRA_MCP_URL",
            invalid,
        )
        with pytest.raises(
            isolation.StrictIsolationError):
            isolation.strict_server_url()


def test_strict_transport_rejects_uds_and_other_tcp_url():
    with pytest.raises(
        ConnectionError,
        match="UDS transport is disabled",
    ):
        transport.uds_request(
            "ignored.sock",
            "GET",
            "/mcp/schema",
        )

    with pytest.raises(
        ConnectionError,
        match="outside the strict Ghidra URL",
    ):
        transport.tcp_request(
            "http://127.0.0.1:18090",
            "GET",
            "/mcp/schema",
        )


def test_strict_do_request_rejects_corrupt_active_state():
    state._active_tcp = "http://127.0.0.1:18090"
    state._active_socket = "stale.sock"
    state._transport_mode = "uds"
    with pytest.raises(
        ConnectionError,
        match="violates strict single-URL mode",
    ):
        transport.do_request(
            "GET",
            "/mcp/schema",
        )
