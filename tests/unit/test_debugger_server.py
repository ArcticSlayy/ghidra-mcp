"""
Unit tests for debugger/server.py HTTP routing and response shapes.

Tests the HTTP layer with a mocked DebugEngine — no pybag, no dbgeng, no live
process required. These run fully offline as part of the standard unit suite.

Coverage targets:
  - GET /debugger/status (detached and attached states)
  - POST /debugger/attach (missing param, valid call)
  - POST /debugger/detach
  - GET /debugger/breakpoints (empty and populated)
  - POST /debugger/breakpoint (set)
  - DELETE /debugger/breakpoint/<id> (valid and invalid id)
  - GET /debugger/modules
  - Unknown route → 404
  - Malformed / missing JSON body → 400
"""

from __future__ import annotations

import importlib
import json
import sys
import threading
import types
from http.server import HTTPServer
from pathlib import Path
from typing import Optional
from unittest.mock import MagicMock
from urllib.request import urlopen, Request
from urllib.error import HTTPError
from urllib.parse import urlencode

import pytest

# ---------------------------------------------------------------------------
# Full pybag stub — must be installed before ANY debugger.* import.
# Mirrors the pattern in test_debugger_engine.py, including every attribute
# that engine.py copies onto AllDbg at class-definition time.
# ---------------------------------------------------------------------------


def _install_pybag_stubs():
    for name in list(sys.modules):
        if name.startswith("pybag") or name.startswith("debugger"):
            del sys.modules[name]

    fake_pybag = types.ModuleType("pybag")
    fake_pydbg = types.ModuleType("pybag.pydbg")

    class FakeDebuggerBase:
        pass

    fake_pydbg.DebuggerBase = FakeDebuggerBase

    fake_userdbg = types.ModuleType("pybag.userdbg")

    class FakeUserDbg:
        def proc_list(self):
            return []

        def ps(self):
            return []

        def pids_by_name(self, _name):
            return []

        def create(self, *args, **kwargs):
            return None

        def attach(self, *args, **kwargs):
            return None

        def detach(self, *args, **kwargs):
            return None

        def terminate(self, *args, **kwargs):
            return None

    fake_userdbg.UserDbg = FakeUserDbg

    fake_dbgeng = types.ModuleType("pybag.dbgeng")
    fake_core = types.ModuleType("pybag.dbgeng.core")
    fake_core.DEBUG_INTERRUPT_ACTIVE = 1
    fake_core.DEBUG_STATUS_GO = 2
    fake_core.DEBUG_BREAKPOINT_CODE = 3
    fake_core.DEBUG_BREAKPOINT_ENABLED = 4
    fake_core.DEBUG_BREAKPOINT_ONE_SHOT = 8
    fake_core.DEBUG_BREAKPOINT_DATA = 16
    fake_core.DEBUG_STATUS_NO_CHANGE = 0

    fake_exception = types.ModuleType("pybag.dbgeng.exception")

    class FakeDbgEngTimeout(Exception):
        pass

    fake_exception.DbgEngTimeout = FakeDbgEngTimeout

    fake_pybag.pydbg = fake_pydbg
    fake_pybag.userdbg = fake_userdbg
    fake_pybag.dbgeng = fake_dbgeng
    fake_dbgeng.core = fake_core
    fake_dbgeng.exception = fake_exception

    sys.modules["pybag"] = fake_pybag
    sys.modules["pybag.pydbg"] = fake_pydbg
    sys.modules["pybag.userdbg"] = fake_userdbg
    sys.modules["pybag.dbgeng"] = fake_dbgeng
    sys.modules["pybag.dbgeng.core"] = fake_core
    sys.modules["pybag.dbgeng.exception"] = fake_exception


# Install stubs before any debugger.* import.
_install_pybag_stubs()

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

import debugger.server as debugger_server_module
from debugger.protocol import BreakpointInfo, BreakpointType, DebuggerState, ModuleInfo
from debugger.address_map import AddressMapper
from debugger.server import DebuggerHTTPServer, DebuggerServer, RequestHandler

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

TEST_AUTH_TOKEN = "test-secret"


def _make_mock_engine(state: DebuggerState = DebuggerState.DETACHED) -> MagicMock:
    engine = MagicMock()
    engine.get_state.return_value = state
    engine.get_target_pid.return_value = None
    engine.get_target_name.return_value = None
    engine.list_breakpoints.return_value = []
    engine.get_modules.return_value = []
    engine.read_memory.return_value = b"\x00" * 16
    engine.get_registers.return_value = {}
    engine.get_stack_trace.return_value = []
    return engine


def _make_debugger_server(engine=None) -> DebuggerServer:
    ds = MagicMock(spec=DebuggerServer)
    ds.engine = engine or _make_mock_engine()
    ds.mapper = AddressMapper()
    ds.tracer = None
    return ds


# ---------------------------------------------------------------------------
# Fixture: live DebuggerHTTPServer backed by mocked engine
# ---------------------------------------------------------------------------


@pytest.fixture()
def debug_server():
    """Start a real DebuggerHTTPServer on a random port with mocked internals."""
    mock_ds = _make_debugger_server()
    httpd = DebuggerHTTPServer(
        ("127.0.0.1", 0),
        RequestHandler,
        mock_ds,
        auth_token=TEST_AUTH_TOKEN,
    )

    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    port = httpd.server_address[1]
    base = f"http://127.0.0.1:{port}"

    yield base, mock_ds

    httpd.shutdown()


@pytest.fixture()
def authenticated_debug_server():
    """Start a debugger server that requires a known bearer token."""
    mock_ds = _make_debugger_server()
    httpd = DebuggerHTTPServer(
        ("127.0.0.1", 0),
        RequestHandler,
        mock_ds,
        auth_token=TEST_AUTH_TOKEN,
    )

    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    port = httpd.server_address[1]

    yield f"http://127.0.0.1:{port}", mock_ds

    httpd.shutdown()


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------


def _auth_headers(auth_token: Optional[str]) -> dict[str, str]:
    if auth_token is None:
        return {}
    return {"Authorization": f"Bearer {auth_token}"}


def _get(
    base: str,
    path: str,
    params: Optional[dict] = None,
    auth_token: Optional[str] = TEST_AUTH_TOKEN,
) -> tuple[int, dict]:
    url = base + path
    if params:
        url += "?" + urlencode(params)
    try:
        with urlopen(Request(url, headers=_auth_headers(auth_token)), timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def _post(
    base: str,
    path: str,
    body: Optional[dict] = None,
    auth_token: Optional[str] = TEST_AUTH_TOKEN,
) -> tuple[int, dict]:
    data = json.dumps(body or {}).encode()
    headers = {"Content-Type": "application/json", **_auth_headers(auth_token)}
    req = Request(base + path, data=data, headers=headers, method="POST")
    try:
        with urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def _delete(
    base: str,
    path: str,
    auth_token: Optional[str] = TEST_AUTH_TOKEN,
) -> tuple[int, dict]:
    req = Request(
        base + path,
        headers=_auth_headers(auth_token),
        method="DELETE",
    )
    try:
        with urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


# ---------------------------------------------------------------------------
# Tests: status
# ---------------------------------------------------------------------------


class TestStatusEndpoint:

    def test_status_detached_returns_200(self, debug_server):
        base, ds = debug_server
        ds.engine.get_state.return_value = DebuggerState.DETACHED
        status, body = _get(base, "/debugger/status")
        assert status == 200

    def test_status_detached_state_value(self, debug_server):
        base, ds = debug_server
        ds.engine.get_state.return_value = DebuggerState.DETACHED
        _, body = _get(base, "/debugger/status")
        assert body.get("state") == DebuggerState.DETACHED.value


class TestHealthAndAuthentication:

    def test_health_is_available_without_credentials(self, authenticated_debug_server):
        base, _ = authenticated_debug_server
        status, body = _get(base, "/health", auth_token=None)
        assert status == 200
        assert body["status"] == "ok"
        assert body["service"] == "ghidra-mcp-debugger"
        assert body["auth_required"] is True
        assert body["protocol_version"] == "1.0"
        assert body["backend"] == "dbgeng-pybag"
        assert "address_translation" in body["features"]

    def test_debugger_route_rejects_missing_token(self, authenticated_debug_server):
        base, _ = authenticated_debug_server
        status, body = _get(base, "/debugger/status", auth_token=None)
        assert status == 401
        assert body == {"error": "Unauthorized"}

    def test_debugger_routes_reject_missing_or_wrong_token_before_dispatch(
        self, authenticated_debug_server
    ):
        base, ds = authenticated_debug_server

        get_status, _ = _get(
            base, "/debugger/status", auth_token="wrong-secret"
        )
        post_status, _ = _post(
            base,
            "/debugger/attach",
            {"target": 1234},
            auth_token=None,
        )
        delete_status, _ = _delete(
            base, "/debugger/breakpoint/1", auth_token="wrong-secret"
        )

        assert (get_status, post_status, delete_status) == (401, 401, 401)
        ds.engine.attach.assert_not_called()
        ds.engine.remove_breakpoint.assert_not_called()

    def test_debugger_route_accepts_matching_token(self, authenticated_debug_server):
        base, _ = authenticated_debug_server
        request = Request(
            base + "/debugger/status",
            headers={"Authorization": f"Bearer {TEST_AUTH_TOKEN}"},
        )
        with urlopen(request, timeout=5) as response:
            body = json.loads(response.read())
        assert response.status == 200
        assert body["state"] == DebuggerState.DETACHED.value

    def test_bridge_probe_requires_matching_token_and_protocol(self, authenticated_debug_server):
        from bridge_mcp_ghidra.debugger import _debugger_backend_reachable

        base, _ = authenticated_debug_server
        assert _debugger_backend_reachable(base, TEST_AUTH_TOKEN) is True
        assert _debugger_backend_reachable(base, "wrong-secret") is False

    def test_bridge_probe_rejects_missing_authentication(self, authenticated_debug_server):
        from bridge_mcp_ghidra.debugger import _debugger_backend_reachable

        base, _ = authenticated_debug_server
        assert _debugger_backend_reachable(base, "") is False

    @pytest.mark.parametrize("auth_token", ["", " ", "\t\r\n"])
    def test_listener_rejects_blank_auth_token_before_binding(
        self, auth_token, monkeypatch
    ):
        bind_attempted = False

        def fail_if_bound(_server):
            nonlocal bind_attempted
            bind_attempted = True
            raise AssertionError(
                "blank authentication must be rejected before socket binding"
            )

        monkeypatch.setattr(HTTPServer, "server_bind", fail_if_bound)
        server = None
        try:
            with pytest.raises(ValueError, match="GHIDRA_DEBUGGER_AUTH_TOKEN"):
                server = DebuggerHTTPServer(
                    ("127.0.0.1", 0),
                    RequestHandler,
                    _make_debugger_server(),
                    auth_token=auth_token,
                )
        finally:
            if server is not None:
                server.server_close()
        assert bind_attempted is False

    @pytest.mark.parametrize("auth_token", [None, "   "])
    def test_main_rejects_missing_auth_before_engine_construction(
        self, auth_token, monkeypatch
    ):
        monkeypatch.setattr(sys, "argv", ["debugger.server"])
        if auth_token is None:
            monkeypatch.delenv("GHIDRA_DEBUGGER_AUTH_TOKEN", raising=False)
        else:
            monkeypatch.setenv("GHIDRA_DEBUGGER_AUTH_TOKEN", auth_token)
        debugger_server_constructor = MagicMock(
            side_effect=AssertionError(
                "DebuggerServer must not be constructed without authentication"
            )
        )
        monkeypatch.setattr(
            debugger_server_module, "DebuggerServer", debugger_server_constructor
        )

        with pytest.raises(SystemExit) as exc_info:
            debugger_server_module.main()

        assert exc_info.value.code == 2
        debugger_server_constructor.assert_not_called()

    def test_status_attached_state_value(self, debug_server):
        base, ds = debug_server
        ds.engine.get_state.return_value = DebuggerState.ATTACHED
        ds.engine.get_target_pid.return_value = 1234
        ds.engine.get_target_name.return_value = "game.exe"
        ds.engine.get_modules.return_value = []
        ds.engine.list_breakpoints.return_value = []
        _, body = _get(base, "/debugger/status")
        assert body.get("state") == DebuggerState.ATTACHED.value

    def test_status_has_state_key(self, debug_server):
        base, ds = debug_server
        ds.engine.get_state.return_value = DebuggerState.DETACHED
        _, body = _get(base, "/debugger/status")
        assert "state" in body

    def test_stopped_status_includes_runtime_program_counter(self, debug_server):
        base, ds = debug_server
        ds.engine.get_state.return_value = DebuggerState.STOPPED
        ds.engine.get_target_pid.return_value = 1234
        ds.engine.get_target_name.return_value = "fixture.exe"
        ds.engine.get_modules.return_value = []
        ds.engine.list_breakpoints.return_value = []
        ds.engine.get_registers.return_value = {"RIP": 0x140001234, "RSP": 0x500000}

        _, body = _get(base, "/debugger/status")

        assert body["program_counter"] == {
            "runtime_address": "0x140001234",
            "mapped": False,
        }
        assert body["stack_pointer"] == "0x00500000"


# ---------------------------------------------------------------------------
# Tests: attach
# ---------------------------------------------------------------------------


class TestAttachEndpoint:

    def test_attach_missing_target_returns_400(self, debug_server):
        base, _ = debug_server
        status, body = _post(base, "/debugger/attach", {})
        assert status == 400
        assert "error" in body

    def test_attach_calls_engine_with_target(self, debug_server):
        base, ds = debug_server
        ds.engine.attach.return_value = {"status": "attached", "pid": 9999}
        status, _ = _post(base, "/debugger/attach", {"target": "game.exe"})
        assert status == 200
        ds.engine.attach.assert_called_once_with("game.exe")

    def test_attach_with_pid_field_calls_engine(self, debug_server):
        base, ds = debug_server
        ds.engine.attach.return_value = {"status": "attached", "pid": 1234}
        status, _ = _post(base, "/debugger/attach", {"pid": "1234"})
        assert status == 200
        ds.engine.attach.assert_called_once()


class TestCapabilitiesAndProcessDiscovery:

    def test_capabilities_are_versioned(self, debug_server):
        base, _ = debug_server
        status, body = _get(base, "/debugger/capabilities")
        assert status == 200
        assert body["protocol_version"] == "1.0"
        assert body["backend"] == "dbgeng-pybag"
        assert "process_discovery" in body["features"]

    def test_process_discovery_requires_name(self, debug_server):
        base, _ = debug_server
        status, body = _get(base, "/debugger/processes")
        assert status == 400
        assert "name" in body["error"]

    def test_process_discovery_returns_candidates(self, debug_server):
        base, ds = debug_server
        ds.engine.find_processes_by_name.return_value = [{"pid": 77, "name": "fixture.exe", "path": r"C:\fixture.exe"}]
        status, body = _get(base, "/debugger/processes", {"name": "fixture.exe"})
        assert status == 200
        assert body["count"] == 1
        assert body["processes"][0]["pid"] == 77
        ds.engine.find_processes_by_name.assert_called_once_with("fixture.exe")


# ---------------------------------------------------------------------------
# Tests: detach
# ---------------------------------------------------------------------------


class TestDetachEndpoint:

    def test_detach_calls_engine(self, debug_server):
        base, ds = debug_server
        ds.engine.detach.return_value = {"status": "detached"}
        status, _ = _post(base, "/debugger/detach")
        assert status == 200
        ds.engine.detach.assert_called_once()

    def test_detach_stops_active_tracer(self, debug_server):
        base, ds = debug_server
        tracer = MagicMock()
        ds.tracer = tracer
        ds.engine.detach.return_value = {"status": "detached"}
        _post(base, "/debugger/detach")
        tracer.stop_all.assert_called_once()


# ---------------------------------------------------------------------------
# Tests: breakpoints
# ---------------------------------------------------------------------------


class TestBreakpointEndpoints:

    def test_list_breakpoints_returns_200(self, debug_server):
        base, ds = debug_server
        ds.engine.list_breakpoints.return_value = []
        status, body = _get(base, "/debugger/breakpoints")
        assert status == 200
        assert "breakpoints" in body

    def test_list_breakpoints_empty(self, debug_server):
        base, ds = debug_server
        ds.engine.list_breakpoints.return_value = []
        _, body = _get(base, "/debugger/breakpoints")
        assert body["breakpoints"] == []

    def test_list_breakpoints_serializes_breakpoint(self, debug_server):
        base, ds = debug_server
        # list_breakpoints returns dicts (engine serializes internally)
        bp_dict = {
            "id": 1,
            "address": "0x00401000",
            "type": "software",
            "enabled": True,
            "oneshot": False,
            "hit_count": 0,
        }
        ds.engine.list_breakpoints.return_value = [bp_dict]
        _, body = _get(base, "/debugger/breakpoints")
        bps = body.get("breakpoints", [])
        assert len(bps) == 1
        assert bps[0]["id"] == 1

    def test_set_breakpoint_calls_engine(self, debug_server):
        base, ds = debug_server
        ds.engine.set_breakpoint.return_value = 1  # returns bp_id
        status, _ = _post(base, "/debugger/breakpoint", {"runtime_address": "0x401000"})
        assert status == 200

    def test_delete_breakpoint_calls_engine(self, debug_server):
        base, ds = debug_server
        ds.engine.remove_breakpoint.return_value = {"removed": True}
        status, _ = _delete(base, "/debugger/breakpoint/1")
        assert status == 200

    def test_delete_breakpoint_invalid_id_returns_400(self, debug_server):
        base, _ = debug_server
        status, _ = _delete(base, "/debugger/breakpoint/notanumber")
        assert status == 400


# ---------------------------------------------------------------------------
# Tests: modules
# ---------------------------------------------------------------------------


class TestModulesEndpoint:

    def test_modules_returns_200(self, debug_server):
        base, ds = debug_server
        ds.engine.get_modules.return_value = []
        status, body = _get(base, "/debugger/modules")
        assert status == 200
        assert "modules" in body
        assert "count" in body

    def test_modules_count_matches_list_length(self, debug_server):
        base, ds = debug_server
        ds.engine.get_modules.return_value = [
            ModuleInfo(name="game.exe", runtime_base=0x400000, size=0x100000),
        ]
        _, body = _get(base, "/debugger/modules")
        assert body["count"] == len(body["modules"])


class TestAddressTranslationEndpoints:

    @staticmethod
    def _map(ds):
        ds.mapper.update_from_modules(
            [ModuleInfo(name="fixture.exe", runtime_base=0x140000000, size=0x20000)],
            {"fixture.exe": 0x400000},
        )

    def test_static_to_runtime_round_trip(self, debug_server):
        base, ds = debug_server
        self._map(ds)

        status, forward = _get(
            base,
            "/debugger/to_runtime",
            {"address": "0x401234", "module": "fixture.exe"},
        )
        assert status == 200
        assert forward["runtime_address"] == "0x140001234"

        status, reverse = _get(
            base,
            "/debugger/to_ghidra",
            {"address": forward["runtime_address"]},
        )
        assert status == 200
        assert reverse == {
            "module": "fixture.exe",
            "runtime_address": "0x140001234",
            "ghidra_address": "0x00401234",
        }

    def test_unmapped_runtime_address_fails_closed(self, debug_server):
        base, _ = debug_server
        status, body = _get(
            base,
            "/debugger/to_ghidra",
            {"address": "0x140001234"},
        )
        assert status == 400
        assert "not in any mapped module" in body["error"]


class TestCompactStopCapture:

    def test_capture_requires_stopped_state(self, debug_server):
        base, ds = debug_server
        ds.engine.get_state.return_value = DebuggerState.DETACHED
        status, body = _get(base, "/debugger/capture_stop")
        assert status == 409
        assert "stopped" in body["error"]

    def test_capture_is_bounded_and_contains_core_evidence(self, debug_server):
        base, ds = debug_server
        ds.engine.get_state.return_value = DebuggerState.STOPPED
        ds.engine.get_target_pid.return_value = 77
        ds.engine.get_target_name.return_value = "fixture.exe"
        ds.engine.get_modules.return_value = []
        ds.engine.get_registers.return_value = {
            "RIP": 0x140001234,
            "RSP": 0x500000,
        }
        ds.engine.read_memory.return_value = b"\x90\x90\xcc\xc3"
        ds.engine.get_stack_trace.return_value = [{"level": 0, "instruction_offset": "0x140001234"}]
        ds.engine.list_breakpoints.return_value = []

        status, body = _get(
            base,
            "/debugger/capture_stop",
            {"memory_bytes": "4", "stack_depth": "1", "last_hits": "0"},
        )

        assert status == 200
        assert body["atomic"] is False
        assert body["status"]["state"] == "stopped"
        assert body["memory_at_pc"]["hex"] == "9090ccc3"
        assert body["frames"][0]["address_context"]["runtime_address"] == ("0x140001234")
        ds.engine.read_memory.assert_called_once_with(0x140001234, 4)
        ds.engine.get_stack_trace.assert_called_once_with(1)

    def test_capture_rejects_unbounded_memory_request(self, debug_server):
        base, ds = debug_server
        ds.engine.get_state.return_value = DebuggerState.STOPPED
        status, body = _get(
            base,
            "/debugger/capture_stop",
            {"memory_bytes": "4096"},
        )
        assert status == 400
        assert "memory_bytes" in body["error"]


# ---------------------------------------------------------------------------
# Tests: write_memory
# ---------------------------------------------------------------------------


class TestWriteMemoryEndpoint:

    def test_write_memory_missing_address_returns_400(self, debug_server):
        base, _ = debug_server
        status, body = _post(base, "/debugger/write_memory", {"data": "9090c3"})
        assert status == 400
        assert "error" in body

    def test_write_memory_missing_data_returns_400(self, debug_server):
        base, _ = debug_server
        status, body = _post(base, "/debugger/write_memory", {"address": "0x401000"})
        assert status == 400
        assert "error" in body

    def test_write_memory_calls_engine_with_int_address_and_bytes(self, debug_server):
        base, ds = debug_server
        ds.engine.write_memory.return_value = 3
        status, body = _post(base, "/debugger/write_memory", {"address": "0x401000", "data": "9090c3"})
        assert status == 200
        ds.engine.write_memory.assert_called_once_with(0x401000, b"\x90\x90\xc3")

    def test_write_memory_response_shape(self, debug_server):
        base, ds = debug_server
        ds.engine.write_memory.return_value = 2
        _, body = _post(base, "/debugger/write_memory", {"address": "0x401000", "data": "9090"})
        assert body["address"] == "0x00401000"
        assert body["bytes_written"] == 2

    def test_write_memory_ghidra_address_type_translates_via_mapper(self, debug_server):
        base, ds = debug_server
        ds.mapper.update_from_modules(
            [ModuleInfo(name="game.exe", runtime_base=0x10000000, size=0x100000)],
            {"game.exe": 0x400000},
        )
        ds.engine.write_memory.return_value = 1
        status, _ = _post(
            base,
            "/debugger/write_memory",
            {"address": "0x401000", "data": "90", "address_type": "ghidra", "module": "game.exe"},
        )
        assert status == 200
        ds.engine.write_memory.assert_called_once_with(0x10001000, b"\x90")

    def test_write_memory_unmapped_ghidra_address_returns_400(self, debug_server):
        base, _ = debug_server
        status, body = _post(
            base, "/debugger/write_memory", {"address": "0x401000", "data": "90", "address_type": "ghidra"}
        )
        assert status == 400
        assert "error" in body


# ---------------------------------------------------------------------------
# Tests: write_registers
# ---------------------------------------------------------------------------


class TestWriteRegistersEndpoint:

    def test_write_registers_missing_dict_returns_400(self, debug_server):
        base, _ = debug_server
        status, body = _post(base, "/debugger/write_registers", {})
        assert status == 400
        assert "error" in body

    def test_write_registers_calls_engine_with_parsed_ints(self, debug_server):
        base, ds = debug_server
        ds.engine.write_registers.return_value = {"EIP": 0x401000, "EAX": 5}
        status, _ = _post(base, "/debugger/write_registers", {"registers": {"eip": "0x401000", "eax": 5}})
        assert status == 200
        ds.engine.write_registers.assert_called_once_with({"eip": 0x401000, "eax": 5})

    def test_write_registers_response_shape(self, debug_server):
        base, ds = debug_server
        ds.engine.write_registers.return_value = {"EIP": 0x401000}
        _, body = _post(base, "/debugger/write_registers", {"registers": {"eip": "0x401000"}})
        assert body["applied"] == {"EIP": "0x00401000"}


# ---------------------------------------------------------------------------
# Tests: routing
# ---------------------------------------------------------------------------


class TestRouting:

    def test_unknown_get_route_returns_404(self, debug_server):
        base, _ = debug_server
        status, _ = _get(base, "/debugger/nonexistent")
        assert status == 404

    def test_unknown_post_route_returns_404(self, debug_server):
        base, _ = debug_server
        status, _ = _post(base, "/debugger/nonexistent")
        assert status == 404

    def test_unknown_delete_route_returns_404(self, debug_server):
        base, _ = debug_server
        status, _ = _delete(base, "/debugger/nonexistent")
        assert status == 404
