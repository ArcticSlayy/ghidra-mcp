"""Strict native-debugger catalog qualification and FastMCP registration tests."""

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from bridge_mcp_ghidra import _parse_schema, mcp, state
from bridge_mcp_ghidra import registry

PROJECT_ROOT = Path(__file__).resolve().parents[2]
ENDPOINT_CATALOG = PROJECT_ROOT / "tests" / "endpoints.json"


def _native_debugger_raw_schema() -> dict:
    """Build an upstream-shaped schema from the checked-in real catalog."""
    catalog = json.loads(ENDPOINT_CATALOG.read_text(encoding="utf-8"))
    return {
        "tools": [
            {
                "path": endpoint["path"],
                "method": endpoint["method"],
                "category": endpoint["category"],
                # Registration behavior, not parameter typing, is under test.
                "params": [],
            }
            for endpoint in catalog["endpoints"]
            if endpoint.get("category") == "debugger"
        ]
    }


def _native_debugger_with_unbound_gui_raw_schema() -> dict:
    """Add GUI routes that cannot preserve an exact program identity."""
    raw_schema = _native_debugger_raw_schema()
    raw_schema["tools"].extend(
        {
            "path": endpoint,
            "method": (
                "GET" if endpoint == "/get_data_type_size" else "POST"
            ),
            "category": (
                "datatype"
                if endpoint == "/get_data_type_size"
                else "utility"
            ),
            "params": [],
        }
        for endpoint in sorted(
            registry.STRICT_PROGRAM_SELECTOR_EXCLUDED_ENDPOINTS
        )
    )
    return raw_schema


@pytest.fixture(autouse=True)
def _strict_qualification_environment(monkeypatch):
    """Keep FastMCP's module-level tool manager clean across these tests."""
    old_full_schema = state._full_schema
    old_lazy_mode = state._lazy_mode
    old_default_groups = state._default_groups
    old_require_selectors = state._require_selectors
    monkeypatch.setenv("GHIDRA_MCP_STRICT_URL", "1")
    registry._clear_dynamic_tools()
    state._full_schema = []
    state._lazy_mode = False
    try:
        yield
    finally:
        registry._clear_dynamic_tools()
        state._full_schema = old_full_schema
        state._lazy_mode = old_lazy_mode
        state._default_groups = old_default_groups
        state._require_selectors = old_require_selectors


def test_real_native_catalog_is_exact_and_registers_as_one_set():
    schema = _parse_schema(_native_debugger_raw_schema())

    assert {
        (tool["endpoint"], tool["http_method"].upper(), tool["name"]) for tool in schema
    } == registry.STRICT_NATIVE_DEBUGGER_TOOLS

    # Strict mode overrides a lazy/default-group request; all 22 native tools
    # must be visible together in the real FastMCP manager.
    registered = registry.register_tools_from_schema(schema, groups={"listing"})

    expected_names = {name for _endpoint, _method, name in registry.STRICT_NATIVE_DEBUGGER_TOOLS}
    assert registered == len(expected_names) == 22
    assert set(state._dynamic_tool_names) == expected_names
    assert expected_names <= set(mcp._tool_manager._tools)
    assert "debugger" in state._loaded_groups


def test_missing_native_endpoint_fails_before_any_registration():
    raw_schema = _native_debugger_raw_schema()
    raw_schema["tools"] = [tool for tool in raw_schema["tools"] if tool["path"] != "/debugger/status"]

    with pytest.raises(
        registry.DebuggerCatalogQualificationError,
        match="DEBUGGER_CATALOG_QUALIFICATION_FAILED: DEBUGGER_MISSING_ENDPOINTS",
    ):
        registry.register_tools_from_schema(_parse_schema(raw_schema))

    assert state._dynamic_tool_names == []
    assert "debugger_status" not in mcp._tool_manager._tools


@pytest.mark.parametrize("unsafe_path", sorted(registry.STRICT_SCHEMA_DENYLIST))
def test_unsafe_infrastructure_schema_route_fails_before_registration(unsafe_path):
    raw_schema = _native_debugger_raw_schema()
    raw_schema["tools"].append(
        {
            "path": unsafe_path,
            "method": "POST",
            "category": "server",
            "params": [],
        }
    )

    with pytest.raises(
        registry.DebuggerCatalogQualificationError,
        match=f"STRICT_UNSAFE_SCHEMA_ENDPOINT: {unsafe_path}",
    ):
        registry.register_tools_from_schema(_parse_schema(raw_schema))

    assert state._dynamic_tool_names == []
    assert unsafe_path.lstrip("/").replace("/", "_") not in mcp._tool_manager._tools


def test_unsafe_infrastructure_schema_route_keeps_non_strict_behavior(monkeypatch):
    monkeypatch.delenv("GHIDRA_MCP_STRICT_URL")
    schema = _parse_schema(
        {
            "tools": [
                {
                    "path": "/exit_ghidra",
                    "method": "POST",
                    "category": "server",
                    "params": [],
                }
            ]
        }
    )

    assert registry.register_tools_from_schema(schema) == 1
    assert state._dynamic_tool_names == ["exit_ghidra"]
    assert "exit_ghidra" in mcp._tool_manager._tools


def test_program_selector_exclusion_contract_is_exact():
    assert registry.STRICT_PROGRAM_SELECTOR_EXCLUDED_ENDPOINTS == {
        "/get_data_type_size",
        "/tool/goto_address",
        "/tool/launch_codebrowser",
    }


def test_unbound_gui_routes_are_hidden_from_strict_program_routing():
    state._require_selectors = True
    schema = _parse_schema(_native_debugger_with_unbound_gui_raw_schema())

    registered = registry.register_tools_from_schema(schema)

    excluded_names = {
        endpoint.lstrip("/").replace("/", "_")
        for endpoint in registry.STRICT_PROGRAM_SELECTOR_EXCLUDED_ENDPOINTS
    }
    assert registered == len(registry.STRICT_NATIVE_DEBUGGER_TOOLS) == 22
    assert excluded_names.isdisjoint(state._dynamic_tool_names)
    assert excluded_names.isdisjoint(mcp._tool_manager._tools)
    assert registry.STRICT_PROGRAM_SELECTOR_EXCLUDED_ENDPOINTS.isdisjoint(
        tool_def["endpoint"] for tool_def in state._full_schema
    )


def test_unbound_gui_routes_keep_ordinary_opencode_behavior(monkeypatch):
    monkeypatch.delenv("GHIDRA_MCP_STRICT_URL")
    state._require_selectors = False
    schema = _parse_schema(_native_debugger_with_unbound_gui_raw_schema())

    registered = registry.register_tools_from_schema(schema)

    expected_names = {
        endpoint.lstrip("/").replace("/", "_")
        for endpoint in registry.STRICT_PROGRAM_SELECTOR_EXCLUDED_ENDPOINTS
    }
    assert registered == len(registry.STRICT_NATIVE_DEBUGGER_TOOLS) + 3 == 25
    assert expected_names <= set(state._dynamic_tool_names)
    assert expected_names <= set(mcp._tool_manager._tools)


def test_collision_suffixed_native_tool_fails_before_any_registration():
    raw_schema = _native_debugger_raw_schema()
    raw_schema["tools"].append(
        {
            "path": "/debugger/status",
            "method": "GET",
            "category": "debugger",
            "params": [],
        }
    )

    with pytest.raises(
        registry.DebuggerCatalogQualificationError,
        match="DEBUGGER_CATALOG_QUALIFICATION_FAILED: .*DEBUGGER_NAME_COLLISION_OR_MISMATCH",
    ):
        registry.register_tools_from_schema(_parse_schema(raw_schema))

    assert state._dynamic_tool_names == []
    assert "debugger_status" not in mcp._tool_manager._tools


def test_malformed_native_schema_returns_explicit_qualification_error():
    malformed = {"tools": [{"category": "debugger", "method": "GET"}]}

    with (
        patch.object(
            registry.transport,
            "do_request",
            return_value=(json.dumps(malformed), 200),
        ),
        pytest.raises(
            registry.DebuggerCatalogQualificationError,
            match="DEBUGGER_CATALOG_QUALIFICATION_FAILED: DEBUGGER_SCHEMA_PARSE_FAILED",
        ),
    ):
        registry._fetch_and_register_schema(load_all=True)

    assert state._dynamic_tool_names == []


def test_fastmcp_registration_failure_rolls_back_entire_native_set():
    schema = _parse_schema(_native_debugger_raw_schema())
    real_register = registry._register_tool_def

    def fail_on_status(tool_def):
        if tool_def["name"] == "debugger_status":
            raise RuntimeError("FastMCP rejected debugger_status")
        return real_register(tool_def)

    with (
        patch.object(
            registry,
            "_register_tool_def",
            side_effect=fail_on_status,
        ),
        pytest.raises(
            registry.DebuggerCatalogQualificationError,
            match="DEBUGGER_REGISTRATION_FAILED: debugger_status",
        ),
    ):
        registry.register_tools_from_schema(schema)

    expected_names = {name for _endpoint, _method, name in registry.STRICT_NATIVE_DEBUGGER_TOOLS}
    assert state._dynamic_tool_names == []
    assert state._full_schema == []
    assert not (expected_names & set(mcp._tool_manager._tools))
