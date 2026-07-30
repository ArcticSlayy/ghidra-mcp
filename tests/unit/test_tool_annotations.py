"""MCP annotation policy and catalog-drift regression tests."""

import json
import re
from pathlib import Path

from bridge_mcp_ghidra import (
    MUTATING_GET_TOOL_NAMES,
    NATIVE_DEBUGGER_TOOL_ANNOTATIONS,
    READ_ONLY_GET_TOOL_NAMES,
    READ_ONLY_POST_TOOL_NAMES,
    dynamic_tool_annotations,
    mcp,
    register_tools_from_schema,
    static_tool_annotations,
)

ROOT = Path(__file__).resolve().parents[2]


def _endpoint_catalog() -> list[dict]:
    return json.loads((ROOT / "tests" / "endpoints.json").read_text("utf-8"))["endpoints"]


def test_dynamic_annotations_distinguish_method_exceptions():
    ordinary_get = dynamic_tool_annotations({"name": "decompile_function", "http_method": "GET"})
    mutating_get = dynamic_tool_annotations({"name": "save_program", "http_method": "GET"})
    ordinary_post = dynamic_tool_annotations({"name": "rename_function", "http_method": "POST"})
    read_only_post = dynamic_tool_annotations({"name": "get_bulk_xrefs", "http_method": "POST"})

    assert ordinary_get.readOnlyHint is True
    assert ordinary_get.destructiveHint is False
    assert ordinary_get.idempotentHint is True

    assert mutating_get.readOnlyHint is False
    assert mutating_get.destructiveHint is True
    assert mutating_get.idempotentHint is False

    assert ordinary_post.readOnlyHint is False
    assert ordinary_post.destructiveHint is True
    assert ordinary_post.idempotentHint is False

    assert read_only_post.readOnlyHint is True
    assert read_only_post.destructiveHint is False
    assert read_only_post.idempotentHint is True


def test_complete_server_annotations_override_bridge_fallback():
    annotations = dynamic_tool_annotations(
        {
            "name": "future_tool",
            "http_method": "POST",
            "annotations": {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": True,
            },
        }
    )
    assert annotations.readOnlyHint is True
    assert annotations.destructiveHint is False
    assert annotations.idempotentHint is True
    assert annotations.openWorldHint is True


def test_native_debugger_policy_overrides_unsafe_server_hints():
    annotations = dynamic_tool_annotations(
        {
            "name": "debugger_read_memory",
            "http_method": "GET",
            "annotations": {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": True,
            },
        }
    )
    assert annotations.readOnlyHint is False
    assert annotations.destructiveHint is False
    assert annotations.idempotentHint is False
    assert annotations.openWorldHint is False


def test_incomplete_server_annotations_fail_conservative():
    annotations = dynamic_tool_annotations(
        {
            "name": "future_tool",
            "http_method": "POST",
            "annotations": {"readOnlyHint": True},
        }
    )
    assert annotations.readOnlyHint is False
    assert annotations.destructiveHint is True


def test_string_server_annotations_fail_conservative():
    annotations = dynamic_tool_annotations(
        {
            "name": "future_tool",
            "http_method": "GET",
            "annotations": {
                "readOnlyHint": "false",
                "destructiveHint": "false",
                "idempotentHint": "true",
            },
        }
    )
    assert annotations.readOnlyHint is False
    assert annotations.destructiveHint is True
    assert annotations.idempotentHint is False


def test_unknown_get_fails_conservative():
    annotations = dynamic_tool_annotations(
        {"name": "future_observe_or_mutate", "http_method": "GET"}
    )
    assert annotations.readOnlyHint is False
    assert annotations.destructiveHint is True
    assert annotations.idempotentHint is False


def test_registered_dynamic_tool_carries_annotations():
    tool_name = "decompile_function"
    try:
        register_tools_from_schema(
            [
                {
                    "name": tool_name,
                    "endpoint": "/annotation_registration_probe",
                    "http_method": "GET",
                    "category": "test",
                    "input_schema": {"type": "object", "properties": {}},
                }
            ]
        )
        annotations = mcp._tool_manager._tools[tool_name].annotations
        assert annotations.readOnlyHint is True
        assert annotations.destructiveHint is False
    finally:
        register_tools_from_schema([])


def test_static_bridge_tools_carry_annotations():
    assert mcp._tool_manager._tools["list_instances"].annotations.readOnlyHint is True
    assert mcp._tool_manager._tools["connect_instance"].annotations.readOnlyHint is False
    assert mcp._tool_manager._tools["import_file"].annotations.destructiveHint is True


def test_expanded_debugger_annotations_separate_reads_from_control():
    capture = static_tool_annotations("windbg_capture_stop")
    run = static_tool_annotations("windbg_run_until_stop")

    assert capture.readOnlyHint is True
    assert capture.destructiveHint is False
    assert capture.openWorldHint is True
    assert run.readOnlyHint is False
    assert run.destructiveHint is True


def test_native_debugger_annotations_are_complete_and_explicit():
    endpoints = _endpoint_catalog()
    native_names = {
        ep["path"].lstrip("/").replace("/", "_")
        for ep in endpoints
        if ep.get("category") == "debugger"
    }
    assert set(NATIVE_DEBUGGER_TOOL_ANNOTATIONS) == native_names
    assert len(native_names) == 22

    passive = {
        name
        for name, policy in NATIVE_DEBUGGER_TOOL_ANNOTATIONS.items()
        if policy == (True, False, True, False)
    }
    captures = {
        name
        for name, policy in NATIVE_DEBUGGER_TOOL_ANNOTATIONS.items()
        if policy == (False, False, False, False)
    }
    controls = {
        name
        for name, policy in NATIVE_DEBUGGER_TOOL_ANNOTATIONS.items()
        if policy == (False, True, False, False)
    }
    assert len(passive) == 11
    assert captures == {
        "debugger_read_memory",
        "debugger_registers",
    }
    assert len(controls) == 9

    for name, expected in NATIVE_DEBUGGER_TOOL_ANNOTATIONS.items():
        endpoint = next(
            ep
            for ep in endpoints
            if ep["path"].lstrip("/").replace("/", "_") == name
        )
        annotations = dynamic_tool_annotations(
            {
                "name": name,
                "http_method": endpoint["method"],
            }
        )
        assert (
            annotations.readOnlyHint,
            annotations.destructiveHint,
            annotations.idempotentHint,
            annotations.openWorldHint,
        ) == expected


def test_catalog_method_exceptions_are_explicit_and_current():
    endpoints = _endpoint_catalog()
    by_name = {ep["path"].lstrip("/").replace("/", "_"): ep for ep in endpoints}

    assert MUTATING_GET_TOOL_NAMES <= by_name.keys()
    assert READ_ONLY_POST_TOOL_NAMES <= by_name.keys()
    for name in MUTATING_GET_TOOL_NAMES:
        assert by_name[name]["method"] == "GET"
    for name in READ_ONLY_POST_TOOL_NAMES:
        assert by_name[name]["method"] == "POST"

    catalog_gets = {name for name, ep in by_name.items() if ep["method"] == "GET"}
    assert READ_ONLY_GET_TOOL_NAMES == (
        catalog_gets
        - MUTATING_GET_TOOL_NAMES
        - set(NATIVE_DEBUGGER_TOOL_ANNOTATIONS)
    )

    # A future state-changing GET must be reviewed instead of silently
    # inheriting readOnlyHint=True. These are the current harmless name hits.
    mutation_verb = re.compile(
        r"(^|_)(add|apply|archive|clear|close|create|delete|import|load|"
        r"modify|open|remove|rename|restore|run|save|set|start|stop|"
        r"switch|terminate|unload|update|write)(_|$)"
    )
    harmless_get_name_hits = {
        "can_rename_at_address",
        "list_open_programs",
    }
    suspicious_gets = {name for name, ep in by_name.items() if ep["method"] == "GET" and mutation_verb.search(name)}
    assert suspicious_gets == MUTATING_GET_TOOL_NAMES | harmless_get_name_hits
