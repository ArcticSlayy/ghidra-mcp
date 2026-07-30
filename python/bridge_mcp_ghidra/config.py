"""Configuration constants, timeouts, environment, and logging for the bridge."""

import logging
import os

# ==========================================================================
# Request timeouts
# ==========================================================================

# Per-endpoint timeout overrides for expensive operations
ENDPOINT_TIMEOUTS = {
    "rename_variables": 120,
    "batch_rename_variables": 120,
    "batch_set_comments": 120,
    "analyze_function_complete": 120,
    "batch_rename_function_components": 120,
    "batch_set_variable_types": 90,
    "analyze_data_region": 90,
    "batch_create_labels": 60,
    "batch_delete_labels": 60,
    "disassemble_bytes": 120,
    "bulk_fuzzy_match": 180,
    "find_similar_functions_fuzzy": 60,
    "import_file": 300,
    "run_ghidra_script": 1800,
    "run_script_inline": 1800,
    "decompile_function": 45,
    "set_function_prototype": 45,
    "rename_function": 45,
    "rename_function_by_address": 45,
    "consolidate_duplicate_types": 60,
    "batch_analyze_completeness": 120,
    "apply_function_documentation": 60,
    # Java caps attach at requested timeout_seconds + 30 (maximum 150 seconds)
    # and detach at 120 seconds. Keep the bridge socket alive for a 15-second
    # margin so it receives the server's conclusive response instead of
    # reporting an ambiguous client-side timeout.
    "attach": 165,
    "detach": 135,
    "default": 30,
}

DEFAULT_TCP_URL = "http://127.0.0.1:8089"
DEFAULT_TCP_PORT = 8089
# When set, forwarded to the Ghidra server as `Authorization: Bearer <token>`.
# Same env var the plugin/headless server enforces (v5.4.1+); unset = no header.
AUTH_TOKEN = (os.getenv("GHIDRA_MCP_AUTH_TOKEN") or "").strip()
# Bridge-side TCP port scan range. Mirrors the plugin's
# TCP_PORT_FALLBACK_RANGE so a TCP-only multi-instance setup (e.g. Windows
# 10 pre-1803 where AF_UNIX is unavailable) can still be discovered without
# having to set GHIDRA_MCP_URL per instance. See issue #175 + Copilot review.
TCP_PORT_SCAN_RANGE = 16

# Debugger proxy target (debugger/server.py). Empty/default points at the
# standalone debugger server's default port.
DEBUGGER_URL = os.getenv("GHIDRA_DEBUGGER_URL", "http://127.0.0.1:8099")
# Mandatory bearer token for the optional standalone debugger service. The
# service refuses to start with an empty value, and the bridge withholds all
# windbg_* tools unless the same nonblank value passes its authenticated probe.
DEBUGGER_AUTH_TOKEN = (os.getenv("GHIDRA_DEBUGGER_AUTH_TOKEN") or "").strip()
DEBUGGER_PROTOCOL_MAJOR = 1

# ==========================================================================
# Logging
# ==========================================================================

LOG_LEVEL = os.getenv("GHIDRA_MCP_LOG_LEVEL", "INFO")
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL.upper(), logging.INFO),
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger("bridge_mcp_ghidra")

# ==========================================================================
# Tool-group / static-tool catalog constants
# ==========================================================================

MANAGEMENT_TOOL_NAMES = {
    "list_instances",
    "connect_instance",
    "list_tool_groups",
    "load_tool_group",
    "unload_tool_group",
    "check_tools",
    "search_tools",
    "import_file",
}

# Expert-only standalone WinDbg/pybag proxy tools. Ghidra's native TraceRMI
# debugger owns the public ``debugger_*`` namespace. Keeping the fallback under
# ``windbg_*`` prevents it from shadowing the native trace, Dynamic Listing,
# logical breakpoint, and snapshot tools.
DEBUGGER_TOOL_NAMES = {
    "windbg_address_map",
    "windbg_attach",
    "windbg_capabilities",
    "windbg_capture_stop",
    "windbg_detach",
    "windbg_find_processes",
    "windbg_status",
    "windbg_modules",
    "windbg_static_to_runtime",
    "windbg_runtime_to_static",
    "windbg_resolve_ordinal",
    "windbg_set_breakpoint",
    "windbg_remove_breakpoint",
    "windbg_list_breakpoints",
    "windbg_continue",
    "windbg_run_until_stop",
    "windbg_interrupt",
    "windbg_set_exception_passthrough",
    "windbg_step_into",
    "windbg_step_over",
    "windbg_registers",
    "windbg_read_memory",
    "windbg_stack_trace",
    "windbg_read_args",
    "windbg_trace_function",
    "windbg_trace_stop",
    "windbg_trace_log",
    "windbg_trace_list",
    "windbg_watch_memory",
    "windbg_watch_stop",
    "windbg_watch_log",
}

# Full structural set: every tool name the bridge may define. Used for
# name-collision detection / reservation so dynamic tool names are platform-stable.
_ALL_STATIC_TOOL_NAMES = MANAGEMENT_TOOL_NAMES | DEBUGGER_TOOL_NAMES

# Active set: static tools actually registered with this process. Standalone
# WinDbg names are added only after explicit opt-in plus a compatible backend
# probe. Mutated in place (|=), never rebound, so importers see the update.
STATIC_TOOL_NAMES = set(MANAGEMENT_TOOL_NAMES)

# Core groups always loaded on connect (essential for basic RE workflow)
CORE_GROUPS = {"listing", "function", "program"}
