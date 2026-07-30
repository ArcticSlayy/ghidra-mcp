"""Debugger proxy tools — forward to the standalone debugger server.

Each tool proxies an HTTP request to ``debugger/server.py`` on
``GHIDRA_DEBUGGER_URL`` (see :data:`bridge_mcp_ghidra.config.DEBUGGER_URL`).
"""

import http.client
import json
import os
import sys
from urllib.parse import urlencode, urlparse

from . import config
from . import dispatch
from . import isolation
from . import state
from .config import (
    DEBUGGER_AUTH_TOKEN,
    DEBUGGER_PROTOCOL_MAJOR,
    DEBUGGER_URL,
    DEBUGGER_TOOL_NAMES,
    logger,
)
from .server import mcp
from .tool_annotations import static_tool_annotations
from .validation import validate_server_url


def _debugger_enabled(
    url: str = DEBUGGER_URL,
    platform: str = sys.platform,
    override: str | None = None,
    auth_token: str | None = None,
    probe=None,
) -> bool:
    """Whether to register the WinDbg debugger proxy tools on this host.

    The standalone debugger server (debugger/server.py) wraps dbgeng/WinDbg via
    pybag and does not populate Ghidra's native trace database. It is therefore
    an expert fallback, not the default debugger authority. Registration
    requires:

      - GHIDRA_DEBUGGER_TOOLS=1 (or true/yes/on) explicit opt-in.
      - Windows, a loopback-only URL, and a successful compatible authenticated
        status probe.

    The tool *functions* are always defined regardless; only their MCP
    registration is gated. Ghidra TraceRMI keeps the clean ``debugger_*`` tool
    names; this fallback is exposed as ``windbg_*``.
    """
    if isolation.strict_url_enabled():
        # Qualification mode has one network authority: the exact native
        # Ghidra URL. The legacy standalone WinDbg HTTP proxy must neither
        # probe nor register, even if another environment variable enables it.
        return False
    if override is None:
        override = os.getenv("GHIDRA_DEBUGGER_TOOLS")
    if override is None or not override.strip():
        return False
    if override.strip().lower() not in {"1", "true", "yes", "on"}:
        return False
    if not platform.startswith("win"):
        return False
    if not validate_server_url(url):
        return False
    if auth_token is None:
        auth_token = (os.getenv("GHIDRA_DEBUGGER_AUTH_TOKEN") or "").strip()
    if not auth_token:
        return False
    backend_probe = probe or _debugger_backend_reachable
    return bool(backend_probe(url, auth_token))


def _debugger_backend_reachable(
    url: str = DEBUGGER_URL,
    auth_token: str = DEBUGGER_AUTH_TOKEN,
    timeout: float = 0.75,
) -> bool:
    """Return true only for a live, compatible local debugger service."""

    if isolation.strict_url_enabled():
        return False
    if not validate_server_url(url) or not auth_token:
        return False
    parsed = urlparse(url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=timeout)
    headers = {"Authorization": f"Bearer {auth_token}"} if auth_token else {}
    try:
        conn.request("GET", "/health")
        health_response = conn.getresponse()
        health_data = health_response.read()
        if health_response.status != 200:
            return False
        health = json.loads(health_data.decode("utf-8"))
        if not isinstance(health, dict):
            return False
        if health.get("service") != "ghidra-mcp-debugger":
            return False
        if health.get("auth_required") is not True:
            return False
        version = str(health.get("protocol_version", ""))
        try:
            protocol_major = int(version.split(".", 1)[0])
        except (TypeError, ValueError):
            return False
        if protocol_major != DEBUGGER_PROTOCOL_MAJOR:
            return False

        conn.request("GET", "/debugger/status", headers=headers)
        response = conn.getresponse()
        data = response.read()
        if response.status != 200:
            return False
        payload = json.loads(data.decode("utf-8"))
        return isinstance(payload, dict) and isinstance(payload.get("state"), str)
    except (OSError, ValueError, json.JSONDecodeError):
        return False
    finally:
        conn.close()


_DEBUGGER_ACTIVE = _debugger_enabled()
if _DEBUGGER_ACTIVE:
    config.STATIC_TOOL_NAMES |= DEBUGGER_TOOL_NAMES


def _debugger_tool(*dargs, **dkwargs):
    """Register an explicitly enabled fallback under the ``windbg_*`` prefix.

    When the debugger is inactive on this host the decorated function is left
    untouched (still importable / directly callable / unit-testable) but is not
    exposed as an MCP tool, keeping the tool list uncluttered on non-Windows.
    """
    if _DEBUGGER_ACTIVE:

        def _register(fn):
            options = dict(dkwargs)
            if not fn.__name__.startswith("debugger_"):
                raise ValueError("Standalone debugger tool functions must use debugger_* names")
            public_name = "windbg_" + fn.__name__[len("debugger_") :]
            if public_name not in DEBUGGER_TOOL_NAMES:
                raise ValueError(f"Standalone debugger tool {public_name!r} is not cataloged")
            options.setdefault("name", public_name)
            options.setdefault("annotations", static_tool_annotations(public_name))
            return mcp.tool(*dargs, **options)(fn)

        return _register

    def _skip(fn):
        return fn

    return _skip


def _debugger_request(
    method: str,
    path: str,
    body: dict | None = None,
    query: dict | None = None,
    timeout: int = 30,
) -> str:
    """Send a request to the debugger server. Returns JSON string."""
    if isolation.strict_url_enabled():
        return json.dumps(
            {
                "error": (
                    "Standalone WinDbg proxy traffic is disabled in "
                    "strict single-URL Ghidra qualification mode"
                )
            }
        )
    # The debugger server exposes powerful primitives (attach, read/write
    # memory, breakpoints). Refuse to proxy to a non-loopback URL even though
    # GHIDRA_DEBUGGER_URL is operator-set — mirrors the Ghidra TCP URL policy
    # and stops a stray/hostile env value from redirecting debugger traffic.
    if not validate_server_url(DEBUGGER_URL):
        return json.dumps(
            {
                "error": f"Refusing to use non-loopback debugger URL: {DEBUGGER_URL}. "
                "GHIDRA_DEBUGGER_URL must be http://<127.0.0.1|localhost|::1>:<port>."
            }
        )
    parsed = urlparse(DEBUGGER_URL)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=timeout)
    try:
        url = path
        if query:
            url += "?" + urlencode(query)
        headers = {"Content-Type": "application/json"} if body else {}
        if DEBUGGER_AUTH_TOKEN:
            headers["Authorization"] = f"Bearer {DEBUGGER_AUTH_TOKEN}"
        conn.request(method, url, body=json.dumps(body) if body else None, headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8")
        if resp.status >= 400:
            try:
                err = json.loads(data)
                return json.dumps({"error": err.get("error", data)})
            except Exception:
                return json.dumps({"error": data})
        return data
    except ConnectionRefusedError:
        return json.dumps(
            {
                "error": f"Debugger server not running at {DEBUGGER_URL}. "
                "Set a strong GHIDRA_DEBUGGER_AUTH_TOKEN in both the debugger "
                "server and MCP bridge environments, then start it with: "
                "uv run python -m debugger (or: python -m debugger)"
            }
        )
    except Exception as e:
        return json.dumps({"error": f"Debugger request failed: {e}"})
    finally:
        conn.close()


@_debugger_tool()
def debugger_attach(target: str) -> str:
    """Attach the debugger to a running process for live dynamic analysis.

    Connects to the target process via dbgeng (WinDbg engine). After attaching,
    use debugger_modules() to see loaded DLLs and debugger_set_breakpoint() to
    set breakpoints.

    Args:
        target: Process name (e.g. "Game.exe") or PID.
    """
    result = _debugger_request("POST", "/debugger/attach", {"target": target})

    # Auto-sync address map if Ghidra is connected
    if state._transport_mode != "none":
        try:
            # Fetch image bases from Ghidra for all open programs
            programs_text = dispatch.dispatch_get("/list_open_programs")
            if programs_text:
                programs_data = json.loads(programs_text)
                programs = programs_data if isinstance(programs_data, list) else programs_data.get("programs", [])
                # image_base is already present on each /list_open_programs
                # entry (ProgramScriptService.listOpenPrograms emits it) —
                # use it directly. The previous /get_metadata round-trip
                # was dead: that endpoint returns plain text, so
                # json.loads() always raised, the bare except swallowed
                # it, and ghidra_bases stayed empty so auto-sync never
                # fired.
                ghidra_bases = {}
                for prog in programs:
                    if isinstance(prog, str):
                        # Legacy plain-string list shape — no image_base
                        # available without a second call. Skip; the
                        # operator can run debugger_resolve_ordinal /
                        # sync manually.
                        continue
                    prog_path = prog.get("path") or prog.get("name") or ""
                    image_base = prog.get("image_base") or prog.get("imageBase")
                    if prog_path and image_base:
                        ghidra_bases[prog_path] = image_base
                if ghidra_bases:
                    _debugger_request("POST", "/debugger/sync_modules", {"ghidra_bases": ghidra_bases})
                    logger.info(
                        "debugger_attach: auto-synced %d Ghidra image base(s) " "to the debugger address map",
                        len(ghidra_bases),
                    )
                else:
                    logger.info(
                        "debugger_attach: no Ghidra image bases available "
                        "from /list_open_programs — address-map auto-sync "
                        "skipped (set up manually via debugger_resolve_ordinal "
                        "or /debugger/sync_modules)"
                    )
        except Exception as e:
            logger.warning(f"Auto-sync address map failed (non-fatal): {e}")

    return result


@_debugger_tool()
def debugger_detach() -> str:
    """Detach from the debugged process. The process continues running."""
    return _debugger_request("POST", "/debugger/detach")


@_debugger_tool()
def debugger_capabilities() -> str:
    """Describe the debugger protocol, backend, architecture, and features."""
    return _debugger_request("GET", "/debugger/capabilities")


@_debugger_tool()
def debugger_find_processes(name: str) -> str:
    """Find attach candidates by executable name without attaching.

    Name-based attach rejects ambiguity. Use the returned explicit PID for a
    deterministic attach when more than one process matches.

    Args:
        name: Executable name, for example ``ping.exe``.
    """
    return _debugger_request("GET", "/debugger/processes", query={"name": name})


@_debugger_tool()
def debugger_status() -> str:
    """Get debugger connection status, loaded modules, active traces/watches."""
    return _debugger_request("GET", "/debugger/status")


@_debugger_tool()
def debugger_address_map() -> str:
    """List current Ghidra-static to runtime module mappings."""
    return _debugger_request("GET", "/debugger/address_map")


@_debugger_tool()
def debugger_static_to_runtime(ghidra_address: str, module: str = "") -> str:
    """Translate a Ghidra static address to its current runtime address.

    Args:
        ghidra_address: Static address from the open Ghidra program.
        module: Optional module name for disambiguation.
    """
    return _debugger_request(
        "GET",
        "/debugger/to_runtime",
        query={"address": ghidra_address, "module": module},
    )


@_debugger_tool()
def debugger_runtime_to_static(runtime_address: str) -> str:
    """Translate a live runtime address back to module + Ghidra address."""
    return _debugger_request(
        "GET",
        "/debugger/to_ghidra",
        query={"address": runtime_address},
    )


@_debugger_tool()
def debugger_capture_stop(
    memory_bytes: int = 64,
    stack_depth: int = 8,
    last_hits: int = 10,
) -> str:
    """Capture compact evidence for the current stopped debugger state.

    The bounded snapshot includes status, registers, memory at the program
    counter, stack frames, breakpoints, and recent trace/watch hits. It is
    explicitly non-atomic because each debugger primitive is sampled in order.
    """
    return _debugger_request(
        "GET",
        "/debugger/capture_stop",
        query={
            "memory_bytes": str(memory_bytes),
            "stack_depth": str(stack_depth),
            "last_hits": str(last_hits),
        },
    )


@_debugger_tool()
def debugger_modules() -> str:
    """List loaded modules (DLLs) with runtime and Ghidra base addresses.

    Shows each module's name, runtime base, Ghidra base (if mapped),
    and the address offset between them.
    """
    return _debugger_request("GET", "/debugger/modules")


@_debugger_tool()
def debugger_resolve_ordinal(dll: str, ordinal: int) -> str:
    """Resolve a DLL ordinal export to its runtime and Ghidra addresses.

    Uses the ordinal export tables from dll_exports/*.txt combined with
    the current runtime address map.

    Args:
        dll: DLL name (e.g. "D2Common.dll").
        ordinal: Ordinal number (e.g. 10624).
    """
    return _debugger_request("GET", "/debugger/ordinal", query={"dll": dll, "ordinal": str(ordinal)})


@_debugger_tool()
def debugger_set_breakpoint(
    ghidra_address: str = "",
    module: str = "",
    bp_type: str = "software",
    oneshot: bool = False,
    runtime_address: str = "",
) -> str:
    """Set a breakpoint at a Ghidra address. Auto-translates to runtime address.

    Args:
        ghidra_address: Address in Ghidra (e.g. "0x6FD9F450"). Optional when
            runtime_address is supplied.
        module: DLL name for disambiguation (e.g. "D2Common.dll").
        bp_type: "software" (INT3) or "hardware" (debug register).
        oneshot: If true, breakpoint is removed after first hit.
        runtime_address: Direct live address for an unmapped sacrificial target.
    """
    return _debugger_request(
        "POST",
        "/debugger/breakpoint",
        {
            "ghidra_address": ghidra_address,
            "runtime_address": runtime_address,
            "module": module,
            "type": bp_type,
            "oneshot": oneshot,
        },
    )


@_debugger_tool()
def debugger_remove_breakpoint(bp_id: int) -> str:
    """Remove a breakpoint by its ID.

    Args:
        bp_id: Breakpoint ID returned by debugger_set_breakpoint.
    """
    return _debugger_request("DELETE", f"/debugger/breakpoint/{bp_id}")


@_debugger_tool()
def debugger_list_breakpoints() -> str:
    """List all active breakpoints with their addresses and status."""
    return _debugger_request("GET", "/debugger/breakpoints")


@_debugger_tool()
def debugger_continue(timeout_ms: int = 4000) -> str:
    """Resume execution and regain control at an event or bounded timeout.

    This uses dbgeng's event pump. The older nonblocking route only changed
    execution status and could leave the target unable to advance.
    """
    return _debugger_request(
        "POST",
        "/debugger/go_wait",
        {"timeout_ms": timeout_ms},
        timeout=max(30, int(timeout_ms / 1000) + 10),
    )


@_debugger_tool()
def debugger_run_until_stop(timeout_ms: int = 4000) -> str:
    """Run until a breakpoint/event or a bounded timeout interrupts execution.

    Args:
        timeout_ms: 50 to 120000 milliseconds.
    """
    return _debugger_request(
        "POST",
        "/debugger/go_wait",
        {"timeout_ms": timeout_ms},
        timeout=max(30, int(timeout_ms / 1000) + 10),
    )


@_debugger_tool()
def debugger_interrupt() -> str:
    """Interrupt a running target and return it to the stopped state."""
    return _debugger_request("POST", "/debugger/interrupt")


@_debugger_tool()
def debugger_set_exception_passthrough(enabled: bool = True) -> str:
    """Control first-chance exception pass-through for anti-debug workflows."""
    return _debugger_request(
        "POST",
        "/debugger/pass_exceptions",
        {"enabled": enabled},
    )


@_debugger_tool()
def debugger_step_into(count: int = 1) -> str:
    """Single-step into the next instruction(s). Follows calls.

    Args:
        count: Number of instructions to step (default 1).
    """
    return _debugger_request("POST", "/debugger/step_into", {"count": count})


@_debugger_tool()
def debugger_step_over(count: int = 1) -> str:
    """Step over the next instruction(s). Steps over calls.

    Args:
        count: Number of instructions to step (default 1).
    """
    return _debugger_request("POST", "/debugger/step_over", {"count": count})


@_debugger_tool()
def debugger_registers() -> str:
    """Read all CPU registers. Must be stopped at a breakpoint.

    Returns EAX-EDI, ESP, EBP, EIP, EFLAGS for x86.
    """
    return _debugger_request("GET", "/debugger/registers")


@_debugger_tool()
def debugger_read_memory(address: str, size: int = 64, address_type: str = "runtime", module: str = "") -> str:
    """Read memory from the debugged process.

    Returns hex dump and 32-bit DWORD interpretation of the memory region.

    Args:
        address: Memory address (hex, e.g. "0x6FD9F450").
        size: Number of bytes to read (max 4096).
        address_type: "runtime" for live address, "ghidra" to auto-translate.
        module: DLL name when address_type="ghidra" for disambiguation.
    """
    return _debugger_request(
        "GET",
        "/debugger/memory",
        query={
            "address": address,
            "size": str(size),
            "address_type": address_type,
            "module": module,
        },
    )


@_debugger_tool()
def debugger_stack_trace(depth: int = 20) -> str:
    """Get the call stack backtrace with return addresses mapped to Ghidra symbols.

    Args:
        depth: Maximum number of stack frames (default 20).
    """
    return _debugger_request("GET", "/debugger/stack", query={"depth": str(depth)})


@_debugger_tool()
def debugger_read_args(convention: str = "__stdcall", count: int = 4, arg_names: str = "") -> str:
    """Read function arguments at the current breakpoint based on calling convention.

    Reads arguments from registers and stack according to the calling convention.
    Must be stopped at a function entry point.

    Args:
        convention: __stdcall, __fastcall, __thiscall, or __cdecl.
        count: Number of arguments to read.
        arg_names: Comma-separated names for readability (e.g. "pUnit,nSkillId").
    """
    return _debugger_request(
        "GET",
        "/debugger/read_args",
        query={"convention": convention, "count": str(count), "arg_names": arg_names},
    )


@_debugger_tool()
def debugger_trace_function(
    ghidra_address: str,
    module: str = "",
    convention: str = "__stdcall",
    arg_count: int = 4,
    arg_names: str = "",
    capture_return: bool = False,
    max_hits: int = 0,
) -> str:
    """Start non-breaking tracing on a function. Logs every call with arguments
    WITHOUT stopping the game.

    The handler reads arguments and auto-resumes execution in ~0.5ms,
    invisible at the game's 25fps. Use debugger_trace_log() to read results.

    Args:
        ghidra_address: Function address in Ghidra.
        module: DLL name (e.g. "D2Common.dll").
        convention: __stdcall, __fastcall, __thiscall, __cdecl.
        arg_count: Number of arguments to capture.
        arg_names: Comma-separated arg names (e.g. "pUnit,nSkillId,nWeaponSpeed").
        capture_return: Also capture return value (EAX).
        max_hits: Stop tracing after N hits (0 = unlimited).
    """
    return _debugger_request(
        "POST",
        "/debugger/trace/start",
        {
            "ghidra_address": ghidra_address,
            "module": module,
            "convention": convention,
            "arg_count": arg_count,
            "arg_names": arg_names,
            "capture_return": capture_return,
            "max_hits": max_hits,
        },
    )


@_debugger_tool()
def debugger_trace_stop(trace_id: int = -1) -> str:
    """Stop a function trace. Use trace_id=-1 to stop all traces.

    Args:
        trace_id: ID returned by debugger_trace_function, or -1 for all.
    """
    return _debugger_request("POST", "/debugger/trace/stop", {"trace_id": trace_id})


@_debugger_tool()
def debugger_trace_log(trace_id: int = -1, last_n: int = 50) -> str:
    """Read the trace log. Shows timestamped function calls with arguments.

    Args:
        trace_id: Filter by trace ID, or -1 for all traces.
        last_n: Number of most recent entries to return.
    """
    return _debugger_request(
        "GET",
        "/debugger/trace/log",
        query={"trace_id": str(trace_id), "last_n": str(last_n)},
    )


@_debugger_tool()
def debugger_trace_list() -> str:
    """List all active and completed traces with hit counts."""
    return _debugger_request("GET", "/debugger/trace/list")


@_debugger_tool()
def debugger_watch_memory(ghidra_address: str, size: int = 4, access: str = "write", module: str = "") -> str:
    """Set a hardware watchpoint on a memory range to monitor read/write access.

    Limited to 4 simultaneous watchpoints (x86 debug register limit).
    Use debugger_watch_log() to see hits.

    Args:
        ghidra_address: Start address in Ghidra.
        size: Bytes to watch (1, 2, or 4).
        access: "read", "write", or "readwrite".
        module: DLL name for address resolution.
    """
    return _debugger_request(
        "POST",
        "/debugger/watch/start",
        {
            "ghidra_address": ghidra_address,
            "module": module,
            "size": size,
            "access": access,
        },
    )


@_debugger_tool()
def debugger_watch_stop(watch_id: int = -1) -> str:
    """Stop a memory watchpoint. Use watch_id=-1 to stop all.

    Args:
        watch_id: ID returned by debugger_watch_memory, or -1 for all.
    """
    return _debugger_request("POST", "/debugger/watch/stop", {"watch_id": watch_id})


@_debugger_tool()
def debugger_watch_log(watch_id: int = -1, last_n: int = 50) -> str:
    """Read the watchpoint hit log. Shows memory accesses with values and accessors.

    Args:
        watch_id: Filter by watch ID, or -1 for all.
        last_n: Number of most recent entries.
    """
    return _debugger_request(
        "GET",
        "/debugger/watch/log",
        query={"watch_id": str(watch_id), "last_n": str(last_n)},
    )
