"""Strict single-URL isolation for controlled qualification sessions.

Ordinary bridge operation intentionally discovers UDS and nearby TCP
instances. Qualification mode must do the opposite: contact one explicit
loopback URL and never enumerate, probe, clean up, or reconnect through any
other transport.
"""

import json
import os
from urllib.parse import urlparse


_TRUE_VALUES = {"1", "true", "yes", "on"}


class StrictIsolationError(RuntimeError):
    """The strict qualification target is missing, invalid, or unexpected."""


def strict_url_enabled() -> bool:
    """Return whether discovery-free single-URL mode is enabled."""
    return (
        os.getenv("GHIDRA_MCP_STRICT_URL", "").strip().lower()
        in _TRUE_VALUES
    )


def strict_server_url() -> str:
    """Return the one permitted server URL or fail closed."""
    url = (os.getenv("GHIDRA_MCP_URL") or "").strip()
    if not url:
        raise StrictIsolationError(
            "GHIDRA_MCP_STRICT_URL requires GHIDRA_MCP_URL"
        )
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError as exc:
        raise StrictIsolationError(
            "Strict Ghidra URL has an invalid port"
        ) from exc
    if (
        parsed.scheme != "http"
        or parsed.hostname not in {"127.0.0.1", "::1"}
        or port is None
        or port < 1
        or port > 65535
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.params
        or parsed.path not in {"", "/"}
    ):
        raise StrictIsolationError(
            "Strict Ghidra URL must use literal loopback, HTTP, "
            "an explicit port, and no credentials/path/query/fragment"
        )
    host = (
        f"[{parsed.hostname}]"
        if parsed.hostname == "::1"
        else parsed.hostname
    )
    return f"http://{host}:{port}"


def expected_project() -> str | None:
    """Return the exact project identity, required in strict mode."""
    value = (
        os.getenv("GHIDRA_MCP_EXPECT_PROJECT") or ""
    ).strip()
    if strict_url_enabled() and not value:
        raise StrictIsolationError(
            "GHIDRA_MCP_STRICT_URL requires "
            "GHIDRA_MCP_EXPECT_PROJECT"
        )
    return value or None


def _unwrap_response_data(text: str) -> dict:
    data = json.loads(text)
    if isinstance(data, dict) and "data" in data:
        data = data["data"]
    if not isinstance(data, dict):
        raise StrictIsolationError(
            "Strict server returned non-object instance metadata"
        )
    return data


def fetch_strict_instance_info(
    url: str | None = None,
    timeout: int = 5,
) -> dict:
    """Query only the strict URL and validate its project identity."""
    target = url or strict_server_url()
    if target != strict_server_url():
        raise StrictIsolationError(
            "Refusing instance query outside the strict Ghidra URL"
        )
    try:
        # Local import avoids a module cycle: transport itself enforces this
        # strict policy as the final backstop.
        from . import transport

        text, status = transport.tcp_request(
            target,
            "GET",
            "/mcp/instance_info",
            timeout=timeout,
        )
    except Exception as exc:
        raise StrictIsolationError(
            f"Strict Ghidra instance is unreachable: {exc}"
        ) from exc
    if status != 200:
        raise StrictIsolationError(
            f"Strict Ghidra instance metadata returned HTTP {status}"
        )
    info = _unwrap_response_data(text)
    required_project = expected_project()
    actual_project = str(info.get("project") or "").strip()
    if actual_project != required_project:
        raise StrictIsolationError(
            "Strict Ghidra project identity mismatch: "
            f"expected '{required_project}', got "
            f"'{actual_project or 'none'}'"
        )
    return info


def requested_project_matches(
    info: dict,
    requested: str,
) -> bool:
    """Apply the bridge's exact-then-substring project matching rule."""
    if not requested:
        return True
    actual = str(info.get("project") or "")
    return actual == requested or requested.lower() in actual.lower()
