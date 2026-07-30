# MCP tool safety metadata

GhidraMCP publishes MCP `ToolAnnotations` for bridge-management, debugger and
schema-derived Ghidra tools.

The annotations improve client UX:

- `readOnlyHint` distinguishes observation from state changes.
- `destructiveHint` marks unclassified writes conservatively.
- `idempotentHint` identifies repeatable reads.
- `openWorldHint` is explicitly `false` for the native Ghidra debugger lane,
  which is restricted to the local loopback TraceRMI/Windows process boundary.
  It is locality metadata, not a harmlessness claim or an authorization grant.

## Important boundary

MCP annotations are hints, not authorization. A client must still enforce its
own allow/ask/deny policy. The server-side controls remain authoritative:

- loopback binding and DNS-rebinding protection
- bearer authentication when configured
- `GHIDRA_MCP_FILE_ROOT` path containment
- `GHIDRA_MCP_ALLOW_SCRIPTS` script execution gate
- `GHIDRA_MCP_REQUIRE_PROGRAM_SELECTORS` explicit program routing

When explicit program routing is enabled, the bridge removes
`get_data_type_size`, `tool_goto_address`, and `tool_launch_codebrowser` from
its effective and lazy tool catalogs. Those three GUI schemas do not carry a
qualified program identity and can otherwise use mutable CodeBrowser state.
This is a strict-mode restriction only; normal OpenCode sessions retain all
three tools.

## Why method alone is insufficient

The historical HTTP API has four state-changing GET routes:

- `open_program`
- `save_program`
- `save_all_programs`
- `switch_program`

It also has six POST routes that only perform analysis reads:

- `analyze_data_region`
- `analyze_struct_field_usage`
- `detect_array_bounds`
- `get_assembly_context`
- `get_bulk_xrefs`
- `get_field_access_context`

These exceptions live in
`python/bridge_mcp_ghidra/tool_annotations.py`. A GET is read-only only when
its exact normalized name appears in the reviewed `READ_ONLY_GET_TOOL_NAMES`
allowlist; an unknown or newly added GET fails conservative. All other POST
tools default to destructive/non-idempotent. This is intentionally
conservative.

The 22 native `debugger_*` tools use a separate complete policy matrix instead
of HTTP-method inference:

- Passive local trace/catalog reads are read-only and idempotent.
- `debugger_registers` and `debugger_read_memory` are non-read-only,
  non-destructive, and non-idempotent because they actively refresh local trace
  state from the live target.
- Attach, detach, execution control, stepping, and breakpoint mutation are
  destructive/non-idempotent client hints.
- Every native debugger tool explicitly sets `openWorldHint=false`.

This matrix is a prompting aid only. `openWorldHint=false` must not suppress an
approval prompt for attach, detach, execution control, breakpoint mutation, or
forced register/memory capture: those actions still cross a local process or
live-trace boundary. PID/path/start-time/hash binding, exact trace-process
ownership, local-only runtime configuration, and the controlled fixture remain
the security boundary.

For native `debugger_*` routes, the reviewed bridge matrix is authoritative and
cannot be weakened by server-supplied annotations. For other routes, complete
boolean annotations from `/mcp/schema` are preserved; partial or incorrectly
typed annotations are ignored so a missing risk field cannot weaken the
conservative fallback.

## Adding or changing an endpoint

When adding a new endpoint:

1. Use POST for any state change.
2. If a POST is genuinely read-only, add its normalized tool name to
   `READ_ONLY_POST_TOOL_NAMES`.
3. If a generic GET is genuinely read-only, review it and add its normalized exact
   name to `READ_ONLY_GET_TOOL_NAMES`.
4. If compatibility forces a state-changing GET, add it to
   `MUTATING_GET_TOOL_NAMES`.
5. If it is a native `debugger_*` route, add it to the explicit
   `NATIVE_DEBUGGER_TOOL_ANNOTATIONS` matrix instead.
6. Run `tests/unit/test_tool_annotations.py`.
7. Review the generated MCP `tools/list` annotations in an inspector or client.

The catalog-drift test flags newly named state-changing-looking GET routes so
they cannot silently inherit `readOnlyHint=true`.
