# OpenCode Ghidra workflow

This repository's project-local `ghidra_qualification` MCP server is the only
Ghidra server OpenCode should use for qualification. The configuration does not
select or restrict a provider, model, agent, or mode.

## Connection contract

- Connect only to `http://127.0.0.1:18089`.
- Require the active project name `GhidraMCP-Qualification`.
- Do not scan ports, retarget the bridge, use the normal 8089 Ghidra instance,
  or invoke any `windbg_*` fallback tool.
- Refresh the MCP server after Ghidra or the extension restarts.
- Treat a connection, schema, selector, identity, or capability mismatch as a
  failed qualification. Do not silently fall back.
- The extension publishes the audited 239-route GUI-safe schema. Strict
  program routing exposes 236 of those routes through the bridge:
  selector-free `get_data_type_size`, `tool_goto_address`, and
  `tool_launch_codebrowser` are omitted because they can use mutable
  CodeBrowser state. Normal non-strict OpenCode retains all 239. Headless
  project lifecycle, Ghidra server
  administration/version control, bridge bootstrap, schema bootstrap,
  open-project, and application-shutdown routes are intentionally not
  advertised.
- The native debugger set must contain exactly these 22 unsuffixed tools:
  `debugger_attach`, `debugger_capabilities`, `debugger_detach`,
  `debugger_dynamic_to_static`, `debugger_interrupt`,
  `debugger_launch_offers`, `debugger_list_breakpoints`, `debugger_modules`,
  `debugger_processes`, `debugger_read_memory`, `debugger_registers`,
  `debugger_remove_breakpoint`, `debugger_resume`, `debugger_set_breakpoint`,
  `debugger_stack_trace`, `debugger_static_to_dynamic`, `debugger_status`,
  `debugger_step_into`, `debugger_step_out`, `debugger_step_over`,
  `debugger_threads`, and `debugger_traces`.
- `openWorldHint=false` on this native set means local-only scope, not that an
  action is safe to run without approval. Keep the configured `ask` rule for
  every `ghidra_qualification_*` call.

## Program identity

Call `list_open_programs` first. For every argument named `program`,
`source_program`, `target_program`, `program_a`, or `program_b`, pass the exact
project path returned by that tool. A display name or guessed path is not an
acceptable substitute.

For native attachment, independently obtain and pass all of:

- numeric PID;
- canonical executable path;
- process start identity;
- exact open-program project path.

The attached trace process path, PID, and start identity must match the requested
process. Before attach, the selected open program's imported executable path
and SHA-256 must also bind the exact target image. Use `debugger_modules` to
copy the exact `trace_module_path` for address mapping. Never infer either
identity from a display name.

## Static analysis

Start with connection/project/program status, then use the smallest read-only
calls that answer the question:

1. Inspect open programs and exact program identity.
2. Enumerate functions, symbols, imports, exports, memory blocks, and strings.
3. Decompile or disassemble only the relevant functions.
4. Follow callers, callees, call graphs, and cross-references.
5. Use P-code, data types, searches, emulation, and batch documentation only
   when their prerequisites and scope are explicit.
6. Keep claims tied to the exact program and current analysis results.

Do not treat an empty response as proof of absence until the call arguments and
program selector are confirmed valid.

## Native dynamic analysis

Use only Ghidra's built-in Debugger/TraceRMI path:

1. Check `debugger_capabilities` and `debugger_launch_offers`.
2. Start or identify only an explicitly authorized process.
3. Re-check PID, executable path, and start identity immediately before attach.
4. Attach with all identity fields and the exact program selector.
5. Confirm active target/trace identity, threads, modules, mappings, and the
   imported-program hash binding.
6. Set a controlled breakpoint at its **dynamic** address, supplying both the
   exact static `program` project path and the exact `trace_module_path` copied
   from `debugger_modules`; then prove the expected static-to-dynamic mapping.
7. Resume and poll `debugger_status` until a later present snapshot reports the
   expected stopped state at the controlled breakpoint. `action_accepted` is a
   dispatch receipt, not completion proof.
8. Read registers, stack, and only the bounded memory needed for the task.
9. Step only from a verified controlled stop; after every step, resume, or
   interrupt receipt, poll independently for its resulting snapshot/state.
   If any run-control result reports `outcome_unknown=true`,
   `action_dispatched="unknown"`, and `retry_safe=false`, never replay that
   action. Re-read status and trace state and retain the ambiguity even if the
   target later appears RUNNING or STOPPED.
10. Remove temporary breakpoints.
11. Detach and require its successful receipt fields (`target_preserved=true`,
    `target_alive=true`, `session_active=false`, and `target_connected=false`)
    and a final `debugger_status` with `native_session_active=false`,
    `trace_active=false`, and `target_connected=false`. Do not replay a detach
    whose outcome is unknown; observe the retained session instead.

Attachment, execution control, breakpoints, forced capture, and detach are
state-changing actions. The project config marks every
`ghidra_qualification_*` call as `ask` for normal interactive sessions.
Do not run this qualification lane with OpenCode `--auto`: auto mode can
approve `ask` rules and therefore removes the interactive prompt. Treat the
permission setting as a client UX guard, not an authorization boundary.

Strict one-program routing also hides `get_data_type_size`,
`tool_goto_address`, and `tool_launch_codebrowser`. Their published GUI
schemas have no exact `program` selector and otherwise fall back to mutable
CodeBrowser state. They remain available in ordinary non-strict interactive
OpenCode sessions.

## Repository qualification fixture

Automated live qualification is restricted to
`tests/fixtures/debugger_x64/build/GhidraDebuggerFixture.exe` and its companion
DLL, staged by the qualification wrapper into a fresh isolated run. Never attach
the qualification workflow to an unrelated user process or binary. Evidence from
a previous extension build, Ghidra run, PID, trace, or ASLR layout does not qualify
the current artifact.

## Timeouts and evidence boundary

The project-local OpenCode timeout is 180 seconds. It intentionally outlives
the bridge's 165-second attach budget (up to 120 seconds requested work plus a
30-second Java cleanup reserve) and its 135-second detach budget (120-second
Java endpoint deadline), each with the bridge's 15-second response margin. Do
not lower the client timeout for qualification.

The fixture build, wrapper setup, strict listener checks, schemas, unit tests,
and Pester tests are offline or isolated-runtime evidence only. They do not by
themselves prove a live TraceRMI attach, mapping, breakpoint, run-control
result, or detach. The accepted two-process lifecycle, earlier failed
automation, exact OpenCode sessions, and deferred capabilities are recorded in
[the 2026-07-30 live qualification report](qualification/2026-07-30-LIVE-DEBUGGER-QUALIFICATION.md).
No dynamic tool group was loaded in that run, so the `tools/list_changed`
refresh check was not applicable; it remains required whenever a future run
does load one.

When using a low-cost model, do not ask it to infer identifiers or fill in
arguments. Supply the exact PID, canonical executable path, start identity,
project path, trace-module path, dynamic address, and bounded sizes/depths in
the request, then have an independent reviewer verify the returned identity,
mapping, and observed completion evidence before advancing the workflow.
