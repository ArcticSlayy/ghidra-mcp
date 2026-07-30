# Professional reverse-engineering and pentesting MCP roadmap

**Research date:** 2026-07-29

**Implementation baseline:** `0c2c873c584cadb50ca85baa80af8fcf1f7785d0`

## Recommendation

Do not add another large batch of generic tools first. The repository already
has broad static analysis, lazy tool groups, search/check tools, and a
22-route native debugger catalog, with the bounded lifecycle behaviors in
the dated qualification report live-qualified. The highest-value professional
work is to make evidence provenance, stop events, thread/frame selection,
memory history, and breakpoint semantics exact before adding more dangerous
target controls.

This document is a researched implementation order. A roadmap item is not
live-qualified unless the dated qualification report explicitly says so. No
roadmap item is shipped or qualified merely because it appears here.

## Existing baseline — do not duplicate

The current repository already provides:

- 276 catalogued HTTP routes and a 239-route GUI-safe live schema;
- decompilation, disassembly, xrefs, call graphs, CFGs, raw/high P-code,
  bounded intrafunction dataflow, types, symbols, strings, emulation, and
  program lifecycle;
- heuristic function similarity and diffing;
- lazy tool groups plus `search_tools`, `check_tools`, load, and unload;
- exact program selectors and strict-routing exclusions;
- 22 native Ghidra TraceRMI debugger tools covering exact attach identity,
  mappings, software breakpoints, registers, memory, stack, stepping,
  resume/interrupt, cleanup, and target-preserving detach.

Raw P-code, basic xrefs, generic tool search, and basic debugger controls do
not need parallel replacements.

## Common evidence envelope

Every new professional-grade result should return one consistent provenance
envelope:

```text
extension_build + schema_hash
program_project_path + program_sha256
session_id + trace_id + snapshot
thread_path + frame_level
operation_id + completion_state
truncated + warnings + evidence_level
```

Allowed completion states for side-effecting work should be:

- `not_started`
- `dispatched`
- `completed`
- `outcome_unknown`

An `outcome_unknown` mutation must never be automatically replayed.

## P0 — professional minimum

### 1. Transport, schema, cancellation, and receipt correctness

Add a schema/capability hash and prove that the live Java routes,
`/mcp/schema`, bridge registry, and MCP `tools/list` agree for each profile.
Finish cancellation semantics before adding more side effects.

Why first:

- upstream [PR #412](https://github.com/bethington/ghidra-mcp/pull/412)
  documents live routes that were invisible to schema-driven clients;
- upstream [PR #413](https://github.com/bethington/ghidra-mcp/pull/413)
  documents a cancellation race that could cross the request-send boundary
  and later transmit a side effect;
- dynamic tool updates must reach every live MCP session, not only the most
  recent one.

Required tests: stdio and streamable HTTP; cancellation before, during, and
after the send window; multi-session `tools/list_changed`; no replay after an
unknown outcome.

### 2. Atomic stop-event evidence

Add:

```text
debugger_wait_for_stop(session_id, after_snapshot, timeout_ms)
debugger_stop_context(session_id, snapshot, thread_path?, frame_level?)
```

Return the stop reason, event thread, PC/SP, owned breakpoint hit, exception
code/chance when available, mapped static location, snapshot, registers,
stack, and module/region deltas.

A resume or step receipt proves only that control was dispatched. It does not
prove which later event stopped the process. Never infer the event from GUI
focus.

### 3. Exact thread and frame addressing

Add `thread_path` and `frame_level` to register, stack, step, and stop-context
operations. If the backend requires temporary context activation, make that a
separate, recorded action and restore prior context.

Ghidra exposes register storage by exact thread and stack frame through
[TraceMemoryManager](https://ghidra.re/ghidra_docs/api/ghidra/trace/model/memory/TraceMemoryManager.html).
Current-thread GUI state is not a stable multi-agent selector.

### 4. Regions and bounded snapshot history

Add:

```text
debugger_regions(snapshot)
debugger_module_sections(snapshot, trace_module_path)
debugger_read_memory_ranges(snapshot, ranges, max_total_bytes)
debugger_diff_memory(from_snapshot, to_snapshot, ranges)
debugger_snapshot_timeline(from_snapshot, to_snapshot, limit)
```

Return exact region path/range, RWX permissions, backing/module identity,
lifespan, memory state, hashes, changed subranges, truncation, and freshness.
Do not perform whole-process dumps by default.

Ghidra's [Memory Map guide](https://ghidra.re/ghidra_docs/GhidraClass/Debugger/A6-MemoryMap.html)
describes stacks, heaps, mapped modules, RWX permissions, selective capture,
and ASLR-aware static mappings. Its API supports regions at a snapshot,
thread/frame register spaces, and memory-state changes between snapshots.

### 5. Breakpoint and watchpoint parity

Extend the existing owned-breakpoint model with backend-advertised:

- software execute;
- hardware execute;
- hardware read;
- hardware write;
- explicit length;
- enable and disable without deletion.

Return requested and effective kind, backend limits, physical location,
static mapping, snapshot, and ownership token. Reject unsupported alignment,
size, or hardware-slot requests before dispatch.

Ghidra documents `SW_EXECUTE`, `HW_EXECUTE`, `HW_READ`, and `HW_WRITE` in its
[Breakpoint guide](https://ghidra.re/ghidra_docs/GhidraClass/Debugger/A3-Breakpoints.html).
Microsoft documents read/write/execute processor breakpoints plus separate
enable/disable controls in
[WinDbg breakpoint controls](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/methods-of-controlling-breakpoints).

Do not accept arbitrary debugger command strings or handlers. Do not validate
a read watchpoint by using the MCP's own `read_memory` on the watched range.

### 6. Cohesive static loader and mitigation inventory

Prefer one paginated composite:

```text
program_structure(program, include=[...])
```

Include memory blocks with RWX/initialized/overlay/source/file offset, entry
points, imports with library/ordinal, exports, relocations and status,
debug/PDB identity, TLS/init callbacks, load-config mitigations,
exception/unwind metadata, resources, and loader warnings where the format
supports them.

Label loader-derived, analyzer-derived, and inferred facts separately.

## P1 — high-value analysis accelerators

### 1. Safe launch before entry

Add an explicit `debugger_launch` with:

- approved executable path and SHA-256;
- argument array, never a shell string;
- explicit working directory;
- narrowly allowlisted environment;
- timeout and initial-breakpoint policy;
- no inherited secret environment.

This enables TLS callbacks, packer stubs, and pre-`main` initialization.
Microsoft states the
[initial breakpoint](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/initial-breakpoint)
occurs after the main image and static DLLs load but before DLL initialization.

### 2. Runtime/static comparison and unpack capture

Add:

```text
debugger_compare_module(program, trace_module_path, snapshot, scope)
debugger_capture_module_plan(regions, destination)
debugger_capture_module_apply(plan_id)
```

Report executable-page changes, relocation-aware differences, permissions,
hashes, and candidate entry transitions. Capture must create a new artifact
and Ghidra program, never overwrite the source. Do not label a candidate OEP
or reconstructed import table as fact without evidence.

### 3. Native BSim and real program diffing

Keep the existing matcher labelled `heuristic`, then add local-only:

```text
bsim_index_status
bsim_index_program
bsim_query_function
program_diff_summary
program_diff_ranges
```

Ghidra's [BSim](https://ghidra.re/ghidra_docs/GhidraClass/BSim/README.html)
uses decompiler-derived structural similarity across compilers and
architectures. Use a local database by default. Outbound archive/BSim exchange
must fail closed; upstream
[issue #391](https://github.com/bethington/ghidra-mcp/issues/391) documents a
hardcoded private destination and why empty configuration must not fall back
to a network address.

### 4. Stable decompiler IR and bounded interprocedural slices

Enrich existing P-code output with stable mappings among Clang tokens,
HighSymbols, varnodes, P-code sequence numbers, and machine addresses. Add
bounded call-depth 0–2 slices with alias uncertainty, indirect-call
candidates, evidence paths, and explicit truncation.

Do not advertise automated "taint" or "vulnerability" conclusions as findings.
They are bounded hypotheses for analyst review.

### 5. Richer xrefs, paths, symbols, and strings

Add:

- reference operand index, `RefType`, `SourceType`, instruction/function, and
  thunk chain;
- bounded shortest caller path, dominators, reverse reachability, and
  uncertain indirect edges;
- potential/undefined strings with encoding, confidence, and xrefs;
- symbol/type provenance, conflicts, and PDB/module match health.

### 6. Multi-agent usability without choosing the user's model

Preserve provider, model, agent, and mode freedom. Add risk profiles
independent of model choice:

- `static-read`
- `dynamic-read`
- `dynamic-control`
- `program-mutate`
- `target-mutate`
- `admin`

Add compact/JSON/artifact result modes, cursor pagination, response budgets,
per-program mutation leases, and session-scoped context. Prefer bounded
composites such as `triage_program` over another hundred one-off tools.
Upstream [issue #307](https://github.com/bethington/ghidra-mcp/issues/307)
identifies tool-catalog bloat and recommends search-first exposure and modern
streamable HTTP.

## P2 — separate opt-in profiles

### Static patch and export

Use plan → exact preimage check → transaction → new output file → reanalysis
diff → undo receipt. Never overwrite the original binary.

### Live memory/register writes

Require a separate profile, stopped target, tiny bounded writes, exact
session/thread/frame/snapshot, expected preimage, and restoration evidence.
Executable and control-flow writes stay disabled by default.

### Exception policy

Expose read-only last-event and filter state first. Any mutation must name one
exact exception code, distinguish break status from handling status, read back
the effective policy, and restore it. Never expose "ignore all" or a generic
command string.

### Time Travel Debugging

Prioritize read-only import/query of owner-supplied traces. Recording requires
a separate elevated workflow, explicit storage quota and retention, and a
PII/secrets warning. Microsoft's
[TTD overview](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/time-travel-debugging-overview)
documents elevation, large trace files, recording overhead, and potentially
sensitive memory, registry, path, and file content.

### Remote and kernel debugging

Use separate backend profiles and qualification fixtures. Never inherit local
PID/path/start assumptions or silently fall back to a local target.

### Generic execution

Keep arbitrary CLI commands, target function calls, injection, and arbitrary
scripts unavailable. Fixed, audited operations are easier to authorize,
reason about, test, and clean up.

### Computer use

Keep screenshots and mouse/keyboard control in the separate `windows_ui` MCP
with explicit user approval. GUI observation can help an analyst, but it must
never establish program, process, trace, or snapshot identity.

## Qualification matrix for every new capability

Before advertising a new capability:

1. **Contract:** live routes, schema, bridge registry, and both MCP transports
   agree exactly; disabled profiles are absent.
2. **Static fixtures:** PE and ELF fixtures cover imports/exports,
   relocations, TLS/init arrays, unwind/exception metadata, debug metadata,
   overlays, and multiple address spaces.
3. **Dynamic fixture:** two fresh processes, two threads, ASLR, late DLL load,
   pre-main stop, stack/heap/RWX regions, breakpoint kinds, exception events,
   exact frame reads, cleanup, and target-preserving detach.
4. **Negative identity:** wrong PID, path, start identity, hash, module,
   thread, frame, or snapshot fails before dispatch.
5. **Failure injection:** cancellation and timeout before/after dispatch, late
   TraceRMI events, GUI focus changes, partial cleanup, and unknown outcomes
   never cause replay.
6. **Concurrency:** two read-only clients plus one mutation lease cannot leak
   program, session, thread, frame, or current-GUI state.
7. **Evidence:** retain commit, JAR, schema, fixture, run, version, timestamp,
   bounded output, and cleanup identities.

Recommended implementation order:

1. transport/schema/receipt correctness;
2. atomic stop context and thread/frame selectors;
3. regions and bounded memory history;
4. breakpoint/watchpoint kinds;
5. static loader/security inventory;
6. safe launch;
7. BSim, stable IR, and runtime capture;
8. only then consider writes, exception mutation, TTD, or remote/kernel work.
