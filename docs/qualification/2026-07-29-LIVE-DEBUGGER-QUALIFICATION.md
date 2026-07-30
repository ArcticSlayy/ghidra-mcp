# Ghidra TraceRMI live debugger qualification — 2026-07-29

> **Superseded for current-artifact qualification by
> `2026-07-30-LIVE-DEBUGGER-QUALIFICATION.md`.** This report remains
> historical evidence for its own run ID, commit, artifacts, OpenCode
> sessions/models, and process lifecycles. It must not be used to identify or
> qualify the 2026-07-30 artifact and run.

## Decision

**Accepted with recorded transcript caveats.**

The native `debugger_*` MCP surface completed two controlled x64 Windows
fixture-process lifecycles through Ghidra 12.1.2 and OpenCode 1.18.9. The first
process is one self-contained OpenCode transcript with the caveats recorded
below. The second
process completed across two OpenCode sessions: the first session made two
malformed, truncated calls that were rejected and then corrected, and the
second session inherited the exact MCP-owned EXE breakpoint from the first
before completing both breakpoint lifecycles and clean detach.

This qualifies the bounded behaviors listed below. It does **not** qualify
hardware or conditional breakpoints, data watchpoints, exception policy,
target memory/register writes, target-side function calls, time-travel
debugging, or remote/kernel debugging.

## Qualification boundary

- Platform: Windows x64, local user-mode target
- Ghidra: 12.1.2
- Debugger backend: Ghidra TraceRMI with Windows `dbgeng`
- OpenCode: 1.18.9
- OpenCode model: `opencode/deepseek-v4-flash-free`
- Model cost recorded by OpenCode: $0
- Ghidra listener: exact loopback `127.0.0.1:18089`
- Isolated project: `GhidraMCP-Qualification`
- Normal OpenCode instance on `127.0.0.1:4097`: left running and untouched
- Qualification-only OpenCode instance on `127.0.0.1:4099`: stopped after
  evidence capture

The qualification used only the repository's controlled fixture:

| Artifact | SHA-256 |
|---|---|
| `GhidraDebuggerFixture.exe` | `55f86fa363515f3327d3e564c296dc572c0f87879e1d99d17981542b188a4adc` |
| `DebuggerFixturePlugin.dll` | `3b6521128230ae902bb682cd500a42507ff26a66bc7219ee6a211a43df0794b5` |

Both files are AMD64 PE images (`0x8664`). The isolated extension archive was
`910d30e4ee89cd359b7f34290f4618979d621a247b41d43f95924aaadfcf8589`;
the installed isolated JAR was
`2d3329f08a8355607523b8d3b0da90aadd5f8fd8c7b820092546e29689ffc33a`.

## Durable run identity

The isolated Ghidra run is recorded at:

`%LOCALAPPDATA%\GhidraMCP\qualification\runs\20260729T232221855Z-4a9ee7bd64e24c08994a1f1d3424864c`

Its schema-2 `state.json` records:

- run ID `20260729T232221855Z-4a9ee7bd64e24c08994a1f1d3424864c`;
- Ghidra PID `27980`;
- Ghidra creation time `2026-07-29T23:22:41.460056Z`;
- exact listener ownership by PID `27980` on `127.0.0.1:18089`;
- isolated settings, project, runtime, files, temporary, and evidence roots;
- fixture, extension, Ghidra application, launch-property, and agreement hashes;
- repository revision `8cd2078e10b9ba28b188cb84ce5b9051a904b995`
  plus dirty-tree evidence hashes.

The project opened and analyzed both `/GhidraDebuggerFixture.exe` and
`/DebuggerFixturePlugin.dll`. The expected no-PDB warning was acknowledged;
it is not a debugger failure.

## Required native tool surface

Across the retained OpenCode session history, OpenCode successfully called all
22 native, unsuffixed tools under the `ghidra_qualification_*` server prefix:

1. `debugger_attach`
2. `debugger_capabilities`
3. `debugger_detach`
4. `debugger_dynamic_to_static`
5. `debugger_interrupt`
6. `debugger_launch_offers`
7. `debugger_list_breakpoints`
8. `debugger_modules`
9. `debugger_processes`
10. `debugger_read_memory`
11. `debugger_registers`
12. `debugger_remove_breakpoint`
13. `debugger_resume`
14. `debugger_set_breakpoint`
15. `debugger_stack_trace`
16. `debugger_static_to_dynamic`
17. `debugger_status`
18. `debugger_step_into`
19. `debugger_step_out`
20. `debugger_step_over`
21. `debugger_threads`
22. `debugger_traces`

The three accepted process-lifecycle transcripts directly exercised 21 of
these tools; `debugger_traces` was separately demonstrated successfully in an
earlier retained OpenCode session. It was not re-exercised in the three
accepted lifecycle transcripts. The recorded calls contain no `windbg_*` name
and no collision suffix such as `_2`.

OpenCode's current experimental built-in-tool endpoint does not enumerate the
complete global MCP tool list, so this report claims the 22 native names
demonstrated across retained session history—not an inferred global tool
count. Dynamic tool-group refresh was not applicable because no dynamic group
was loaded.

## Process 1 — self-contained accepted transcript

| Field | Evidence |
|---|---|
| PID | `58212` |
| Server start identity | `2026-07-29T23:34:16.629Z` |
| Independent Windows process start | `2026-07-29T23:34:16.6294046Z` |
| OpenCode session | Exact session ID retained in local run evidence |
| OpenCode tool results | 64 completed, 0 errors |
| Readiness marker | `0x7ff6cba01760` |
| Readiness global | `0x7ff6cba04010` |
| DLL base | `0x7ffe0a6b0000` |
| Trace | `58212`, starting at snapshot 0 |

### Mapping proof

- EXE trace module:
  `Sessions[0].Processes[58212].Modules[0x7ff6cba00000]`
- DLL trace module:
  `Sessions[0].Processes[58212].Modules[0x7ffe0a6b0000]`
- EXE round trip:
  static `0x140001760` ↔ dynamic `0x7ff6cba01760`
- DLL round trip:
  static `0x180001540` ↔ dynamic `0x7ffe0a6b1540`

Each translation was bound to the exact opened project path, on-disk program
hash, trace, process, and trace-module object. A matching basename alone was
not accepted as identity.

### Stop, state, and cleanup proof

- The EXE software execute breakpoint hit at snapshot 1.
- `RIP` equaled the mapped readiness marker.
- A bounded memory read returned `8877665544332211` from the controlled global.
- Register, thread, module, memory, and stack reads all succeeded while stopped.
- Exact EXE breakpoint removal completed and the owned breakpoint list became
  empty.
- The DLL software execute breakpoint hit at snapshot 2.
- `RIP` equaled the mapped DLL marker.
- The stack showed the DLL-to-EXE call path.
- Exact DLL breakpoint removal completed and the owned breakpoint list became
  empty.
- Both successful cleanup receipts recorded
  `bookmark_replaced_by_ghidra:false`; their original and removed bookmark
  identities matched.

Only the exact MCP-owned logical/physical breakpoint artifacts and bookmark
tokens were asserted absent. Ordinary Ghidra analysis bookmarks were not
globally deleted or claimed absent.

### Run-control proof

- `step_into`: snapshot 2 → 3, `RIP` advanced by one byte.
- `step_over`: snapshot 3 → 4, `RIP` advanced by three bytes.
- `step_out`: snapshot 4 → 42, returning to EXE address
  `0x7ff6cba01833`.
- `resume`: a real `RUNNING` state was observed after the action receipt.
- `interrupt`: snapshot 43 reached real `STOPPED` state.

The test polled trace state after every action. An `action_accepted` receipt
alone was never treated as proof that the requested state had been reached.

### Detach proof

Exact detach executed once. The receipt reported:

- `target_preserved:true`;
- `target_alive:true`;
- debugger session absent;
- trace connection absent.

A post-detach status read showed zero attached traces, zero MCP-owned
breakpoints, and no active debugger session. The same independently identified
process was still alive immediately after detach.

## Process 2 — accepted lifecycle across an explicit session handoff

| Field | Evidence |
|---|---|
| PID | `58060` |
| Server start identity | `2026-07-29T23:40:42.389Z` |
| Independent Windows process start | `2026-07-29T23:40:42.3898485Z` |
| Session B | Exact session ID retained in local run evidence |
| Session B results | 14 completed, 2 rejected malformed calls |
| Session C | Exact session ID retained in local run evidence |
| Session C results | 27 completed, 0 errors |
| Readiness marker | `0x7ff6cba01760` |
| Readiness global | `0x7ff6cba04010` |
| DLL base | `0x7ffe0a6b0000` |

Session B's first attach input and first DLL mapping input were truncated and
rejected. Exact corrected retries passed. Session B then armed the exact
MCP-owned EXE breakpoint and ended before cleanup. Session C did not pretend
the precheck was empty: it observed that exact owned breakpoint, received
`already_set` when requesting the same breakpoint, resumed to the marker,
confirmed `RIP`, read the controlled memory, and removed it. It then completed
the DLL breakpoint hit, stack proof, exact removal, and target-preserving
detach. Final status showed no active debugger session and no owned breakpoint.

This is accepted as a second fresh-process lifecycle, but it is not described
as one uninterrupted, error-free OpenCode transcript.

Windows reused the same EXE and DLL image bases for these two processes within
one boot. The second-run proof is the fresh PID/start identity and separately
valid static↔dynamic mappings—not a claim that ASLR must choose a new base.

## Retained failed run

The earlier run at:

`%LOCALAPPDATA%\GhidraMCP\qualification\runs\20260729T224416276Z-d770a296d7b54dd6922f1297ed80004d`

remains **failed evidence**. Its exact OpenCode session ID is retained in the
local run evidence; it targeted PID `40876`.

That run proved EXE mapping, breakpoint hit, memory read, and cleanup, then hit
the DLL breakpoint but failed removal because the implementation assumed a
Ghidra breakpoint bookmark database ID was stable. Ghidra 12.1.2 had replaced
that ID. The exact token-row cleanup and the fact that “Delete All” was not
used are operator-observed actions; they do not have a separate durable
transcript in the run bundle. Logical, physical, bookmark, and ledger cleanup
was subsequently rechecked. The run was not upgraded to a pass.

The retained failure drove the implemented cleanup policy:

- accept a replacement bookmark only when token, category, address, type,
  original trace object key/path/range/kinds, and exclusive logical linkage
  remain exact;
- journal cleanup phases before dispatch and never replay a deletion whose
  outcome is unknown;
- start the transaction before re-reading cleanup state;
- require three settled absence observations;
- require every original ledger row to be invalid before declaring success;
- return original/replacement/removed bookmark and trace-path audit fields.

## OpenCode GUI proof

The first accepted session was opened in the temporary OpenCode web UI on
loopback port `4099`. The UI was operator-observed showing the accepted
session, Build agent, free
DeepSeek model, and final detach pass table. No durable screenshot was stored
because the browser frame also contained unrelated personal tabs. Port 4099
was qualification-only and was stopped after observation. The exact session
identifier is retained in local run evidence rather than in this
source-controlled report. The user's normal OpenCode server on port 4097 was
not stopped.

## Offline corroboration

At the live-evidence checkpoint:

- the focused Maven debugger lifecycle, native-attach wiring, and breakpoint
  cleanup-journal tests passed;
- the full Maven coverage-gate selection reported 487 tests, 0 failures,
  0 errors, and 1 skipped across 52 suites;
- debugger-aware preflight passed;
- prerequisite installation and the canonical build passed in an isolated UV
  environment because the user's normal OpenCode process legitimately held
  the repository `.venv` executable open.

Final post-documentation test, security, build, installed-artifact, commit, and
independent-review results are recorded in the release handoff rather than
retroactively rewriting this live transcript.

## Qualified capability statement

The evidence qualifies, for this controlled Windows x64 fixture and exact
versioned build:

- exact PID/path/start-identity local attach;
- exact opened-program/hash and trace-module binding;
- trace/process/thread/module/status inspection;
- static↔dynamic mapping round trips for EXE and DLL;
- mapped software execute breakpoint set/list/hit/remove;
- bounded register, memory, and stack reads while stopped;
- step into, step over, step out, resume, and interrupt with state polling;
- exact MCP-owned breakpoint cleanup, including Ghidra bookmark-ID
  replacement reconciliation;
- target-preserving exact detach and immediate post-detach liveness proof;
- 21 native MCP tools in the accepted lifecycles plus a separately retained
  successful `debugger_traces` call through OpenCode.

It does not prove correctness for arbitrary third-party binaries, every
compiler/runtime, every debugger launcher, hardware or conditional
breakpoints, watchpoints, exception handling, target writes/calls,
time-travel, or remote/kernel sessions. Those capabilities remain deferred
until separately implemented and qualified.
