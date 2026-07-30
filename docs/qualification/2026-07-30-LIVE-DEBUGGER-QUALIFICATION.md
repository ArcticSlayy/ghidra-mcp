# Ghidra TraceRMI live debugger qualification — 2026-07-30

## Decision

**Accepted for the bounded local Windows x64 behaviors in this report.**

This is the current qualification record for clean source commit
`0c2c873c584cadb50ca85baa80af8fcf1f7785d0`. It supersedes the 2026-07-29
report for identifying the currently deployed artifact, but the older report
remains historical evidence for its own commit, artifacts, sessions, and
processes.

The accepted surface is Ghidra's native TraceRMI `dbgeng` lane: exact local
attach identity, EXE and DLL mapping, software execution breakpoints, bounded
register/memory/stack reads, stepping, resume, interrupt, owned-breakpoint
cleanup, and target-preserving detach. The evidence came only from the
repository's controlled fixture. It is not evidence that arbitrary third-party
targets will behave identically.

Hardware or conditional breakpoints, data watchpoints, exception-policy
mutation, target writes or calls, time-travel recording, and remote or kernel
debugging remain unqualified; this report makes no availability claim for
them.

## Exact qualification identity

| Item | Value |
| --- | --- |
| Source commit | `0c2c873c584cadb50ca85baa80af8fcf1f7785d0` |
| Source state | Clean detached verification worktree |
| Run ID | `20260730T020233004Z-f88a3c90b11a4b26b6595a4166e7f5ac` |
| Run root | `C:\Users\Arctic\AppData\Local\GhidraMCP\qualification\runs\20260730T020233004Z-f88a3c90b11a4b26b6595a4166e7f5ac` |
| Ghidra | 12.1.2 |
| Java | Temurin 21.0.11+10 |
| Backend | Ghidra TraceRMI `Debugger-agent-dbgeng` |
| Isolated project | `GhidraMCP-Qualification` |
| Isolated listener | `127.0.0.1:18089` |
| Isolated Ghidra PID | `29116` |
| Isolated Ghidra start | `2026-07-30T02:02:43.2389700Z` |
| Qualification state | Sealed `stopped` at `2026-07-30T02:30:34.8486804Z` |

The isolation wrapper rejected the wrong prior project before evidence
capture. Qualification used the exact project, listener, profile, source
revision, and staged artifacts above. The normal project and listener were not
used as substitutes.

## Artifact identity

| Artifact | SHA-256 |
| --- | --- |
| Extension ZIP | `8a075ab228bb9d863d673d73a994f14e7bb13605c05c2336ee3189052a471798` |
| Installed plug-in JAR | `170036d5cdd7f32ddfc07b390235b883082a62f1308e6f835125839c619660ec` |
| Bridge wheel | `e49be9f0787f1b88846e030393f54b0cf85d0b7f694a72ab952a457eafcee1fd` |
| Fixture EXE | `39e50dcc50c4359b1441760eaca5ea224009d452ebf521e9ad79013ddd94d6c2` |
| Fixture DLL | `f586199f76bef742879fef1ebdf68070b291c1c9d05527878a20e0964e487d88` |
| Fixture manifest | `203477ea3525ef1fe37fb403d3d1c941b0b3cbd9873cc55c2946047c632f8b02` |

The isolated installed JAR and the later normal-profile installed JAR
byte-match the JAR in this table.

## Offline and build gates

The exact commit passed these independent gates before live acceptance:

| Gate | Result |
| --- | --- |
| Full supported Python `tests/unit` | 693 passed, 5 expected skips, 1 deprecation warning |
| Focused strict/project Python suite | 56 passed |
| Independent strict-bridge lane | 75 passed, 3 expected AF_UNIX skips |
| Maven clean verification | 57 suites, 530 tests, 0 failures/errors/skips |
| Maven JaCoCo | 9.61% line coverage; 7.5% gate passed |
| Independent Gradle lane | 58 suites, 531 tests, 0 failures/errors/skips |
| Gradle warnings | 100 upstream deprecation warnings; no test failure |
| Pester setup/qualification suite | 32 passed, 0 failed |
| Fixture verifier, build, and generated-doc checks | Passed |
| `git diff --check` | Passed |

## Server and strict bridge surface

The exact extension advertised 239 raw GUI-safe routes. Strict program routing
removed these three selectorless, mutable-context routes before eager or lazy
registration:

- `get_data_type_size`
- `tool_goto_address`
- `tool_launch_codebrowser`

The strict catalog retained all 22 native unsuffixed `debugger_*` routes. The
optional `windbg_*` pybag fallback stayed disabled; that setting does not
disable the native TraceRMI tools.

The final post-launcher-correction proof in OpenCode session
`ses_04f1ad737fferGpCqtxh6bSr66` made one harmless
`ghidra_check_tools` call over the complete 22-name native set plus the three
exclusions. It returned `22/25 callable`: every native debugger route was
`callable`, and every exclusion was `not_found`.

## Lifecycle 1 — run-control and machine-state evidence

The first exact controlled fixture:

- PID: `56504`
- start identity: `2026-07-30T02:18:14.771Z`
- requested fixture lifetime: 300,000 ms
- known value: `0x1122334455667788`

Accepted evidence:

1. Exact PID, executable path, and start identity were required for attach.
2. EXE and DLL static-to-dynamic and dynamic-to-static mappings round-tripped.
3. The EXE software breakpoint stopped at snapshot 1 with RIP at the exact
   fixture marker.
4. A bounded read returned the known little-endian bytes
   `8877665544332211`; 109 registers and a stack trace were captured.
5. The DLL breakpoint stopped at snapshot 2 at the exact DLL marker.
6. Step into reached snapshot 3 at RIP + 1; step over reached snapshot 4 at
   RIP + 4; step out eventually settled at snapshot 20 in the EXE.
7. Resume was observed as genuinely `RUNNING`; interrupt produced a later
   `STOPPED` snapshot 21.
8. Owned-breakpoint cleanup returned receipts and the final owned list was
   empty.

Four `DebuggeeRunningException` read errors occurred while this target was
continuing between stops. They were transient transition reads, followed by a
later `STOPPED` state and successful machine-state reads.

Detach returned a recorded receipt with `target_preserved=true`,
`target_alive=true`, and `outcome_unknown=false`. However, the fixture's
five-minute lifetime expired before a separate operating-system liveness check
could be made. This lifecycle qualifies run control and machine-state behavior,
but it is not the independent external proof that detach preserved the target.
Its durable `fixture.stderr.txt` also ended with
`fixture worker did not stop cleanly (wait_result=0x00000102)`. That bounded-exit
timeout warning reinforces the same qualification boundary.

## Lifecycle 2 — complete breakpoint, cleanup, and detach evidence

The second exact controlled fixture:

- PID: `60076`
- start identity: `2026-07-30T02:25:37.022Z`
- requested fixture lifetime: 600,000 ms
- DLL runtime base: `0x7ffdcee50000`

Accepted evidence:

1. Exact attach and distinct EXE/DLL mappings were re-established for the
   fresh process.
2. The EXE software breakpoint stopped at snapshot 1. RIP, known memory,
   registers, stack, and cleanup were captured.
3. After the prior physical breakpoint was removed, the first continuation
   produced one expected transient EXE stop at snapshot 2.
4. A second deliberate resume reached the exact DLL breakpoint at snapshot 3.
5. Both breakpoint lifecycles returned exact cleanup receipts; the final
   breakpoint list and MCP-owned count were empty.
6. Detach returned:
   - `status=detached_after_recorded_action`
   - `target_preserved=true`
   - `target_alive=true`
   - `outcome_unknown=false`
   - session, connection, and launcher closed
   - program lease released
   - `retry_detach_action=false`
7. Immediately after detach, an independent operating-system query proved the
   same PID, executable path, and start identity were still alive.

Two additional `DebuggeeRunningException` read errors occurred during this
lifecycle's continuation and were likewise followed by a `STOPPED` state and
successful reads. Across both lifecycles the exact total was therefore six:
four for PID `56504` and two for PID `60076`.

Only after that proof was recorded was the exact controlled PID intentionally
stopped. The debugger remained detached and clean. Lifecycle 2 is the accepted
target-preserving-detach evidence.

The application log is not described as error-free. In addition to the six
transition reads, detach cleanup recorded socket-closed, terminal input/CSI,
and debugger UI-table sort-reset messages. Those messages are retained as
observed cleanup evidence rather than silently omitted.

## Isolated cleanup safety

The first qualification-wrapper stop attempt tried the graceful path and
refused to escalate:

```text
Graceful close did not finish; exact forced stop was not authorized.
```

Before forced cleanup, the wrapper revalidated the exact PID, executable path,
start identity, run marker, run ID, and listener ownership. The second stop
then terminated only the recorded isolated Ghidra PID `29116`, sealed the run
as stopped, and proved port 18089 free. This was a bounded cleanup exception,
not a successful graceful close.

## Normal deployment

After the isolated run stopped:

1. The previous normal Ghidra PID `52248` saved all programs and exited
   cleanly.
2. The exact build was deployed to the user-profile Ghidra extension.
3. An initial post-deployment instance started without inheriting the owner's
   debugger runtime environment. Its capability response correctly reported
   `owner_configured_runtime_paths_valid=false`; programs were saved and that
   instance exited cleanly before further qualification.
4. `Launch Ghidra.cmd` then supplied the portable debugger Python and WinDbg
   paths. The current normal instance is PID `840`, start
   `2026-07-30T03:04:03.5057451Z`, owning loopback port 8089.
5. It restored project `Ghidra Analysis` with `DigiSuite.exe` current.
6. `/mcp/health` returned `ok`; `/get_version` reported GhidraMCP 6.0.0,
   build `20260730-014554`, Ghidra 12.1.2, and 239 endpoints.
7. The installed JAR hash matched the qualified JAR.
8. `/debugger/capabilities` reported
   `owner_configured_runtime_paths_valid=true` and
   `local_dbgeng_attach_offer_available=true`.
9. The native debugger surface was present but idle: no session, trace,
   connected target, live operation, lease, or MCP-owned breakpoint remained.

## OpenCode GUI verification

The user-facing workspace is
`C:\Users\Arctic\Desktop\Tools and Projects\Ghidra Projects`, not the source
repository or detached verification worktree.

The persistent OpenCode 1.18.9 server was refreshed only to adopt the intended
315,000 ms MCP timeout. Its old PID `32704` was disposed; its current PID is
`16208`, start `2026-07-30T02:43:45.9703806Z`, on port 4097. It was not
restarted for the later Ghidra launcher correction; only its `ghidra` MCP child
was disconnected and reconnected after Ghidra became PID `840`.

Resolved workspace state after the refresh:

- MCP servers: `context7`, `ghidra`, and `windows_ui`, all connected
- Ghidra MCP URL: `http://127.0.0.1:8089`
- exact program selectors: enabled
- optional legacy `windbg_*` fallback: disabled
- global model: unchanged at `opencode/deepseek-v4-flash-free`
- global small model: unchanged at `opencode/north-mini-code-free`
- provider, agent, and mode freedom: unchanged

Although port 8089 belongs to the normal Ghidra instance, this workspace's
OpenCode bridge deliberately enables strict program-selector routing. The raw
Ghidra HTTP schema therefore remains 239 routes while the bridge omits the
three selector-free routes named above. A separate non-strict client may retain
them.

The default free DeepSeek provider initially entered a provider-connect retry;
that was not a Ghidra MCP failure. The bounded verification used
`openai/gpt-5.3-codex-spark` in `fast` mode for this session only, through the
user's connected subscription, at OpenCode-recorded cost 0. It did not change
the default model.

Across the 4097 refresh and the final launcher correction, session
`ses_04f1ad737fferGpCqtxh6bSr66` proved:

- all 22 native debugger route names were callable;
- all three strict exclusions were `not_found`;
- the final session-only Spark proof ran in `fast` mode at OpenCode-recorded
  cost 0;
- `ghidra_debugger_capabilities` with exact program
  `/DigiSuite/DigiSuite.exe` returned valid configured runtime paths and an
  available local dbgeng attach offer;
- `ghidra_debugger_status` returned an active native MCP surface with no
  attached target or trace;
- `ghidra_list_open_programs` returned exactly one current program,
  `DigiSuite.exe`, with 2,224 functions.

## Security review

Codex Security scan `c822f2c1-8311-491a-9e5a-f1d8d630cec8` reported two
Low/P3 strict-routing findings. Both were fixed, and the adjacent
selector-free data-type-size route was preventively excluded in hardening
commit `0c2c873`.

The strict exclusions happen before normalization, retained full-schema
storage, eager registration, or lazy registration. Non-strict interactive
clients retain the three ordinary routes.

## Qualification boundary retained

This report does not qualify:

- hardware execution breakpoints or read/write watchpoints;
- conditional breakpoint expressions, arbitrary breakpoint commands, or hit
  handlers;
- exception-filter or first/second-chance policy mutation;
- target memory/register writes, target calls, injection, or arbitrary
  debugger commands;
- launch-before-entry;
- TTD recording or replay;
- remote, elevated, protected-process, or kernel debugging;
- computer-use observations as proof of program or target identity.

See `../PROFESSIONAL_RE_MCP_ROADMAP.md` for the researched, safety-gated next
capabilities. A roadmap item is not an implemented or qualified feature.
