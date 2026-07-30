# Isolated fixture qualification

This lane proves GhidraMCP static and native debugger behavior without
deploying into, stopping, or attaching to an owner's normal Ghidra session.
It is deliberately separate from the normal deployment helpers.

## Safety boundary

- The OpenCode start wrapper accepts only port `18089`, matching the checked-in
  project configuration. A strict
  `-Dghidra.mcp.port=<port>` JVM property prevents fallback.
- Every run gets a new runtime, profile, projects folder, file root, temporary
  directory, evidence folder, and state record below
  `%LOCALAPPDATA%\GhidraMCP\qualification\runs`.
- The source runtime is copied without `.env`, `.ghidra-cred`, credential-named
  artifacts, or an existing GhidraMCP extension. The selected extension
  archive is snapshotted and hash-bound before isolated extraction.
- The parent PowerShell environment is never modified. Ghidra receives a
  cleared, allowlisted child environment through `ProcessStartInfo`.
- Each fresh profile pre-creates isolated `Desktop`, `Documents`, and
  `Downloads` folders, along with its own roaming/local app-data folders. This
  prevents Ghidra's shell-folder lookups from falling back to the owner's
  profile.
- State schema 2 records the `Win32_Process`/CIM UTC creation-time ticks as
  the process authorization identity. The ISO creation time is diagnostic
  only. Stop operations require the recorded PID, canonical Java image path
  and hash, exact creation ticks, isolated settings marker, run marker, and
  strict listener ownership to agree. Missing or changed proof causes a
  refusal; schema-1 state records are deliberately unsupported.
- Evidence contains hashes and identities, never raw environment or command
  line values.

The qualification wrappers never call `tools.setup deploy`,
`ghidra-mcp-setup.ps1`, or `launch-ghidra-scoped.ps1`.

## User-agreement precondition

Before the first qualification run, manually accept Ghidra's agreement in the
normal profile for the matching Ghidra version. The wrapper refuses to launch
unless that profile proves exactly one existing `USER_AGREEMENT=ACCEPT` entry.
It copies only that acceptance entry into the fresh isolated profile; it never
accepts on the operator's behalf and never copies ordinary preferences. The
qualification record retains hashes of the proof, not the normal preference
contents.

## Strict bridge transport

The qualification client is locked to the one direct loopback TCP endpoint
`http://127.0.0.1:18089` and the `GhidraMCP-Qualification` project. In this
mode, UDS discovery, stale-socket cleanup, TCP-port scanning,
`connect_instance` retargeting, and the ordinary UDS-to-TCP fallback are all
disabled. `UDS transport is disabled by strict single-URL mode` is therefore
an expected safety message, not a fault. Do not loosen strict mode to reach an
owner's normal Ghidra instance or port `8089`.

## Build first

Use the repository's supported setup entry point with the pinned Java 21 and
Maven runtimes. This runs the required assembly step and produces the ZIP
consumed by the qualification wrapper:

```powershell
$env:JAVA_HOME = '<absolute path to a Java 21 JDK>'
$env:MAVEN_HOME = '<absolute path to Maven 3.9+>'
$env:PATH = "$env:JAVA_HOME\bin;$env:MAVEN_HOME\bin;$env:PATH"
python -m tools.setup build
```

## Start the isolated Ghidra

```powershell
$env:GHIDRA_INSTALL_DIR = '<absolute path to ghidra_12.1.2_PUBLIC>'
$env:GHIDRA_DEBUGGER_PYTHON = '<absolute path to debugger Python executable>'
.\scripts\qualification\Start-FixtureQualification.ps1 `
  -JdkRoot $env:JAVA_HOME
```

The extension archive and controlled fixture directory default to this
repository's `target\GhidraMCP-6.0.0.zip` and
`tests\fixtures\debugger_x64\build`. Every external runtime path can instead
be supplied explicitly with `-GhidraSource`, `-JdkRoot`, and
`-DebuggerPython`; no user-specific path is embedded in the wrapper.

The command returns the exact `StatePath`. Keep it: the stop wrapper requires
that record and will not discover a process by name, install path, window
title, or port alone.

To keep the wrapper terminal attached while the exact isolated Ghidra process
is running, use:

```powershell
.\scripts\qualification\Start-FixtureQualification.ps1 -HoldOpen
```

`-HoldOpen` prints the successful state record and then blocks that terminal
until the already-qualified Ghidra PID exits. It writes
`qualification_hold_open` start/completion evidence, but does not create a
background service, launch a debugger target, or keep a debugger fixture alive.
Use the returned state record from another terminal if the isolated Ghidra must
be stopped.

## Stop the exact recorded process

Try a normal window close first:

```powershell
.\scripts\qualification\Stop-FixtureQualification.ps1 -StatePath '<returned state path>'
```

For an unresponsive qualification-only Ghidra, explicitly permit a forced stop
of the same revalidated process:

```powershell
.\scripts\qualification\Stop-FixtureQualification.ps1 -StatePath '<returned state path>' -AllowExactForcedStop
```

Runs and evidence are intentionally retained. Remove an old run only after
checking its `state.json` says `stopped` and its evidence is no longer needed.

## Qualification scope

Live debugger proof must use only
`tests/fixtures/debugger_x64/build/GhidraDebuggerFixture.exe` and its companion
DLL. Record both fixture hashes, the repository revision/diff hash, the
extension hash, the isolated Java identity, strict port proof, attach identity,
static/dynamic mapping round trips, register/memory/stack results, breakpoint
ownership and cleanup, detach preservation, normal fixture exit, and a second
ASLR run. Never substitute an owner binary.

The fixture is started separately by the operator and has a bounded
`--lifetime-ms` runtime (ten minutes by default, one hour maximum). Select a
long enough bounded lifetime for the manual debugger sequence and retain its
PID, readiness JSON, and normal-exit proof. `-HoldOpen` keeps only the Ghidra
wrapper attached; it does not make the fixture persistent or unattended.
