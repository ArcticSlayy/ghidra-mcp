# Controlled x64 debugger fixture

This source-built Windows fixture is the only default target for live debugger
qualification. Do not attach live tests to user binaries or to an arbitrary
process.

It provides:

- exported, non-inlined `fixture_marker`, `fixture_helper`, and
  `fixture_caller` functions;
- the immutable known 64-bit global `g_fixture_known_value` plus a separate
  changing `g_fixture_accumulator`;
- a worker thread that repeatedly reaches the marker;
- a runtime-loaded `DebuggerFixturePlugin.dll`;
- stable x64 frame pointers and embedded debug information; and
- deterministic PE timestamps plus a SHA-256 build manifest.

Build it from PowerShell:

```powershell
.\tests\fixtures\debugger_x64\build.ps1
```

The script requires an x86-64 GCC-compatible compiler. Generated binaries and
`manifest.json` are written to the ignored `build` directory. Run the build
twice and compare the two binary hashes when reproducibility is part of the
test claim.

Run the clean two-build acceptance check:

```powershell
.\tests\fixtures\debugger_x64\verify.ps1
```

It checks AMD64 identity, reproducible EXE/DLL hashes, bounded process exit,
64-bit readiness output, and the immutable known global.

The executable defaults to ten minutes and accepts a bounded lifetime:

```powershell
.\tests\fixtures\debugger_x64\build\GhidraDebuggerFixture.exe --lifetime-ms 120000
```

Its first stdout line is compact JSON containing the PID, pointer width, known
value, and runtime addresses. Live tests must still validate the PID,
executable path, and process start time independently before attaching.
