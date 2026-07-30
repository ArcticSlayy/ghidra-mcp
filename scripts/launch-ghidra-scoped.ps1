#!/usr/bin/env pwsh
# launch-ghidra-scoped.ps1
#
# Launches Ghidra with the GHIDRA_MCP_PROJECT_FOLDER env var set to scope
# all MCP getProgram() calls to a specific project folder. Use this for
# focused work on one binary set (e.g. a D2 mod) so accidental wrong-folder
# program references get rejected at the plugin layer instead of silently
# writing to the wrong binary.
#
# Supply the exact project scope with -Scope. Resolve Ghidra from
# -GhidraPath or GHIDRA_INSTALL_DIR; no machine-specific install path is
# embedded here.
#
# Do NOT use this wrapper for deploy/benchmark runs — the regression suite
# operates on /testing/benchmark/* which would be rejected by the scope guard.
# Plain `ghidraRun.bat` (no env var) keeps the default unscoped behavior.

param(
    [string]$GhidraPath = $env:GHIDRA_INSTALL_DIR,

    [Parameter(Mandatory)]
    [string]$Scope
)

if ([string]::IsNullOrWhiteSpace($GhidraPath)) {
    Write-Error 'Pass -GhidraPath or set GHIDRA_INSTALL_DIR.'
    exit 1
}
if ([string]::IsNullOrWhiteSpace($Scope) -or -not $Scope.StartsWith('/')) {
    Write-Error 'Scope must be a nonblank absolute Ghidra project path beginning with /.'
    exit 1
}

$ghidraRun = Join-Path $GhidraPath "ghidraRun.bat"
if (-not (Test-Path $ghidraRun)) {
    Write-Error "ghidraRun.bat not found at $ghidraRun"
    exit 1
}

Write-Host "Launching Ghidra with project-folder scope: $Scope" -ForegroundColor Green
Write-Host "  ghidraRun: $ghidraRun"
Write-Host "  All MCP getProgram() calls will reject paths outside this scope."
Write-Host ""
$previousScope = [Environment]::GetEnvironmentVariable(
    'GHIDRA_MCP_PROJECT_FOLDER',
    'Process')
try {
    [Environment]::SetEnvironmentVariable(
        'GHIDRA_MCP_PROJECT_FOLDER',
        $Scope,
        'Process')
    & $ghidraRun
    $ghidraExitCode = $LASTEXITCODE
}
finally {
    [Environment]::SetEnvironmentVariable(
        'GHIDRA_MCP_PROJECT_FOLDER',
        $previousScope,
        'Process')
}
exit $ghidraExitCode
