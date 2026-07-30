[CmdletBinding()]
param(
    [string]$Compiler = "",
    [string]$OutputDirectory = (Join-Path $PSScriptRoot "build")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($Compiler)) {
    $compilerCommand = Get-Command gcc -ErrorAction Stop
    $Compiler = $compilerCommand.Source
}

$compilerPath = (Resolve-Path -LiteralPath $Compiler).Path
$compilerTarget = (& $compilerPath -dumpmachine).Trim()
if ($LASTEXITCODE -ne 0 -or $compilerTarget -notmatch "^x86_64-") {
    throw "The debugger fixture requires an x86-64 GCC-compatible compiler; found '$compilerTarget'."
}

$resolvedOutput = [System.IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Path $resolvedOutput -Force | Out-Null

$pluginSource = Join-Path $PSScriptRoot "fixture_plugin.c"
$fixtureSource = Join-Path $PSScriptRoot "debugger_fixture.c"
$pluginOutput = Join-Path $resolvedOutput "DebuggerFixturePlugin.dll"
$fixtureOutput = Join-Path $resolvedOutput "GhidraDebuggerFixture.exe"

$commonFlags = @(
    "-std=c11",
    "-g3",
    "-O0",
    "-fno-inline",
    "-fno-omit-frame-pointer",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-Wl,--no-insert-timestamp"
)
$pluginLinkFlags = @(
    "-Wl,--image-base,0x180000000"
)

& $compilerPath @commonFlags @pluginLinkFlags -shared $pluginSource -o $pluginOutput
if ($LASTEXITCODE -ne 0) {
    throw "Failed to build DebuggerFixturePlugin.dll."
}

& $compilerPath @commonFlags -municode $fixtureSource -o $fixtureOutput
if ($LASTEXITCODE -ne 0) {
    throw "Failed to build GhidraDebuggerFixture.exe."
}

function Get-PeMachine {
    param([Parameter(Mandatory)][string]$Path)

    $stream = [System.IO.File]::OpenRead($Path)
    $reader = [System.IO.BinaryReader]::new($stream)
    try {
        if ($reader.ReadUInt16() -ne 0x5a4d) {
            throw "'$Path' is not a PE image."
        }
        $stream.Position = 0x3c
        $peOffset = $reader.ReadUInt32()
        $stream.Position = $peOffset
        if ($reader.ReadUInt32() -ne 0x00004550) {
            throw "'$Path' has an invalid PE signature."
        }
        return $reader.ReadUInt16()
    }
    finally {
        $reader.Dispose()
        $stream.Dispose()
    }
}

foreach ($binary in @($pluginOutput, $fixtureOutput)) {
    $machine = Get-PeMachine -Path $binary
    if ($machine -ne 0x8664) {
        throw "'$binary' is not an AMD64 PE image (machine=0x$($machine.ToString('x4')))."
    }
}

$compilerVersion = (& $compilerPath --version | Select-Object -First 1).Trim()
$manifest = [ordered]@{
    schema = 1
    architecture = "x86_64"
    pe_machine = "0x8664"
    compiler = $compilerVersion
    compiler_target = $compilerTarget
    build_flags = $commonFlags
    plugin_link_flags = $pluginLinkFlags
    outputs = @(
        [ordered]@{
            name = [System.IO.Path]::GetFileName($fixtureOutput)
            sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $fixtureOutput).Hash.ToLowerInvariant()
        },
        [ordered]@{
            name = [System.IO.Path]::GetFileName($pluginOutput)
            sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $pluginOutput).Hash.ToLowerInvariant()
        }
    )
    sources = @(
        [ordered]@{
            name = [System.IO.Path]::GetFileName($fixtureSource)
            sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $fixtureSource).Hash.ToLowerInvariant()
        },
        [ordered]@{
            name = [System.IO.Path]::GetFileName($pluginSource)
            sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $pluginSource).Hash.ToLowerInvariant()
        }
    )
}

$manifestPath = Join-Path $resolvedOutput "manifest.json"
$manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $manifestPath -Encoding utf8

Write-Output "Built controlled x64 debugger fixture:"
Write-Output "  $fixtureOutput"
Write-Output "  $pluginOutput"
Write-Output "  $manifestPath"
