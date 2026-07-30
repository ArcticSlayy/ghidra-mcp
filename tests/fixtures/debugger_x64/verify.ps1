[CmdletBinding()]
param(
    [string]$Compiler = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$tempName = "ghidra-debugger-fixture-" + [guid]::NewGuid().ToString("N")
$tempRoot = [System.IO.Path]::GetFullPath(
    (Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath $tempName))
$systemTemp = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
if (-not $tempRoot.StartsWith($systemTemp, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing to use a verification directory outside the system temporary directory."
}

$first = Join-Path $tempRoot "first"
$second = Join-Path $tempRoot "second"
$buildScript = Join-Path $PSScriptRoot "build.ps1"

try {
    $buildArgs = @{}
    if (-not [string]::IsNullOrWhiteSpace($Compiler)) {
        $buildArgs.Compiler = $Compiler
    }

    & $buildScript @buildArgs -OutputDirectory $first
    & $buildScript @buildArgs -OutputDirectory $second

    $binaryNames = @(
        "GhidraDebuggerFixture.exe",
        "DebuggerFixturePlugin.dll"
    )
    foreach ($name in $binaryNames) {
        $firstBinary = Join-Path $first $name
        $secondBinary = Join-Path $second $name
        $firstHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $firstBinary).Hash
        $secondHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $secondBinary).Hash
        if ($firstHash -ne $secondHash) {
            throw "$name is not reproducible across two clean builds."
        }
    }

    $manifest = Get-Content -LiteralPath (Join-Path $first "manifest.json") -Raw |
        ConvertFrom-Json
    if ($manifest.architecture -ne "x86_64" -or
        $manifest.pe_machine -ne "0x8664") {
        throw "Fixture manifest does not report AMD64 PE machine 0x8664."
    }

    $fixture = Join-Path $first "GhidraDebuggerFixture.exe"
    $startInfo = [System.Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $fixture
    $startInfo.ArgumentList.Add("--lifetime-ms")
    $startInfo.ArgumentList.Add("750")
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    if (-not $process.Start()) {
        throw "Could not start the controlled debugger fixture."
    }

    $readyLine = $process.StandardOutput.ReadLine()
    if (-not $process.WaitForExit(10000)) {
        $process.Kill($true)
        throw "Controlled debugger fixture exceeded its bounded smoke-test lifetime."
    }
    $stderr = $process.StandardError.ReadToEnd()
    if ($process.ExitCode -ne 0) {
        throw "Controlled debugger fixture failed with exit $($process.ExitCode): $stderr"
    }

    $ready = $readyLine | ConvertFrom-Json
    if (-not $ready.ready -or $ready.pointer_bits -ne 64 -or
        $ready.known_value -ne "0x1122334455667788") {
        throw "Fixture readiness JSON did not preserve the expected x64 identity/global."
    }

    [ordered]@{
        verified = $true
        architecture = $manifest.architecture
        pe_machine = $manifest.pe_machine
        executable_sha256 = $manifest.outputs[0].sha256
        plugin_sha256 = $manifest.outputs[1].sha256
        readiness = $ready
    } | ConvertTo-Json -Depth 5
}
finally {
    if (Test-Path -LiteralPath $tempRoot) {
        $resolved = [System.IO.Path]::GetFullPath($tempRoot)
        if ($resolved.StartsWith($systemTemp, [System.StringComparison]::OrdinalIgnoreCase) -and
            [System.IO.Path]::GetFileName($resolved).StartsWith(
                "ghidra-debugger-fixture-",
                [System.StringComparison]::OrdinalIgnoreCase)) {
            Remove-Item -LiteralPath $resolved -Recurse -Force
        }
    }
}
