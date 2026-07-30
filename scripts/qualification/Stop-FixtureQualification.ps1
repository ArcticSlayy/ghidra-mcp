#requires -Version 7.2

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $StatePath,

    [ValidateRange(1, 60)]
    [int] $GraceSeconds = 15,

    [switch] $AllowExactForcedStop,

    [string] $QualificationRoot = (
        Join-Path `
            -Path ([Environment]::GetFolderPath(
                [Environment+SpecialFolder]::LocalApplicationData)) `
            -ChildPath 'GhidraMCP\qualification')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$modulePath = Join-Path $PSScriptRoot 'FixtureQualification.Common.psm1'
Import-Module -Name $modulePath -Force

$state = Read-QualificationState `
    -StatePath $StatePath `
    -QualificationRoot $QualificationRoot
$result = Stop-RecordedQualificationProcess `
    -State $state `
    -GraceSeconds $GraceSeconds `
    -AllowExactForcedStop:$AllowExactForcedStop
$evidenceResult = if ($result.Stopped) {
    'succeeded'
}
elseif ($result.Refused) {
    'refused'
}
else {
    'failed'
}
Write-QualificationEvidence `
    -EvidenceRoot ([string] $state.EvidenceRoot) `
    -Action 'qualification_stop' `
    -Result $evidenceResult `
    -QualificationRunRoot ([string] $state.RunRoot) `
    -Details @{
        RunId = [string] $state.RunId
        Port = [int] $state.Port
        GhidraProcessId = [int] $state.Ghidra.ProcessId
        Stopped = [bool] $result.Stopped
        Refused = [bool] $result.Refused
        Forced = [bool] $result.Forced
        Reason = [string] $result.Reason
    } | Out-Null

if ($result.Stopped) {
    $state.Status = 'stopped'
    $state | Add-Member `
        -NotePropertyName StoppedUtc `
        -NotePropertyValue (
            [DateTime]::UtcNow.ToString('o')) `
        -Force
    $stateTable = @{}
    foreach ($property in $state.PSObject.Properties) {
        $stateTable[$property.Name] = $property.Value
    }
    Write-QualificationState `
        -StatePath $StatePath `
        -State $stateTable |
        Out-Null
}

$result
