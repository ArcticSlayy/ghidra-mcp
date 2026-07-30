#requires -Version 7.2

[CmdletBinding()]
param(
    [ValidateRange(18089, 18089)]
    [int] $Port = 18089,

    [string] $GhidraSource = $env:GHIDRA_INSTALL_DIR,

    [string] $ExtensionArchive = '',

    [string] $JdkRoot = $env:JAVA_HOME,

    [string] $DebuggerPython = $env:GHIDRA_DEBUGGER_PYTHON,

    [string] $FixtureDirectory = '',

    [string] $QualificationRoot = (
        Join-Path `
            -Path ([Environment]::GetFolderPath(
                [Environment+SpecialFolder]::LocalApplicationData)) `
            -ChildPath 'GhidraMCP\qualification'),

    [ValidateRange(5, 120)]
    [int] $StartupTimeoutSeconds = 45,

    [switch] $HoldOpen
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$modulePath = Join-Path $PSScriptRoot 'FixtureQualification.Common.psm1'
Import-Module -Name $modulePath -Force

$repoRoot = [System.IO.Path]::GetFullPath(
    (Join-Path $PSScriptRoot '..\..'))
if ([string]::IsNullOrWhiteSpace($ExtensionArchive)) {
    $ExtensionArchive = Join-Path `
        $repoRoot 'target\GhidraMCP-6.0.0.zip'
}
if ([string]::IsNullOrWhiteSpace($FixtureDirectory)) {
    $FixtureDirectory = Join-Path `
        $repoRoot 'tests\fixtures\debugger_x64\build'
}
if ([string]::IsNullOrWhiteSpace($GhidraSource)) {
    throw (
        'Ghidra source runtime is required. Pass -GhidraSource or set ' +
        'GHIDRA_INSTALL_DIR.')
}
if ([string]::IsNullOrWhiteSpace($JdkRoot)) {
    throw 'JDK root is required. Pass -JdkRoot or set JAVA_HOME.'
}
if ([string]::IsNullOrWhiteSpace($DebuggerPython)) {
    throw (
        'Debugger Python is required. Pass -DebuggerPython or set ' +
        'GHIDRA_DEBUGGER_PYTHON.')
}
Assert-QualificationPort -Port $Port | Out-Null
if (-not (Test-QualificationPortAvailable -Port $Port)) {
    throw "Reserved qualification port $Port is already in use. No fallback will be attempted."
}
if (-not (Test-Path -LiteralPath $FixtureDirectory -PathType Container)) {
    throw "Controlled debugger fixture directory is missing: $FixtureDirectory"
}
$expectedFixtureDirectory = [System.IO.Path]::GetFullPath(
    (Join-Path $repoRoot 'tests\fixtures\debugger_x64\build'))
$actualFixtureDirectory = [System.IO.Path]::GetFullPath(
    $FixtureDirectory)
if (-not $actualFixtureDirectory.Equals(
    $expectedFixtureDirectory,
    [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'Qualification accepts only the repository-controlled debugger fixture directory.'
}
Assert-QualificationPathHasNoReparsePoints `
    -Path $actualFixtureDirectory |
    Out-Null
$requestedJava = [System.IO.Path]::GetFullPath(
    (Join-Path $JdkRoot 'bin\javaw.exe'))
$null = Set-PinnedQualificationJavaPath `
    -Path $requestedJava
$pinnedJava = Get-PinnedQualificationJavaPath
if (-not $requestedJava.Equals(
        $pinnedJava,
        [System.StringComparison]::OrdinalIgnoreCase) -or
    -not (Test-Path -LiteralPath $pinnedJava -PathType Leaf)) {
    throw 'Qualification accepts only the pinned Ghidra Java runtime.'
}
Assert-QualificationPathHasNoReparsePoints `
    -Path $pinnedJava |
    Out-Null

$layout = New-QualificationRunLayout `
    -BaseRoot $QualificationRoot
$evidenceRoot = [string] $layout.Evidence
$ghidraIdentity = $null
$launchAttempt = $null
$launchPolicy = $null
$agreementPreference = $null
$failurePhase = 'initialization'
try {
    Write-QualificationEvidence `
        -EvidenceRoot $evidenceRoot `
        -Action 'qualification_start' `
        -Result 'started' `
        -QualificationRunRoot $layout.RunRoot `
        -Details @{
            RunId = $layout.RunId
            Port = $Port
            Runtime = $layout.Runtime
            Profile = $layout.Profile
        } | Out-Null

    $failurePhase = 'runtime_copy'
    Copy-IsolatedGhidraRuntime `
        -Source $GhidraSource `
        -Destination $layout.Runtime |
        Out-Null
    $failurePhase = 'launch_policy'
    $launchPolicy = Set-QualificationRuntimeLaunchPolicy `
        -Layout $layout `
        -Port $Port `
        -JdkRoot $JdkRoot
    $failurePhase = 'extension_install'
    $extension = Install-QualificationExtension `
        -ArchivePath $ExtensionArchive `
        -RuntimeRoot $layout.Runtime `
        -ProfileRoot $layout.Profile
    $failurePhase = 'user_agreement_proof'
    $agreementPreference =
        Set-QualificationUserAgreementPreference `
            -Layout $layout
    $failurePhase = 'fixture_stage'
    $fixture = Stage-QualificationFixture `
        -FixtureDirectory $FixtureDirectory `
        -FileRoot $layout.Files
    $failurePhase = 'child_environment'
    $environment = New-QualificationChildEnvironment `
        -Layout $layout `
        -Port $Port `
        -JdkRoot $JdkRoot `
        -DebuggerPython $DebuggerPython
    $failurePhase = 'repository_identity'
    $repoIdentity = Get-QualificationRepoIdentity `
        -RepoRoot $repoRoot
    $launchAttempt = New-QualificationLaunchAttempt `
        -Layout $layout `
        -Port $Port `
        -JdkRoot $JdkRoot
    $failurePhase = 'ghidra_launch'
    $ghidraIdentity = Start-QualificationGhidra `
        -Layout $layout `
        -ChildEnvironment $environment `
        -LaunchAttempt $launchAttempt `
        -Port $Port `
        -TimeoutSeconds $StartupTimeoutSeconds

    $expectedJava = [System.IO.Path]::GetFullPath(
        (Join-Path $JdkRoot 'bin\javaw.exe'))
    if (-not $ghidraIdentity.ImagePath.Equals(
        $expectedJava,
        [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Isolated Ghidra used an unexpected Java runtime: $($ghidraIdentity.ImagePath)"
    }

    $failurePhase = 'listener_proof'
    $deadline = [DateTime]::UtcNow.AddSeconds(
        $StartupTimeoutSeconds)
    while (-not (Test-QualificationPortBound -Port $Port)) {
        if ([DateTime]::UtcNow -ge $deadline) {
            throw "Isolated Ghidra did not bind strict port $Port."
        }
        Start-Sleep -Milliseconds 500
    }
    $listener = Get-QualificationListenerOwnership `
        -Port $Port `
        -ProcessId $ghidraIdentity.ProcessId
    if (-not $listener.Owned) {
        throw "Strict listener ownership proof failed."
    }
    $processProofState = [pscustomobject]@{
        RunId = $layout.RunId
        Port = $Port
        Ghidra = [pscustomobject]@{
            ProcessId = $ghidraIdentity.ProcessId
            ImagePath = $ghidraIdentity.ImagePath
            ImageSha256 = $ghidraIdentity.ImageSha256
            CreationTimeUtc = $ghidraIdentity.CreationTimeUtc
            CreationTimeUtcTicks = (
                $ghidraIdentity.CreationTimeUtcTicks)
            SettingsMarker = $ghidraIdentity.SettingsMarker
            RunMarkerSha256 = $ghidraIdentity.RunMarkerSha256
        }
    }
    $preStateProof = Test-RecordedQualificationProcess `
        -State $processProofState
    if (-not $preStateProof.Owned) {
        throw (
            'Isolated Ghidra identity changed before state capture: ' +
            [string] $preStateProof.Reason)
    }

    $failurePhase = 'state_capture'
    $state = [ordered]@{
        RunId = $layout.RunId
        BaseRoot = $layout.BaseRoot
        RunRoot = $layout.RunRoot
        Runtime = $layout.Runtime
        Profile = $layout.Profile
        Projects = $layout.Projects
        Files = $layout.Files
        Temp = $layout.Temp
        EvidenceRoot = $layout.Evidence
        Port = $Port
        Repo = @{
            Revision = $repoIdentity.Revision
            DiffSha256 = $repoIdentity.DiffSha256
            StatusSha256 = $repoIdentity.StatusSha256
            UntrackedManifestSha256 = (
                $repoIdentity.UntrackedManifestSha256)
            UntrackedFileCount = (
                $repoIdentity.UntrackedFileCount)
            Dirty = $repoIdentity.Dirty
        }
        Extension = @{
            ArchivePath = $extension.ArchivePath
            ArchiveSha256 = $extension.ArchiveSha256
            StagedArchive = $extension.StagedArchive
            InstalledExtension = $extension.InstalledExtension
            InstalledJar = $extension.InstalledJar
            InstalledJarSha256 = (
                $extension.InstalledJarSha256)
        }
        GhidraApplicationPropertiesSha256 = (
            Get-QualificationFileHash `
                -Path $extension.ApplicationProperties)
        GhidraLaunchPropertiesSha256 = (
            $launchPolicy.Sha256)
        GhidraUserAgreementAcceptanceSha256 = (
            $agreementPreference.AcceptanceSha256)
        Fixture = @{
            ManifestSha256 = $fixture.ManifestSha256
            Architecture = $fixture.Architecture
            PeMachine = $fixture.PeMachine
            Artifacts = @(
                foreach ($artifact in $fixture.Artifacts) {
                    @{
                        Name = $artifact.Name
                        RelativePath = $artifact.RelativePath
                        Sha256 = $artifact.Sha256
                    }
                })
        }
        Ghidra = @{
            ProcessId = $ghidraIdentity.ProcessId
            ImagePath = $ghidraIdentity.ImagePath
            ImageSha256 = $ghidraIdentity.ImageSha256
            CreationTimeUtc = $ghidraIdentity.CreationTimeUtc
            CreationTimeUtcTicks = (
                $ghidraIdentity.CreationTimeUtcTicks)
            SettingsMarker = $ghidraIdentity.SettingsMarker
            MarkerSha256 = $ghidraIdentity.MarkerSha256
            RunMarkerSha256 = $ghidraIdentity.RunMarkerSha256
        }
        Listener = @{
            Port = $listener.Port
            ProcessId = $listener.ProcessId
            LocalAddress = $listener.LocalAddress
        }
        Status = 'running'
        StartedUtc = [DateTime]::UtcNow.ToString('o')
    }
    Write-QualificationState `
        -StatePath $layout.StatePath `
        -State $state |
        Out-Null
    $validatedState = Read-QualificationState `
        -StatePath $layout.StatePath `
        -QualificationRoot $layout.BaseRoot
    $postStateProof = $null
    for ($proofAttempt = 1;
        $proofAttempt -le 5;
        $proofAttempt++) {
        $postStateProof = Test-RecordedQualificationProcess `
            -State $validatedState
        if ($postStateProof.Owned) {
            break
        }
        if ($proofAttempt -lt 5) {
            Start-Sleep -Milliseconds 400
        }
    }
    if (-not $postStateProof.Owned) {
        throw (
            'Isolated Ghidra identity changed after state capture: ' +
            [string] $postStateProof.Reason)
    }
    Write-QualificationEvidence `
        -EvidenceRoot $evidenceRoot `
        -Action 'qualification_start' `
        -Result 'succeeded' `
        -QualificationRunRoot $layout.RunRoot `
        -Details @{
            RunId = $layout.RunId
            Port = $Port
            StatePath = $layout.StatePath
            GhidraProcessId = $ghidraIdentity.ProcessId
            GhidraImagePath = $ghidraIdentity.ImagePath
            GhidraCreationTimeUtc = $ghidraIdentity.CreationTimeUtc
            GhidraCreationTimeUtcTicks = (
                $ghidraIdentity.CreationTimeUtcTicks)
            SettingsMarkerSha256 = $ghidraIdentity.MarkerSha256
            RunMarkerSha256 = $ghidraIdentity.RunMarkerSha256
            LaunchPropertiesSha256 = $launchPolicy.Sha256
            AgreementPreferenceSha256 = (
                $agreementPreference.Sha256)
            AgreementSourceSha256 = (
                $agreementPreference.SourceSha256)
            LauncherStdoutPath = $launchAttempt.StdoutPath
            LauncherStderrPath = $launchAttempt.StderrPath
            ExtensionSha256 = $extension.ArchiveSha256
            FixtureExeSha256 = (
                $fixture.Artifacts |
                Where-Object {
                    $_.Name -eq 'GhidraDebuggerFixture.exe'
                } |
                Select-Object -ExpandProperty Sha256)
            FixtureDllSha256 = (
                $fixture.Artifacts |
                Where-Object {
                    $_.Name -eq 'DebuggerFixturePlugin.dll'
                } |
                Select-Object -ExpandProperty Sha256)
            RepoRevision = $repoIdentity.Revision
            RepoDiffSha256 = $repoIdentity.DiffSha256
            RepoUntrackedManifestSha256 = (
                $repoIdentity.UntrackedManifestSha256)
            RepoUntrackedFileCount = (
                $repoIdentity.UntrackedFileCount)
        } | Out-Null

    $result = [pscustomobject]@{
        Success = $true
        RunId = $layout.RunId
        Port = $Port
        StatePath = $layout.StatePath
        EvidenceRoot = $layout.Evidence
        Runtime = $layout.Runtime
        Profile = $layout.Profile
        ProcessId = $ghidraIdentity.ProcessId
    }
    $result

    if ($HoldOpen) {
        $failurePhase = 'hold_open'
        $heldProcess = [System.Diagnostics.Process]::GetProcessById(
            [int] $ghidraIdentity.ProcessId)
        try {
            $heldProcess.Refresh()
            if ($heldProcess.HasExited) {
                throw 'Held Java process exited before persistent hold.'
            }
            # The qualification state and Test-RecordedQualificationProcess use
            # the exact Win32_Process.CreationDate.  Do not compare the .NET
            # handle birth-time property here: Windows rounds it and it can
            # disagree by sub-microseconds with the authoritative CIM value.
            $heldProof = Test-RecordedQualificationProcess `
                -State $validatedState
            if (-not $heldProof.Owned) {
                throw (
                    'Qualified Ghidra changed before persistent hold: ' +
                    [string] $heldProof.Reason)
            }
            $heldProcess.Refresh()
            if ($heldProcess.HasExited) {
                throw 'Held Java process exited before persistent wait.'
            }
            Write-QualificationEvidence `
                -EvidenceRoot $evidenceRoot `
                -Action 'qualification_hold_open' `
                -Result 'started' `
                -QualificationRunRoot $layout.RunRoot `
                -Details @{
                    RunId = $layout.RunId
                    GhidraProcessId = $ghidraIdentity.ProcessId
                    GhidraCreationTimeUtcTicks = (
                        $ghidraIdentity.CreationTimeUtcTicks)
                } | Out-Null
            $heldProcess.WaitForExit()
            Write-QualificationEvidence `
                -EvidenceRoot $evidenceRoot `
                -Action 'qualification_hold_open' `
                -Result 'completed' `
                -QualificationRunRoot $layout.RunRoot `
                -Details @{
                    RunId = $layout.RunId
                    GhidraProcessId = $ghidraIdentity.ProcessId
                } | Out-Null
        }
        finally {
            $heldProcess.Dispose()
        }
    }
}
catch {
    $originalError = $_
    $cleanup = $null
    if ($null -ne $ghidraIdentity) {
        $cleanupState = [pscustomobject]@{
            RunId = $layout.RunId
            Port = $Port
            Ghidra = [pscustomobject]@{
                ProcessId = $ghidraIdentity.ProcessId
                ImagePath = $ghidraIdentity.ImagePath
                ImageSha256 = $ghidraIdentity.ImageSha256
                CreationTimeUtc = $ghidraIdentity.CreationTimeUtc
                CreationTimeUtcTicks = (
                    $ghidraIdentity.CreationTimeUtcTicks)
                SettingsMarker = $ghidraIdentity.SettingsMarker
                RunMarkerSha256 = $ghidraIdentity.RunMarkerSha256
            }
        }
        $cleanup = Stop-RecordedQualificationProcess `
            -State $cleanupState `
            -GraceSeconds 5 `
            -AllowExactForcedStop `
            -RequireListenerOwnership $false
    }
    elseif ($null -ne $launchAttempt) {
        try {
            $cleanup = Stop-QualificationLaunchAttemptOrphan `
                -LaunchAttempt $launchAttempt `
                -GraceSeconds 5
        }
        catch {
            $cleanup = [pscustomobject]@{
                CandidateCount = -1
                Stopped = $false
                Refused = $true
                Forced = $false
                Reason = (
                    'Exact launch-attempt cleanup could not be proven.')
            }
        }
    }
    $cleanupStopped = $false
    $cleanupRefused = $false
    $cleanupCandidates = 0
    $cleanupReason = 'No launch candidate was created.'
    if ($null -ne $cleanup) {
        $cleanupStopped = [bool] $cleanup.Stopped
        $cleanupRefused = [bool] $cleanup.Refused
        if ($null -ne $cleanup.PSObject.Properties[
            'CandidateCount']) {
            $cleanupCandidates = [int] $cleanup.CandidateCount
        }
        $cleanupReason = [string] $cleanup.Reason
    }
    $failureMessage = [regex]::Replace(
        [string] $originalError.Exception.Message,
        '[\r\n]+',
        ' ')
    if ($failureMessage.Length -gt 512) {
        $failureMessage = $failureMessage.Substring(0, 512)
    }
    $launcherExitCode = ''
    $launcherStdoutPath = ''
    $launcherStderrPath = ''
    if ($null -ne $launchAttempt) {
        $launcherExitCode = [string] (
            $launchAttempt.LauncherExitCode)
        $launcherStdoutPath = [string] (
            $launchAttempt.StdoutPath)
        $launcherStderrPath = [string] (
            $launchAttempt.StderrPath)
    }
    Write-QualificationEvidence `
        -EvidenceRoot $evidenceRoot `
        -Action 'qualification_start' `
        -Result 'failed' `
        -QualificationRunRoot $layout.RunRoot `
        -Details @{
            RunId = $layout.RunId
            Port = $Port
            ErrorType = (
                $originalError.Exception.GetType().FullName)
            FailureCode = 'QUALIFICATION_START_FAILED'
            FailurePhase = $failurePhase
            FailureMessage = $failureMessage
            RunMarkerSha256 = (
                Get-QualificationTextHash `
                    -Text ([string] $layout.RunId))
            LauncherExitCode = $launcherExitCode
            LauncherStdoutPath = $launcherStdoutPath
            LauncherStderrPath = $launcherStderrPath
            ExactCleanupStopped = $cleanupStopped
            ExactCleanupRefused = $cleanupRefused
            ExactCleanupCandidateCount = $cleanupCandidates
            ExactCleanupReason = $cleanupReason
        } | Out-Null
    $PSCmdlet.ThrowTerminatingError($originalError)
}
