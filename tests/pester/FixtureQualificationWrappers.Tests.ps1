#requires -Version 7.2

BeforeAll {
    $script:RepoRoot = [System.IO.Path]::GetFullPath(
        (Join-Path $PSScriptRoot '..\..'))
    $script:QualificationRoot = Join-Path (
        $script:RepoRoot) 'scripts\qualification'
    $script:ModulePath = Join-Path (
        $script:QualificationRoot) 'FixtureQualification.Common.psm1'
    $script:StartPath = Join-Path (
        $script:QualificationRoot) 'Start-FixtureQualification.ps1'
    $script:StopPath = Join-Path (
        $script:QualificationRoot) 'Stop-FixtureQualification.ps1'
    Import-Module -Name $script:ModulePath -Force
}

Describe 'Fixture qualification wrapper source contracts' {
    It 'parses every wrapper without syntax errors' {
        foreach ($path in @(
            $script:ModulePath,
            $script:StartPath,
            $script:StopPath)) {
            $tokens = $null
            $errors = $null
            [System.Management.Automation.Language.Parser]::ParseFile(
                $path,
                [ref] $tokens,
                [ref] $errors) | Out-Null
            $errors | Should -BeNullOrEmpty
        }
    }

    It 'keeps the reserved qualification port range fail closed' {
        (Assert-QualificationPort -Port 18089) |
            Should -Be 18089
        (Assert-QualificationPort -Port 18104) |
            Should -Be 18104
        foreach ($invalidPort in @(18088, 18105, 8089)) {
            $rejected = $false
            try {
                Assert-QualificationPort `
                    -Port $invalidPort |
                    Out-Null
            }
            catch {
                $rejected = $true
            }
            $rejected | Should -Be $true
        }
    }

    It 'uses a cleared ProcessStartInfo child environment' {
        $source = Get-Content `
            -LiteralPath $script:ModulePath `
            -Raw
        $source | Should -Match 'ProcessStartInfo'
        $source | Should -Match '\.Environment\.Clear\(\)'
        $source | Should -Not -Match '(?m)^\s*\$env:[^=]+\s*='
        $source | Should -Not -Match 'Start-Process'
        $source | Should -Match 'SpecialFolder\]::Windows'
        $source | Should -Match '\$processInfo\.Arguments\s*='
        $source | Should -Not -Match '\$processInfo\.ArgumentList'
        $source | Should -Not -Match '\.Kill\(\$true\)'
    }

    It 'contains no user-specific runtime paths' {
        foreach ($path in @(
            $script:ModulePath,
            $script:StartPath,
            $script:StopPath)) {
            $source = Get-Content -LiteralPath $path -Raw
            $source | Should -Not -Match '(?i)[A-Z]:\\Users\\'
            $source | Should -Not -Match '(?i)C:/Users/'
        }
    }

    It 'creates Windows shell folders before launching the isolated JVM' {
        $layout = New-QualificationRunLayout `
            -BaseRoot (Join-Path $TestDrive 'shell-folders')
        foreach ($folder in @(
            'Desktop',
            'Documents',
            'Downloads')) {
            Test-Path `
                -LiteralPath (
                    Join-Path $layout.Profile $folder) `
                -PathType Container |
                Should -Be $true
        }
    }

    It 'scopes the isolated MCP instance to its Ghidra domain root' {
        $source = Get-Content `
            -LiteralPath $script:ModulePath `
            -Raw
        $source | Should -Match (
            [regex]::Escape(
                "`$environment['GHIDRA_MCP_PROJECT_FOLDER'] = '/'")
        )
        $source | Should -Not -Match (
            [regex]::Escape(
                "`$environment['GHIDRA_MCP_PROJECT_FOLDER'] = [string] `$Layout.Projects")
        )
    }

    It 'does not invoke shared deployment or name-wide termination paths' {
        $source = @(
            Get-Content -LiteralPath $script:ModulePath -Raw
            Get-Content -LiteralPath $script:StartPath -Raw
            Get-Content -LiteralPath $script:StopPath -Raw
        ) -join "`n"
        $source | Should -Not -Match 'tools\.setup'
        $source | Should -Not -Match 'ghidra-mcp-setup'
        $source | Should -Not -Match 'launch-ghidra-scoped'
        $source | Should -Not -Match 'taskkill'
        $source | Should -Not -Match 'Stop-Process'
        $source | Should -Not -Match 'Get-Process\s+-Name'
    }

    It 'excludes credentials and stale plugin artifacts from runtime staging' {
        $source = Get-Content `
            -LiteralPath $script:ModulePath `
            -Raw
        $source | Should -Match ([regex]::Escape('.env'))
        $source | Should -Match ([regex]::Escape('.ghidra-cred'))
        $source | Should -Match '\*credential\*'
        $source | Should -Match 'GhidraMCP\*'
        $source | Should -Match 'Forbidden file survived'
    }

    It 'requires exact PID path creation time and settings marker ownership' {
        $source = Get-Content `
            -LiteralPath $script:ModulePath `
            -Raw
        $source | Should -Match 'ProcessId'
        $source | Should -Match 'ExecutablePath'
        $source | Should -Match 'CreationTimeUtc'
        $source | Should -Match 'SettingsMarker'
        $source | Should -Match 'PID reuse or process identity mismatch'
        $source | Should -Match 'Identity changed before the exact forced stop'
    }

    It 'matches only exact qualification JVM option tokens' {
        $settings = 'C:\qualification root\profile\settings'
        $exact = (
            'javaw.exe "-Dapplication.settingsdir={0}" ' +
            '-Dghidra.mcp.port=18089') -f $settings
        (Test-QualificationExactJvmOption `
            -CommandLine $exact `
            -Name 'application.settingsdir' `
            -Value $settings) |
            Should -Be $true
        (Test-QualificationExactJvmOption `
            -CommandLine $exact `
            -Name 'ghidra.mcp.port' `
            -Value '18089') |
            Should -Be $true
        (Test-QualificationExactJvmOption `
            -CommandLine ($exact + '0') `
            -Name 'ghidra.mcp.port' `
            -Value '18089') |
            Should -Be $false
        (Test-QualificationExactJvmOption `
            -CommandLine (
                $exact.Replace(
                    $settings,
                    $settings + '-suffix')) `
            -Name 'application.settingsdir' `
            -Value $settings) |
            Should -Be $false
    }

    It 'normalizes WMI creation time precision without broadening PID proof' {
        $deserializedUtc = [DateTime]::Parse(
            '2026-07-29T10:02:23.5661080Z',
            [System.Globalization.CultureInfo]::InvariantCulture,
            [System.Globalization.DateTimeStyles]::RoundtripKind)
        (Test-QualificationCreationTimeMatch `
            -ActualUtc '2026-07-29T10:02:23.5661080Z' `
            -RecordedUtc $deserializedUtc) |
            Should -Be $true
        (Test-QualificationCreationTimeMatch `
            -ActualUtc '2026-07-29T10:02:23.5661080Z' `
            -RecordedUtc '2026-07-29T10:02:23.0000000Z') |
            Should -Be $true
        (Test-QualificationCreationTimeMatch `
            -ActualUtc '2026-07-29T10:02:25.0000000Z' `
            -RecordedUtc '2026-07-29T10:02:23.0000000Z') |
            Should -Be $false
        (Test-QualificationCreationTimeMatch `
            -ActualUtc 'not-a-date' `
            -RecordedUtc '2026-07-29T10:02:23.0000000Z') |
            Should -Be $false
    }

    It 'uses exact signed 64-bit creation ticks as process authority' {
        $ticks = [DateTime]::Parse(
            '2026-07-29T10:02:23.5661080Z',
            [System.Globalization.CultureInfo]::InvariantCulture,
            [System.Globalization.DateTimeStyles]::RoundtripKind).
            ToUniversalTime().Ticks
        (Test-QualificationCreationTimeTicksMatch `
            -ActualTicks $ticks `
            -RecordedTicks $ticks) |
            Should -Be $true
        (Test-QualificationCreationTimeTicksMatch `
            -ActualTicks ($ticks + 1L) `
            -RecordedTicks $ticks) |
            Should -Be $false
        (Test-QualificationCreationTimeTicksMatch `
            -ActualTicks ([string] $ticks) `
            -RecordedTicks $ticks) |
            Should -Be $false
        (Test-QualificationCreationTimeTicksMatch `
            -ActualTicks $null `
            -RecordedTicks $ticks) |
            Should -Be $false
    }

    It 'writes one run-scoped launch policy with the pinned JDK' {
        $layout = New-QualificationRunLayout `
            -BaseRoot (Join-Path $TestDrive 'launch-policy')
        $support = Join-Path $layout.Runtime 'support'
        [System.IO.Directory]::CreateDirectory(
            $support) | Out-Null
        $launchProperties = Join-Path `
            $support `
            'launch.properties'
        [System.IO.File]::WriteAllText(
            $launchProperties,
            @(
                '# test launch properties'
                'JAVA_HOME_OVERRIDE='
                'VMARGS=-Dfile.encoding=UTF8'
            ) -join [Environment]::NewLine)
        $pinnedJava = Get-PinnedQualificationJavaPath
        $jdkRoot = Split-Path `
            -Parent (
                Split-Path -Parent $pinnedJava)
        $policy = Set-QualificationRuntimeLaunchPolicy `
            -Layout $layout `
            -Port 18089 `
            -JdkRoot $jdkRoot
        $policy.JavawPath | Should -Be $pinnedJava
        $policy.RunId | Should -Be $layout.RunId
        $policy.SettingsMarker | Should -Be (
            Join-Path $layout.Profile 'settings')
        $written = Get-Content `
            -LiteralPath $launchProperties `
            -Raw
        (
            [regex]::Matches(
                $written,
                '(?m)^JAVA_HOME_OVERRIDE=')
        ).Count | Should -Be 1
        $written | Should -Match (
            [regex]::Escape(
                'VMARGS=-Dghidra.mcp.port=18089'))
        $written | Should -Match (
            [regex]::Escape(
                "VMARGS=-Dghidra.mcp.qualification.run_id=$($layout.RunId)"))
        $written | Should -Match (
            [regex]::Escape(
                'VMARGS=-Dapplication.settingsdir='))
        $written | Should -Not -Match 'GHIDRA_GUI_JAVA_OPTIONS'
    }

    It 'filters launch candidates by exact path markers run and time' {
        $layout = New-QualificationRunLayout `
            -BaseRoot (Join-Path $TestDrive 'candidate-filter')
        $settings = Join-Path $layout.Profile 'settings'
        [System.IO.Directory]::CreateDirectory(
            $settings) | Out-Null
        $pinnedJava = Get-PinnedQualificationJavaPath
        $notBefore = [DateTime]::UtcNow.AddSeconds(-1)
        $exactCommand = @(
            ('"{0}"' -f $pinnedJava)
            ('"-Dapplication.settingsdir={0}"' -f $settings)
            '-Dghidra.mcp.port=18089'
            (
                '-Dghidra.mcp.qualification.run_id={0}' -f
                    $layout.RunId)
        ) -join ' '
        $exact = [pscustomobject]@{
            ProcessId = 111
            Name = 'javaw.exe'
            ExecutablePath = $pinnedJava
            CommandLine = $exactCommand
            CreationDate = [DateTime]::UtcNow
        }
        $wrongRun = [pscustomobject]@{
            ProcessId = 222
            Name = 'javaw.exe'
            ExecutablePath = $pinnedJava
            CommandLine = $exactCommand.Replace(
                $layout.RunId,
                '20260728T000000000Z-00000000000000000000000000000000')
            CreationDate = [DateTime]::UtcNow
        }
        $tooOld = [pscustomobject]@{
            ProcessId = 333
            Name = 'javaw.exe'
            ExecutablePath = $pinnedJava
            CommandLine = $exactCommand
            CreationDate = $notBefore.AddSeconds(-3)
        }
        $matches = @(
            Get-QualificationLaunchCandidates `
                -RunId $layout.RunId `
                -SettingsMarker $settings `
                -Port 18089 `
                -ExpectedJavaPath $pinnedJava `
                -NotBeforeUtc $notBefore `
                -ProcessRecords @(
                    $wrongRun,
                    $tooOld,
                    $exact))
        $matches.Count | Should -Be 1
        $matches[0].ProcessId | Should -Be 111
    }

    It 'copies only an already accepted agreement into the isolated profile' {
        $layout = New-QualificationRunLayout `
            -BaseRoot (Join-Path $TestDrive 'agreement-proof')
        $applicationProperties = Join-Path `
            $layout.Runtime `
            'Ghidra\application.properties'
        [System.IO.Directory]::CreateDirectory(
            [System.IO.Path]::GetDirectoryName(
                $applicationProperties)) | Out-Null
        [System.IO.File]::WriteAllLines(
            $applicationProperties,
            @(
                'application.name=ghidra'
                'application.version=12.1.2'
                'application.release.name=PUBLIC'
            ))
        $acceptedSource = Join-Path `
            $TestDrive `
            'accepted-preferences'
        [System.IO.File]::WriteAllLines(
            $acceptedSource,
            @(
                '#User Preferences'
                'USER_AGREEMENT=ACCEPT'
                'UnrelatedPreference=must-not-copy'
            ))
        $proof = Set-QualificationUserAgreementPreference `
            -Layout $layout `
            -AcceptedPreferencesPath $acceptedSource
        $written = Get-Content `
            -LiteralPath $proof.Path
        ($written -contains 'USER_AGREEMENT=ACCEPT') |
            Should -Be $true
        ($written -contains
            'UnrelatedPreference=must-not-copy') |
            Should -Be $false
        $proof.AcceptanceSha256 | Should -Be (
            Get-QualificationTextHash `
                -Text 'USER_AGREEMENT=ACCEPT')
    }

    It 'stages the complete manifest-verified fixture under the file root' {
        $source = Get-Content `
            -LiteralPath $script:ModulePath `
            -Raw
        $source | Should -Match 'GhidraDebuggerFixture\.exe'
        $source | Should -Match 'DebuggerFixturePlugin\.dll'
        $source | Should -Match 'manifest\.json'
        $source | Should -Match 'Controlled fixture source hash does not match manifest'
        $source | Should -Match 'Controlled fixture staged copy hash mismatch'
        $source | Should -Match 'Controlled fixture staged manifest hash mismatch'
        $source | Should -Match 'exactly the two expected outputs'
        $source | Should -Match 'output names must be exact and distinct'
        $source | Should -Match 'Get-QualificationPeMachine'
        $source | Should -Match '\$stageRoot = Join-Path \$fileRootFull'

        $fixtureRoot = Join-Path `
            $script:RepoRoot `
            'tests\fixtures\debugger_x64\build'
        $fileRoot = Join-Path $TestDrive 'fixture-stage'
        [System.IO.Directory]::CreateDirectory(
            $fileRoot) | Out-Null
        $staged = Stage-QualificationFixture `
            -FixtureDirectory $fixtureRoot `
            -FileRoot $fileRoot
        @($staged.Artifacts).Count | Should -Be 3
        $artifactNames = @($staged.Artifacts.Name)
        ($artifactNames -contains 'manifest.json') |
            Should -Be $true
        ($artifactNames -contains 'GhidraDebuggerFixture.exe') |
            Should -Be $true
        ($artifactNames -contains 'DebuggerFixturePlugin.dll') |
            Should -Be $true
        foreach ($name in @(
            'GhidraDebuggerFixture.exe',
            'DebuggerFixturePlugin.dll')) {
            Get-QualificationPeMachine `
                -Path (Join-Path $fileRoot "fixture\$name") |
                Should -Be '0x8664'
        }
    }

    It 'binds strict listener proof to the recorded Java PID' {
        $source = Get-Content `
            -LiteralPath $script:ModulePath `
            -Raw
        $source | Should -Match 'Get-NetTCPConnection'
        $source | Should -Match 'OwningProcess'
        $source | Should -Match '127\.0\.0\.1'
        $source | Should -Match 'Test-QualificationPortBound'
        $source | Should -Match 'RequireListenerOwnership'
    }

    It 'binds state to one running qualification layout' {
        $source = Get-Content `
            -LiteralPath $script:ModulePath `
            -Raw
        $source | Should -Match 'expectedStatePath'
        $source | Should -Match 'Qualification state path is not bound'
        $source | Should -Match "Status -ne 'running'"
        $source | Should -Match 'settings marker escaped'
        $source | Should -Match 'fixture artifact proof no longer matches'
        $source | Should -Match 'exact and distinct'
        $source | Should -Match 'staged manifest output proof is incoherent'
    }

    It 'behaviorally rejects duplicate fixture state and altered manifest' {
        $qualificationRoot = Join-Path $TestDrive 'qualification-state'
        $layout = New-QualificationRunLayout `
            -BaseRoot $qualificationRoot
        $fixtureRoot = Join-Path `
            $script:RepoRoot `
            'tests\fixtures\debugger_x64\build'
        $fixture = Stage-QualificationFixture `
            -FixtureDirectory $fixtureRoot `
            -FileRoot $layout.Files
        $settingsMarker = Join-Path $layout.Profile 'settings'
        [System.IO.Directory]::CreateDirectory(
            $settingsMarker) | Out-Null
        $pinnedJava = Get-PinnedQualificationJavaPath
        $stagedArchive = Join-Path `
            $layout.Runtime `
            'Extensions\Ghidra\GhidraMCP-test.zip'
        [System.IO.Directory]::CreateDirectory(
            [System.IO.Path]::GetDirectoryName(
                $stagedArchive)) | Out-Null
        [System.IO.File]::WriteAllText(
            $stagedArchive,
            'qualification archive snapshot')
        $installedExtension = Join-Path `
            $layout.Profile `
            'settings\ghidra\ghidra_12.1.2_PUBLIC\Extensions\GhidraMCP'
        $installedLib = Join-Path $installedExtension 'lib'
        [System.IO.Directory]::CreateDirectory(
            $installedLib) | Out-Null
        $installedJar = Join-Path `
            $installedLib `
            'GhidraMCP-test.jar'
        [System.IO.File]::WriteAllText(
            $installedJar,
            'qualification extension jar')
        $applicationProperties = Join-Path `
            $layout.Runtime `
            'Ghidra\application.properties'
        [System.IO.Directory]::CreateDirectory(
            [System.IO.Path]::GetDirectoryName(
                $applicationProperties)) | Out-Null
        [System.IO.File]::WriteAllText(
            $applicationProperties,
            @(
                'application.name=ghidra'
                'application.version=12.1.2'
                'application.release.name=PUBLIC'
            ) -join [Environment]::NewLine)
        $launchProperties = Join-Path `
            $layout.Runtime `
            'support\launch.properties'
        [System.IO.Directory]::CreateDirectory(
            [System.IO.Path]::GetDirectoryName(
                $launchProperties)) | Out-Null
        [System.IO.File]::WriteAllText(
            $launchProperties,
            'JAVA_HOME_OVERRIDE=')
        $agreementPreferences = Join-Path (
            Split-Path -Parent (
                Split-Path -Parent $installedExtension)
        ) 'preferences'
        [System.IO.File]::WriteAllLines(
            $agreementPreferences,
            @(
                '#User Preferences'
                'USER_AGREEMENT=ACCEPT'
            ))
        $creationTimeUtc =
            '2026-07-28T00:00:00.0000000Z'
        $creationTimeUtcTicks = [DateTime]::Parse(
            $creationTimeUtc,
            [System.Globalization.CultureInfo]::InvariantCulture,
            [System.Globalization.DateTimeStyles]::RoundtripKind).
            ToUniversalTime().Ticks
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
            Port = 18089
            Extension = @{
                ArchivePath = $stagedArchive
                ArchiveSha256 = (
                    Get-QualificationFileHash `
                        -Path $stagedArchive)
                StagedArchive = $stagedArchive
                InstalledExtension = $installedExtension
                InstalledJar = $installedJar
                InstalledJarSha256 = (
                    Get-QualificationFileHash `
                        -Path $installedJar)
            }
            GhidraApplicationPropertiesSha256 = (
                Get-QualificationFileHash `
                    -Path $applicationProperties)
            GhidraLaunchPropertiesSha256 = (
                Get-QualificationFileHash `
                    -Path $launchProperties)
            GhidraUserAgreementAcceptanceSha256 = (
                Get-QualificationTextHash `
                    -Text 'USER_AGREEMENT=ACCEPT')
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
                ProcessId = 4242
                ImagePath = $pinnedJava
                ImageSha256 = (
                    Get-QualificationFileHash `
                        -Path $pinnedJava)
                CreationTimeUtc = $creationTimeUtc
                CreationTimeUtcTicks = $creationTimeUtcTicks
                SettingsMarker = $settingsMarker
                MarkerSha256 = (
                    Get-QualificationTextHash `
                        -Text (
                            $settingsMarker.ToLowerInvariant()))
                RunMarkerSha256 = (
                    Get-QualificationTextHash `
                        -Text $layout.RunId)
            }
            Listener = @{
                Port = 18089
                ProcessId = 4242
                LocalAddress = '127.0.0.1'
            }
            Status = 'running'
        }
        Write-QualificationState `
            -StatePath $layout.StatePath `
            -State $state |
            Out-Null
        Read-QualificationState `
            -StatePath $layout.StatePath `
            -QualificationRoot $qualificationRoot |
            Should -Not -BeNullOrEmpty

        $state.Ghidra.CreationTimeUtcTicks =
            $creationTimeUtcTicks + 1L
        Write-QualificationState `
            -StatePath $layout.StatePath `
            -State $state |
            Out-Null
        $mutatedState = Get-Content `
            -LiteralPath $layout.StatePath `
            -Raw |
            ConvertFrom-Json -Depth 10
        $mutatedState.Ghidra.CreationTimeUtcTicks |
            Should -Be ($creationTimeUtcTicks + 1L)
        $mutatedState.Ghidra.CreationTimeUtc.Ticks |
            Should -Be $creationTimeUtcTicks
        $mutatedTickRejected = $false
        try {
            Read-QualificationState `
                -StatePath $layout.StatePath `
                -QualificationRoot $qualificationRoot |
                Out-Null
        }
        catch {
            $mutatedTickRejected = $true
        }
        $mutatedTickRejected | Should -Be $true
        $state.Ghidra.CreationTimeUtcTicks =
            [string] $creationTimeUtcTicks
        Write-QualificationState `
            -StatePath $layout.StatePath `
            -State $state |
            Out-Null
        $stringTickRejected = $false
        try {
            Read-QualificationState `
                -StatePath $layout.StatePath `
                -QualificationRoot $qualificationRoot |
                Out-Null
        }
        catch {
            $stringTickRejected = $true
        }
        $stringTickRejected | Should -Be $true
        $state.Ghidra.CreationTimeUtcTicks =
            $creationTimeUtcTicks
        $state.Ghidra.Remove('CreationTimeUtcTicks')
        Write-QualificationState `
            -StatePath $layout.StatePath `
            -State $state |
            Out-Null
        $missingTickRejected = $false
        try {
            Read-QualificationState `
                -StatePath $layout.StatePath `
                -QualificationRoot $qualificationRoot |
                Out-Null
        }
        catch {
            $missingTickRejected = $true
        }
        $missingTickRejected | Should -Be $true
        $state.Ghidra['CreationTimeUtcTicks'] =
            $creationTimeUtcTicks

        $state.Fixture.Artifacts = @(
            $state.Fixture.Artifacts[0],
            $state.Fixture.Artifacts[0],
            $state.Fixture.Artifacts[1])
        Write-QualificationState `
            -StatePath $layout.StatePath `
            -State $state |
            Out-Null
        $duplicateRejected = $false
        try {
            Read-QualificationState `
                -StatePath $layout.StatePath `
                -QualificationRoot $qualificationRoot |
                Out-Null
        }
        catch {
            $duplicateRejected = $true
        }
        $duplicateRejected | Should -Be $true

        $state.Fixture.Artifacts = @(
            foreach ($artifact in $fixture.Artifacts) {
                @{
                    Name = $artifact.Name
                    RelativePath = $artifact.RelativePath
                    Sha256 = $artifact.Sha256
                }
            })
        [System.IO.File]::WriteAllText(
            (Join-Path $layout.Files 'fixture\manifest.json'),
            '{}')
        Write-QualificationState `
            -StatePath $layout.StatePath `
            -State $state |
            Out-Null
        $manifestRejected = $false
        try {
            Read-QualificationState `
                -StatePath $layout.StatePath `
                -QualificationRoot $qualificationRoot |
                Out-Null
        }
        catch {
            $manifestRejected = $true
        }
        $manifestRejected | Should -Be $true
    }

    It 'captures tracked staged unstaged and untracked provenance' {
        $source = Get-Content `
            -LiteralPath $script:ModulePath `
            -Raw
        $source | Should -Match 'git -C \$repo diff HEAD'
        $source | Should -Match 'ls-files --others --exclude-standard'
        $source | Should -Match 'UntrackedManifestSha256'
        $source | Should -Match 'UntrackedFileCount'
    }

    It 'uses the exact CIM birth identity before close kill and persistent hold' {
        $source = Get-Content `
            -LiteralPath $script:ModulePath `
            -Raw
        $source | Should -Match '\$process\.Refresh\(\)'
        $source | Should -Not -Match '\$process\.StartTime'
        $source | Should -Match 'Win32_Process\.CreationDate is the authoritative birth-time source'
        $source | Should -Match 'Identity changed immediately before graceful close'
        $source | Should -Match 'Process handle exited before the exact forced stop'
        $startSource = Get-Content `
            -LiteralPath $script:StartPath `
            -Raw
        (
            [regex]::Matches(
                $startSource,
                'Test-RecordedQualificationProcess')
        ).Count | Should -BeGreaterThan 1
        $startSource | Should -Match 'repository-controlled debugger fixture directory'
        $startSource | Should -Match '\[switch\]\s+\$HoldOpen'
        $startSource | Should -Not -Match '\$heldProcess\.StartTime'
        $startSource | Should -Match 'Test-RecordedQualificationProcess `\s*\n\s*-State \$validatedState'
        $startSource | Should -Match (
            '\[System\.Diagnostics\.Process\]::GetProcessById\(\s*' +
            '\[int\]\s*\$ghidraIdentity\.ProcessId\)')
        $startSource | Should -Match '\$heldProcess\.WaitForExit\(\)'
        $startSource | Should -Match '\$heldProcess\.Dispose\(\)'
        $startSource | Should -Not -Match (
            'GetProcessById\(\s*' +
            '\[int\]\s*\$launchAttempt\.LauncherProcessId\)')
    }

    It 'redacts secret-like evidence values and rejects secret-like keys' {
        $evidenceRoot = Join-Path $TestDrive 'evidence'
        Write-QualificationEvidence `
            -EvidenceRoot $evidenceRoot `
            -Action 'redaction_test' `
            -Result 'failed' `
            -Details @{
                FailureCode = 'token=do-not-serialize'
            } | Out-Null
        $json = Get-Content `
            -LiteralPath (
                Join-Path $evidenceRoot 'events.jsonl') `
            -Raw
        $json | Should -Not -Match 'do-not-serialize'
        $json | Should -Match '\[REDACTED\]'

        foreach ($secretText in @(
            'Authorization: Basic dXNlcjpwYXNz',
            'Cookie: session=do-not-serialize',
            'private_key=do-not-serialize',
            'aws_secret_access_key=do-not-serialize')) {
            Write-QualificationEvidence `
                -EvidenceRoot $evidenceRoot `
                -Action 'redaction_test' `
                -Result 'failed' `
                -Details @{
                    FailureCode = $secretText
                } | Out-Null
        }
        $json = Get-Content `
            -LiteralPath (
                Join-Path $evidenceRoot 'events.jsonl') `
            -Raw
        $json | Should -Not -Match 'dXNlcjpwYXNz'
        $json | Should -Not -Match 'session=do-not-serialize'
        $json | Should -Not -Match 'private_key'
        $json | Should -Not -Match 'aws_secret_access_key'

        $rejected = $false
        try {
            Write-QualificationEvidence `
                -EvidenceRoot $evidenceRoot `
                -Action 'redaction_test' `
                -Result 'failed' `
                -Details @{
                    Password = 'not-written'
                } | Out-Null
        }
        catch {
            $rejected = $true
        }
        $rejected | Should -Be $true
    }
}
