#requires -Version 7.2

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:QualificationSchema = 2
$script:MinimumQualificationPort = 18089
$script:MaximumQualificationPort = 18104
$script:QualificationRunOptionName = (
    'ghidra.mcp.qualification.run_id')
$script:PinnedQualificationJavaPath = $null

function Get-DefaultQualificationRoot {
    return Join-Path `
        -Path ([Environment]::GetFolderPath(
            [Environment+SpecialFolder]::LocalApplicationData)) `
        -ChildPath 'GhidraMCP\qualification'
}

function Get-CanonicalPath {
    param(
        [Parameter(Mandatory)]
        [string] $Path
    )

    return [System.IO.Path]::GetFullPath($Path)
}

function Get-PinnedQualificationJavaPath {
    if ([string]::IsNullOrWhiteSpace(
            $script:PinnedQualificationJavaPath)) {
        $configuredJava = [Environment]::GetEnvironmentVariable(
            'GHIDRA_MCP_QUALIFICATION_JAVA',
            'Process')
        if ([string]::IsNullOrWhiteSpace($configuredJava)) {
            $javaHome = [Environment]::GetEnvironmentVariable(
                'JAVA_HOME',
                'Process')
            if (-not [string]::IsNullOrWhiteSpace($javaHome)) {
                $configuredJava = Join-Path $javaHome 'bin\javaw.exe'
            }
        }
        if ([string]::IsNullOrWhiteSpace($configuredJava)) {
            throw (
                'Qualification Java is not configured. Pass -JdkRoot, set ' +
                'JAVA_HOME, or set GHIDRA_MCP_QUALIFICATION_JAVA.')
        }
        $script:PinnedQualificationJavaPath =
            Get-CanonicalPath -Path $configuredJava
    }
    return $script:PinnedQualificationJavaPath
}

function Set-PinnedQualificationJavaPath {
    param(
        [Parameter(Mandatory)]
        [string] $Path
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw 'Qualification Java path cannot be blank.'
    }
    $canonical = Get-CanonicalPath -Path $Path
    if (-not [string]::IsNullOrWhiteSpace(
            $script:PinnedQualificationJavaPath) -and
        -not $script:PinnedQualificationJavaPath.Equals(
            $canonical,
            [System.StringComparison]::OrdinalIgnoreCase)) {
        throw (
            'Qualification Java was already pinned to a different path in ' +
            'this PowerShell session.')
    }
    $script:PinnedQualificationJavaPath = $canonical
    return $canonical
}

function Assert-QualificationRunId {
    param(
        [Parameter(Mandatory)]
        [string] $RunId
    )

    if ($RunId -notmatch
        '^\d{8}T\d{9}Z-[0-9a-f]{32}$') {
        throw 'Qualification run identifier is invalid.'
    }
    return $RunId
}

function ConvertTo-QualificationUtcDateTime {
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Value
    )

    if ($Value -is [DateTime]) {
        return ([DateTime] $Value).ToUniversalTime()
    }
    return [DateTime]::Parse(
        [string] $Value,
        [System.Globalization.CultureInfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]::RoundtripKind).
        ToUniversalTime()
}

function Test-QualificationCreationTimeMatch {
    param(
        [Parameter(Mandatory)]
        [object] $ActualUtc,

        [Parameter(Mandatory)]
        [object] $RecordedUtc,

        [ValidateRange(0.001, 1.0)]
        [double] $ToleranceSeconds = 1.0
    )

    try {
        $actual = ConvertTo-QualificationUtcDateTime `
            -Value $ActualUtc
        $recorded = ConvertTo-QualificationUtcDateTime `
            -Value $RecordedUtc
        return [Math]::Abs(
            ($actual - $recorded).TotalSeconds) -le
            $ToleranceSeconds
    }
    catch {
        return $false
    }
}

function ConvertTo-QualificationCreationTimeTicks {
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Value
    )

    if ($Value -isnot [long]) {
        throw 'Qualification creation-time ticks must be a signed 64-bit integer.'
    }
    $ticks = [long] $Value
    if ($ticks -le 0 -or
        $ticks -gt [DateTime]::MaxValue.Ticks) {
        throw 'Qualification creation-time ticks are outside the DateTime range.'
    }
    return $ticks
}

function Test-QualificationCreationTimeTicksMatch {
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $ActualTicks,

        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $RecordedTicks
    )

    try {
        $actual = ConvertTo-QualificationCreationTimeTicks `
            -Value $ActualTicks
        $recorded = ConvertTo-QualificationCreationTimeTicks `
            -Value $RecordedTicks
        return $actual.Equals($recorded)
    }
    catch {
        return $false
    }
}

function Test-QualificationExactJvmOption {
    param(
        [Parameter(Mandatory)]
        [string] $CommandLine,

        [Parameter(Mandatory)]
        [string] $Name,

        [Parameter(Mandatory)]
        [string] $Value
    )

    $rawOption = "-D$Name=$Value"
    $quotedOption = '"' + $rawOption + '"'
    $quotedValueOption = "-D$Name=`"$Value`""
    $pattern = '(?<!\S)(?:' +
        [regex]::Escape($rawOption) + '|' +
        [regex]::Escape($quotedOption) + '|' +
        [regex]::Escape($quotedValueOption) +
        ')(?=\s|$)'
    return [regex]::IsMatch(
        $CommandLine,
        $pattern,
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
}

function Test-PathDescendant {
    param(
        [Parameter(Mandatory)]
        [string] $Path,

        [Parameter(Mandatory)]
        [string] $Parent
    )

    $candidate = (Get-CanonicalPath -Path $Path).TrimEnd(
        [System.IO.Path]::DirectorySeparatorChar,
        [System.IO.Path]::AltDirectorySeparatorChar)
    $root = (Get-CanonicalPath -Path $Parent).TrimEnd(
        [System.IO.Path]::DirectorySeparatorChar,
        [System.IO.Path]::AltDirectorySeparatorChar)
    return $candidate.StartsWith(
        $root + [System.IO.Path]::DirectorySeparatorChar,
        [System.StringComparison]::OrdinalIgnoreCase)
}

function Assert-QualificationPathHasNoReparsePoints {
    param(
        [Parameter(Mandatory)]
        [string] $Path
    )

    $fullPath = Get-CanonicalPath -Path $Path
    $root = [System.IO.Path]::GetPathRoot($fullPath)
    $current = $root
    $relative = $fullPath.Substring($root.Length)
    foreach ($segment in (
        $relative -split '[\\/]' |
            Where-Object {
                -not [string]::IsNullOrWhiteSpace($_)
            })) {
        $current = Join-Path $current $segment
        if (-not (Test-Path -LiteralPath $current)) {
            continue
        }
        $item = Get-Item -LiteralPath $current -Force
        if (($item.Attributes -band
            [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Qualification path contains a reparse point: $current"
        }
    }
    return $fullPath
}

function Assert-QualificationTreeHasNoReparsePoints {
    param(
        [Parameter(Mandatory)]
        [string] $Path
    )

    $root = Assert-QualificationPathHasNoReparsePoints `
        -Path $Path
    if (-not (Test-Path -LiteralPath $root -PathType Container)) {
        throw "Qualification tree does not exist: $root"
    }
    $pending = [System.Collections.Generic.Stack[string]]::new()
    $pending.Push($root)
    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        foreach ($item in Get-ChildItem `
            -LiteralPath $directory `
            -Force) {
            if (($item.Attributes -band
                [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Qualification tree contains a reparse point: $($item.FullName)"
            }
            if ($item.PSIsContainer) {
                $pending.Push($item.FullName)
            }
        }
    }
    return $root
}

function Assert-QualificationPort {
    param(
        [Parameter(Mandatory)]
        [int] $Port
    )

    if ($Port -lt $script:MinimumQualificationPort -or
        $Port -gt $script:MaximumQualificationPort) {
        throw "Qualification port must be between $($script:MinimumQualificationPort) and $($script:MaximumQualificationPort)."
    }
    return $Port
}

function Test-QualificationPortAvailable {
    param(
        [Parameter(Mandatory)]
        [int] $Port
    )

    Assert-QualificationPort -Port $Port | Out-Null
    $listener = [System.Net.Sockets.TcpListener]::new(
        [System.Net.IPAddress]::Loopback,
        $Port)
    try {
        $listener.Start()
        return $true
    }
    catch [System.Net.Sockets.SocketException] {
        return $false
    }
    finally {
        $listener.Stop()
    }
}

function Test-QualificationPortBound {
    param(
        [Parameter(Mandatory)]
        [int] $Port,

        [ValidateRange(100, 5000)]
        [int] $TimeoutMilliseconds = 750
    )

    Assert-QualificationPort -Port $Port | Out-Null
    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $task = $client.ConnectAsync(
            [System.Net.IPAddress]::Loopback,
            $Port)
        return $task.Wait($TimeoutMilliseconds) -and
            $client.Connected
    }
    catch {
        return $false
    }
    finally {
        $client.Dispose()
    }
}

function Get-QualificationListenerOwnership {
    param(
        [Parameter(Mandatory)]
        [int] $Port,

        [Parameter(Mandatory)]
        [int] $ProcessId
    )

    Assert-QualificationPort -Port $Port | Out-Null
    $listeners = @(
        Get-NetTCPConnection `
            -State Listen `
            -LocalPort $Port `
            -ErrorAction Stop)
    if ($listeners.Count -eq 0) {
        return [pscustomobject]@{
            Owned = $false
            Reason = 'No listener exists on the reserved qualification port.'
            Port = $Port
            ProcessId = $ProcessId
            LocalAddress = $null
        }
    }
    $foreign = @(
        $listeners |
            Where-Object {
                [int] $_.OwningProcess -ne $ProcessId -or
                [string] $_.LocalAddress -ne '127.0.0.1'
            })
    if ($foreign.Count -gt 0) {
        return [pscustomobject]@{
            Owned = $false
            Reason = 'Listener PID or loopback address does not match the recorded isolated Ghidra.'
            Port = $Port
            ProcessId = $ProcessId
            LocalAddress = (
                ($listeners.LocalAddress |
                    Sort-Object -Unique) -join ',')
        }
    }
    if (-not (Test-QualificationPortBound `
        -Port $Port)) {
        return [pscustomobject]@{
            Owned = $false
            Reason = 'Recorded listener did not accept a loopback connection.'
            Port = $Port
            ProcessId = $ProcessId
            LocalAddress = '127.0.0.1'
        }
    }
    return [pscustomobject]@{
        Owned = $true
        Reason = 'Every strict listener belongs to the recorded isolated Java PID.'
        Port = $Port
        ProcessId = $ProcessId
        LocalAddress = '127.0.0.1'
    }
}

function New-QualificationRunLayout {
    param(
        [string] $BaseRoot = (
            Get-DefaultQualificationRoot)
    )

    $base = Assert-QualificationPathHasNoReparsePoints `
        -Path $BaseRoot
    $runId = '{0}-{1}' -f (
        [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')),
        ([Guid]::NewGuid().ToString('N'))
    $runRoot = Join-Path $base "runs\$runId"
    $layout = [ordered]@{
        Schema = $script:QualificationSchema
        RunId = $runId
        BaseRoot = $base
        RunRoot = $runRoot
        Runtime = (Join-Path $runRoot 'runtime')
        Profile = (Join-Path $runRoot 'profile')
        Projects = (Join-Path $runRoot 'projects')
        Files = (Join-Path $runRoot 'files')
        Temp = (Join-Path $runRoot 'temp')
        Evidence = (Join-Path $runRoot 'evidence')
        StatePath = (Join-Path $runRoot 'state.json')
    }

    foreach ($key in @(
        'Runtime',
        'Profile',
        'Projects',
        'Files',
        'Temp',
        'Evidence')) {
        [System.IO.Directory]::CreateDirectory(
            [string] $layout[$key]) | Out-Null
        Assert-QualificationPathHasNoReparsePoints `
            -Path ([string] $layout[$key]) |
            Out-Null
    }
    foreach ($profileFolder in @(
        'Desktop',
        'Documents',
        'Downloads')) {
        $profileFolderPath = Join-Path `
            ([string] $layout.Profile) `
            $profileFolder
        [System.IO.Directory]::CreateDirectory(
            $profileFolderPath) | Out-Null
        Assert-QualificationPathHasNoReparsePoints `
            -Path $profileFolderPath |
            Out-Null
    }
    return [pscustomobject] $layout
}

function Copy-IsolatedGhidraRuntime {
    param(
        [Parameter(Mandatory)]
        [string] $Source,

        [Parameter(Mandatory)]
        [string] $Destination
    )

    $sourceRoot = Get-CanonicalPath -Path $Source
    $destinationRoot = Get-CanonicalPath -Path $Destination
    if (-not (Test-Path -LiteralPath $sourceRoot -PathType Container)) {
        throw "Ghidra source runtime does not exist: $sourceRoot"
    }
    Assert-QualificationTreeHasNoReparsePoints `
        -Path $sourceRoot |
        Out-Null
    if ($sourceRoot.Equals(
        $destinationRoot,
        [System.StringComparison]::OrdinalIgnoreCase) -or
        (Test-PathDescendant -Path $sourceRoot -Parent $destinationRoot) -or
        (Test-PathDescendant -Path $destinationRoot -Parent $sourceRoot)) {
        throw 'Qualification runtime source and destination overlap.'
    }

    [System.IO.Directory]::CreateDirectory(
        $destinationRoot) | Out-Null
    if (Get-ChildItem -LiteralPath $destinationRoot -Force |
        Select-Object -First 1) {
        throw "Qualification runtime destination must be empty: $destinationRoot"
    }

    $windowsRoot = [Environment]::GetFolderPath(
        [Environment+SpecialFolder]::Windows)
    if ([string]::IsNullOrWhiteSpace($windowsRoot)) {
        throw 'Windows system directory could not be resolved.'
    }
    $robocopy = Join-Path $windowsRoot 'System32\robocopy.exe'
    if (-not (Test-Path -LiteralPath $robocopy -PathType Leaf)) {
        throw "Required Windows copy utility was not found: $robocopy"
    }

    $arguments = @(
        $sourceRoot,
        $destinationRoot,
        '/E',
        '/COPY:DAT',
        '/DCOPY:DAT',
        '/R:1',
        '/W:1',
        '/NFL',
        '/NDL',
        '/NJH',
        '/NJS',
        '/NP',
        '/SL',
        '/XJ',
        '/XD',
        'GhidraMCP*',
        '*credential*',
        '/XF',
        '.env',
        '.ghidra-cred',
        '*credential*',
        'GhidraMCP*.zip'
    )
    & $robocopy @arguments | Out-Null
    $copyExitCode = $LASTEXITCODE
    if ($copyExitCode -gt 7) {
        throw "Isolated Ghidra runtime copy failed with code $copyExitCode."
    }
    Assert-QualificationTreeHasNoReparsePoints `
        -Path $destinationRoot |
        Out-Null

    $forbidden = Get-ChildItem -LiteralPath $destinationRoot -Recurse -Force |
        Where-Object {
            $_.Name -ieq '.env' -or
            $_.Name -ieq '.ghidra-cred' -or
            $_.Name -like '*credential*' -or
            $_.Name -like 'GhidraMCP*'
        } |
        Select-Object -First 1
    if ($null -ne $forbidden) {
        throw "Forbidden file survived isolated runtime copy: $($forbidden.FullName)"
    }

    $launcher = Join-Path $destinationRoot 'ghidraRun.bat'
    if (-not (Test-Path -LiteralPath $launcher -PathType Leaf)) {
        throw "Copied runtime has no ghidraRun.bat: $destinationRoot"
    }
    return $destinationRoot
}

function Format-QualificationJvmProperty {
    param(
        [Parameter(Mandatory)]
        [ValidatePattern('^[A-Za-z0-9_.-]+$')]
        [string] $Name,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Value
    )

    if ($Value -match '[\r\n"]') {
        throw "Qualification JVM property $Name contains an unsafe value."
    }
    if ($Value -match '\s') {
        return "-D$Name=`"$Value`""
    }
    return "-D$Name=$Value"
}

function Set-QualificationRuntimeLaunchPolicy {
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Layout,

        [Parameter(Mandatory)]
        [int] $Port,

        [Parameter(Mandatory)]
        [string] $JdkRoot
    )

    Assert-QualificationPort -Port $Port | Out-Null
    $runId = Assert-QualificationRunId `
        -RunId ([string] $Layout.RunId)
    $runRoot = Assert-QualificationPathHasNoReparsePoints `
        -Path ([string] $Layout.RunRoot)
    $runtimeRoot = Assert-QualificationPathHasNoReparsePoints `
        -Path ([string] $Layout.Runtime)
    if (-not (Test-PathDescendant `
        -Path $runtimeRoot `
        -Parent $runRoot)) {
        throw 'Qualification runtime escaped its run root.'
    }
    $jdk = Assert-QualificationPathHasNoReparsePoints `
        -Path $JdkRoot
    $javaw = Get-CanonicalPath -Path (
        Join-Path $jdk 'bin\javaw.exe')
    $java = Get-CanonicalPath -Path (
        Join-Path $jdk 'bin\java.exe')
    if (-not (Test-Path -LiteralPath $javaw -PathType Leaf) -or
        -not (Test-Path -LiteralPath $java -PathType Leaf) -or
        -not $javaw.Equals(
            (Get-PinnedQualificationJavaPath),
            [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'Qualification launch policy does not use the pinned JDK.'
    }

    $launchProperties = Get-CanonicalPath -Path (
        Join-Path $runtimeRoot 'support\launch.properties')
    if (-not (Test-PathDescendant `
        -Path $launchProperties `
        -Parent $runtimeRoot) -or
        -not (Test-Path -LiteralPath $launchProperties -PathType Leaf)) {
        throw 'Isolated Ghidra launch.properties is missing or escaped its runtime.'
    }
    Assert-QualificationPathHasNoReparsePoints `
        -Path $launchProperties |
        Out-Null

    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.AddRange(
        [string[]] [System.IO.File]::ReadAllLines(
            $launchProperties))
    $overrideIndexes = @(
        for ($index = 0; $index -lt $lines.Count; $index++) {
            if ($lines[$index] -match
                '^\s*JAVA_HOME_OVERRIDE\s*=') {
                $index
            }
        })
    if ($overrideIndexes.Count -ne 1) {
        throw 'Isolated launch.properties must contain exactly one Java override.'
    }
    if ($lines -contains
        '# BEGIN GHIDRA MCP QUALIFICATION POLICY') {
        throw 'Isolated launch.properties already contains a qualification policy.'
    }
    $lines[$overrideIndexes[0]] =
        'JAVA_HOME_OVERRIDE=' + $jdk

    $settingsBase = Get-CanonicalPath -Path (
        Join-Path ([string] $Layout.Profile) 'settings')
    $cacheBase = Get-CanonicalPath -Path (
        Join-Path ([string] $Layout.Profile) 'cache')
    $tempBase = Get-CanonicalPath -Path (
        [string] $Layout.Temp)
    foreach ($path in @(
        $settingsBase,
        $cacheBase,
        $tempBase)) {
        if (-not (Test-PathDescendant `
            -Path $path `
            -Parent $runRoot)) {
            throw 'Qualification JVM path escaped its run root.'
        }
        Assert-QualificationPathHasNoReparsePoints `
            -Path $path |
            Out-Null
    }

    $managedArguments = @(
        (Format-QualificationJvmProperty `
            -Name 'font.size.override' `
            -Value '15'),
        (Format-QualificationJvmProperty `
            -Name 'awt.useSystemAAFontSettings' `
            -Value 'on'),
        (Format-QualificationJvmProperty `
            -Name 'swing.aatext' `
            -Value 'true'),
        (Format-QualificationJvmProperty `
            -Name 'ghidra.mcp.port' `
            -Value ([string] $Port)),
        (Format-QualificationJvmProperty `
            -Name $script:QualificationRunOptionName `
            -Value $runId),
        (Format-QualificationJvmProperty `
            -Name 'application.settingsdir' `
            -Value $settingsBase),
        (Format-QualificationJvmProperty `
            -Name 'application.cachedir' `
            -Value $cacheBase),
        (Format-QualificationJvmProperty `
            -Name 'application.tempdir' `
            -Value $tempBase),
        (Format-QualificationJvmProperty `
            -Name 'java.io.tmpdir' `
            -Value $tempBase)
    )
    $lines.Add('')
    $lines.Add('# BEGIN GHIDRA MCP QUALIFICATION POLICY')
    foreach ($argument in $managedArguments) {
        $lines.Add("VMARGS=$argument")
    }
    $lines.Add('# END GHIDRA MCP QUALIFICATION POLICY')

    $temporary = $launchProperties + '.qualification.new'
    Assert-QualificationPathHasNoReparsePoints `
        -Path $temporary |
        Out-Null
    [System.IO.File]::WriteAllLines(
        $temporary,
        $lines,
        [System.Text.UTF8Encoding]::new($false))
    Assert-QualificationPathHasNoReparsePoints `
        -Path $temporary |
        Out-Null
    [System.IO.File]::Move(
        $temporary,
        $launchProperties,
        $true)
    Assert-QualificationPathHasNoReparsePoints `
        -Path $launchProperties |
        Out-Null

    $written = [System.IO.File]::ReadAllText(
        $launchProperties)
    foreach ($argument in $managedArguments) {
        if ($written -notmatch (
            '(?m)^VMARGS=' +
            [regex]::Escape($argument) +
            '\r?$')) {
            throw "Qualification JVM property was not written: $argument"
        }
    }
    if ($written -notmatch (
        '(?m)^JAVA_HOME_OVERRIDE=' +
        [regex]::Escape($jdk) +
        '\r?$')) {
        throw 'Pinned qualification JDK override was not written.'
    }
    return [pscustomobject]@{
        Path = $launchProperties
        Sha256 = Get-QualificationFileHash `
            -Path $launchProperties
        JavaHome = $jdk
        JavawPath = $javaw
        RunId = $runId
        Port = $Port
        SettingsMarker = $settingsBase
    }
}

function Set-QualificationUserAgreementPreference {
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Layout,

        [string] $AcceptedPreferencesPath = ''
    )

    $runRoot = Assert-QualificationPathHasNoReparsePoints `
        -Path ([string] $Layout.RunRoot)
    $profileRoot = Assert-QualificationPathHasNoReparsePoints `
        -Path ([string] $Layout.Profile)
    if (-not (Test-PathDescendant `
        -Path $profileRoot `
        -Parent $runRoot)) {
        throw 'Qualification profile escaped its run root.'
    }
    $metadata = Get-QualificationApplicationMetadata `
        -RuntimeRoot ([string] $Layout.Runtime)
    if ([string]::IsNullOrWhiteSpace(
        $AcceptedPreferencesPath)) {
        $roaming = [Environment]::GetFolderPath(
            [Environment+SpecialFolder]::ApplicationData)
        $AcceptedPreferencesPath = Join-Path `
            $roaming `
            (
                '{0}\{1}\preferences' -f
                    $metadata.Name,
                    $metadata.VersionDirectory)
    }
    $source = Assert-QualificationPathHasNoReparsePoints `
        -Path $AcceptedPreferencesPath
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
        throw 'An existing Ghidra user-agreement preference was not found.'
    }
    $acceptedLines = @(
        [System.IO.File]::ReadAllLines($source) |
            Where-Object {
                $_ -ceq 'USER_AGREEMENT=ACCEPT'
            })
    if ($acceptedLines.Count -ne 1) {
        throw 'Existing Ghidra preferences do not prove one accepted user agreement.'
    }

    $destination = Get-CanonicalPath -Path (
        Join-Path $profileRoot (
            'settings\{0}\{1}\preferences' -f
                $metadata.Name,
                $metadata.VersionDirectory))
    if (-not (Test-PathDescendant `
        -Path $destination `
        -Parent $profileRoot)) {
        throw 'Isolated user-agreement preference escaped its run profile.'
    }
    if (Test-Path -LiteralPath $destination) {
        throw 'Isolated user-agreement preference already exists.'
    }
    [System.IO.Directory]::CreateDirectory(
        [System.IO.Path]::GetDirectoryName(
            $destination)) | Out-Null
    Assert-QualificationPathHasNoReparsePoints `
        -Path $destination |
        Out-Null
    [System.IO.File]::WriteAllLines(
        $destination,
        [string[]] @(
            '#User Preferences'
            'USER_AGREEMENT=ACCEPT'
        ),
        [System.Text.UTF8Encoding]::new($false))
    Assert-QualificationPathHasNoReparsePoints `
        -Path $destination |
        Out-Null
    $written = [System.IO.File]::ReadAllLines(
        $destination)
    if (@(
        $written |
            Where-Object {
                $_ -ceq 'USER_AGREEMENT=ACCEPT'
            }).Count -ne 1) {
        throw 'Isolated Ghidra user-agreement preference was not written exactly.'
    }
    return [pscustomobject]@{
        Path = $destination
        Sha256 = Get-QualificationFileHash `
            -Path $destination
        SourceSha256 = Get-QualificationFileHash `
            -Path $source
        AcceptanceSha256 = Get-QualificationTextHash `
            -Text 'USER_AGREEMENT=ACCEPT'
    }
}

function Get-QualificationApplicationMetadata {
    param(
        [Parameter(Mandatory)]
        [string] $RuntimeRoot
    )

    $propertiesPath = Join-Path (
        Get-CanonicalPath -Path $RuntimeRoot) 'Ghidra\application.properties'
    if (-not (Test-Path -LiteralPath $propertiesPath -PathType Leaf)) {
        throw "Ghidra application.properties was not found: $propertiesPath"
    }
    $values = @{}
    foreach ($line in [System.IO.File]::ReadAllLines($propertiesPath)) {
        if ($line -match '^\s*([^#][^=]*)=(.*)$') {
            $values[$Matches[1].Trim()] = $Matches[2].Trim()
        }
    }
    foreach ($required in @(
        'application.name',
        'application.version',
        'application.release.name')) {
        if ([string]::IsNullOrWhiteSpace(
            [string] $values[$required])) {
            throw "Missing $required in $propertiesPath"
        }
    }
    $applicationName = (
        [string] $values['application.name']).ToLowerInvariant()
    $versionDirectory = '{0}_{1}_{2}' -f
        $applicationName,
        $values['application.version'],
        $values['application.release.name']
    return [pscustomobject]@{
        Name = $applicationName
        Version = [string] $values['application.version']
        Release = [string] $values['application.release.name']
        VersionDirectory = $versionDirectory
        PropertiesPath = $propertiesPath
    }
}

function Install-QualificationExtension {
    param(
        [Parameter(Mandatory)]
        [string] $ArchivePath,

        [Parameter(Mandatory)]
        [string] $RuntimeRoot,

        [Parameter(Mandatory)]
        [string] $ProfileRoot
    )

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem

    $archivePathFull = Get-CanonicalPath -Path $ArchivePath
    $runtimeRootFull = Get-CanonicalPath -Path $RuntimeRoot
    $profileRootFull = Get-CanonicalPath -Path $ProfileRoot
    if (-not (Test-Path -LiteralPath $archivePathFull -PathType Leaf)) {
        throw "Selected GhidraMCP extension archive is missing: $archivePathFull"
    }
    foreach ($path in @(
        $archivePathFull,
        $runtimeRootFull,
        $profileRootFull)) {
        Assert-QualificationPathHasNoReparsePoints `
            -Path $path |
            Out-Null
    }
    $archiveSha256 = Get-QualificationFileHash `
        -Path $archivePathFull
    $archiveStaging = Join-Path (
        $runtimeRootFull) 'Extensions\Ghidra'
    [System.IO.Directory]::CreateDirectory(
        $archiveStaging) | Out-Null
    $stagedArchive = Join-Path $archiveStaging (
        [System.IO.Path]::GetFileName($archivePathFull))
    [System.IO.File]::Copy(
        $archivePathFull,
        $stagedArchive,
        $true)
    Assert-QualificationPathHasNoReparsePoints `
        -Path $stagedArchive |
        Out-Null
    if ((Get-QualificationFileHash -Path $stagedArchive) -ne
            $archiveSha256 -or
        (Get-QualificationFileHash -Path $archivePathFull) -ne
            $archiveSha256) {
        throw 'GhidraMCP extension archive changed while it was snapshotted.'
    }

    $metadata = Get-QualificationApplicationMetadata `
        -RuntimeRoot $runtimeRootFull
    $settingsBase = Join-Path $profileRootFull 'settings'
    $extensionsRoot = Join-Path $settingsBase (
        '{0}\{1}\Extensions' -f
            $metadata.Name,
            $metadata.VersionDirectory)
    if (-not (Test-PathDescendant `
        -Path $extensionsRoot `
        -Parent $profileRootFull)) {
        throw 'Derived extension root escaped the isolated profile.'
    }
    [System.IO.Directory]::CreateDirectory(
        $extensionsRoot) | Out-Null
    Assert-QualificationPathHasNoReparsePoints `
        -Path $extensionsRoot |
        Out-Null

    $archive = [System.IO.Compression.ZipFile]::OpenRead(
        $stagedArchive)
    try {
        $entries = @($archive.Entries)
        $requiredEntries = @($entries |
            Where-Object {
                $_.FullName -match
                    '^GhidraMCP/lib/GhidraMCP-[^/]+\.jar$'
            })
        if ($requiredEntries.Count -ne 1) {
            throw 'Extension archive must contain exactly one versioned GhidraMCP plugin JAR.'
        }
        $requiredEntry = $requiredEntries[0]
        $requiredEntryStream = $requiredEntry.Open()
        try {
            $requiredJarSha256 = [Convert]::ToHexString(
                [System.Security.Cryptography.SHA256]::HashData(
                    $requiredEntryStream)).ToLowerInvariant()
        }
        finally {
            $requiredEntryStream.Dispose()
        }
        foreach ($entry in $entries) {
            $normalized = $entry.FullName.Replace(
                '/',
                [System.IO.Path]::DirectorySeparatorChar)
            if ([System.IO.Path]::IsPathRooted($normalized) -or
                $normalized.Split(
                    [System.IO.Path]::DirectorySeparatorChar) -contains '..' -or
                ($normalized -ne 'GhidraMCP' -and
                    -not $normalized.StartsWith(
                        'GhidraMCP' +
                            [System.IO.Path]::DirectorySeparatorChar,
                        [System.StringComparison]::Ordinal))) {
                throw "Unsafe extension archive entry: $($entry.FullName)"
            }
            $target = Get-CanonicalPath -Path (
                Join-Path $extensionsRoot $normalized)
            if (-not (Test-PathDescendant `
                -Path $target `
                -Parent $extensionsRoot)) {
                throw "Extension entry escaped the isolated profile: $($entry.FullName)"
            }
            if ([string]::IsNullOrEmpty($entry.Name)) {
                [System.IO.Directory]::CreateDirectory(
                    $target) | Out-Null
                continue
            }
            [System.IO.Directory]::CreateDirectory(
                [System.IO.Path]::GetDirectoryName($target)) |
                Out-Null
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile(
                $entry,
                $target,
                $true)
        }
    }
    finally {
        $archive.Dispose()
    }

    if ((Get-QualificationFileHash -Path $stagedArchive) -ne
            $archiveSha256 -or
        (Get-QualificationFileHash -Path $archivePathFull) -ne
            $archiveSha256) {
        throw 'GhidraMCP extension archive changed during isolated extraction.'
    }
    $installedExtension = Join-Path $extensionsRoot 'GhidraMCP'
    $installedJar = Get-CanonicalPath -Path (
        Join-Path $extensionsRoot (
            $requiredEntry.FullName.Replace(
                '/',
                [System.IO.Path]::DirectorySeparatorChar)))
    Assert-QualificationPathHasNoReparsePoints `
        -Path $installedJar |
        Out-Null
    $installedJarSha256 = Get-QualificationFileHash `
        -Path $installedJar
    if ($installedJarSha256 -ne $requiredJarSha256) {
        throw 'Installed extension JAR does not match its snapshotted archive entry.'
    }

    return [pscustomobject]@{
        ArchivePath = $archivePathFull
        ArchiveSha256 = $archiveSha256
        StagedArchive = $stagedArchive
        InstalledExtension = $installedExtension
        InstalledJar = $installedJar
        InstalledJarSha256 = $installedJarSha256
        SettingsBase = $settingsBase
        ApplicationProperties = $metadata.PropertiesPath
    }
}

function Get-QualificationPeMachine {
    param(
        [Parameter(Mandatory)]
        [string] $Path
    )

    $fullPath = Get-CanonicalPath -Path $Path
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        throw "PE fixture artifact is missing: $fullPath"
    }
    $stream = [System.IO.File]::Open(
        $fullPath,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::Read)
    $reader = [System.IO.BinaryReader]::new($stream)
    try {
        if ($stream.Length -lt 0x40 -or
            $reader.ReadUInt16() -ne 0x5a4d) {
            throw "Fixture artifact has no valid DOS header: $fullPath"
        }
        $stream.Position = 0x3c
        $peOffset = [long] $reader.ReadUInt32()
        if ($peOffset -lt 0x40 -or
            $peOffset -gt ($stream.Length - 6)) {
            throw "Fixture artifact has an invalid PE offset: $fullPath"
        }
        $stream.Position = $peOffset
        if ($reader.ReadUInt32() -ne 0x00004550) {
            throw "Fixture artifact has no valid PE signature: $fullPath"
        }
        return ('0x{0:x4}' -f $reader.ReadUInt16())
    }
    finally {
        $reader.Dispose()
        $stream.Dispose()
    }
}

function Stage-QualificationFixture {
    param(
        [Parameter(Mandatory)]
        [string] $FixtureDirectory,

        [Parameter(Mandatory)]
        [string] $FileRoot
    )

    $sourceRoot = Get-CanonicalPath -Path $FixtureDirectory
    $fileRootFull = Get-CanonicalPath -Path $FileRoot
    if (-not (Test-Path -LiteralPath $sourceRoot -PathType Container)) {
        throw "Controlled fixture directory is missing: $sourceRoot"
    }
    Assert-QualificationPathHasNoReparsePoints `
        -Path $sourceRoot |
        Out-Null
    $manifestPath = Join-Path $sourceRoot 'manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "Controlled fixture manifest is missing: $manifestPath"
    }
    Assert-QualificationPathHasNoReparsePoints `
        -Path $manifestPath |
        Out-Null
    $manifest = Get-Content -LiteralPath $manifestPath -Raw |
        ConvertFrom-Json -Depth 8
    if ($manifest.schema -ne 1 -or
        $manifest.architecture -ne 'x86_64' -or
        $manifest.pe_machine -ne '0x8664') {
        throw 'Controlled fixture manifest does not describe the expected AMD64 build.'
    }

    $requiredNames = @(
        'GhidraDebuggerFixture.exe',
        'DebuggerFixturePlugin.dll')
    $manifestOutputs = @($manifest.outputs)
    if ($manifestOutputs.Count -ne $requiredNames.Count) {
        throw 'Controlled fixture manifest must declare exactly the two expected outputs.'
    }
    $declared = @{}
    foreach ($name in $requiredNames) {
        $matches = @(
            $manifestOutputs |
                Where-Object {
                    [string] $_.name -ceq $name
                })
        if ($matches.Count -ne 1) {
            throw 'Controlled fixture manifest output names must be exact and distinct.'
        }
        $declared[$name] = (
            [string] $matches[0].sha256).ToLowerInvariant()
    }
    $stageRoot = Join-Path $fileRootFull 'fixture'
    [System.IO.Directory]::CreateDirectory(
        $stageRoot) | Out-Null
    Assert-QualificationPathHasNoReparsePoints `
        -Path $stageRoot |
        Out-Null
    $manifestHash = Get-QualificationFileHash `
        -Path $manifestPath
    $stagedManifest = Join-Path $stageRoot 'manifest.json'
    [System.IO.File]::Copy(
        $manifestPath,
        $stagedManifest,
        $true)
    if ((Get-QualificationFileHash -Path $stagedManifest) -ne
        $manifestHash) {
        throw 'Controlled fixture staged manifest hash mismatch.'
    }
    $artifacts = @(
        [pscustomobject]@{
            Name = 'manifest.json'
            RelativePath = 'fixture/manifest.json'
            StagedPath = $stagedManifest
            Sha256 = $manifestHash
        })
    foreach ($name in $requiredNames) {
        $declaredHash = [string] $declared[$name]
        if ($declaredHash -notmatch '^[0-9a-f]{64}$') {
            throw "Fixture manifest has no valid SHA-256 for $name."
        }
        $source = Join-Path $sourceRoot $name
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
            throw "Controlled fixture artifact is missing: $source"
        }
        Assert-QualificationPathHasNoReparsePoints `
            -Path $source |
            Out-Null
        $sourceHash = Get-QualificationFileHash -Path $source
        if ($sourceHash -ne $declaredHash) {
            throw "Controlled fixture source hash does not match manifest: $name"
        }
        $staged = Join-Path $stageRoot $name
        [System.IO.File]::Copy($source, $staged, $true)
        $stagedHash = Get-QualificationFileHash -Path $staged
        if ($stagedHash -ne $sourceHash) {
            throw "Controlled fixture staged copy hash mismatch: $name"
        }
        $sourceMachine = Get-QualificationPeMachine `
            -Path $source
        $stagedMachine = Get-QualificationPeMachine `
            -Path $staged
        if ($sourceMachine -ne '0x8664' -or
            $stagedMachine -ne '0x8664') {
            throw "Controlled fixture is not an AMD64 PE artifact: $name"
        }
        $artifacts += [pscustomobject]@{
            Name = $name
            RelativePath = (
                'fixture/{0}' -f $name)
            StagedPath = $staged
            Sha256 = $stagedHash
        }
    }
    return [pscustomobject]@{
        ManifestSha256 = $manifestHash
        Architecture = [string] $manifest.architecture
        PeMachine = [string] $manifest.pe_machine
        Artifacts = $artifacts
    }
}

function New-QualificationChildEnvironment {
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Layout,

        [Parameter(Mandatory)]
        [int] $Port,

        [Parameter(Mandatory)]
        [string] $JdkRoot,

        [Parameter(Mandatory)]
        [string] $DebuggerPython,

        [string] $DebuggerDirectory = (
            Join-Path `
                -Path ([Environment]::GetFolderPath(
                    [Environment+SpecialFolder]::Windows)) `
                -ChildPath 'System32')
    )

    Assert-QualificationPort -Port $Port | Out-Null
    Assert-QualificationRunId `
        -RunId ([string] $Layout.RunId) |
        Out-Null
    $profile = Get-CanonicalPath -Path $Layout.Profile
    $jdk = Get-CanonicalPath -Path $JdkRoot
    $debuggerPythonFull = Get-CanonicalPath -Path $DebuggerPython
    $debuggerDirectoryFull = Get-CanonicalPath -Path $DebuggerDirectory
    $javaExecutable = Join-Path $jdk 'bin\javaw.exe'
    if (-not (Test-Path -LiteralPath $javaExecutable -PathType Leaf)) {
        throw "Pinned JDK is missing javaw.exe: $javaExecutable"
    }
    if (-not (Test-Path -LiteralPath $debuggerPythonFull -PathType Leaf)) {
        throw "Pinned debugger Python is missing: $debuggerPythonFull"
    }
    if (-not (Test-Path -LiteralPath $debuggerDirectoryFull -PathType Container)) {
        throw "Debugger directory is missing: $debuggerDirectoryFull"
    }

    $roaming = Join-Path $profile 'AppData\Roaming'
    $local = Join-Path $profile 'AppData\Local'
    foreach ($directory in @(
        $roaming,
        $local,
        $Layout.Temp,
        $Layout.Projects,
        $Layout.Files,
        (Join-Path $profile 'settings'),
        (Join-Path $profile 'cache'))) {
        [System.IO.Directory]::CreateDirectory(
            [string] $directory) | Out-Null
    }

    $driveRoot = [System.IO.Path]::GetPathRoot(
        $profile).TrimEnd(
            [System.IO.Path]::DirectorySeparatorChar)
    $homePath = $profile.Substring($driveRoot.Length)
    if (-not $homePath.StartsWith('\')) {
        $homePath = '\' + $homePath
    }
    $windowsRoot = [Environment]::GetFolderPath(
        [Environment+SpecialFolder]::Windows)
    $childPath = @(
        (Join-Path $jdk 'bin'),
        (Join-Path $windowsRoot 'System32'),
        $windowsRoot,
        (Join-Path $windowsRoot 'System32\Wbem')
    ) -join ';'

    $environment = [System.Collections.Generic.Dictionary[string, string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $environment['SystemRoot'] = $windowsRoot
    $environment['WINDIR'] = $windowsRoot
    $environment['ComSpec'] = Join-Path $windowsRoot 'System32\cmd.exe'
    $environment['PATH'] = $childPath
    $environment['JAVA_HOME'] = $jdk
    $environment['USERPROFILE'] = $profile
    $environment['APPDATA'] = $roaming
    $environment['LOCALAPPDATA'] = $local
    $environment['HOMEDRIVE'] = $driveRoot
    $environment['HOMEPATH'] = $homePath
    $environment['TEMP'] = [string] $Layout.Temp
    $environment['TMP'] = [string] $Layout.Temp
    $environment['GHIDRA_GUI_MAXMEM'] = '4G'
    # Ghidra DomainFile paths (for example "/fixture.exe") are project-domain
    # paths, not Windows paths under $Layout.Projects.  Each qualification run
    # owns its entire isolated project, so scope the MCP guard to that domain
    # root.  This retains selector enforcement while allowing explicit program
    # requests to resolve the isolated run's imported files.
    $environment['GHIDRA_MCP_PROJECT_FOLDER'] = '/'
    $environment['GHIDRA_MCP_FILE_ROOT'] = [string] $Layout.Files
    $environment['GHIDRA_MCP_ALLOW_SCRIPTS'] = '0'
    $environment['GHIDRA_MCP_REQUIRE_PROGRAM_SELECTORS'] = '1'
    $environment['GHIDRA_DEBUGGER_PYTHON'] = $debuggerPythonFull
    $environment['GHIDRA_DEBUGGER_WINDBG_DIR'] = $debuggerDirectoryFull
    $environment['PYTHONIOENCODING'] = 'utf-8'
    $environment['PYTHONUTF8'] = '1'
    return $environment
}

function Get-QualificationFileHash {
    param(
        [Parameter(Mandatory)]
        [string] $Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $null
    }
    return (
        Get-FileHash -LiteralPath $Path -Algorithm SHA256
    ).Hash.ToLowerInvariant()
}

function Get-QualificationTextHash {
    param(
        [AllowEmptyString()]
        [string] $Text = ''
    )

    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    try {
        return [Convert]::ToHexString(
            [System.Security.Cryptography.SHA256]::HashData(
                $bytes)).ToLowerInvariant()
    }
    finally {
        [Array]::Clear($bytes, 0, $bytes.Length)
    }
}

function Get-QualificationRepoIdentity {
    param(
        [Parameter(Mandatory)]
        [string] $RepoRoot
    )

    $repo = Get-CanonicalPath -Path $RepoRoot
    $revision = (& git -C $repo rev-parse HEAD 2>$null |
        Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or
        [string]::IsNullOrWhiteSpace($revision)) {
        throw "Could not read Git revision from $repo"
    }
    $diff = (& git -C $repo diff HEAD --binary --no-ext-diff 2>$null |
        Out-String)
    if ($LASTEXITCODE -ne 0) {
        throw "Could not hash Git diff from $repo"
    }
    $status = (& git -C $repo status --porcelain=v1 2>$null |
        Out-String)
    if ($LASTEXITCODE -ne 0) {
        throw "Could not hash Git status from $repo"
    }
    $untrackedPaths = @(
        & git -C $repo -c core.quotepath=false `
            ls-files --others --exclude-standard 2>$null |
            Where-Object {
                -not [string]::IsNullOrWhiteSpace($_)
            } |
            Sort-Object)
    if ($LASTEXITCODE -ne 0) {
        throw "Could not enumerate untracked Git files from $repo"
    }
    $untrackedManifest = [System.Text.StringBuilder]::new()
    foreach ($relativePath in $untrackedPaths) {
        $candidate = Get-CanonicalPath -Path (
            Join-Path $repo $relativePath)
        if (-not (Test-PathDescendant `
            -Path $candidate `
            -Parent $repo) -or
            -not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            throw 'Untracked Git manifest contained an unsafe path.'
        }
        [void] $untrackedManifest.Append(
            $relativePath.Replace('\', '/'))
        [void] $untrackedManifest.Append("`0")
        [void] $untrackedManifest.Append(
            (Get-QualificationFileHash -Path $candidate))
        [void] $untrackedManifest.Append("`n")
    }
    return [pscustomobject]@{
        Revision = $revision
        DiffSha256 = Get-QualificationTextHash -Text $diff
        StatusSha256 = Get-QualificationTextHash -Text $status
        UntrackedManifestSha256 = Get-QualificationTextHash `
            -Text $untrackedManifest.ToString()
        UntrackedFileCount = $untrackedPaths.Count
        Dirty = -not [string]::IsNullOrWhiteSpace($status)
    }
}

function ConvertTo-QualificationSafeObject {
    param(
        [AllowNull()]
        [object] $Value,

        [switch] $RejectSecretValues
    )

    if ($null -eq $Value) {
        return $null
    }
    if ($Value -is [string]) {
        $text = [string] $Value
        if ($text -match
            '(?i)(authorization\s*:\s*(?:basic|bearer)\s+\S+|cookie\s*:\s*\S+|bearer\s+\S+|(?:token|secret|password|credential|api[_ -]?key|private[_ -]?key|aws[_ -]?secret[_ -]?access[_ -]?key)\s*[:=]\s*\S+)') {
            if ($RejectSecretValues) {
                throw 'Qualification state contains secret-like material.'
            }
            return '[REDACTED]'
        }
        return $text
    }
    if ($Value.GetType().IsPrimitive -or
        $Value -is [decimal] -or
        $Value -is [DateTime] -or
        $Value -is [Guid]) {
        return $Value
    }
    if ($Value -is [System.Collections.IDictionary]) {
        $safe = [ordered]@{}
        foreach ($key in $Value.Keys) {
            $keyText = [string] $key
            if ($keyText -match
                '(?i)(token|secret|credential|password|api.?key|private.?key|cookie|authorization|environment|command.?line)') {
                throw "Qualification record contains forbidden field: $keyText"
            }
            $safe[$keyText] = ConvertTo-QualificationSafeObject `
                -Value $Value[$key] `
                -RejectSecretValues:$RejectSecretValues
        }
        return $safe
    }
    if ($Value -is [pscustomobject]) {
        $safe = [ordered]@{}
        foreach ($property in $Value.PSObject.Properties) {
            $keyText = [string] $property.Name
            if ($keyText -match
                '(?i)(token|secret|credential|password|api.?key|private.?key|cookie|authorization|environment|command.?line)') {
                throw "Qualification record contains forbidden field: $keyText"
            }
            $safe[$keyText] = ConvertTo-QualificationSafeObject `
                -Value $property.Value `
                -RejectSecretValues:$RejectSecretValues
        }
        return $safe
    }
    if ($Value -is [System.Collections.IEnumerable] -and
        $Value -isnot [string]) {
        return @(
            foreach ($item in $Value) {
                ConvertTo-QualificationSafeObject `
                    -Value $item `
                    -RejectSecretValues:$RejectSecretValues
            })
    }
    return $Value
}

function Write-QualificationEvidence {
    param(
        [Parameter(Mandatory)]
        [string] $EvidenceRoot,

        [Parameter(Mandatory)]
        [string] $Action,

        [Parameter(Mandatory)]
        [ValidateSet('started', 'succeeded', 'failed', 'refused')]
        [string] $Result,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Details,

        [string] $QualificationRunRoot = ''
    )

    $evidenceFull = Assert-QualificationPathHasNoReparsePoints `
        -Path $EvidenceRoot
    if (-not [string]::IsNullOrWhiteSpace(
        $QualificationRunRoot)) {
        $runRoot = Assert-QualificationPathHasNoReparsePoints `
            -Path $QualificationRunRoot
        $expectedEvidence = Get-CanonicalPath -Path (
            Join-Path $runRoot 'evidence')
        if (-not $evidenceFull.Equals(
            $expectedEvidence,
            [System.StringComparison]::OrdinalIgnoreCase)) {
            throw 'Qualification evidence root is not bound to its run.'
        }
    }
    [System.IO.Directory]::CreateDirectory(
        $evidenceFull) |
        Out-Null
    Assert-QualificationPathHasNoReparsePoints `
        -Path $evidenceFull |
        Out-Null
    $record = [ordered]@{
        Schema = $script:QualificationSchema
        TimestampUtc = [DateTime]::UtcNow.ToString('o')
        Action = $Action
        Result = $Result
        Details = ConvertTo-QualificationSafeObject `
            -Value $Details
    }
    $json = $record | ConvertTo-Json -Depth 8 -Compress
    $evidencePath = Join-Path (
        $evidenceFull) 'events.jsonl'
    Assert-QualificationPathHasNoReparsePoints `
        -Path $evidencePath |
        Out-Null
    [System.IO.File]::AppendAllText(
        $evidencePath,
        $json + [Environment]::NewLine,
        [System.Text.UTF8Encoding]::new($false))
    Assert-QualificationPathHasNoReparsePoints `
        -Path $evidencePath |
        Out-Null
    return $evidencePath
}

function Write-QualificationState {
    param(
        [Parameter(Mandatory)]
        [string] $StatePath,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $State
    )

    $fullPath = Assert-QualificationPathHasNoReparsePoints `
        -Path $StatePath
    [System.IO.Directory]::CreateDirectory(
        [System.IO.Path]::GetDirectoryName($fullPath)) |
        Out-Null
    $State['Schema'] = $script:QualificationSchema
    $safeState = ConvertTo-QualificationSafeObject `
        -Value $State `
        -RejectSecretValues
    $json = $safeState | ConvertTo-Json -Depth 10
    $temporary = $fullPath + '.new'
    Assert-QualificationPathHasNoReparsePoints `
        -Path $temporary |
        Out-Null
    [System.IO.File]::WriteAllText(
        $temporary,
        $json,
        [System.Text.UTF8Encoding]::new($false))
    Assert-QualificationPathHasNoReparsePoints `
        -Path $temporary |
        Out-Null
    [System.IO.File]::Move(
        $temporary,
        $fullPath,
        $true)
    return $fullPath
}

function Read-QualificationState {
    param(
        [Parameter(Mandatory)]
        [string] $StatePath,

        [string] $QualificationRoot = (
            Get-DefaultQualificationRoot)
    )

    $fullPath = Get-CanonicalPath -Path $StatePath
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        throw "Qualification state does not exist: $fullPath"
    }
    Assert-QualificationPathHasNoReparsePoints `
        -Path $fullPath |
        Out-Null
    $state = Get-Content -LiteralPath $fullPath -Raw |
        ConvertFrom-Json -Depth 10
    if ($state.Schema -ne $script:QualificationSchema -or
        $null -eq $state.Ghidra -or
        $null -eq $state.Fixture -or
        $null -eq $state.Port -or
        [string]::IsNullOrWhiteSpace(
            [string] $state.Ghidra.ImagePath) -or
        [string]::IsNullOrWhiteSpace(
            [string] $state.Ghidra.CreationTimeUtc) -or
        $state.Ghidra.CreationTimeUtcTicks -isnot [long] -or
        [string]::IsNullOrWhiteSpace(
            [string] $state.Ghidra.SettingsMarker) -or
        [string] $state.Ghidra.ImageSha256 -notmatch
            '^[0-9a-f]{64}$' -or
        [string] $state.Ghidra.MarkerSha256 -notmatch
            '^[0-9a-f]{64}$' -or
        [string] $state.Ghidra.RunMarkerSha256 -notmatch
            '^[0-9a-f]{64}$' -or
        $null -eq $state.Extension -or
        [string] $state.Extension.ArchiveSha256 -notmatch
            '^[0-9a-f]{64}$' -or
        [string] $state.Extension.InstalledJarSha256 -notmatch
            '^[0-9a-f]{64}$' -or
        [string] $state.GhidraApplicationPropertiesSha256 -notmatch
            '^[0-9a-f]{64}$' -or
        [string] $state.GhidraLaunchPropertiesSha256 -notmatch
            '^[0-9a-f]{64}$' -or
        [string] $state.GhidraUserAgreementAcceptanceSha256 -notmatch
            '^[0-9a-f]{64}$') {
        throw 'Qualification state is incomplete or unsupported.'
    }
    Assert-QualificationPort -Port ([int] $state.Port) |
        Out-Null

    $baseRoot = Assert-QualificationPathHasNoReparsePoints `
        -Path $QualificationRoot
    $runId = [string] $state.RunId
    if ($runId -notmatch
        '^\d{8}T\d{9}Z-[0-9a-f]{32}$') {
        throw 'Qualification state has an invalid run identifier.'
    }
    if ([string] $state.Ghidra.RunMarkerSha256 -ne
        (Get-QualificationTextHash -Text $runId)) {
        throw 'Qualification run-marker hash is incoherent.'
    }
    $recordedCreationTicks =
        ConvertTo-QualificationCreationTimeTicks `
            -Value $state.Ghidra.CreationTimeUtcTicks
    $recordedCreationUtc =
        ConvertTo-QualificationUtcDateTime `
            -Value $state.Ghidra.CreationTimeUtc
    $recordedCreationFieldsMatch =
        ([long] $recordedCreationUtc.Ticks).Equals(
            [long] $recordedCreationTicks)
    if (-not $recordedCreationFieldsMatch) {
        throw 'Qualification creation-time fields are incoherent.'
    }
    $expectedRunRoot = Get-CanonicalPath -Path (
        Join-Path $baseRoot "runs\$runId")
    $expectedStatePath = Get-CanonicalPath -Path (
        Join-Path $expectedRunRoot 'state.json')
    if (-not $fullPath.Equals(
        $expectedStatePath,
        [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'Qualification state path is not bound to its recorded run.'
    }
    $expectedPaths = [ordered]@{
        BaseRoot = $baseRoot
        RunRoot = $expectedRunRoot
        Runtime = (Join-Path $expectedRunRoot 'runtime')
        Profile = (Join-Path $expectedRunRoot 'profile')
        Projects = (Join-Path $expectedRunRoot 'projects')
        Files = (Join-Path $expectedRunRoot 'files')
        Temp = (Join-Path $expectedRunRoot 'temp')
        EvidenceRoot = (Join-Path $expectedRunRoot 'evidence')
    }
    foreach ($entry in $expectedPaths.GetEnumerator()) {
        $actual = Get-CanonicalPath -Path (
            [string] $state.($entry.Key))
        $expected = Get-CanonicalPath -Path (
            [string] $entry.Value)
        if (-not $actual.Equals(
            $expected,
            [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "Qualification state path mismatch: $($entry.Key)"
        }
        Assert-QualificationPathHasNoReparsePoints `
            -Path $expected |
            Out-Null
    }
    $expectedMarker = Get-CanonicalPath -Path (
        Join-Path $expectedPaths.Profile 'settings')
    if (-not (Get-CanonicalPath -Path (
        [string] $state.Ghidra.SettingsMarker)).Equals(
            $expectedMarker,
            [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'Qualification settings marker escaped its run profile.'
    }
    if (-not (Test-Path -LiteralPath $expectedMarker -PathType Container)) {
        throw 'Qualification settings marker directory is missing.'
    }
    Assert-QualificationPathHasNoReparsePoints `
        -Path $expectedMarker |
        Out-Null
    if ([string] $state.Ghidra.MarkerSha256 -ne
        (Get-QualificationTextHash `
            -Text $expectedMarker.ToLowerInvariant())) {
        throw 'Qualification settings marker hash is incoherent.'
    }

    $pinnedJava = Get-PinnedQualificationJavaPath
    $recordedJava = Get-CanonicalPath -Path (
        [string] $state.Ghidra.ImagePath)
    if (-not $recordedJava.Equals(
            $pinnedJava,
            [System.StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $pinnedJava -PathType Leaf)) {
        throw 'Qualification Java identity is not the pinned runtime.'
    }
    Assert-QualificationPathHasNoReparsePoints `
        -Path $pinnedJava |
        Out-Null
    if ((Get-QualificationFileHash -Path $pinnedJava) -ne
        [string] $state.Ghidra.ImageSha256) {
        throw 'Qualification pinned Java hash is incoherent.'
    }

    $stagedArchive = Get-CanonicalPath -Path (
        [string] $state.Extension.StagedArchive)
    $installedExtension = Get-CanonicalPath -Path (
        [string] $state.Extension.InstalledExtension)
    $installedJar = Get-CanonicalPath -Path (
        [string] $state.Extension.InstalledJar)
    $archiveLeaf = [System.IO.Path]::GetFileName(
        [string] $state.Extension.ArchivePath)
    if ([string]::IsNullOrWhiteSpace($archiveLeaf)) {
        throw 'Qualification extension archive identity has no filename.'
    }
    $expectedStagedArchive = Get-CanonicalPath -Path (
        Join-Path $expectedPaths.Runtime (
            Join-Path 'Extensions\Ghidra' $archiveLeaf))
    $metadata = Get-QualificationApplicationMetadata `
        -RuntimeRoot $expectedPaths.Runtime
    $agreementPreferences = Get-CanonicalPath -Path (
        Join-Path $expectedPaths.Profile (
            'settings\{0}\{1}\preferences' -f
                $metadata.Name,
                $metadata.VersionDirectory))
    Assert-QualificationPathHasNoReparsePoints `
        -Path $agreementPreferences |
        Out-Null
    if ([string] $state.GhidraUserAgreementAcceptanceSha256 -ne
        (Get-QualificationTextHash `
            -Text 'USER_AGREEMENT=ACCEPT') -or
        @(
            [System.IO.File]::ReadAllLines(
                $agreementPreferences) |
                Where-Object {
                    $_ -ceq 'USER_AGREEMENT=ACCEPT'
                }).Count -ne 1) {
        throw 'Qualification user-agreement preference proof no longer matches.'
    }
    $expectedInstalledExtension = Get-CanonicalPath -Path (
        Join-Path $expectedPaths.Profile (
            'settings\{0}\{1}\Extensions\GhidraMCP' -f
                $metadata.Name,
                $metadata.VersionDirectory))
    if (-not $stagedArchive.Equals(
            $expectedStagedArchive,
            [System.StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $stagedArchive -PathType Leaf) -or
        (Get-QualificationFileHash -Path $stagedArchive) -ne
            [string] $state.Extension.ArchiveSha256) {
        throw 'Qualification staged extension archive proof no longer matches.'
    }
    if (-not $installedExtension.Equals(
            $expectedInstalledExtension,
            [System.StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $installedExtension -PathType Container)) {
        throw 'Qualification installed extension escaped or disappeared.'
    }
    Assert-QualificationPathHasNoReparsePoints `
        -Path $stagedArchive |
        Out-Null
    Assert-QualificationPathHasNoReparsePoints `
        -Path $installedExtension |
        Out-Null
    $installedJars = @(
        Get-ChildItem `
            -LiteralPath (
                Join-Path $installedExtension 'lib') `
            -Filter 'GhidraMCP-*.jar' `
            -File `
            -ErrorAction SilentlyContinue)
    if ($installedJars.Count -ne 1) {
        throw 'Qualification installed extension has no unique versioned JAR.'
    }
    Assert-QualificationPathHasNoReparsePoints `
        -Path $installedJar |
        Out-Null
    if (-not $installedJars[0].FullName.Equals(
            $installedJar,
            [System.StringComparison]::OrdinalIgnoreCase) -or
        (Get-QualificationFileHash -Path $installedJar) -ne
            [string] $state.Extension.InstalledJarSha256) {
        throw 'Qualification installed extension JAR proof no longer matches.'
    }
    $applicationProperties = Join-Path `
        $expectedPaths.Runtime `
        'Ghidra\application.properties'
    Assert-QualificationPathHasNoReparsePoints `
        -Path $applicationProperties |
        Out-Null
    if ((Get-QualificationFileHash -Path $applicationProperties) -ne
        [string] $state.GhidraApplicationPropertiesSha256) {
        throw 'Qualification Ghidra application properties proof no longer matches.'
    }
    $launchProperties = Join-Path `
        $expectedPaths.Runtime `
        'support\launch.properties'
    Assert-QualificationPathHasNoReparsePoints `
        -Path $launchProperties |
        Out-Null
    if ((Get-QualificationFileHash -Path $launchProperties) -ne
        [string] $state.GhidraLaunchPropertiesSha256) {
        throw 'Qualification Ghidra launch properties proof no longer matches.'
    }
    if ([string] $state.Status -ne 'running') {
        throw 'Qualification state is not marked running.'
    }
    if ($null -eq $state.Listener -or
        [int] $state.Listener.Port -ne [int] $state.Port -or
        [int] $state.Listener.ProcessId -ne
            [int] $state.Ghidra.ProcessId -or
        [string] $state.Listener.LocalAddress -ne
            '127.0.0.1') {
        throw 'Qualification state has no coherent listener ownership proof.'
    }
    $artifacts = @($state.Fixture.Artifacts)
    $expectedArtifacts = [ordered]@{
        'manifest.json' = 'fixture/manifest.json'
        'GhidraDebuggerFixture.exe' =
            'fixture/GhidraDebuggerFixture.exe'
        'DebuggerFixturePlugin.dll' =
            'fixture/DebuggerFixturePlugin.dll'
    }
    if ($artifacts.Count -ne $expectedArtifacts.Count -or
        [string] $state.Fixture.Architecture -ne 'x86_64' -or
        [string] $state.Fixture.PeMachine -ne '0x8664' -or
        [string] $state.Fixture.ManifestSha256 -notmatch
            '^[0-9a-f]{64}$') {
        throw 'Qualification state does not contain the exact controlled fixture proof.'
    }
    foreach ($expectedArtifact in
        $expectedArtifacts.GetEnumerator()) {
        $matches = @(
            $artifacts |
                Where-Object {
                    [string] $_.Name -ceq
                        [string] $expectedArtifact.Key -and
                    ([string] $_.RelativePath).Replace(
                        '\',
                        '/') -ceq
                        [string] $expectedArtifact.Value
                })
        if ($matches.Count -ne 1) {
            throw 'Qualification fixture artifact names or paths are not exact and distinct.'
        }
        $artifact = $matches[0]
        if ([string] $artifact.Sha256 -notmatch
            '^[0-9a-f]{64}$') {
            throw 'Qualification fixture state has an invalid hash.'
        }
        $relative = [string] $artifact.RelativePath
        if ([System.IO.Path]::IsPathRooted($relative) -or
            ($relative -split '[\\/]') -contains '..') {
            throw 'Qualification fixture state has an unsafe relative path.'
        }
        $artifactPath = Get-CanonicalPath -Path (
            Join-Path $expectedPaths.Files $relative)
        if (-not (Test-PathDescendant `
            -Path $artifactPath `
            -Parent $expectedPaths.Files) -or
            -not (Test-Path -LiteralPath $artifactPath -PathType Leaf) -or
            (Get-QualificationFileHash -Path $artifactPath) -ne
                [string] $artifact.Sha256) {
            throw 'Qualification fixture artifact proof no longer matches.'
        }
        Assert-QualificationPathHasNoReparsePoints `
            -Path $artifactPath |
            Out-Null
        if ([string] $artifact.Name -eq 'manifest.json') {
            if ([string] $artifact.Sha256 -ne
                [string] $state.Fixture.ManifestSha256) {
                throw 'Qualification staged manifest hash is incoherent.'
            }
        }
        elseif ((Get-QualificationPeMachine `
            -Path $artifactPath) -ne '0x8664') {
            throw 'Qualification fixture PE machine proof no longer matches.'
        }
    }

    $stagedManifestPath = Join-Path `
        $expectedPaths.Files `
        'fixture\manifest.json'
    $stagedManifest = Get-Content `
        -LiteralPath $stagedManifestPath `
        -Raw |
        ConvertFrom-Json -Depth 8
    if ($stagedManifest.schema -ne 1 -or
        $stagedManifest.architecture -ne 'x86_64' -or
        $stagedManifest.pe_machine -ne '0x8664') {
        throw 'Qualification staged manifest metadata is invalid.'
    }
    $declaredOutputs = @($stagedManifest.outputs)
    if ($declaredOutputs.Count -ne 2) {
        throw 'Qualification staged manifest has an unexpected output set.'
    }
    foreach ($name in @(
        'GhidraDebuggerFixture.exe',
        'DebuggerFixturePlugin.dll')) {
        $declared = @(
            $declaredOutputs |
                Where-Object {
                    [string] $_.name -ceq $name
                })
        $recorded = @(
            $artifacts |
                Where-Object {
                    [string] $_.Name -ceq $name
                })
        if ($declared.Count -ne 1 -or
            $recorded.Count -ne 1 -or
            [string] $declared[0].sha256 -ne
                [string] $recorded[0].Sha256) {
            throw 'Qualification staged manifest output proof is incoherent.'
        }
    }
    return $state
}

function Get-QualificationProcessIdentity {
    param(
        [Parameter(Mandatory)]
        [int] $ProcessId,

        [Parameter(Mandatory)]
        [string] $RunId,

        [Parameter(Mandatory)]
        [string] $SettingsMarker,

        [Parameter(Mandatory)]
        [int] $Port,

        [Parameter(Mandatory)]
        [string] $ExpectedJavaPath
    )

    Assert-QualificationPort -Port $Port | Out-Null
    $runIdExact = Assert-QualificationRunId `
        -RunId $RunId
    $process = Get-CimInstance `
        -ClassName Win32_Process `
        -Filter "ProcessId = $ProcessId" `
        -ErrorAction SilentlyContinue
    if ($null -eq $process -or
        [string] $process.Name -notin @(
            'java.exe',
            'javaw.exe') -or
        [string]::IsNullOrWhiteSpace(
            [string] $process.ExecutablePath) -or
        [string]::IsNullOrWhiteSpace(
            [string] $process.CommandLine) -or
        $null -eq $process.CreationDate) {
        return $null
    }
    $marker = Get-CanonicalPath -Path $SettingsMarker
    $expectedJava = Get-CanonicalPath `
        -Path $ExpectedJavaPath
    $actualJava = Get-CanonicalPath -Path (
        [string] $process.ExecutablePath)
    $commandLine = [string] $process.CommandLine
    if (-not $actualJava.Equals(
            $expectedJava,
            [System.StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-QualificationExactJvmOption `
            -CommandLine $commandLine `
            -Name 'application.settingsdir' `
            -Value $marker) -or
        -not (Test-QualificationExactJvmOption `
            -CommandLine $commandLine `
            -Name 'ghidra.mcp.port' `
            -Value ([string] $Port)) -or
        -not (Test-QualificationExactJvmOption `
            -CommandLine $commandLine `
            -Name $script:QualificationRunOptionName `
            -Value $runIdExact)) {
        return $null
    }
    $creationDateUtc = ([DateTime] $process.CreationDate).
        ToUniversalTime()
    $creationUtc = $creationDateUtc.ToString('o')
    return [pscustomobject]@{
        ProcessId = [int] $process.ProcessId
        ImagePath = $actualJava
        ImageSha256 = Get-QualificationFileHash `
            -Path $actualJava
        CreationTimeUtc = $creationUtc
        CreationTimeUtcTicks = $creationDateUtc.Ticks
        SettingsMarker = $marker
        MarkerSha256 = Get-QualificationTextHash `
            -Text ($marker.ToLowerInvariant())
        RunMarkerSha256 = Get-QualificationTextHash `
            -Text $runIdExact
    }
}

function Get-QualificationLaunchCandidates {
    param(
        [Parameter(Mandatory)]
        [string] $RunId,

        [Parameter(Mandatory)]
        [string] $SettingsMarker,

        [Parameter(Mandatory)]
        [int] $Port,

        [Parameter(Mandatory)]
        [string] $ExpectedJavaPath,

        [Parameter(Mandatory)]
        [datetime] $NotBeforeUtc,

        [object[]] $ProcessRecords
    )

    Assert-QualificationPort -Port $Port | Out-Null
    $runIdExact = Assert-QualificationRunId `
        -RunId $RunId
    $marker = Get-CanonicalPath -Path $SettingsMarker
    $expectedJava = Get-CanonicalPath `
        -Path $ExpectedJavaPath
    $records = if ($PSBoundParameters.ContainsKey(
        'ProcessRecords')) {
        @($ProcessRecords)
    }
    else {
        @(
            Get-CimInstance `
                -ClassName Win32_Process `
                -Filter "Name = 'javaw.exe' OR Name = 'java.exe'" `
                -ErrorAction SilentlyContinue)
    }
    return @(
        foreach ($record in $records) {
            try {
                if ([string] $record.Name -notin @(
                        'java.exe',
                        'javaw.exe') -or
                    [string]::IsNullOrWhiteSpace(
                        [string] $record.CommandLine) -or
                    [string]::IsNullOrWhiteSpace(
                        [string] $record.ExecutablePath) -or
                    $null -eq $record.CreationDate -or
                    -not (Get-CanonicalPath -Path (
                        [string] $record.ExecutablePath)).Equals(
                            $expectedJava,
                            [System.StringComparison]::OrdinalIgnoreCase) -or
                    -not (Test-QualificationExactJvmOption `
                        -CommandLine ([string] $record.CommandLine) `
                        -Name 'application.settingsdir' `
                        -Value $marker) -or
                    -not (Test-QualificationExactJvmOption `
                        -CommandLine ([string] $record.CommandLine) `
                        -Name 'ghidra.mcp.port' `
                        -Value ([string] $Port)) -or
                    -not (Test-QualificationExactJvmOption `
                        -CommandLine ([string] $record.CommandLine) `
                        -Name $script:QualificationRunOptionName `
                        -Value $runIdExact) -or
                    ([DateTime] $record.CreationDate).
                        ToUniversalTime() -lt
                        $NotBeforeUtc.AddSeconds(-2)) {
                    continue
                }
                $record
            }
            catch {
                continue
            }
        })
}

function Find-QualificationGhidraProcess {
    param(
        [Parameter(Mandatory)]
        [string] $RunId,

        [Parameter(Mandatory)]
        [string] $SettingsMarker,

        [Parameter(Mandatory)]
        [int] $Port,

        [Parameter(Mandatory)]
        [string] $ExpectedJavaPath,

        [ValidateRange(5, 120)]
        [int] $TimeoutSeconds = 45,

        [datetime] $NotBeforeUtc = ([DateTime]::UtcNow.AddSeconds(-5))
    )

    Assert-QualificationPort -Port $Port | Out-Null
    $runIdExact = Assert-QualificationRunId `
        -RunId $RunId
    $marker = Get-CanonicalPath -Path $SettingsMarker
    $expectedJava = Get-CanonicalPath `
        -Path $ExpectedJavaPath
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    do {
        $matches = @(
            Get-QualificationLaunchCandidates `
                -RunId $runIdExact `
                -SettingsMarker $marker `
                -Port $Port `
                -ExpectedJavaPath $expectedJava `
                -NotBeforeUtc $NotBeforeUtc)
        if ($matches.Count -gt 1) {
            throw 'Multiple Java processes matched the isolated qualification markers.'
        }
        if ($matches.Count -eq 1) {
            $identity = Get-QualificationProcessIdentity `
                -ProcessId ([int] $matches[0].ProcessId) `
                -RunId $runIdExact `
                -SettingsMarker $marker `
                -Port $Port `
                -ExpectedJavaPath $expectedJava
            if ($null -ne $identity) {
                return $identity
            }
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Timed out waiting for isolated Ghidra process on port $Port."
}

function New-QualificationLaunchAttempt {
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Layout,

        [Parameter(Mandatory)]
        [int] $Port,

        [Parameter(Mandatory)]
        [string] $JdkRoot
    )

    Assert-QualificationPort -Port $Port | Out-Null
    $runId = Assert-QualificationRunId `
        -RunId ([string] $Layout.RunId)
    $runRoot = Get-CanonicalPath -Path (
        [string] $Layout.RunRoot)
    $settingsMarker = Get-CanonicalPath -Path (
        Join-Path ([string] $Layout.Profile) 'settings')
    $expectedJava = Get-CanonicalPath -Path (
        Join-Path $JdkRoot 'bin\javaw.exe')
    if (-not (Test-PathDescendant `
        -Path $settingsMarker `
        -Parent $runRoot) -or
        -not $expectedJava.Equals(
            (Get-PinnedQualificationJavaPath),
            [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'Qualification launch attempt escaped its run or pinned Java identity.'
    }
    return [pscustomobject]@{
        RunId = $runId
        Port = $Port
        SettingsMarker = $settingsMarker
        ExpectedJavaPath = $expectedJava
        NotBeforeUtc = $null
        LauncherProcessId = $null
        LauncherExitCode = $null
        StdoutPath = Get-CanonicalPath -Path (
            Join-Path `
                -Path ([string] $Layout.Evidence) `
                -ChildPath 'launcher.stdout.log')
        StderrPath = Get-CanonicalPath -Path (
            Join-Path `
                -Path ([string] $Layout.Evidence) `
                -ChildPath 'launcher.stderr.log')
    }
}

function ConvertTo-QualificationCmdPathLiteral {
    param(
        [Parameter(Mandatory)]
        [string] $Path
    )

    $fullPath = Get-CanonicalPath -Path $Path
    if ($fullPath -match '[\r\n"&|<>^%!()]') {
        throw 'Qualification command path contains a cmd.exe metacharacter.'
    }
    return '"' + $fullPath + '"'
}

function Start-QualificationGhidra {
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Layout,

        [Parameter(Mandatory)]
        [System.Collections.Generic.Dictionary[string, string]]
        $ChildEnvironment,

        [Parameter(Mandatory)]
        [pscustomobject] $LaunchAttempt,

        [Parameter(Mandatory)]
        [int] $Port,

        [ValidateRange(5, 120)]
        [int] $TimeoutSeconds = 45
    )

    Assert-QualificationPort -Port $Port | Out-Null
    $runId = Assert-QualificationRunId `
        -RunId ([string] $Layout.RunId)
    $launcher = Get-CanonicalPath -Path (
        Join-Path $Layout.Runtime 'ghidraRun.bat')
    if (-not (Test-Path -LiteralPath $launcher -PathType Leaf)) {
        throw "Isolated launcher is missing: $launcher"
    }
    $settingsMarker = Join-Path $Layout.Profile 'settings'
    $expectedJava = Get-CanonicalPath -Path (
        Join-Path $ChildEnvironment['JAVA_HOME'] 'bin\javaw.exe')
    if (-not $expectedJava.Equals(
        (Get-PinnedQualificationJavaPath),
        [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'Qualification child environment does not use the pinned Java runtime.'
    }
    if ([int] $LaunchAttempt.Port -ne $Port -or
        [string] $LaunchAttempt.RunId -ne $runId -or
        -not (Get-CanonicalPath -Path (
            [string] $LaunchAttempt.SettingsMarker)).Equals(
                (Get-CanonicalPath -Path $settingsMarker),
                [System.StringComparison]::OrdinalIgnoreCase) -or
        -not (Get-CanonicalPath -Path (
            [string] $LaunchAttempt.ExpectedJavaPath)).Equals(
                $expectedJava,
                [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'Qualification launch attempt does not match its run.'
    }
    foreach ($logPath in @(
        [string] $LaunchAttempt.StdoutPath,
        [string] $LaunchAttempt.StderrPath)) {
        if (-not (Test-PathDescendant `
            -Path $logPath `
            -Parent ([string] $Layout.RunRoot))) {
            throw 'Qualification launcher log escaped its run root.'
        }
        Assert-QualificationPathHasNoReparsePoints `
            -Path $logPath |
            Out-Null
    }
    $startUtc = [DateTime]::UtcNow
    $LaunchAttempt.NotBeforeUtc = $startUtc.ToString('o')
    $processInfo = [System.Diagnostics.ProcessStartInfo]::new()
    $processInfo.UseShellExecute = $false
    $processInfo.CreateNoWindow = $true
    $processInfo.FileName = $ChildEnvironment['ComSpec']
    $processInfo.WorkingDirectory = [string] $Layout.Runtime
    $launchCommand = 'call {0} 1>{1} 2>{2}' -f
        (ConvertTo-QualificationCmdPathLiteral `
            -Path $launcher),
        (ConvertTo-QualificationCmdPathLiteral `
            -Path ([string] $LaunchAttempt.StdoutPath)),
        (ConvertTo-QualificationCmdPathLiteral `
            -Path ([string] $LaunchAttempt.StderrPath))
    # cmd.exe does not understand the CRT backslash escaping that
    # ProcessStartInfo.ArgumentList applies to embedded quotes.
    $processInfo.Arguments = '/d /c ' + $launchCommand
    $processInfo.Environment.Clear()
    foreach ($entry in $ChildEnvironment.GetEnumerator()) {
        $processInfo.Environment[$entry.Key] =
            $entry.Value
    }
    $launcherProcess = [System.Diagnostics.Process]::Start(
        $processInfo)
    if ($null -eq $launcherProcess) {
        throw 'Windows did not return a Ghidra launcher process.'
    }
    $LaunchAttempt.LauncherProcessId =
        [int] $launcherProcess.Id
    try {
        if (-not $launcherProcess.WaitForExit(10000)) {
            $launcherProcess.Kill($false)
            $launcherProcess.WaitForExit(5000) |
                Out-Null
            throw 'Isolated Ghidra launcher did not return within 10 seconds.'
        }
        $LaunchAttempt.LauncherExitCode =
            [int] $launcherProcess.ExitCode
        if ($launcherProcess.ExitCode -ne 0) {
            throw "Isolated Ghidra launcher exited with code $($launcherProcess.ExitCode)."
        }
    }
    finally {
        $launcherProcess.Dispose()
    }
    return Find-QualificationGhidraProcess `
        -RunId $runId `
        -SettingsMarker $settingsMarker `
        -Port $Port `
        -ExpectedJavaPath $expectedJava `
        -TimeoutSeconds $TimeoutSeconds `
        -NotBeforeUtc $startUtc
}

function Stop-QualificationLaunchAttemptOrphan {
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $LaunchAttempt,

        [ValidateRange(1, 60)]
        [int] $GraceSeconds = 5
    )

    $runId = Assert-QualificationRunId `
        -RunId ([string] $LaunchAttempt.RunId)
    $port = Assert-QualificationPort `
        -Port ([int] $LaunchAttempt.Port)
    if ([string]::IsNullOrWhiteSpace(
        [string] $LaunchAttempt.NotBeforeUtc)) {
        return [pscustomobject]@{
            CandidateCount = 0
            Stopped = $false
            Refused = $false
            Forced = $false
            Reason = 'The launcher never recorded a process start boundary.'
        }
    }
    $notBeforeUtc =
        ConvertTo-QualificationUtcDateTime `
            -Value $LaunchAttempt.NotBeforeUtc
    $candidates = @(
        Get-QualificationLaunchCandidates `
            -RunId $runId `
            -SettingsMarker (
                [string] $LaunchAttempt.SettingsMarker) `
            -Port $port `
            -ExpectedJavaPath (
                [string] $LaunchAttempt.ExpectedJavaPath) `
            -NotBeforeUtc $notBeforeUtc)
    if ($candidates.Count -eq 0) {
        return [pscustomobject]@{
            CandidateCount = 0
            Stopped = $false
            Refused = $false
            Forced = $false
            Reason = 'No exact run-marker Java candidate remained.'
        }
    }
    if ($candidates.Count -ne 1) {
        return [pscustomobject]@{
            CandidateCount = $candidates.Count
            Stopped = $false
            Refused = $true
            Forced = $false
            Reason = 'Exact orphan cleanup refused ambiguous run-marker candidates.'
        }
    }
    $candidateCreationDateUtc = (
        [DateTime] $candidates[0].CreationDate).
        ToUniversalTime()
    $candidateCreationUtc =
        $candidateCreationDateUtc.ToString('o')
    $candidateCreationTimeUtcTicks =
        [long] $candidateCreationDateUtc.Ticks
    $identity = Get-QualificationProcessIdentity `
        -ProcessId ([int] $candidates[0].ProcessId) `
        -RunId $runId `
        -SettingsMarker (
            [string] $LaunchAttempt.SettingsMarker) `
        -Port $port `
        -ExpectedJavaPath (
            [string] $LaunchAttempt.ExpectedJavaPath)
    if ($null -eq $identity -or
        -not (Test-QualificationCreationTimeTicksMatch `
            -ActualTicks $identity.CreationTimeUtcTicks `
            -RecordedTicks $candidateCreationTimeUtcTicks)) {
        return [pscustomobject]@{
            CandidateCount = 1
            Stopped = $false
            Refused = $true
            Forced = $false
            Reason = 'Exact orphan PID or creation time changed during revalidation.'
        }
    }
    $state = [pscustomobject]@{
        RunId = $runId
        Port = $port
        Ghidra = [pscustomobject]@{
            ProcessId = $identity.ProcessId
            ImagePath = $identity.ImagePath
            ImageSha256 = $identity.ImageSha256
            CreationTimeUtc = $candidateCreationUtc
            CreationTimeUtcTicks = (
                $candidateCreationTimeUtcTicks)
            SettingsMarker = $identity.SettingsMarker
            RunMarkerSha256 = $identity.RunMarkerSha256
        }
    }
    $stopped = Stop-RecordedQualificationProcess `
        -State $state `
        -GraceSeconds $GraceSeconds `
        -AllowExactForcedStop `
        -RequireListenerOwnership $false
    return [pscustomobject]@{
        CandidateCount = 1
        Stopped = [bool] $stopped.Stopped
        Refused = [bool] $stopped.Refused
        Forced = [bool] $stopped.Forced
        Reason = [string] $stopped.Reason
    }
}

function Test-RecordedQualificationProcess {
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $State,

        [bool] $RequireListenerOwnership = $true
    )

    try {
        $actual = Get-QualificationProcessIdentity `
            -ProcessId ([int] $State.Ghidra.ProcessId) `
            -RunId ([string] $State.RunId) `
            -SettingsMarker (
                [string] $State.Ghidra.SettingsMarker) `
            -Port ([int] $State.Port) `
            -ExpectedJavaPath (
                [string] $State.Ghidra.ImagePath)
        if ($null -eq $actual) {
            return [pscustomobject]@{
                Owned = $false
                Reason = 'Process is absent or its qualification markers are not readable.'
                Identity = $null
            }
        }
        $samePath = $actual.ImagePath.Equals(
            (Get-CanonicalPath -Path (
                [string] $State.Ghidra.ImagePath)),
            [System.StringComparison]::OrdinalIgnoreCase)
        $recordedCreationTicks =
            ConvertTo-QualificationCreationTimeTicks `
                -Value $State.Ghidra.CreationTimeUtcTicks
        $recordedCreationUtc =
            ConvertTo-QualificationUtcDateTime `
                -Value $State.Ghidra.CreationTimeUtc
        $sameRecordedCreationFields =
            ([long] $recordedCreationUtc.Ticks).Equals(
                [long] $recordedCreationTicks)
        $sameCreation = Test-QualificationCreationTimeTicksMatch `
            -ActualTicks $actual.CreationTimeUtcTicks `
            -RecordedTicks $recordedCreationTicks
        $sameImageHash = $actual.ImageSha256 -eq
            [string] $State.Ghidra.ImageSha256
        $sameRunMarkerHash = $actual.RunMarkerSha256 -eq
            [string] $State.Ghidra.RunMarkerSha256
        if (-not $samePath -or
            -not $sameRecordedCreationFields -or
            -not $sameCreation -or
            -not $sameImageHash -or
            -not $sameRunMarkerHash) {
            $mismatches = @()
            if (-not $samePath) {
                $mismatches += 'image_path'
            }
            if (-not $sameRecordedCreationFields) {
                $mismatches += 'recorded_creation_fields'
            }
            if (-not $sameCreation) {
                $mismatches += 'creation_time_ticks'
            }
            if (-not $sameImageHash) {
                $mismatches += 'image_hash'
            }
            if (-not $sameRunMarkerHash) {
                $mismatches += 'run_marker_hash'
            }
            return [pscustomobject]@{
                Owned = $false
                Reason = (
                    'PID reuse or process identity mismatch: ' +
                    ($mismatches -join ', '))
                Identity = $actual
            }
        }
        if ($RequireListenerOwnership) {
            $listener = Get-QualificationListenerOwnership `
                -Port ([int] $State.Port) `
                -ProcessId ([int] $State.Ghidra.ProcessId)
            if (-not $listener.Owned) {
                return [pscustomobject]@{
                    Owned = $false
                    Reason = $listener.Reason
                    Identity = $actual
                }
            }
        }
        return [pscustomobject]@{
            Owned = $true
            Reason = 'PID, image path, exact creation ticks, run marker, and isolated settings marker match.'
            Identity = $actual
        }
    }
    catch {
        return [pscustomobject]@{
            Owned = $false
            Reason = $_.Exception.Message
            Identity = $null
        }
    }
}

function Stop-RecordedQualificationProcess {
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $State,

        [ValidateRange(1, 60)]
        [int] $GraceSeconds = 15,

        [switch] $AllowExactForcedStop,

        [bool] $RequireListenerOwnership = $true
    )

    $proof = Test-RecordedQualificationProcess `
        -State $State `
        -RequireListenerOwnership $RequireListenerOwnership
    if (-not $proof.Owned) {
        return [pscustomobject]@{
            Stopped = $false
            Refused = $true
            Forced = $false
            Reason = $proof.Reason
        }
    }

    $process = [System.Diagnostics.Process]::GetProcessById(
        [int] $State.Ghidra.ProcessId)
    try {
        $process.Refresh()
        if ($process.HasExited) {
            return [pscustomobject]@{
                Stopped = $false
                Refused = $true
                Forced = $false
                Reason = 'Recorded Ghidra exited before a process handle could be validated.'
            }
        }
        # Win32_Process.CreationDate is the authoritative birth-time source for
        # this wrapper.  The .NET process start-time property is rounded on
        # Windows, so never mix it into the PID-reuse proof.  The post-handle
        # proof below re-reads the exact CIM identity; HasExited ensures this
        # retained handle was not left behind by a PID reuse race.
        $immediateProof = Test-RecordedQualificationProcess `
            -State $State `
            -RequireListenerOwnership $RequireListenerOwnership
        if (-not $immediateProof.Owned) {
            return [pscustomobject]@{
                Stopped = $false
                Refused = $true
                Forced = $false
                Reason = 'Identity changed immediately before graceful close.'
            }
        }
        $process.Refresh()
        if ($process.HasExited) {
            return [pscustomobject]@{
                Stopped = $false
                Refused = $true
                Forced = $false
                Reason = 'Process handle exited immediately before graceful close.'
            }
        }
        $gracefulRequested = $process.CloseMainWindow()
        if ($gracefulRequested -and
            $process.WaitForExit($GraceSeconds * 1000)) {
            return [pscustomobject]@{
                Stopped = $true
                Refused = $false
                Forced = $false
                Reason = 'Ghidra closed through its recorded main window.'
            }
        }
        if (-not $AllowExactForcedStop) {
            return [pscustomobject]@{
                Stopped = $false
                Refused = $true
                Forced = $false
                Reason = 'Graceful close did not finish; exact forced stop was not authorized.'
            }
        }

        $secondProof = Test-RecordedQualificationProcess `
            -State $State `
            -RequireListenerOwnership $RequireListenerOwnership
        if (-not $secondProof.Owned) {
            return [pscustomobject]@{
                Stopped = $false
                Refused = $true
                Forced = $false
                Reason = 'Identity changed before the exact forced stop.'
            }
        }
        $process.Refresh()
        if ($process.HasExited) {
            return [pscustomobject]@{
                Stopped = $false
                Refused = $true
                Forced = $false
                Reason = 'Process handle exited before the exact forced stop.'
            }
        }
        $process.Kill($false)
        if (-not $process.WaitForExit(10000)) {
            return [pscustomobject]@{
                Stopped = $false
                Refused = $true
                Forced = $true
                Reason = 'Exact process did not exit after forced stop.'
            }
        }
        return [pscustomobject]@{
            Stopped = $true
            Refused = $false
            Forced = $true
            Reason = 'Exact recorded Ghidra process was force-stopped after revalidation.'
        }
    }
    finally {
        $process.Dispose()
    }
}

Export-ModuleMember -Function @(
    'Get-DefaultQualificationRoot',
    'Get-PinnedQualificationJavaPath',
    'Set-PinnedQualificationJavaPath',
    'Test-QualificationCreationTimeMatch',
    'ConvertTo-QualificationCreationTimeTicks',
    'Test-QualificationCreationTimeTicksMatch',
    'Test-QualificationExactJvmOption',
    'Assert-QualificationPathHasNoReparsePoints',
    'Assert-QualificationTreeHasNoReparsePoints',
    'Assert-QualificationPort',
    'Test-QualificationPortAvailable',
    'Test-QualificationPortBound',
    'Get-QualificationListenerOwnership',
    'New-QualificationRunLayout',
    'Copy-IsolatedGhidraRuntime',
    'Set-QualificationRuntimeLaunchPolicy',
    'Set-QualificationUserAgreementPreference',
    'Get-QualificationApplicationMetadata',
    'Install-QualificationExtension',
    'Get-QualificationPeMachine',
    'Stage-QualificationFixture',
    'New-QualificationChildEnvironment',
    'Get-QualificationFileHash',
    'Get-QualificationTextHash',
    'Get-QualificationRepoIdentity',
    'Write-QualificationEvidence',
    'Write-QualificationState',
    'Read-QualificationState',
    'Get-QualificationProcessIdentity',
    'Get-QualificationLaunchCandidates',
    'Find-QualificationGhidraProcess',
    'New-QualificationLaunchAttempt',
    'Start-QualificationGhidra',
    'Stop-QualificationLaunchAttemptOrphan',
    'Test-RecordedQualificationProcess',
    'Stop-RecordedQualificationProcess'
)
