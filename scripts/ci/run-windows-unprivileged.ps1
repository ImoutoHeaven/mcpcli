# Run the unprivileged contract test binary under an ephemeral standard Windows user.
# CLI: scripts/ci/run-windows-unprivileged.ps1 -Bin <mcpcli.exe> -TestBin <unprivileged.exe>
#      [-EnvPrefix MCPCLI] [-MinPassed 4] [-Log <log_path>]
# PowerShell 2.0-safe: no $PSScriptRoot, Get-Content -Raw, ConvertFrom-Json, [ordered], or LocalAccounts/ScheduledTasks.

param(
    [Parameter(Mandatory=$true)][string]$Bin,
    [Parameter(Mandatory=$true)][string]$TestBin,
    [string]$EnvPrefix = 'MCPCLI',
    [int]$MinPassed = 4,
    [string]$Log = '',
    [switch]$CiSystemTask
)

$ErrorActionPreference = 'Stop'

function Get-RandomHex([int]$byteCount) {
    $bytes = New-Object byte[] $byteCount
    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    try {
        $rng.GetBytes($bytes)
    } finally {
        if ($rng -is [System.IDisposable]) { $rng.Dispose() }
    }
    $sb = New-Object System.Text.StringBuilder
    foreach ($b in $bytes) {
        [void]$sb.Append($b.ToString('x2'))
    }
    return $sb.ToString()
}

function New-ComplexPassword([int]$length) {
    $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
    $lower = 'abcdefghijkmnopqrstuvwxyz'
    $digits = '23456789'
    $symbols = '@#_-+='
    $all = $upper + $lower + $digits + $symbols
    $bytes = New-Object byte[] $length
    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    try {
        $rng.GetBytes($bytes)
    } finally {
        if ($rng -is [System.IDisposable]) { $rng.Dispose() }
    }
    $chars = New-Object char[] $length
    $chars[0] = $upper[[int]($bytes[0] % $upper.Length)]
    $chars[1] = $lower[[int]($bytes[1] % $lower.Length)]
    $chars[2] = $digits[[int]($bytes[2] % $digits.Length)]
    $chars[3] = $symbols[[int]($bytes[3] % $symbols.Length)]
    for ($i = 4; $i -lt $length; $i++) {
        $chars[$i] = $all[[int]($bytes[$i] % $all.Length)]
    }
    return New-Object string (,$chars)
}

function Write-MinimalBatchInf([string]$path, [string]$value) {
    $content = "[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n[Privilege Rights]`r`nSeBatchLogonRight = $value`r`n"
    $utf16 = New-Object System.Text.UnicodeEncoding($false, $true)
    [System.IO.File]::WriteAllText($path, $content, $utf16)
}

function Set-ExactDirAcl(
    [string]$path,
    [string]$userSid,
    [string]$userRights,
    [bool]$inheritUser,
    [string]$denyUserRights = '',
    [string]$extraAllowSid = ''
) {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inheritAll = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $inheritNone = [System.Security.AccessControl.InheritanceFlags]::None
    $propNone = [System.Security.AccessControl.PropagationFlags]::None
    $allowType = [System.Security.AccessControl.AccessControlType]::Allow
    $denyType = [System.Security.AccessControl.AccessControlType]::Deny
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')), 'FullControl', $inheritAll, $propNone, $allowType)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')), 'FullControl', $inheritAll, $propNone, $allowType)))
    if ($extraAllowSid -ne '') {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($extraAllowSid)), 'ReadAndExecute', $inheritAll, $propNone, $allowType)))
    }
    if ($userRights -ne '') {
        $userInherit = $inheritNone
        if ($inheritUser) { $userInherit = $inheritAll }
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($userSid)), $userRights, $userInherit, $propNone, $allowType)))
    }
    if ($denyUserRights -ne '') {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($userSid)), $denyUserRights, $inheritAll, $propNone, $denyType)))
    }
    Set-Acl -Path $path -AclObject $acl
}

function Set-ExactFileAcl(
    [string]$path,
    [string]$userSid,
    [string]$userRights
) {
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inheritNone = [System.Security.AccessControl.InheritanceFlags]::None
    $propNone = [System.Security.AccessControl.PropagationFlags]::None
    $allowType = [System.Security.AccessControl.AccessControlType]::Allow
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')), 'FullControl', $inheritNone, $propNone, $allowType)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')), 'FullControl', $inheritNone, $propNone, $allowType)))
    if ($userRights -ne '') {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($userSid)), $userRights, $inheritNone, $propNone, $allowType)))
    }
    Set-Acl -Path $path -AclObject $acl
}

function Invoke-Checked([string]$exe, [string[]]$cliArgs, [string]$label) {
    & $exe @cliArgs | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "FAIL: $label failed with exit code $LASTEXITCODE"
    }
}

$binAbs = (Resolve-Path -LiteralPath $Bin).Path
$testBinAbs = (Resolve-Path -LiteralPath $TestBin).Path
$logAbs = ''
if ($Log -ne '') {
    if ([System.IO.Path]::IsPathRooted($Log)) {
        $logAbs = $Log
    } else {
        $logAbs = [System.IO.Path]::Combine((Get-Location).Path, $Log)
    }
    $logParent = [System.IO.Path]::GetDirectoryName($logAbs)
    if (($logParent -ne '') -and (-not (Test-Path -LiteralPath $logParent))) {
        New-Item -ItemType Directory -Path $logParent | Out-Null
    }
}

$hex = Get-RandomHex 3
$userName = "mcsmk$hex"
$userFilter = "USERNAME eq $env:COMPUTERNAME\$userName"
$password = New-ComplexPassword 20
$taskName = "mcu-task-$hex"
$stage = "C:\mcu-$hex"
$policyDir = Join-Path $env:TEMP "mcu-pol-$hex"

$userCreated = $false
$userSid = ''
# Win7 runs this script as SYSTEM, where CreateProcessWithLogonW is unavailable.
$useScheduledTask = [Environment]::OSVersion.Version -lt [Version]'6.2'
if ($CiSystemTask) {
    if ($useScheduledTask -or ($env:CI -cne 'true') -or ($EnvPrefix -cne 'MCPCLI') -or ($MinPassed -ne 4)) {
        throw 'FAIL: expected the modern Windows CI contract'
    }
    Add-Type -Path (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'WindowsContract.cs')
    [WindowsContract]::RequireRunner()
    Write-Output 'Windows contract launcher: SYSTEM outside a Job'
}
$taskCreated = $false
$policyModified = $false
$stageCreated = $false
$policyDirCreated = $false
$origBatchValue = ''
$origInf = Join-Path $policyDir 'orig.inf'
$grantInf = Join-Path $policyDir 'grant.inf'
$restoreInf = Join-Path $policyDir 'restore.inf'
$seceditDb = Join-Path $policyDir 'secedit.sdb'

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$runLogs = Join-Path $stage 'run-logs'
$outLog = Join-Path $runLogs 'unprivileged.log'
$exitFile = Join-Path $runLogs 'run.exit'
$exitTmp = Join-Path $runLogs 'run.exit.tmp'
$cmdPath = Join-Path $stage 'run.cmd'

function Assert-Fixture([string]$dir, [string]$file, [string]$content) {
    $entries = [System.IO.Directory]::GetFileSystemEntries($dir)
    if ($file -eq '') {
        if ($entries.Length -ne 0) { throw "FAIL: files left in $dir" }
        return
    }
    if (($entries.Length -ne 1) -or ($entries[0] -cne $file)) {
        throw "FAIL: unexpected contents in $dir"
    }
    $bytes = [System.IO.File]::ReadAllBytes($file)
    if ([Convert]::ToBase64String($bytes) -cne [Convert]::ToBase64String($utf8NoBom.GetBytes($content))) {
        throw "FAIL: changed sentinel $file"
    }
}

function Get-LocalRecords([string]$class, [string]$filter) {
    if ($PSVersionTable.PSVersion.Major -lt 3) {
        Get-WmiObject -Class $class -Filter $filter -ErrorAction Stop
    } else {
        Get-CimInstance -ClassName $class -Filter $filter -ErrorAction Stop
    }
}

function Remove-TestProfile([string]$sid) {
    if ((-not $userCreated) -or ($sid -eq '') -or (($userSid -ne '') -and ($sid -ne $userSid))) {
        throw "FAIL: unexpected profile SID for $userName"
    }
    $list = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    $root = (Get-ItemProperty -LiteralPath $list -Name ProfilesDirectory).ProfilesDirectory
    if (-not $root) { throw 'FAIL: missing ProfilesDirectory' }
    $path = [System.IO.Path]::Combine([Environment]::ExpandEnvironmentVariables($root), $userName)
    $observed = $false
    $previous = ''
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $rows = @(Get-LocalRecords 'Win32_UserProfile' "SID='$sid'")
        $loaded = $null
        $refs = $null
        if ($rows.Count -gt 1) { throw "FAIL: multiple profiles for $sid" }
        if ($rows.Count -eq 1) {
            $item = $rows[0]
            if (($item.SID -ne $sid) -or ($item.Special -ne $false) -or ($item.LocalPath -ne $path)) {
                throw "FAIL: unexpected profile for $sid at $($item.LocalPath)"
            }
            $observed = $true
            $loaded = $item.Loaded
            $refs = $item.RefCount
        }
        $key = Test-Path -LiteralPath "$list\$sid"
        $hive = Test-Path -LiteralPath "Registry::HKEY_USERS\$sid"
        $classes = Test-Path -LiteralPath "Registry::HKEY_USERS\${sid}_Classes"
        $directory = Test-Path -LiteralPath $path
        $state = "rows=$($rows.Count) loaded=$loaded refs=$refs key=$key hive=$hive classes=$classes directory=$directory"
        if ($state -ne $previous) {
            Write-Output "Profile $sid at $path after $($timer.Elapsed.TotalSeconds)s $state"
            $previous = $state
        }
        $unregistered = ($rows.Count -eq 0) -and (-not $key) -and (-not $hive) -and (-not $classes)
        if ($unregistered -and (-not $directory)) { return }
        if ($timer.Elapsed.TotalSeconds -ge 90) { throw "FAIL: temporary profile for $sid still exists ($state)" }

        # Give the profile service time to unload both hives after the task exits.
        if ($directory -and ([System.IO.File]::GetAttributes($path) -band [System.IO.FileAttributes]::ReparsePoint)) {
            throw "FAIL: unexpected profile reparse point at $path"
        }
        try {
            if (($rows.Count -eq 1) -and ($loaded -eq $false) -and (-not $hive) -and (-not $classes)) {
                if ($PSVersionTable.PSVersion.Major -lt 3) {
                    $item.Delete()
                } else {
                    Remove-CimInstance -InputObject $item -ErrorAction Stop
                }
            } elseif ($unregistered -and $observed -and $directory) {
                # Directory.Delete removes child junctions without traversing them.
                [System.IO.Directory]::Delete($path, $true)
            }
        } catch {
            Write-Output "Retrying profile cleanup for $sid after $($_.Exception.Message)"
        }
        Start-Sleep -Seconds 1
    }
}

$cleanupFailed = $false
function Invoke-Cleanup([scriptblock]$operation) {
    try {
        & $operation
    } catch {
        $script:cleanupFailed = $true
        Write-Warning $_.Exception.Message
    }
}

$exitCode = 0
try {
    New-Item -ItemType Directory -Path $stage | Out-Null
    $stageCreated = $true

    Invoke-Checked 'net.exe' @('user', $userName, $password, '/add', '/y') 'net user /add'
    $userCreated = $true

    $ntAccount = New-Object System.Security.Principal.NTAccount("$env:COMPUTERNAME\$userName")
    $userSid = $ntAccount.Translate([System.Security.Principal.SecurityIdentifier]).Value

    $adminsOut = @(& net.exe localgroup Administrators)
    if ($LASTEXITCODE -ne 0) {
        throw "FAIL: net localgroup Administrators failed with exit code $LASTEXITCODE"
    }
    foreach ($line in $adminsOut) {
        if ($line.Trim() -ieq $userName) {
            throw "FAIL: ephemeral user $userName is unexpectedly in Administrators"
        }
    }

    if ($useScheduledTask) {
        New-Item -ItemType Directory -Path $policyDir | Out-Null
        $policyDirCreated = $true
        Invoke-Checked 'secedit.exe' @('/export', '/areas', 'USER_RIGHTS', '/cfg', $origInf) 'secedit /export'
        $infLines = [System.IO.File]::ReadAllLines($origInf, [System.Text.Encoding]::Unicode)
        foreach ($line in $infLines) {
            if ($line -match '^\s*SeBatchLogonRight\s*=\s*(.*)$') {
                $origBatchValue = $Matches[1].Trim()
                break
            }
        }
        if ($origBatchValue -ne '') {
            $newBatchValue = "$origBatchValue,*$userSid"
        } else {
            $newBatchValue = "*$userSid"
        }
        Write-MinimalBatchInf -path $grantInf -value $newBatchValue
        Write-MinimalBatchInf -path $restoreInf -value $origBatchValue
        $policyModified = $true
        Invoke-Checked 'secedit.exe' @('/configure', '/db', $seceditDb, '/cfg', $grantInf, '/areas', 'USER_RIGHTS') 'secedit /configure (grant)'
    }

    $binDir = Join-Path $stage 'bin'
    $homeDir = Join-Path $stage 'home'
    $tmpDir = Join-Path $stage 'tmp'
    $workDir = Join-Path $stage 'work'
    $localAppData = Join-Path $stage 'localappdata'
    $fixturesDir = Join-Path $stage 'fixtures'
    $foreignDir = Join-Path $fixturesDir 'foreign'
    $roDir = Join-Path $fixturesDir 'ro-dir'
    $stickyDir = Join-Path $fixturesDir 'sticky'
    $linkDir = Join-Path $fixturesDir 'link'
    $linkFile = Join-Path $linkDir 'link.txt'
    $realFile = Join-Path $linkDir 'target.txt'
    $foreignFile = Join-Path $foreignDir 'secret.txt'
    $roSentinel = Join-Path $roDir 'sentinel.txt'

    foreach ($dir in @($binDir, $homeDir, $tmpDir, $workDir, $localAppData, $runLogs, $fixturesDir, $foreignDir, $roDir, $stickyDir, $linkDir)) {
        New-Item -ItemType Directory -Path $dir | Out-Null
    }

    $stagedBin = Join-Path $binDir 'target-bin.exe'
    $stagedTest = Join-Path $binDir 'unprivileged-test.exe'
    Copy-Item -LiteralPath $binAbs -Destination $stagedBin -Force
    Copy-Item -LiteralPath $testBinAbs -Destination $stagedTest -Force

    [System.IO.File]::WriteAllText($foreignFile, "foreign-sentinel`n", $utf8NoBom)
    [System.IO.File]::WriteAllText($roSentinel, "readonly-sentinel`n", $utf8NoBom)

    Set-ExactDirAcl -path $stage -userSid $userSid -userRights 'ReadAndExecute' -inheritUser $false
    Set-ExactDirAcl -path $binDir -userSid $userSid -userRights 'ReadAndExecute' -inheritUser $true
    Set-ExactFileAcl -path $stagedBin -userSid $userSid -userRights 'ReadAndExecute'
    Set-ExactFileAcl -path $stagedTest -userSid $userSid -userRights 'ReadAndExecute'

    foreach ($privDir in @($homeDir, $tmpDir, $workDir, $localAppData, $runLogs)) {
        Set-ExactDirAcl -path $privDir -userSid $userSid -userRights 'FullControl' -inheritUser $true
    }

    Set-ExactDirAcl -path $fixturesDir -userSid $userSid -userRights 'ReadAndExecute' -inheritUser $false
    Set-ExactDirAcl -path $foreignDir -userSid $userSid -userRights 'ReadAndExecute' -inheritUser $true
    Set-ExactFileAcl -path $foreignFile -userSid $userSid -userRights ''
    Set-ExactDirAcl -path $roDir -userSid $userSid -userRights 'ReadAndExecute' -inheritUser $true
    Set-ExactFileAcl -path $roSentinel -userSid $userSid -userRights 'ReadAndExecute'
    Set-ExactDirAcl -path $stickyDir -userSid $userSid -userRights 'ReadAndExecute' -inheritUser $true -denyUserRights 'Write' -extraAllowSid 'S-1-5-32-545'

    Set-ExactDirAcl -path $linkDir -userSid $userSid -userRights 'FullControl' -inheritUser $true
    [System.IO.File]::WriteAllText($realFile, "link-sentinel`n", $utf8NoBom)
    Set-ExactFileAcl -path $realFile -userSid $userSid -userRights 'FullControl'
    foreach ($target in @($linkDir, $realFile)) {
        Invoke-Checked 'icacls.exe' @($target, '/setowner', "*$userSid") "set owner $target"
        if ((Get-Acl -Path $target).GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $userSid) {
            throw "FAIL: unexpected owner for $target"
        }
    }
    Invoke-Checked 'cmd.exe' @('/d', '/c', 'mklink', $linkFile, $realFile) 'mklink fixture'

    $python = $env:MCPCLI_TEST_PYTHON
    if (-not $python) {
        $python = (Get-Command python.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Definition
    }
    $runPath = @(
        [System.IO.Path]::GetDirectoryName($python),
        (Join-Path $env:SystemRoot 'System32'),
        $env:SystemRoot,
        (Join-Path $env:SystemRoot 'System32\Wbem'),
        (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0')
    ) -join ';'
    $cmdLines = @(
        '@echo off',
        "set `"HOME=$homeDir`"",
        "set `"USERPROFILE=$homeDir`"",
        "set `"LOCALAPPDATA=$localAppData`"",
        "set `"TEMP=$tmpDir`"",
        "set `"TMP=$tmpDir`"",
        "set `"PATH=$runPath`"",
        "set `"MCPCLI_TEST_PYTHON=$python`"",
        "set `"$($EnvPrefix)_UNPRIV_BIN=$stagedBin`"",
        "set `"$($EnvPrefix)_UNPRIV_USER=$userName`"",
        "set `"$($EnvPrefix)_UNPRIV_SID=$userSid`"",
        "set `"$($EnvPrefix)_UNPRIV_LINK_DIR=$linkDir`"",
        "set `"$($EnvPrefix)_UNPRIV_WORK_DIR=$workDir`"",
        "set `"$($EnvPrefix)_UNPRIV_FOREIGN_DIR=$foreignDir`"",
        "set `"$($EnvPrefix)_UNPRIV_FOREIGN_FILE=$foreignFile`"",
        "set `"$($EnvPrefix)_UNPRIV_RO_DIR=$roDir`"",
        "set `"$($EnvPrefix)_UNPRIV_STICKY_DIR=$stickyDir`"",
        "cd /d `"$workDir`"",
        "`"$stagedTest`" --test-threads=1 --nocapture > `"$outLog`" 2>&1",
        'set "rc=%ERRORLEVEL%"',
        ">`"$exitTmp`" echo %rc%",
        "move /Y `"$exitTmp`" `"$exitFile`" >nul || exit /b 1",
        'exit /b %rc%'
    )
    [System.IO.File]::WriteAllText($cmdPath, (($cmdLines -join "`r`n") + "`r`n"), (New-Object System.Text.ASCIIEncoding))
    Set-ExactFileAcl -path $cmdPath -userSid $userSid -userRights 'ReadAndExecute'

    if ($useScheduledTask) {
        Invoke-Checked 'schtasks.exe' @('/create', '/tn', $taskName, '/tr', $cmdPath, '/sc', 'once', '/st', '00:00', '/ru', $userName, '/rp', $password, '/f') 'schtasks /create'
        $taskCreated = $true
        Invoke-Checked 'schtasks.exe' @('/run', '/tn', $taskName) 'schtasks /run'

        for ($waited = 0; ($waited -lt 300) -and (-not (Test-Path -LiteralPath $exitFile)); $waited += 2) {
            Start-Sleep -Seconds 2
        }
        $timedOut = -not (Test-Path -LiteralPath $exitFile)
        if ($timedOut) {
            Invoke-Cleanup {
                $ErrorActionPreference = 'SilentlyContinue'
                & taskkill.exe /F /T /FI $userFilter /IM unprivileged-test.exe 2>&1 | Out-Null
            }
        }
    } else {
        $process = $null
        $secret = $null
        try {
            if ($CiSystemTask) {
                if ((-not $stageCreated) -or (-not $userCreated) -or ($userSid -eq '')) {
                    throw 'FAIL: missing ephemeral account or test stage'
                }
                $process = [WindowsContract]::Start($hex, $password)
            } else {
                $secret = ConvertTo-SecureString -String $password -AsPlainText -Force
                $process = New-Object System.Diagnostics.Process
                $start = New-Object System.Diagnostics.ProcessStartInfo
                $start.UseShellExecute = $false
                $start.LoadUserProfile = $false
                $start.CreateNoWindow = $true
                $start.UserName = $userName
                $start.Domain = $env:COMPUTERNAME
                $start.Password = $secret
                $start.FileName = Join-Path $env:SystemRoot 'System32\cmd.exe'
                $start.Arguments = "/d /c $cmdPath"
                $start.WorkingDirectory = $stage

                # Start with system paths and the test identity. run.cmd sets the fixture paths.
                $start.EnvironmentVariables.Clear()
                foreach ($name in @('SystemRoot', 'SystemDrive', 'windir', 'ComSpec', 'COMPUTERNAME',
                                   'PATHEXT', 'OS', 'PROCESSOR_ARCHITECTURE', 'NUMBER_OF_PROCESSORS',
                                   'ProgramFiles', 'ProgramFiles(x86)', 'ProgramData', 'PUBLIC')) {
                    $value = [Environment]::GetEnvironmentVariable($name)
                    if ($value) { $start.EnvironmentVariables[$name] = $value }
                }
                $start.EnvironmentVariables['USERNAME'] = $userName
                $start.EnvironmentVariables['USERDOMAIN'] = $env:COMPUTERNAME
                $start.EnvironmentVariables['PATH'] = $runPath
                $start.EnvironmentVariables['APPDATA'] = $homeDir
                $process.StartInfo = $start
                if (-not $process.Start()) { throw 'FAIL: cannot start standard-account process' }
            }
            $timedOut = -not $process.WaitForExit(300000)
            if ($timedOut) {
                Invoke-Checked 'taskkill.exe' @('/F', '/T', '/FI', $userFilter, '/PID', $process.Id) 'stop test process tree'
                if (-not $process.WaitForExit(10000)) { throw 'FAIL: test process did not exit' }
            }
            $launcherExit = $process.ExitCode
        } finally {
            if ($null -ne $process) { $process.Dispose() }
            if ($null -ne $secret) { $secret.Dispose() }
        }
    }
    $allLines = @([System.IO.File]::ReadAllLines($outLog))
    $allLines | Write-Output
    Assert-Fixture $foreignDir $foreignFile "foreign-sentinel`n"
    Assert-Fixture $roDir $roSentinel "readonly-sentinel`n"
    Assert-Fixture $stickyDir '' ''

    if ($logAbs -ne '' -and (Test-Path -LiteralPath $outLog)) {
        Copy-Item -LiteralPath $outLog -Destination $logAbs -Force
    }

    if ($timedOut) {
        throw "FAIL: unprivileged test did not finish within 300s"
    }

    $exitText = [System.IO.File]::ReadAllText($exitFile)
    $rc = 0
    if (($exitText -notmatch '\A(-?[0-9]+)\r?\n\z') -or (-not [int]::TryParse($Matches[1], [ref]$rc))) {
        throw "FAIL: invalid exit code in $exitFile"
    }
    if ((-not $useScheduledTask) -and ($launcherExit -ne $rc)) {
        throw "FAIL: process exit $launcherExit differs from test exit $rc"
    }
    if ($rc -ne 0) {
        throw "FAIL: unprivileged Windows run exited with code $rc"
    }

    $summaries = 0
    $passedCount = 0
    $contractCount = 0
    foreach ($line in $allLines) {
        if (($line -cmatch '^test result: FAILED\.') -or ($line -cmatch 'panicked at')) {
            throw "FAIL: unprivileged Windows test output reported failure: $line"
        }
        if ($line -cmatch '^test result:') { $summaries++ }
        if ($line -cmatch '^test result: ok\. ([1-9][0-9]*) passed; 0 failed; 0 ignored;') {
            $passedCount = [int]$Matches[1]
        }
        if ($line -cmatch '^test (?!win7_ole32_thunk::).+ \.\.\. ok$') { $contractCount++ }
    }
    if (($summaries -ne 1) -or ($passedCount -lt $MinPassed) -or ($contractCount -lt $MinPassed)) {
        throw "FAIL: expected one clean summary with at least $MinPassed contract tests, got $contractCount"
    }
} catch {
    Write-Output $_
    $exitCode = 1
} finally {
    if ($taskCreated) {
        Invoke-Cleanup {
            $ErrorActionPreference = 'SilentlyContinue'
            & schtasks.exe /end /tn $taskName 2>&1 | Out-Null
        }
        Invoke-Cleanup {
            Invoke-Checked 'schtasks.exe' @('/delete', '/tn', $taskName, '/f') 'schtasks /delete'
        }
    }
    if ($userCreated) {
        Invoke-Cleanup {
            $ErrorActionPreference = 'SilentlyContinue'
            & taskkill.exe /F /FI $userFilter 2>&1 | Out-Null
        }
    }
    if ($policyModified) {
        Invoke-Cleanup {
            Invoke-Checked 'secedit.exe' @('/configure', '/db', $seceditDb, '/cfg', $restoreInf, '/areas', 'USER_RIGHTS') 'secedit /configure (restore)'
        }
    }
    if ($stageCreated) {
        Invoke-Cleanup { Remove-Item -LiteralPath $stage -Recurse -Force }
        if (Test-Path -LiteralPath $stage) {
            $cleanupFailed = $true
            Write-Warning "FAIL: staging directory $stage still exists after cleanup"
        }
    }
    if ($policyDirCreated) {
        Invoke-Cleanup {
            Remove-Item -LiteralPath $policyDir -Recurse -Force
            if (Test-Path -LiteralPath $policyDir) { throw "FAIL: residual $policyDir" }
        }
    }
    if ($userCreated) {
        # Translate can fail after net user /add. Recover the SID from the local account.
        $accountFilter = "LocalAccount=True AND Name='$userName'"
        Invoke-Cleanup {
            $accounts = @(Get-LocalRecords 'Win32_UserAccount' $accountFilter)
            if ($accounts.Count -ne 1) {
                throw "FAIL: expected one local account for $userName"
            }
            $sid = [string]$accounts[0].SID
            if (($sid -eq '') -or (($userSid -ne '') -and ($sid -ne $userSid))) {
                throw "FAIL: unexpected SID for $userName"
            }
            Invoke-Cleanup { Remove-TestProfile $sid }
            Invoke-Checked 'net.exe' @('user', $userName, '/delete') "delete $userName"
            $remaining = @(Get-LocalRecords 'Win32_UserAccount' "LocalAccount=True AND (Name='$userName' OR SID='$sid')")
            if ($remaining.Count -ne 0) { throw "FAIL: temporary account $userName still exists" }
        }
    }
    $global:LASTEXITCODE = 0
}
if ($cleanupFailed) {
    Write-Output "FAIL: unprivileged Windows cleanup failed for $userName"
    $exitCode = 1
}
if ($exitCode -ne 0) {
    Write-Output "FAIL: unprivileged Windows contract failed (exit $exitCode)"
    exit $exitCode
}
Write-Output "PASS: unprivileged Windows contract tests passed as $userName"
exit 0
