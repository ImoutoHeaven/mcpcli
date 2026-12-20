param(
    [string]$PythonScript = "scripts/ci/run-tests.py",
    [string[]]$ScriptArguments = @("--assert-outside-job"),
    [ValidateNotNullOrEmpty()][string]$UnprivilegedTest
)
$ErrorActionPreference = 'Stop'
$contract = $PSBoundParameters.ContainsKey('UnprivilegedTest')
$taskName = "mcpcli-ci-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT-$([guid]::NewGuid().ToString('N'))"
$log = Join-Path $env:RUNNER_TEMP "$taskName.log"
$done = Join-Path $env:RUNNER_TEMP "$taskName.exit"
$cmd = Join-Path $env:RUNNER_TEMP "$taskName.cmd"
$python = (Get-Command python).Source
if ($contract) {
    if ($env:GITHUB_ACTIONS -ne 'true') { throw "this task is only for Windows CI" }
    # The account launcher needs a non-SYSTEM administrator outside the runner Job.
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        if ($identity.IsSystem) { throw "cannot run the account launcher as SYSTEM" }
        $principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType S4U -RunLevel Highest
    } finally {
        $identity.Dispose()
    }
    $shell = (Get-Command pwsh.exe).Source
    $test = (Resolve-Path -LiteralPath $UnprivilegedTest).Path
    $command = '"{0}" -NoProfile -NonInteractive -File "scripts\ci\run-windows-unprivileged.ps1" -Bin "target\release\mcpcli.exe" -TestBin "{1}" -EnvPrefix MCPCLI -MinPassed 4 -Log ci-unprivileged.log' -f $shell, $test
    $timeoutSeconds = 480
    $evidence = 'ci-unprivileged-launcher.log'
} else {
    $principal = @('/ru', 'SYSTEM')
    $quotedArguments = ($ScriptArguments | ForEach-Object { '"' + $_.Replace('"', '\"') + '"' }) -join ' '
    $command = '"{0}" "{1}" {2}' -f $python, $PythonScript, $quotedArguments
    $timeoutSeconds = 2700
    $evidence = 'ci-test.log'
}
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { "$env:USERPROFILE\.rustup" }
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { "$env:USERPROFILE\.cargo" }
$batch = @"
@echo off
set CI=true
set "RUSTUP_HOME=$rustupHome"
set "CARGO_HOME=$cargoHome"
set "PATH=$cargoHome\bin;$env:PATH"
set "MCPCLI_TEST_PYTHON=$python"
set PYTHONUTF8=1
set PYTHONUNBUFFERED=1
cd /d "$env:GITHUB_WORKSPACE" || exit /b 1
$command > "$log" 2>&1
set "rc=%ERRORLEVEL%"
>"$done.tmp" echo %rc%
move /y "$done.tmp" "$done" > nul || exit /b 1
exit /b %rc%
"@
$logReader = $null
function Write-NewLog {
    if (-not $script:logReader -and (Test-Path $log)) {
        $stream = [System.IO.File]::Open($log, 'Open', 'Read', 'ReadWrite')
        $script:logReader = [System.IO.StreamReader]::new($stream, [System.Text.Encoding]::UTF8)
    }
    if ($script:logReader) {
        $text = $script:logReader.ReadToEnd()
        if ($text) { Write-Host -NoNewline $text }
    }
}
function Remove-TestTask {
    try {
        if ($taskStarted) {
            schtasks /end /tn $taskName 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "could not stop test task $taskName" }
        }
    } finally {
        schtasks /delete /tn $taskName /f 2>&1 | Out-Null
        $deleteCode = $LASTEXITCODE
        if ($deleteCode -ne 0 -or (Get-ScheduledTask | Where-Object { $_.TaskName -eq $taskName })) {
            throw "test task $taskName was not deleted (exit $deleteCode)"
        }
    }
}

$registered = $false
$taskStarted = $false
try {
    Set-Content -LiteralPath $cmd -Encoding ASCII -Value $batch
    if ($contract) {
        $action = New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32\cmd.exe') `
            -Argument ('/d /s /c ""{0}""' -f $cmd) -WorkingDirectory $env:GITHUB_WORKSPACE
        Write-Host "Registering on-demand S4U task $taskName for the Windows account launcher"
        Register-ScheduledTask -TaskName $taskName -Principal $principal -Action $action -ErrorAction Stop | Out-Null
    } else {
        schtasks /create /tn $taskName /tr $cmd /sc once /st 00:00 @principal /f | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "could not register test task" }
    }
    $registered = $true
    $started = Get-Date
    $lastStatus = $started.AddSeconds(-30)
    if ($contract) {
        Start-ScheduledTask -TaskName $taskName -ErrorAction Stop
    } else {
        schtasks /run /tn $taskName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "could not start test task" }
    }
    $taskStarted = $true
    while ($true) {
        Write-NewLog
        $now = Get-Date
        $elapsed = ($now - $started).TotalSeconds
        $state = (Get-ScheduledTask -TaskName $taskName).State
        $info = Get-ScheduledTaskInfo -TaskName $taskName
        $result = '0x{0:X8}' -f [uint32]$info.LastTaskResult
        if (($now - $lastStatus).TotalSeconds -ge 30) {
            Write-Host "Scheduled task: State=$state LastTaskResult=$result Elapsed=$([int]$elapsed)s"
            $lastStatus = $now
        }
        if ($elapsed -gt $timeoutSeconds) { throw "test task exceeded $timeoutSeconds seconds" }
        if ((Test-Path $done) -and $state -notin @('Running', 'Queued')) {
            $taskStarted = $false
            break
        }
        $ran = (Test-Path $log) -or $info.LastRunTime -ge $started.AddSeconds(-2)
        if ($elapsed -gt 10 -and $ran -and $state -notin @('Running', 'Queued') -and -not (Test-Path $done)) {
            throw "test task stopped without an exit-code file: State=$state LastTaskResult=$result"
        }
        if ($elapsed -gt 60 -and -not (Test-Path $log)) {
            throw "test task did not open its log: State=$state LastTaskResult=$result"
        }
        Start-Sleep -Seconds 5
    }
    Write-NewLog
    $exitCode = 0
    $marker = [System.IO.File]::ReadAllText($done)
    if (($marker -notmatch '\A-?[0-9]+\r?\n\z') -or (-not [int]::TryParse($marker, [ref]$exitCode))) {
        throw "test task returned an invalid exit-code file"
    }
    if (($exitCode -ne 0) -or ($info.LastTaskResult -ne 0)) {
        throw "native Windows tests failed: exit $exitCode, task $result"
    }
    if ($contract) {
        $lines = [System.IO.File]::ReadAllLines($log)
        $summaries = @($lines -cmatch '^test result:')
        $success = @($lines -cmatch '^PASS: unprivileged Windows contract tests passed as mcsmk[0-9a-f]{6}$')
        if (($success.Count -ne 1) -or ($summaries.Count -ne 1) -or
            ($summaries[0] -cnotmatch '^test result: ok\. ([1-9][0-9]*) passed; 0 failed; 0 ignored;') -or
            ([int]$Matches[1] -lt 4) -or ($lines -cmatch 'panicked at|test result: FAILED\.')) {
            throw "missing or invalid standard-account test results"
        }
    }
} finally {
    try {
        if ($registered) { Remove-TestTask }
    } finally {
        foreach ($path in @($cmd, $done, "$done.tmp")) {
            if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
        }
        try {
            Write-NewLog
        } finally {
            if ($logReader) { $logReader.Dispose() }
            if (Test-Path $log) { Move-Item $log (Join-Path $env:GITHUB_WORKSPACE $evidence) -Force }
        }
    }
}
