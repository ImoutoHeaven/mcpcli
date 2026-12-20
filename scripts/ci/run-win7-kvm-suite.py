#!/usr/bin/env python3
"""Run prebuilt legacy-windows tests and unprivileged contract inside a Win7 SP1 x64 KVM VM."""

import hashlib
import io
import json
from pathlib import Path, PureWindowsPath
import runpy
import shlex
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile

RUNNER = runpy.run_path(str(Path(__file__).with_name("run-tests.py")))

REPO_NAME = "mcpcli"
BIN_NAME = "mcpcli.exe"
TASK_NAME = "mcpcli-ci-win7"
UNPRIV_TEST_NAME = "unprivileged"
UNPRIV_ENV_PREFIX = "MCPCLI"
UNPRIV_MIN_PASSED = 4
PY37_EMBED_URL = "https://www.python.org/ftp/python/3.7.9/python-3.7.9-embed-amd64.zip"
PY37_EMBED_SHA256 = "18627a097adf47829a847053febac5532376075243e233bd9ec61d6ea09dee1f"

IMAGE = Path("./win7-sp1-ci.qcow2")
SUITE = Path("win7-suite")
PORT = 2227
USER = "ci"
PASS = "ci"
GUEST_LOGS_WIN = r"C:\ci-logs"
GUEST_LOGS_POSIX = "/c/ci-logs"
GUEST_CMD_WIN = r"C:\ci-run.cmd"
GUEST_CMD_POSIX = "/c/ci-run.cmd"
GUEST_PS1_WIN = r"C:\ci-run.ps1"
GUEST_PS1_POSIX = "/c/ci-run.ps1"
SSH_OPTS = [
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "LogLevel=ERROR",
    "-o", "PreferredAuthentications=password",
    "-o", "PubkeyAuthentication=no",
]


def wait_ssh_banner(proc, timeout=120):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise SystemExit(f"FAIL: QEMU exited early with code {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", PORT), timeout=2) as sock:
                sock.settimeout(2)
                if sock.recv(64).startswith(b"SSH-2.0-"):
                    return
        except OSError:
            pass
        time.sleep(1)
    raise SystemExit(f"FAIL: timed out waiting {timeout}s for SSH-2.0- banner on port {PORT}")


def ensure_py37_embed(suite_dir=SUITE):
    """Download, verify SHA-256, and extract official Python 3.7.9 embeddable ZIP host-side."""
    py_dir = Path(suite_dir) / "py37"
    if not (py_dir / "python.exe").is_file():
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / "python-3.7.9-embed-amd64.zip"
            urllib.request.urlretrieve(PY37_EMBED_URL, zip_path)
            digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
            if digest != PY37_EMBED_SHA256:
                raise SystemExit(
                    f"FAIL: python-3.7.9-embed-amd64.zip SHA-256 mismatch: "
                    f"expected {PY37_EMBED_SHA256}, got {digest}"
                )
            if py_dir.exists():
                shutil.rmtree(py_dir)
            py_dir.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(zip_path) as zf:
                zf.extractall(py_dir)
    ucrt_dir = Path(suite_dir) / "ucrt"
    if ucrt_dir.is_dir():
        for dll in sorted(ucrt_dir.glob("*.dll")):
            dst = py_dir / dll.name
            if not dst.is_file():
                shutil.copy2(dll, dst)
    return py_dir


def pack_suite(tar_path):
    skip_top = {".git", "target", "win7-suite"}
    with tarfile.open(tar_path, "w") as tf:
        for entry in Path(".").iterdir():
            if entry.name in skip_top or entry.suffix == ".qcow2":
                continue
            tf.add(entry, arcname=entry.name)
        tf.add(SUITE / "target", arcname="target")
        tf.add(SUITE / "manifest.json", arcname="manifest.json")
        py_dir = SUITE / "py37"
        if py_dir.is_dir():
            tf.add(py_dir, arcname="py37")


def _ps_quote(value):
    return "'" + value.replace("'", "''") + "'"


def _build_guest_cmd(drive, win_ws):
    lines = [
        "@echo off",
        f'if not exist "{GUEST_LOGS_WIN}" mkdir "{GUEST_LOGS_WIN}"',
    ]
    if drive != "C":
        lines += [
            f"subst {drive}: /D >nul 2>&1",
            (
                f'subst {drive}: C:\\ || ('
                f'>"{GUEST_LOGS_WIN}\\run.exit.tmp" echo 1 & '
                f'move /Y "{GUEST_LOGS_WIN}\\run.exit.tmp" "{GUEST_LOGS_WIN}\\run.exit" >nul & '
                f"exit /b 1)"
            ),
        ]
    lines += [
        f'cd /d "{win_ws}" || ('
        f'>"{GUEST_LOGS_WIN}\\run.exit.tmp" echo 1 & '
        f'move /Y "{GUEST_LOGS_WIN}\\run.exit.tmp" "{GUEST_LOGS_WIN}\\run.exit" >nul & '
        f"exit /b 1)",
        f'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "{GUEST_PS1_WIN}"',
        f'if not exist "{GUEST_LOGS_WIN}\\run.exit" (',
        f'  >"{GUEST_LOGS_WIN}\\run.exit.tmp" echo 1',
        f'  move /Y "{GUEST_LOGS_WIN}\\run.exit.tmp" "{GUEST_LOGS_WIN}\\run.exit" >nul',
        ")",
    ]
    return "\r\n".join(lines) + "\r\n"


def _build_guest_ps1(manifest, win_ws):
    paths = {item["rel_path"]: item["kind"] for item in manifest["executables"]}
    if len(paths) != len(manifest["executables"]):
        raise SystemExit("FAIL: duplicate executable in Win7 manifest")
    RUNNER["require_full_suite"](paths)
    entries = []
    unpriv_exes = []
    for item in manifest["executables"]:
        rel = item["rel_path"]
        stem = Path(rel).stem
        exe_win = str(PureWindowsPath(win_ws) / PureWindowsPath(rel))
        if RUNNER["target_stem"](rel) == UNPRIV_TEST_NAME:
            unpriv_exes.append(exe_win)
            continue
        entries.append(
            "    @{ "
            f"Stem = {_ps_quote(stem)}; "
            f"Rel = {_ps_quote(rel)}; "
            f"Exe = {_ps_quote(exe_win)}; "
            "}"
        )
    if len(unpriv_exes) != 1:
        raise SystemExit(
            f"FAIL: expected exactly one {UNPRIV_TEST_NAME} test executable in manifest, got {unpriv_exes}"
        )
    unpriv_exe = unpriv_exes[0]
    entries_block = ",\n".join(entries)
    py_win = str(PureWindowsPath(win_ws) / "py37")
    py_exe_win = str(PureWindowsPath(win_ws) / "py37" / "python.exe")

    return f"""$ErrorActionPreference = 'Stop'
$env:CI = 'true'
$ws = {_ps_quote(str(win_ws))}
$env:MCPCLI_TEST_WORKSPACE = $ws
$pyDir = {_ps_quote(py_win)}
$pyExe = {_ps_quote(py_exe_win)}
if (Test-Path -LiteralPath $pyExe) {{
    $env:MCPCLI_TEST_PYTHON = $pyExe
    $env:PYTHONUTF8 = '1'
    $env:PYTHONIOENCODING = 'utf-8'
    $env:PATH = ($pyDir + ';' + $env:PATH)
}}

$ciTmp = 'C:\\ci-tmp'
if (-not (Test-Path -LiteralPath $ciTmp)) {{
    New-Item -ItemType Directory -Path $ciTmp -ErrorAction Stop | Out-Null
}}
$tmpAcl = New-Object System.Security.AccessControl.DirectorySecurity
$tmpAcl.SetAccessRuleProtection($true, $false)
$inheritAll = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
$propNone = [System.Security.AccessControl.PropagationFlags]::None
$allowType = [System.Security.AccessControl.AccessControlType]::Allow
$tmpAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')), 'FullControl', $inheritAll, $propNone, $allowType)))
$tmpAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')), 'FullControl', $inheritAll, $propNone, $allowType)))
[System.IO.Directory]::SetAccessControl($ciTmp, $tmpAcl)
$env:TEMP = $ciTmp
$env:TMP = $ciTmp

$logsDir = {_ps_quote(GUEST_LOGS_WIN)}
$mainLog = $logsDir + '\\ci-test.log'
$progressLog = $logsDir + '\\ci-progress.log'
$unprivLog = $logsDir + '\\ci-unprivileged.log'
$unprivExe = {_ps_quote(unpriv_exe)}
$exitTmp = $logsDir + '\\run.exit.tmp'
$exitFile = $logsDir + '\\run.exit'
$binRel = 'target\\release\\{BIN_NAME}'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if (-not (Test-Path -LiteralPath $logsDir)) {{
    New-Item -ItemType Directory -Path $logsDir -ErrorAction Stop | Out-Null
}}
Set-Location -LiteralPath $ws -ErrorAction Stop
[System.IO.File]::WriteAllText($mainLog, '', $utf8NoBom)
[System.IO.File]::WriteAllText($progressLog, '', $utf8NoBom)

function Write-LogLine([string]$line) {{
    $text = $line + "`r`n"
    [System.IO.File]::AppendAllText($mainLog, $text, $utf8NoBom)
    [System.IO.File]::AppendAllText($progressLog, $text, $utf8NoBom)
}}

function Invoke-WithTimeout([string]$cmdArgs, [int]$timeoutSec) {{
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'cmd.exe'
    $psi.Arguments = $cmdArgs
    $psi.WorkingDirectory = $ws
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    [void]$p.Start()
    $finished = $p.WaitForExit($timeoutSec * 1000)
    if (-not $finished) {{
        & taskkill /F /T /PID $p.Id 2>&1 | Out-Null
        return 124
    }}
    $p.WaitForExit()
    return [int]$p.ExitCode
}}

function Publish-Exit([int]$code) {{
    [System.IO.File]::WriteAllText($exitTmp, "$code`r`n", (New-Object System.Text.ASCIIEncoding))
    if (Test-Path -LiteralPath $exitFile) {{
        Remove-Item -LiteralPath $exitFile -Force
    }}
    [System.IO.File]::Move($exitTmp, $exitFile)
}}

function Test-CleanSummary($lines, [int]$minimum) {{
    $count = 0
    foreach ($line in $lines) {{
        if ($line -cmatch 'panicked at|test result: FAILED\\.') {{ return $false }}
        if ($line -cmatch '^test result:') {{
            $count++
            if (-not ($line -cmatch '^test result: ok\\. ([1-9][0-9]*) passed; 0 failed; 0 ignored;')) {{ return $false }}
            if ([int]$Matches[1] -lt $minimum) {{ return $false }}
        }}
    }}
    return ($count -eq 1)
}}

$failed = 0

$executables = @(
{entries_block}
)

try {{
    if (Test-Path -LiteralPath $pyExe) {{
        Write-LogLine ('$ py37\\python.exe -c "import sys, pathlib; ... raw_semantics"')
        $pyCheckCmd = '/d /s /c ""' + $pyExe + '" -c "import sys, os; sys.path.insert(0, os.path.abspath(''tests/fixtures'')); import raw_semantics, http.server, socket; print(sys.version)" > "' + $logsDir + '\\ci-py37.log" 2>&1"'
        $pyCheckRc = Invoke-WithTimeout -cmdArgs $pyCheckCmd -timeoutSec 30
        if ($pyCheckRc -ne 0) {{
            Write-LogLine ('FAIL: py37 preflight exited ' + $pyCheckRc)
            if (Test-Path -LiteralPath ($logsDir + '\\ci-py37.log')) {{
                foreach ($line in @(Get-Content -LiteralPath ($logsDir + '\\ci-py37.log') -ErrorAction Stop)) {{
                    Write-LogLine $line
                }}
            }}
            $failed = 1
        }}
    }}
    foreach ($item in $executables) {{
        $stem = $item.Stem
        $logPath = $logsDir + '\\ci-' + $stem + '.log'
        Write-LogLine ('$ timeout 1200 ./' + $item.Rel)
        $cmdArgs = '/d /s /c ""' + $item.Exe + '" --nocapture > "' + $logPath + '" 2>&1"'
        $rc = Invoke-WithTimeout -cmdArgs $cmdArgs -timeoutSec 1200
        if ($rc -eq 124) {{
            Write-LogLine ('TIMEOUT after 1200s (' + $stem + ')')
        }}
        $content = @(Get-Content -LiteralPath $logPath -ErrorAction Stop)
        $valid = ($rc -eq 0) -and (Test-CleanSummary $content 1)
        foreach ($line in $content) {{
            [System.IO.File]::AppendAllText($mainLog, $line + "`r`n", $utf8NoBom)
            if ((-not $valid) -or ($line -cmatch '^test result:')) {{
                [System.IO.File]::AppendAllText($progressLog, $line + "`r`n", $utf8NoBom)
            }}
        }}
        if (-not $valid) {{
            Write-LogLine ('FAIL: invalid result for ' + $stem)
            $failed = 1
        }}
        Write-LogLine ('exit ' + $rc + ' (' + $stem + ')')
    }}

    Write-LogLine ('$ ' + $binRel + ' --version')
    $smokeLog = $logsDir + '\\ci-smoke.log'
    $smokeRc = Invoke-WithTimeout -cmdArgs ('/d /s /c ""' + $binRel + '" --version > "' + $smokeLog + '" 2>&1"') -timeoutSec 60
    if ($smokeRc -ne 0) {{
        if (Test-Path -LiteralPath $smokeLog) {{
            foreach ($line in @(Get-Content -LiteralPath $smokeLog -ErrorAction Stop)) {{
                Write-LogLine $line
            }}
        }}
        Write-LogLine ('FAIL: Win7 binary smoke exited ' + $smokeRc)
        $failed = 1
    }}

    Write-LogLine ('$ powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\\ci\\run-windows-unprivileged.ps1 -Bin ' + $binRel + ' -TestBin ' + $unprivExe + ' -EnvPrefix {UNPRIV_ENV_PREFIX} -MinPassed {UNPRIV_MIN_PASSED}')
    $unprivRunnerLog = $logsDir + '\\ci-unpriv-runner.log'
    $unprivCmdArgs = '/d /s /c "powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\\ci\\run-windows-unprivileged.ps1 -Bin ' + $binRel + ' -TestBin "' + $unprivExe + '" -EnvPrefix {UNPRIV_ENV_PREFIX} -MinPassed {UNPRIV_MIN_PASSED} -Log "' + $unprivLog + '" > "' + $unprivRunnerLog + '" 2>&1"'
    $unprivRc = Invoke-WithTimeout -cmdArgs $unprivCmdArgs -timeoutSec 480
    if ($unprivRc -eq 124) {{
        Write-LogLine 'TIMEOUT after 480s (win7-unprivileged)'
    }}
    $unprivLines = @()
    if (Test-Path -LiteralPath $unprivLog) {{
        $unprivLines = @(Get-Content -LiteralPath $unprivLog -ErrorAction Stop)
        foreach ($line in $unprivLines) {{
            Write-LogLine $line
        }}
    }}
    $runnerLines = @()
    if (Test-Path -LiteralPath $unprivRunnerLog) {{
        $runnerLines = @(Get-Content -LiteralPath $unprivRunnerLog -ErrorAction Stop)
    }}
    $runnerPassed = $false
    foreach ($line in $runnerLines) {{
        if ($line -cmatch '^PASS: unprivileged Windows contract tests passed') {{
            $runnerPassed = $true
            break
        }}
    }}
    if (($unprivRc -ne 0) -or (-not $runnerPassed) -or (-not (Test-CleanSummary $unprivLines {UNPRIV_MIN_PASSED}))) {{
        foreach ($line in $runnerLines) {{
            if ($line -cnotmatch '^test result:') {{ Write-LogLine $line }}
        }}
        Write-LogLine ('FAIL: Win7 unprivileged contract failed (exit=' + $unprivRc + ' runnerPassed=' + $runnerPassed + ')')
        $failed = 1
    }}
}} catch {{
    Write-LogLine ('ERROR: ' + $_.Exception.Message)
    $failed = 1
}}
Publish-Exit $failed
exit $failed
"""


def build_guest_script(manifest):
    win_ws = PureWindowsPath(manifest["workspace"])
    drive = win_ws.drive.rstrip(":").upper()
    rest = "/".join(win_ws.parts[1:])
    if not drive or not rest:
        raise SystemExit(f"FAIL: invalid workspace path in manifest: {manifest['workspace']!r}")

    stage_posix = f"/c/{rest}"
    cmd_script = _build_guest_cmd(drive, win_ws)
    ps1_script = _build_guest_ps1(manifest, win_ws)

    lines = [
        "set -eu",
        f"rm -rf {GUEST_LOGS_POSIX}",
        f"mkdir -p {GUEST_LOGS_POSIX} || exit 1",
        f"mkdir -p {shlex.quote(stage_posix)} || exit 1",
        f'tar -xf "$HOME/suite.tar" -C {shlex.quote(stage_posix)} || exit 1',
        f"cat <<'EOF_CMD' > {GUEST_CMD_POSIX}",
        cmd_script.rstrip("\n"),
        "EOF_CMD",
        f"cat <<'EOF_PS1' > {GUEST_PS1_POSIX}",
        ps1_script.rstrip("\n"),
        "EOF_PS1",
        "cleanup_task() {",
        f"  MSYS_NO_PATHCONV=1 schtasks /end /tn {TASK_NAME} >/dev/null 2>&1 || true",
        f"  MSYS_NO_PATHCONV=1 schtasks /delete /tn {TASK_NAME} /f || exit 1",
        "}",
        (
            f'MSYS_NO_PATHCONV=1 schtasks /create /tn {TASK_NAME} '
            f'/tr "{GUEST_CMD_WIN}" /sc once /st 00:00 /ru SYSTEM /f || exit 1'
        ),
        "trap cleanup_task EXIT",
        f"MSYS_NO_PATHCONV=1 schtasks /run /tn {TASK_NAME} || exit 1",
        "seen=0",
        "stream_progress() {",
        f"  if [ -f {GUEST_LOGS_POSIX}/ci-progress.log ]; then",
        f"    total=$(wc -l < {GUEST_LOGS_POSIX}/ci-progress.log 2>/dev/null || echo 0)",
        "    total=${total// /}",
        '    if [ -n "$total" ] && [ "$total" -gt "$seen" ]; then',
        f'      sed -n "$((seen + 1)),${{total}}p" {GUEST_LOGS_POSIX}/ci-progress.log',
        "      seen=$total",
        "    fi",
        "  fi",
        "}",
        "waited=0",
        f'while [ ! -f {GUEST_LOGS_POSIX}/run.exit ] && [ "$waited" -lt 2500 ]; do',
        "  stream_progress",
        "  sleep 5",
        "  waited=$((waited + 5))",
        "done",
        "stream_progress",
        f"if [ ! -f {GUEST_LOGS_POSIX}/run.exit ]; then",
        '  echo "FAIL: scheduled task did not finish within 2500s"',
        f"  MSYS_NO_PATHCONV=1 schtasks /query /tn {TASK_NAME} /v /fo list || true",
        "  exit 1",
        "fi",
        f"rc=$(tr -d '\\r\\n ' < {GUEST_LOGS_POSIX}/run.exit)",
        'if [ -z "$rc" ]; then',
        '  echo "FAIL: empty exit code in run.exit"',
        "  exit 1",
        "fi",
        'exit "$rc"',
    ]
    return "\n".join(lines) + "\n"


def audit_guest_logs(directory, manifest):
    def read(name):
        text = (directory / name).read_text(encoding="utf-8-sig", errors="replace")
        if not text.strip() or "panicked at" in text or "test result: FAILED" in text:
            raise SystemExit(f"FAIL: empty or failed Win7 log {name}")
        return text

    if read("run.exit").strip() != "0":
        raise SystemExit("FAIL: Win7 scheduled task did not publish success")
    for name in ("ci-test.log", "ci-progress.log", "ci-smoke.log", "ci-py37.log"):
        read(name)
    launcher = read("ci-unpriv-runner.log")
    if not RUNNER["valid_test_log"](launcher, UNPRIV_MIN_PASSED) or not any(
            line.startswith("PASS: unprivileged Windows contract tests passed") for line in launcher.splitlines()):
        raise SystemExit("FAIL: missing Windows launcher success or test summary")
    for item in manifest["executables"]:
        rel = item["rel_path"]
        unpriv = RUNNER["target_stem"](rel) == UNPRIV_TEST_NAME
        log = "ci-unprivileged.log" if unpriv else f"ci-{Path(rel).stem}.log"
        content = read(log)
        if not RUNNER["valid_test_log"](content, UNPRIV_MIN_PASSED if unpriv else 1):
            raise SystemExit(f"FAIL: invalid Win7 test summary in {log}")
        if unpriv:
            passed = {line for line in content.splitlines() if line.startswith("test ")
                      and not line.startswith("test win7_ole32_thunk::") and line.endswith(" ... ok")}
            if len(passed) < UNPRIV_MIN_PASSED:
                raise SystemExit("FAIL: missing standard-account tests in Win7 log")


def main():
    if not IMAGE.is_file():
        raise SystemExit(f"FAIL: missing image {IMAGE}")
    manifest = json.loads((SUITE / "manifest.json").read_text(encoding="utf-8"))
    if not manifest.get("executables"):
        raise SystemExit("FAIL: manifest.json contains no executables")

    ensure_py37_embed(SUITE)

    qemu_cmd = [
        "qemu-system-x86_64", "-enable-kvm", "-machine", "pc", "-cpu", "host",
        "-smp", "4", "-m", "4096",
        "-drive", f"file={IMAGE},format=qcow2,if=ide",
        "-snapshot",
        "-netdev", f"user,id=n0,hostfwd=tcp:127.0.0.1:{PORT}-:22",
        "-device", "e1000,netdev=n0",
        "-display", "none",
    ]
    proc = subprocess.Popen(qemu_cmd)
    try:
        wait_ssh_banner(proc)
        guest_rc = 1
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = Path(tmp) / "suite.tar"
            pack_suite(tar_path)
            subprocess.run(
                ["sshpass", "-p", PASS, "scp", "-P", str(PORT), *SSH_OPTS,
                 str(tar_path), f"{USER}@127.0.0.1:suite.tar"],
                check=True,
            )
            script = build_guest_script(manifest)
            try:
                res = subprocess.run(
                    ["sshpass", "-p", PASS, "ssh", "-p", str(PORT), *SSH_OPTS,
                     f"{USER}@127.0.0.1", "bash -s"],
                    input=script,
                    text=True,
                    timeout=2600,
                )
                guest_rc = res.returncode
            finally:
                logs_res = subprocess.run(
                    ["sshpass", "-p", PASS, "ssh", "-p", str(PORT), *SSH_OPTS,
                     f"{USER}@127.0.0.1", "bash -s"],
                    input=f"tar -cf - -C {GUEST_LOGS_POSIX} .\n".encode("utf-8"),
                    stdout=subprocess.PIPE,
                    check=True,
                    timeout=60,
                )
                logs = Path(tmp) / "retrieved"
                logs.mkdir()
                with tarfile.open(fileobj=io.BytesIO(logs_res.stdout), mode="r:") as tf:
                    tf.extractall(logs, filter="data")
                for path in logs.glob("ci-*.log"):
                    shutil.copyfile(path, path.name)
                audit_guest_logs(logs, manifest)
        if guest_rc != 0:
            raise SystemExit(f"FAIL: Win7 KVM suite exited {guest_rc}")
        print(f"PASS: {REPO_NAME} Win7 SP1 KVM suite and smoke completed")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=15)


if __name__ == "__main__":
    main()
