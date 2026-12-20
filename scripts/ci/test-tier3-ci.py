"""Regression checks for the prebuilt Linux test gate, unprivileged runners, and Win7 PE gate."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

CI = Path(__file__).resolve().parent


def _load_module(filename, name):
    path = CI / filename
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RUNNER = _load_module("run-tests.py", "run_tests")
CLEAN = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;"


def suite(suffix=""):
    return {f"{name}-{number:04x}{suffix}": [kind]
            for number, (kind, name) in enumerate(sorted(RUNNER.REQUIRED_TARGETS))}


def win7_manifest():
    return {
        "workspace": r"D:\a\mcpcli\mcpcli",
        "executables": [{"rel_path": f"target/debug/deps/{exe}", "kind": kind}
                        for exe, kind in suite(".exe").items()],
    }


class Tier3Tests(unittest.TestCase):
    def test_full_suite_requires_each_cargo_target(self):
        expected = {path.stem for path in (CI.parents[1] / "tests").glob("*.rs")}
        self.assertEqual(RUNNER.TEST_TARGETS, expected)
        self.assertIn(("lib", "mcpcli"), RUNNER.REQUIRED_TARGETS)
        self.assertIn(("bin", "mcpcli"), RUNNER.REQUIRED_TARGETS)
        self.assertEqual(RUNNER.target_stem(r"C:\bin\my-test-abcdef.exe"), "my-test")
        targets = suite()
        RUNNER.require_full_suite(targets)
        for missing in targets:
            incomplete = {k: v for k, v in targets.items() if k != missing}
            with self.subTest(missing=missing), self.assertRaises(SystemExit):
                RUNNER.require_full_suite(incomplete)

    def test_malformed_or_incomplete_cargo_output_fails(self):
        finish = json.dumps({"reason": "build-finished", "success": True})
        for lines in ([], ["not JSON", finish], [finish, finish], [finish, "{}"],
                      [json.dumps({"reason": "build-finished", "success": False})]):
            with self.subTest(lines=lines), self.assertRaises(SystemExit):
                list(RUNNER.cargo_records(lines))

    def test_each_binary_requires_one_clean_summary(self):
        self.assertTrue(RUNNER.valid_test_log(CLEAN + "\r\n"))
        for bad in ("", CLEAN + "\n" + CLEAN, "panicked at fixture\n" + CLEAN,
                    "test foo ... ignored\n" + CLEAN,
                    "test result: FAILED.\n" + CLEAN, CLEAN.replace("1 passed", "0 passed"),
                    CLEAN.replace("0 ignored", "1 ignored"), CLEAN.replace("0 failed", "1 failed")):
            with self.subTest(log=bad):
                self.assertFalse(RUNNER.valid_test_log(bad))

    def test_prebuilt_runs_unit_and_integration_and_excludes_unprivileged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts = []
            for exe, kind in suite().items():
                path = root / exe
                if RUNNER.target_stem(exe) in {"unprivileged", "multimodal"}:
                    path.write_text("#!/bin/sh\nexit 1\n")
                else:
                    path.write_text(f"#!/bin/sh\necho '{CLEAN}'\n")
                path.chmod(0o755)
                artifacts.append(json.dumps({
                    "reason": "compiler-artifact", "target": {"kind": kind},
                    "profile": {"test": True}, "executable": str(path),
                }))
            artifacts.append(json.dumps({"reason": "build-finished", "success": True}))
            manifest = root / "artifacts.jsonl"
            manifest.write_text("\n".join(artifacts) + "\n")
            command = [sys.executable, str(CI / "run-tests.py"), "--prebuilt", str(manifest),
                       "--exclude-test", "multimodal"]
            res = subprocess.run(command, cwd=root, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

            for excluded in (("mcpcli",), ("dag_gate", "protocol", "skills_tasks")):
                with self.subTest(excluded=excluded):
                    args = [arg for name in excluded for arg in ("--exclude-test", name)]
                    bad = subprocess.run(command + args, cwd=root, capture_output=True, text=True)
                    self.assertNotEqual(bad.returncode, 0)
                    self.assertIn("unit and integration tests", bad.stderr)

            # One zero-count integration binary must fail even when another integration passes.
            protocol = next(root.glob("protocol-*"))
            protocol.write_text("#!/bin/sh\necho '" + CLEAN.replace("1 passed", "0 passed") + "'\n")
            bad = subprocess.run(command, cwd=root, capture_output=True, text=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("single clean test summary", bad.stderr)

    def test_build_stdout_is_json_only_and_timeout_is_bounded(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            log = Path(tmp) / "ci-build.log"
            command = [sys.executable, "-c", "import sys; print('diagnostic', file=sys.stderr); print('{}')"]
            self.assertEqual(RUNNER.run(command, 10, log, None, capture=True).strip(), "{}")
            command[-1] = "import time; time.sleep(30)"
            with self.assertRaisesRegex(AssertionError, "exceeded"):
                RUNNER.run(command, 0.1, log, None, capture=True)

    def test_run_tests_find_test(self):
        run_tests = CI / "run-tests.py"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def write_manifest(entries):
                lines = [
                    json.dumps({
                        "reason": "compiler-artifact",
                        "target": {"kind": [kind]},
                        "profile": {"test": True},
                        "executable": str(root / name),
                    })
                    for kind, name in entries
                ]
                lines.append(json.dumps({"reason": "build-finished", "success": True}))
                path = root / "artifacts.jsonl"
                path.write_text("\n".join(lines) + "\n", encoding="utf-8")
                return path

            cmd = [sys.executable, str(run_tests), "--prebuilt"]
            zero = write_manifest([("bin", "mcpcli-1111")])
            self.assertNotEqual(subprocess.run(cmd + [str(zero), "--find-test", "unprivileged"], capture_output=True).returncode, 0)

            one = write_manifest([("bin", "mcpcli-1111"), ("test", "unprivileged-2222")])
            res_one = subprocess.run(cmd + [str(one), "--find-test", "unprivileged"], capture_output=True, text=True)
            self.assertEqual(res_one.returncode, 0, res_one.stderr)
            self.assertEqual(res_one.stdout.strip(), str(root / "unprivileged-2222"))

            two = write_manifest([("test", "unprivileged-2222"), ("test", "unprivileged-3333")])
            self.assertNotEqual(subprocess.run(cmd + [str(two), "--find-test", "unprivileged"], capture_output=True).returncode, 0)

    def test_win7_pe_requires_x64_and_both_6x_versions(self):
        check = runpy.run_path(str(CI / "check-win7-imports.py"))["check"]
        with tempfile.TemporaryDirectory() as tmp:
            exe, allow = Path(tmp, "fixture.exe"), Path(tmp, "exports.txt")
            allow.write_text("")
            data = bytearray(200)
            data[0:2] = b"MZ"
            struct.pack_into("<I", data, 60, 64)
            data[64:68] = b"PE\0\0"
            struct.pack_into("<H", data, 84, 112)
            struct.pack_into("<H", data, 88, 0x20B)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                for os_ver, sub_ver, expected in [
                    ((6, 0), (6, 1), 0), ((6, 1), (6, 0), 0),
                    ((5, 2), (6, 1), 1), ((6, 2), (6, 1), 1), ((6, 1), (5, 1), 1),
                ]:
                    struct.pack_into("<H", data, 68, 0x8664)
                    struct.pack_into("<2H", data, 128, *os_ver)
                    struct.pack_into("<2H", data, 136, *sub_ver)
                    exe.write_bytes(data)
                    self.assertEqual(check(exe, allow), expected)
                struct.pack_into("<H", data, 68, 0xAA64)
                exe.write_bytes(data)
                with self.assertRaisesRegex(ValueError, "expected AMD64"):
                    check(exe, allow)

    def test_seccomp_linux_310_contract(self):
        profile = json.loads((CI / "seccomp-linux-3.10.json").read_text(encoding="utf-8"))
        enosys = set()
        for rule in profile["syscalls"]:
            if rule.get("action") == "SCMP_ACT_ERRNO" and rule.get("errnoRet") == 38:
                enosys.update(rule.get("names", ()))
        required = {
            "pidfd_open", "pidfd_send_signal", "renameat2", "openat2", "close_range",
            "clone3", "faccessat2", "memfd_create",
            "io_uring_setup", "io_uring_enter", "io_uring_register", "copy_file_range",
        }
        self.assertTrue(required <= enosys, f"missing ENOSYS syscalls: {sorted(required - enosys)}")
        self.assertNotIn("statx", enosys)
        self.assertNotIn("getrandom", enosys)

    def test_centos7_guest_env_validator_and_provision_syntax(self):
        runner = _load_module("run-centos7-kvm-suite.py", "run_centos7_kvm_suite")
        valid = {
            "release": "CentOS Linux release 7.9.2009 (Core)",
            "glibc": "glibc 2.17",
            "kernel": "3.10.0-1160.80.1.el7.x86_64",
            "selinux": "Enforcing",
            "df": "Filesystem Type 1K-blocks Used Available Use% Mounted on\n/dev/vda1 xfs 10474496 1 1 1% /",
            "bash": "GNU bash, version 4.2.46(2)-release",
            "locales": "C\nPOSIX\nen_US.utf8",
        }
        self.assertEqual(runner.validate_guest_env(valid), [])
        self.assertTrue(runner.validate_guest_env(dict(valid, selinux="Permissive")))
        self.assertTrue(runner.validate_guest_env(dict(valid, kernel="6.8.0")))
        self.assertTrue(runner.validate_guest_env(dict(valid, glibc="glibc 2.18")))
        self.assertTrue(runner.validate_guest_env(dict(valid, release="CentOS Linux release 7.8.2003 (Core)")))
        script = runner.build_provision_script()
        res = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_centos7_retrieve_logs_and_shutdown(self):
        runner = _load_module("run-centos7-kvm-suite.py", "run_centos7_kvm_suite")
        with tempfile.TemporaryDirectory() as tmp:
            logs_dir = Path(tmp) / "logs"
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tf:
                payload = b"ok\n"
                info = tarfile.TarInfo("ci-test.log")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            ok_res = subprocess.CompletedProcess([], 0, stdout=buf.getvalue(), stderr=b"")
            with mock.patch.object(runner.subprocess, "run", return_value=ok_res):
                runner.retrieve_logs(2222, Path("/tmp/key"), Path("/ws"), logs_dir)
            self.assertEqual((logs_dir / "ci-test.log").read_text(encoding="utf-8"), "ok\n")

            proc = mock.Mock()
            proc.poll.return_value = None
            proc.wait.side_effect = [subprocess.TimeoutExpired("qemu", 15), 0]
            with mock.patch.object(runner.subprocess, "run", side_effect=subprocess.TimeoutExpired("ssh", 15)):
                runner.shutdown_qemu(proc, 2222, Path("/tmp/key"))
            proc.terminate.assert_called_once()
            proc.kill.assert_called_once()

    def test_win7_image_retry_is_bounded_and_keeps_hash_check(self):
        workflow = (CI.parents[1] / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        step = workflow.split("      - name: pull and verify Win7 SP1 CI image\n        run: |", 1)[1]
        script = step.split("      - name:", 1)[0]
        fixture = r"""
            HF_OIDC_RESOURCE=fixture
            WIN7_IMAGE_SHA256=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
            sleep() { true; }
            hf() {
                echo called >> calls
                case "$1:$mode" in
                    buckets:other) echo 'download failed'; return 1 ;;
                    buckets:bad-hash) printf wrong > "$4"; return 0 ;;
                    buckets:recover) if [[ $(wc -l < calls) == 2 ]]; then printf abc > "$4"; return 0; fi ;;
                esac
                echo '429 Too Many Requests'
                return 1
            }
        """
        for mode, count, ok in [("recover", 2, True), ("limited", 4, False),
                                ("other", 1, False), ("bad-hash", 1, False)]:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                result = subprocess.run(["bash", "-c", "mode=" + mode + "\n" + fixture + script],
                                        cwd=tmp, text=True, capture_output=True)
                self.assertEqual(result.returncode == 0, ok, result)
                self.assertEqual((Path(tmp) / "calls").read_text().splitlines(), ["called"] * count)

    def test_win7_guest_script_includes_unprivileged_and_py37(self):
        runner = _load_module("run-win7-kvm-suite.py", "run_win7_kvm_suite")
        manifest = win7_manifest()
        script = runner.build_guest_script(manifest)
        self.assertIn("run-windows-unprivileged.ps1", script)
        self.assertIn("MCPCLI_TEST_WORKSPACE", script)
        self.assertIn("MCPCLI_TEST_PYTHON", script)
        self.assertIn("PYTHONUTF8", script)
        self.assertIn("PYTHONIOENCODING", script)
        self.assertIn("py37", script)
        self.assertIn("-cmdArgs $unprivCmdArgs -timeoutSec 480", script)
        self.assertNotIn("py38", script)
        self.assertIn("import raw_semantics, http.server, socket;", script)
        self.assertNotIn("import raw_semantics, ssl, http.server;", script)
        self.assertIn(r"target\release\mcpcli.exe", script)
        self.assertIn("unprivileged-", script)
        self.assertNotIn("%ps_rc%", script)
        self.assertIn("schtasks /delete /tn mcpcli-ci-win7 /f || exit 1", script)
        self.assertIn("$ErrorActionPreference = 'Stop'", script)
        self.assertIn("[System.IO.Directory]::SetAccessControl($ciTmp, $tmpAcl)", script)
        self.assertIn("^PASS: unprivileged Windows contract tests passed", script)
        self.assertIn("panicked at|test result: FAILED\\.", script)
        self.assertIn("ci-smoke.log", script)

        with self.assertRaises(SystemExit):
            runner.build_guest_script({
                "workspace": r"D:\a\mcpcli\mcpcli",
                "executables": [{"rel_path": "target/debug/deps/mcpcli-1111.exe", "kind": ["lib"]}],
            })

    def test_win7_retrieved_logs_require_each_binary_and_contract(self):
        runner = _load_module("run-win7-kvm-suite.py", "run_win7_kvm_suite")
        manifest = win7_manifest()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "run.exit").write_text("0\n")
            for name in ("ci-test.log", "ci-progress.log", "ci-smoke.log", "ci-py37.log"):
                (root / name).write_text("ok\n")
            for exe in suite(".exe"):
                if RUNNER.target_stem(exe) != "unprivileged":
                    (root / f"ci-{Path(exe).stem}.log").write_text(CLEAN)
            contract = root / "ci-unprivileged.log"
            good = "".join(f"test contract{i} ... ok\n" for i in range(4)) + CLEAN.replace("1 passed", "4 passed")
            (root / "ci-unpriv-runner.log").write_text(good + "\nPASS: unprivileged Windows contract tests passed\n")
            contract.write_text(good)
            runner.audit_guest_logs(root, manifest)
            contract.write_text(good.replace("contract0", "win7_ole32_thunk::test"))
            with self.assertRaises(SystemExit):
                runner.audit_guest_logs(root, manifest)
            contract.write_text(good)
            binary = next(root.glob("ci-protocol-*.log"))
            for bad in ("", "panicked at fixture\n" + CLEAN, CLEAN.replace("1 passed", "0 passed")):
                binary.write_text(bad)
                with self.assertRaises(SystemExit):
                    runner.audit_guest_logs(root, manifest)
            binary.unlink()
            with self.assertRaises(FileNotFoundError):
                runner.audit_guest_logs(root, manifest)

    def test_unix_unprivileged_script_bash_syntax_and_cleanup(self):
        script = CI / "run-unix-unprivileged.sh"
        res = subprocess.run(["bash", "-n", str(script)], text=True, capture_output=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        text = script.read_text(encoding="utf-8")
        self.assertIn("still exists after cleanup", text)
        self.assertIn("MIN_PASSED", text)

    def test_cleanup_can_recover_sid_after_account_translation_fails(self):
        text = (CI / "run-windows-unprivileged.ps1").read_text(encoding="utf-8")
        self.assertLess(text.index("$userCreated = $true"), text.index("$ntAccount.Translate"))
        cleanup = text[text.rindex("    if ($userCreated) {"):]
        self.assertIn("$accountFilter = \"LocalAccount=True AND Name='$userName'\"", cleanup)
        self.assertIn("$accounts.Count -ne 1", cleanup)
        self.assertIn("$sid = [string]$accounts[0].SID", cleanup)
        self.assertIn("($sid -eq '') -or (($userSid -ne '') -and ($sid -ne $userSid))", cleanup)
        self.assertLess(cleanup.index("Remove-TestProfile $sid"), cleanup.index("'/delete'"))

    def test_windows_ci_starts_the_account_launcher_outside_the_runner_job(self):
        workflow = (CI.parents[1] / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertEqual(workflow.count("windows-tests.ps1 -UnprivilegedTest $unpriv"), 2)
        task = (CI / "windows-tests.ps1").read_text(encoding="utf-8")
        self.assertNotIn("S4U", task)
        self.assertEqual(task.count("schtasks /create"), 1)
        self.assertIn("/ru SYSTEM", task)
        self.assertIn("-CiSystemTask", task)
        self.assertIn("$runner.Count -ne 1", task)
        self.assertIn("[guid]::NewGuid()", task)
        self.assertIn("$info.LastTaskResult -ne 0", task)
        self.assertIn("$summaries.Count -ne 1", task)
        self.assertIn("$success.Count -ne 1", task)
        self.assertIn("[int]$Matches[1] -lt 4", task)
        self.assertIn("if ($registered) { Remove-TestTask }", task)
        self.assertIn("$deleteCode -ne 0", task)

    def test_system_task_launches_only_the_ephemeral_windows_contract(self):
        script = (CI / "run-windows-unprivileged.ps1").read_text(encoding="utf-8")
        self.assertLess(script.index("[WindowsContract]::RequireRunner()"), script.index("net user /add"))
        self.assertIn("[WindowsContract]::Start($hex, $password)", script)
        self.assertIn("Windows contract launcher: SYSTEM outside a Job", script)
        helper = (CI / "WindowsContract.cs").read_text(encoding="utf-8")
        self.assertIn("!current.IsSystem", helper)
        self.assertIn("IsProcessInJob(new IntPtr(-1), IntPtr.Zero, out bool inside)", helper)
        self.assertIn("if (inside)", helper)
        self.assertIn('string user = "mcsmk" + suffix', helper)
        self.assertIn(r'string stage = @"C:\mcu-" + suffix', helper)
        self.assertIn(r'stage + @"\run.cmd"', helper)
        self.assertIn('Desktop = ""', helper)
        self.assertIn('LogonUserW(user, ".", password, LOGON32_LOGON_INTERACTIVE', helper)
        self.assertIn("CreateProcessAsUserW(token, cmd, command, IntPtr.Zero, IntPtr.Zero, false,", helper)
        self.assertIn("CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW, environment, stage", helper)
        self.assertNotIn("BREAKAWAY", helper)
        self.assertNotIn("LoadUserProfile", helper)

    def test_standard_account_launch_does_not_load_a_profile_on_modern_windows(self):
        text = (CI / "run-windows-unprivileged.ps1").read_text(encoding="utf-8")
        self.assertIn("$useScheduledTask = [Environment]::OSVersion.Version -lt [Version]'6.2'", text)
        _, policy, launch = text.split("    if ($useScheduledTask) {")
        self.assertIn("secedit /configure (grant)", policy.split("\n    }", 1)[0])
        scheduled, direct = launch.split("\n    } else {", 1)
        self.assertIn("schtasks /run", scheduled)
        self.assertIn("$start.LoadUserProfile = $false", direct)
        self.assertIn("$start.UseShellExecute = $false", direct)
        self.assertIn("$start.EnvironmentVariables.Clear()", direct)
        self.assertIn("$start.EnvironmentVariables['USERNAME'] = $userName", direct)
        self.assertIn("$process.WaitForExit(300000)", direct)
        self.assertIn("'/PID', $process.Id", direct)
        self.assertIn("$process.Dispose()", direct)
        self.assertIn("$secret.Dispose()", direct)
        self.assertIn("exit /b %rc%", text)
        self.assertIn("$launcherExit -ne $rc", direct)

    def test_windows_unprivileged_script_cleanup_checks(self):
        text = (CI / "run-windows-unprivileged.ps1").read_text(encoding="utf-8")
        self.assertIn("still exists after cleanup", text)
        self.assertIn("cleanupFailed", text)
        self.assertIn("-EnvPrefix", text)
        self.assertIn("-MinPassed", text)
        self.assertNotIn("Set-Acl -LiteralPath", text)
        self.assertEqual(text.count("icacls.exe"), 1)
        self.assertIn("icacls.exe' @($target, '/setowner'", text)
        self.assertIn("Win32_UserProfile", text)
        self.assertIn("Remove-CimInstance", text)
        self.assertIn("$timer.Elapsed.TotalSeconds -ge 90", text)
        self.assertIn("$item.LocalPath -ne $path", text)
        self.assertIn("$item.Special -ne $false", text)
        self.assertIn("$unregistered -and $observed -and $directory", text)
        self.assertIn("[System.IO.FileAttributes]::ReparsePoint", text)
        self.assertIn("$unregistered -and (-not $directory)", text)
        self.assertIn("Assert-Fixture $stickyDir", text)
        self.assertIn("_UNPRIV_SID", text)
        self.assertIn("panicked at", text)
        self.assertIn("Set-ExactDirAcl", text)
        self.assertIn("Set-ExactFileAcl", text)
        self.assertIn("-extraAllowSid 'S-1-5-32-545'", text)
        self.assertIn("Set-Acl -Path $path -AclObject $acl", text)
        self.assertIn("exit $exitCode", text)
        self.assertIn("^test result: FAILED\\.", text)


if __name__ == "__main__":
    unittest.main()
