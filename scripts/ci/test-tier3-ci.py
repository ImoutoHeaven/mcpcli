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


class Tier3Tests(unittest.TestCase):
    def test_prebuilt_runs_unit_and_integration_and_excludes_unprivileged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp, "mcpcli")
            root.mkdir(parents=True)
            artifacts = []
            for kind, stem in (("lib", "mcpcli"), ("test", "protocol"), ("test", "unprivileged")):
                exe = root / (stem + "-abc")
                if stem == "unprivileged":
                    exe.write_text("#!/bin/sh\necho 'should not run'\nexit 1\n")
                else:
                    exe.write_text("#!/bin/sh\necho 'test result: ok. 1 passed; 0 failed;'\n")
                exe.chmod(0o755)
                artifacts.append(json.dumps({
                    "reason": "compiler-artifact",
                    "target": {"kind": [kind]},
                    "profile": {"test": True},
                    "executable": str(exe),
                }))
            artifacts.append(json.dumps({"reason": "build-finished", "success": True}))
            manifest = root / "artifacts.jsonl"
            manifest.write_text("\n".join(artifacts) + "\n")
            command = [sys.executable, str(CI / "run-tests.py"), "--prebuilt", str(manifest)]
            res = subprocess.run(command, cwd=root, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

            # Fails when unit or integration tests pass zero tests
            (root / "protocol-abc").write_text("#!/bin/sh\necho 'test result: ok. 0 passed; 0 failed;'\n")
            bad = subprocess.run(command, cwd=root, capture_output=True, text=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("nonzero unit and integration tests", bad.stdout + bad.stderr)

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
            "kernel": "3.10.0-1160.80.1.el7.x86_64",
            "selinux": "Enforcing",
            "df": "Filesystem Type 1K-blocks Used Available Use% Mounted on\n/dev/vda1 xfs 10474496 1 1 1% /",
            "bash": "GNU bash, version 4.2.46(2)-release",
            "locales": "C\nPOSIX\nen_US.utf8",
        }
        self.assertEqual(runner.validate_guest_env(valid), [])
        self.assertTrue(runner.validate_guest_env(dict(valid, selinux="Permissive")))
        self.assertTrue(runner.validate_guest_env(dict(valid, kernel="6.8.0")))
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

    def test_win7_guest_script_includes_unprivileged_and_py37(self):
        runner = _load_module("run-win7-kvm-suite.py", "run_win7_kvm_suite")
        manifest = {
            "workspace": r"D:\a\mcpcli\mcpcli",
            "executables": [
                {"rel_path": "target/debug/deps/mcpcli-1111.exe", "kind": ["lib"]},
                {"rel_path": "target/debug/deps/protocol-2222.exe", "kind": ["test"]},
                {"rel_path": "target/debug/deps/unprivileged-3333.exe", "kind": ["test"]},
            ],
        }
        script = runner.build_guest_script(manifest)
        self.assertIn("run-windows-unprivileged.ps1", script)
        self.assertIn("MCPCLI_TEST_WORKSPACE", script)
        self.assertIn("MCPCLI_TEST_PYTHON", script)
        self.assertIn("PYTHONUTF8", script)
        self.assertIn("PYTHONIOENCODING", script)
        self.assertIn("py37", script)
        self.assertNotIn("py38", script)
        self.assertIn("import raw_semantics, http.server, socket;", script)
        self.assertNotIn("import raw_semantics, ssl, http.server;", script)
        self.assertIn(r"target\release\mcpcli.exe", script)
        self.assertIn("unprivileged-3333.exe", script)
        self.assertIn("$ErrorActionPreference = 'Stop'", script)
        self.assertIn("[System.IO.Directory]::SetAccessControl($ciTmp, $tmpAcl)", script)
        self.assertIn("^PASS: unprivileged Windows contract tests passed", script)
        self.assertIn("^test result: FAILED\\.", script)
        self.assertIn("ci-smoke.log", script)

        with self.assertRaises(SystemExit):
            runner.build_guest_script({
                "workspace": r"D:\a\mcpcli\mcpcli",
                "executables": [{"rel_path": "target/debug/deps/mcpcli-1111.exe", "kind": ["lib"]}],
            })

    def test_unix_unprivileged_script_bash_syntax_and_cleanup(self):
        script = CI / "run-unix-unprivileged.sh"
        res = subprocess.run(["bash", "-n", str(script)], text=True, capture_output=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        text = script.read_text(encoding="utf-8")
        self.assertIn("still exists after cleanup", text)
        self.assertIn("MIN_PASSED", text)

    def test_windows_unprivileged_script_cleanup_checks(self):
        text = (CI / "run-windows-unprivileged.ps1").read_text(encoding="utf-8")
        self.assertIn("still exists after cleanup", text)
        self.assertIn("cleanupFailed", text)
        self.assertIn("-EnvPrefix", text)
        self.assertIn("-MinPassed", text)
        self.assertNotIn("Set-Acl -LiteralPath", text)
        self.assertNotIn("icacls.exe", text)
        self.assertIn("Set-ExactDirAcl", text)
        self.assertIn("Set-ExactFileAcl", text)
        self.assertIn("-extraAllowSid 'S-1-5-32-545'", text)
        self.assertIn("Set-Acl -Path $path -AclObject $acl", text)
        self.assertIn("exit $exitCode", text)
        self.assertIn("^test result: FAILED\\.", text)


if __name__ == "__main__":
    unittest.main()
