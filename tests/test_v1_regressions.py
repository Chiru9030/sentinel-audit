"""Regression tests for Sentinel Audit V1 packaging, CLI, security, discovery, and runtime fixes."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from sentinel_audit.cli import _sync_github_repos
from sentinel_audit.discovery import discover_project
from sentinel_audit.models import ProjectKind
from sentinel_audit.runtime_auditor import audit_runtime
from sentinel_audit.security_auditor import audit_security


class SentinelV1RegressionsTest(unittest.TestCase):
    def test_pyproject_declares_packages_and_html_package_data(self) -> None:
        pyproject_path = Path(__file__).resolve().parent.parent / "pyproject.toml"
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        setuptools_cfg = data.get("tool", {}).get("setuptools", {})
        self.assertEqual(setuptools_cfg.get("packages", {}).get("find", {}).get("include"), ["sentinel_audit*"])
        self.assertIn("templates/*.html", setuptools_cfg.get("package-data", {}).get("sentinel_audit", []))

    def test_python_comma_fallback_secret_detected_alone(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text(".env\n", encoding="utf-8")
            (root / "app.py").write_text(
                "import os\nSECRET_KEY = os.getenv('SECRET_KEY', 'unsafe_dev_secret_value')\n",
                encoding="utf-8",
            )
            inv = discover_project(root)
            findings = audit_security(inv)
            ids = {f.rule_id for f in findings}
            self.assertIn("SEC-HARDCODED-SECRET", ids)

    def test_discovery_word_boundaries_and_ignored_notebooks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Plain CLI/engine project with 'resilient' in name must NOT match 'sec'/'ids',
            # and notebooks inside ignored node_modules must NOT classify as coursework.
            cli_root = Path(tmp) / "resilient-payment-ledger-gateway"
            cli_root.mkdir()
            (cli_root / "server.ts").write_text("export function run() { return 1; }\n" * 5, encoding="utf-8")
            ignored_nb = cli_root / "node_modules" / "pkg"
            ignored_nb.mkdir(parents=True)
            (ignored_nb / "demo.ipynb").write_text("{}", encoding="utf-8")

            inv_cli = discover_project(cli_root)
            self.assertEqual(inv_cli.project_kind, ProjectKind.CLI_OR_ENGINE)
            self.assertNotEqual(inv_cli.project_kind, ProjectKind.SECURITY_TOOL)
            self.assertNotEqual(inv_cli.project_kind, ProjectKind.NOTEBOOK_OR_COURSEWORK)

            # Explicit security keyword token DOES classify as SECURITY_TOOL
            sec_root = Path(tmp) / "network-ids-sensor"
            sec_root.mkdir()
            (sec_root / "sensor.py").write_text("def scan():\n    return True\n", encoding="utf-8")
            inv_sec = discover_project(sec_root)
            self.assertEqual(inv_sec.project_kind, ProjectKind.SECURITY_TOOL)

    def test_runtime_compileall_succeeds_on_read_only_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "service.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
            os.chmod(root, stat.S_IRUSR | stat.S_IXUSR)
            try:
                inv = discover_project(root)
                findings, rt = audit_runtime(inv, run_exec=True)
                self.assertIn("python_compileall", rt.checks_executed)
                self.assertTrue(rt.compile_passed)
                self.assertFalse(any(f.rule_id == "BUILD-PY-COMPILE-FAIL" for f in findings))
            finally:
                os.chmod(root, stat.S_IRWXU)

    def test_sync_github_repos_gh_flag_order_and_rest_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache"
            calls: list[list[str]] = []

            def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(cmd)
                if os.path.basename(cmd[0]) == "gh":
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=json.dumps([
                            {"name": "demo-repo", "url": "https://github.com/Chiru9030/demo-repo.git", "isPrivate": False}
                        ]),
                        stderr="",
                    )
                target = Path(cmd[-1])
                target.mkdir(parents=True, exist_ok=True)
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch("sentinel_audit.cli.shutil.which", side_effect=lambda x: f"/usr/bin/{x}"), \
                 mock.patch("sentinel_audit.cli.subprocess.run", side_effect=fake_run):
                synced = _sync_github_repos("Chiru9030", cache)
                self.assertEqual([n for n, _ in synced], ["demo-repo"])
                gh_cmd = calls[0]
                self.assertNotEqual(gh_cmd[3], "--")
                self.assertEqual(gh_cmd[3], "Chiru9030")

            # Verify REST API fallback triggers cleanly when gh is unavailable
            def fake_run_git_only(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                target = Path(cmd[-1])
                target.mkdir(parents=True, exist_ok=True)
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            class FakeResp:
                def __enter__(self) -> "FakeResp":
                    return self

                def __exit__(self, *_args: object) -> None:
                    return None

                def read(self) -> bytes:
                    return json.dumps([
                        {"name": "rest-repo", "clone_url": "https://github.com/Chiru9030/rest-repo.git", "private": False}
                    ]).encode("utf-8")

            cache2 = Path(tmp) / "cache2"
            with mock.patch("sentinel_audit.cli.shutil.which", side_effect=lambda x: "/usr/bin/git" if x == "git" else None), \
                 mock.patch("sentinel_audit.cli.urllib.request.urlopen", return_value=FakeResp()), \
                 mock.patch("sentinel_audit.cli.subprocess.run", side_effect=fake_run_git_only):
                synced_rest = _sync_github_repos("Chiru9030", cache2)
                self.assertEqual([n for n, _ in synced_rest], ["rest-repo"])


if __name__ == "__main__":
    unittest.main()
