"""End-to-end fixture, CLI strict gating, and self-audit tests."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sentinel_audit.cli import main as cli_main
from sentinel_audit.models import Verdict
from sentinel_audit.scorer import audit_project


class CliAndFixtureTests(unittest.TestCase):
    def _create_compliant_project(self, root: Path) -> None:
        (root / ".gitignore").write_text(".env\n__pycache__/\n.venv/\n", encoding="utf-8")
        (root / ".dockerignore").write_text(".git\n.env\n__pycache__\n", encoding="utf-8")
        (root / ".env.example").write_text("APP_ENV=production\nJWT_SECRET=replace_with_32byte_random\n", encoding="utf-8")
        (root / "requirements.txt").write_text("pydantic>=2.0.0\n", encoding="utf-8")
        (root / "Dockerfile").write_text(
            "FROM python:3.11.9-slim\nWORKDIR /app\nRUN useradd -m appuser\nCOPY . .\nUSER appuser\nCMD [\"python3\", \"-m\", \"app\"]\n",
            encoding="utf-8",
        )
        (root / "docker-compose.yml").write_text(
            "services:\n  engine:\n    build: .\n    restart: unless-stopped\n",
            encoding="utf-8",
        )
        k8s = root / "k8s"
        k8s.mkdir()
        (k8s / "job.yaml").write_text(
            "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: clean-worker\n"
            "spec:\n  schedule: '0 * * * *'\n  jobTemplate:\n    spec:\n      template:\n        spec:\n"
            "          restartPolicy: OnFailure\n          securityContext:\n            runAsNonRoot: true\n"
            "          containers:\n            - name: worker\n              image: worker:v1.0.0\n"
            "              resources:\n                requests:\n                  cpu: 100m\n                  memory: 128Mi\n"
            "                limits:\n                  cpu: 250m\n                  memory: 256Mi\n",
            encoding="utf-8",
        )
        wf = root / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "ci.yml").write_text("name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n", encoding="utf-8")
        vm = root / "deploy" / "vm"
        vm.mkdir(parents=True)
        (vm / "provision.sh").write_text("#!/usr/bin/env bash\nset -euo pipefail\necho ok\n", encoding="utf-8")

        core = root / "core"
        api = root / "api"
        tests = root / "tests"
        core.mkdir()
        api.mkdir()
        tests.mkdir()
        (core / "__init__.py").write_text("", encoding="utf-8")
        (api / "__init__.py").write_text("", encoding="utf-8")

        core_lines = [
            "import logging",
            "import os",
            "import sqlite3",
            "logger = logging.getLogger(__name__)",
            "def get_mode() -> str:",
            "    return os.getenv('APP_ENV', 'development')",
            "def init_db(db_path: str) -> sqlite3.Connection:",
            "    conn = sqlite3.connect(db_path)",
            "    conn.execute('CREATE TABLE IF NOT EXISTS records (id INTEGER PRIMARY KEY, val TEXT)')",
            "    return conn",
        ] + [f"def compute_metric_{i}(x: int) -> int:\n    return x * {i + 2} + 1" for i in range(42)]
        (core / "engine.py").write_text("\n".join(core_lines), encoding="utf-8")

        api_lines = [
            "import logging",
            "logger = logging.getLogger(__name__)",
            "def handle_health() -> dict:",
            "    return {'status': 'ok'}",
        ] + [f"def validate_step_{i}(payload: dict) -> bool:\n    return isinstance(payload, dict) and 'id' in payload" for i in range(42)]
        (api / "handlers.py").write_text("\n".join(api_lines), encoding="utf-8")

        (tests / "test_engine.py").write_text(
            "import unittest\n"
            "from core.engine import compute_metric_0, init_db\n"
            "class EngineTest(unittest.TestCase):\n"
            "    def test_metric_and_db(self):\n"
            "        self.assertEqual(compute_metric_0(5), 11)\n"
            "        conn = init_db(':memory:')\n"
            "        self.assertIsNotNone(conn)\n",
            encoding="utf-8",
        )
        readme = [
            "# Clean Worker Engine",
            "## Architecture",
            "Modular `core/` and `api/` packages backed by SQLite.",
            "## Setup",
            "Copy `.env.example` and install `requirements.txt`.",
            "## Testing",
            "Run `python3 -m unittest discover -s tests -v`.",
            "## Deployment",
            "Includes Dockerfile, docker-compose, Kubernetes `k8s/`, and VM provisioning.",
        ] + [f"Detail line {i}" for i in range(32)]
        (root / "README.md").write_text("\n".join(readme), encoding="utf-8")

    def test_compliant_fixture_passes_all_veto_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_compliant_project(root)
            out_json = root / "out.json"
            out_html = root / "out.html"

            exit_code = cli_main([
                "audit",
                str(root),
                "--name",
                "compliant-worker",
                "--strict",
                "--json-out",
                str(out_json),
                "--html-out",
                str(out_html),
            ])
            self.assertEqual(exit_code, 0)
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(payload["v1_ready"])
            self.assertEqual(payload["verdict"], Verdict.PRODUCTION_V1_READY.value)
            self.assertGreaterEqual(payload["overall_score"], 95.0)
            self.assertIn("AUDIT_DATA", out_html.read_text(encoding="utf-8"))

    def test_auditor_passes_static_self_audit(self) -> None:
        project_root = Path(__file__).resolve().parent.parent
        # run_exec=False prevents recursive unittest invocation while verifying all static/infra/doc/security gates
        report = audit_project(str(project_root), project_name="sentinel-audit", run_exec=False)
        crit_high = [f for f in report.findings if f.severity.value in ("CRITICAL", "HIGH")]
        self.assertEqual(crit_high, [], f"Unexpected high/critical findings in self: {crit_high}")

    def test_cli_rejects_missing_path_detects_unittest_skip_and_escapes_html(self) -> None:
        self.assertEqual(cli_main(["audit", "/tmp/nonexistent_sentinel_dir_99999"]), 2)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tests_dir = root / "tests"
            tests_dir.mkdir()
            (tests_dir / "test_skip.py").write_text(
                "import unittest\n"
                "class SkipTest(unittest.TestCase):\n"
                "    @unittest.skip('skipped deliberately')\n"
                "    def test_skipped(self):\n"
                "        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            (root / "app.py").write_text("import pandas as pd\nprint(pd.__name__)\n", encoding="utf-8")
            (root / "README.md").write_text("# <!-- <script>alert(1)</script> -->\nArchitecture\nSetup\nTesting\nDocker\n", encoding="utf-8")
            out_html = root / "dash.html"
            out_json = root / "dash.json"
            rc = cli_main([
                "audit",
                str(root),
                "--name",
                "bad<!-- <script>alert(1)</script> -->",
                "--strict",
                "--json-out",
                str(out_json),
                "--html-out",
                str(out_html),
            ])
            self.assertEqual(rc, 2)
            html_txt = out_html.read_text(encoding="utf-8")
            self.assertNotIn("<!-- <script>", html_txt)
            self.assertIn("\\u003cscript\\u003e", html_txt)
            rules = {f["rule_id"] for f in json.loads(out_json.read_text(encoding="utf-8"))["findings"]}
            self.assertIn("TEST-SKIPPED", rules)


if __name__ == "__main__":
    unittest.main()
