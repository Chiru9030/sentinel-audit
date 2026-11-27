"""Core veto-gate and anti-toy / anti-lie unit tests for Sentinel Audit."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sentinel_audit.models import Verdict
from sentinel_audit.scorer import audit_project


class AuditorCoreTests(unittest.TestCase):
    def test_rejects_college_toy_mock_script_and_inflated_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ids.py").write_text(
                "import numpy as np\n"
                "def generate_mock_traffic():\n"
                "    return np.random.normal(0, 1, (10, 3))\n"
                "if __name__ == '__main__':\n"
                "    print(generate_mock_traffic())\n",
                encoding="utf-8",
            )
            readme_lines = ["# Enterprise IDS", "Uses Docker, Kubernetes, PostgreSQL, Redis, JWT, and pytest."] + [
                f"Documentation line {i}" for i in range(90)
            ]
            (root / "README.md").write_text("\n".join(readme_lines), encoding="utf-8")

            report = audit_project(str(root), project_name="toy-ids", run_exec=False)

            self.assertFalse(report.v1_ready)
            self.assertEqual(report.verdict, Verdict.COLLEGE_TOY_OR_STUB)
            rules = {f.rule_id for f in report.findings}
            self.assertIn("CONT-TOY-SCALE", rules)
            self.assertIn("CONT-MOCK-RUNTIME", rules)
            self.assertIn("DOC-CLAIM-MISMATCH", rules)
            self.assertIn("DOC-INFLATED-README", rules)
            self.assertIn("TEST-ZERO-TESTS", rules)

            failed_ids = {g.gate_id for g in report.veto_gates if not g.passed}
            self.assertTrue({"VETO-02", "VETO-03", "VETO-04", "VETO-07"}.issubset(failed_ids))

    def test_rejects_sham_test_file_with_zero_assertions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "app"
            tests = root / "tests"
            pkg.mkdir()
            tests.mkdir()
            for i in range(2):
                lines = [f"def fn_{i}_{j}(x: int) -> int:\n    return x + {j}\n" for j in range(45)]
                (pkg / f"mod_{i}.py").write_text("\n".join(lines), encoding="utf-8")
            (tests / "test_sham.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_noop(self):\n        x = 1 + 1\n",
                encoding="utf-8",
            )
            report = audit_project(str(root), project_name="sham-tests", run_exec=True)
            self.assertFalse(report.v1_ready)
            rules = {f.rule_id for f in report.findings}
            self.assertIn("TEST-NO-ASSERTIONS", rules)

    def test_detects_broken_markdown_links_and_undocumented_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "config.py").write_text("import os\nAPI_KEY = os.getenv('CUSTOM_GEMINI_KEY')\n", encoding="utf-8")
            (root / ".env.example").write_text("OTHER_VAR=1\n", encoding="utf-8")
            (root / "README.md").write_text("# App\nSee [Arch](docs/MISSING.md)\n" + ("Line\n" * 40), encoding="utf-8")

            report = audit_project(str(root), project_name="bad-links", run_exec=False)
            rules = {f.rule_id for f in report.findings}
            self.assertIn("DOC-BROKEN-LINK", rules)
            self.assertIn("INFRA-ENV-UNDOCUMENTED", rules)


if __name__ == "__main__":
    unittest.main()
