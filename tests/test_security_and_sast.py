"""Security, SAST, secret detection, and infrastructure validation tests."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sentinel_audit.discovery import discover_project
from sentinel_audit.infra_auditor import audit_infrastructure
from sentinel_audit.security_auditor import audit_security


class SecurityAndInfraTests(unittest.TestCase):
    def test_python_sast_catches_sqli_eval_tls_bypass_and_shell_true(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = root / "vuln.py"
            app.write_text(
                "import subprocess, requests\n"
                "def bad(cursor, uid, cmd, expr):\n"
                "    cursor.execute(f'SELECT * FROM users WHERE id={uid}')\n"
                "    subprocess.run(cmd, shell=True)\n"
                "    requests.get('https://example.com', verify=False)\n"
                "    return eval(expr)\n",
                encoding="utf-8",
            )
            inv = discover_project(root, "vuln-py")
            findings = audit_security(inv)
            rules = {f.rule_id for f in findings}
            self.assertIn("SEC-PY-SQLI", rules)
            self.assertIn("SEC-PY-SHELL-INJECTION", rules)
            self.assertIn("SEC-TLS-BYPASS", rules)
            self.assertIn("SEC-PY-DANGEROUS-CALL", rules)

    def test_secret_scanner_flags_embedded_db_credentials_and_api_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_gcp = "AIza" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345678"
            (root / "cfg.py").write_text(
                f"KEY = '{fake_gcp}'\n"
                "DB = 'postgresql://prodadmin:SuperSecretPass99@db.prod.internal:5432/app'\n",
                encoding="utf-8",
            )
            inv = discover_project(root, "secret-leak")
            findings = audit_security(inv)
            rules = {f.rule_id for f in findings}
            self.assertIn("SEC-LEAK-GCP", rules)
            self.assertIn("SEC-LEAK-DB-URI", rules)

    def test_k8s_auditor_flags_missing_resources_probes_and_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            k8s = root / "k8s"
            k8s.mkdir()
            (k8s / "deploy.yaml").write_text(
                "apiVersion: apps/v1\n"
                "kind: Deployment\n"
                "metadata:\n"
                "  name: bad-app\n"
                "spec:\n"
                "  template:\n"
                "    spec:\n"
                "      containers:\n"
                "        - name: web\n"
                "          image: myrepo/web:latest\n",
                encoding="utf-8",
            )
            (root / ".gitignore").write_text(".env\n", encoding="utf-8")
            (root / ".dockerignore").write_text(".env\n", encoding="utf-8")
            (root / "Dockerfile").write_text("FROM python:3.11-slim\nCOPY . .\n", encoding="utf-8")
            inv = discover_project(root, "k8s-bad")
            findings, _ = audit_infrastructure(inv)
            rules = {f.rule_id for f in findings}
            self.assertIn("INFRA-K8S-NO-RESOURCES", rules)
            self.assertIn("INFRA-K8S-NO-PROBES", rules)
            self.assertIn("INFRA-K8S-ROOT", rules)
            self.assertIn("INFRA-K8S-LATEST", rules)
            self.assertIn("INFRA-DOCKER-ROOT", rules)

    def test_sast_catches_aliased_subprocess_format_sqli_fallback_secrets_and_json_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                "import os, yaml\n"
                "from subprocess import run as exec_run\n"
                "SECRET_KEY = os.getenv('SECRET_KEY', 'hardcoded_fallback_999')\n"
                "def risky(cur, u, cmd, yml):\n"
                "    exec_run(cmd, shell=True)\n"
                "    os.popen(cmd)\n"
                "    yaml.unsafe_load(yml)\n"
                "    cur.execute('SELECT * FROM t WHERE u={}'.format(u))\n",
                encoding="utf-8",
            )
            (root / "cfg.json").write_text(
                '{"gcp": "AIza' + 'XyZaBcDeFgHiJkLmNoPqRsTuVwXyZ01234567"}\n',
                encoding="utf-8",
            )
            (root / "auth.js").write_text(
                "const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-literal';\n",
                encoding="utf-8",
            )
            inv = discover_project(root, "scalable-api")
            self.assertEqual(inv.project_kind.value, "cli_or_engine")
            findings = audit_security(inv)
            rules = {f.rule_id for f in findings}
            self.assertIn("SEC-PY-SHELL-INJECTION", rules)
            self.assertIn("SEC-PY-DANGEROUS-CALL", rules)
            self.assertIn("SEC-PY-YAML-UNSAFE", rules)
            self.assertIn("SEC-PY-SQLI", rules)
            self.assertIn("SEC-LEAK-GCP", rules)
            self.assertIn("SEC-HARDCODED-SECRET", rules)


if __name__ == "__main__":
    unittest.main()
