"""Security hygiene, secret leak detection, tracked artifact check, and SAST analyzer."""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path

from .models import Finding, ProjectInventory, Severity

SENSITIVE_FILENAME_RE = re.compile(
    r"(^|/)(?:\.env(?:\.local|\.production|\.development)?|.*\.pem|.*\.key|secret\.key|id_rsa|id_ed25519|client_secrets\.json|service[-_]?account.*\.json)$",
    re.IGNORECASE,
)
JUNK_TRACKED_RE = re.compile(
    r"(^|/)(?:node_modules/|\.venv/|venv/|__pycache__/|\.next/|\.DS_Store$|.*\.pyc$)"
)

SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("SEC-LEAK-GCP", re.compile("AIza" + r"[0-9A-Za-z_-]{35}"), "Google / Gemini API key detected in repository"),
    ("SEC-LEAK-OPENAI", re.compile(r"\bsk-(?:proj-|live-)?[A-Za-z0-9_-]{24,}\b"), "OpenAI / Stripe secret key detected"),
    ("SEC-LEAK-GH", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b"), "GitHub personal/OAuth token detected"),
    ("SEC-LEAK-AWS", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS IAM access key ID detected"),
    (
        "SEC-LEAK-DB-URI",
        re.compile(r"""(?:postgres|postgresql|mongodb(?:\+srv)?|mysql|redis)://[^:\s'"`]+:[^@\s'"`<>{}$]{4,}@[a-zA-Z0-9.-]+"""),
        "Database URI with embedded credentials detected",
    ),
    ("SEC-LEAK-PRIVKEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "Private cryptographic key detected"),
]

HARDCODED_FALLBACK_SECRET_RE = re.compile(
    r"""(?:JWT_SECRET|SESSION_SECRET|SECRET_KEY|APP_SECRET)\s*['"]?\s*(?:\|\||\?\?|=|,|\)?\s*\bor\b)\s*['"][^'"]{3,}['"]""",
    re.IGNORECASE,
)

PLACEHOLDER_VALUE_RE = re.compile(r"(?:your_|<your|changeme|example\.com|example\.invalid|placeholder|user:pass@)", re.IGNORECASE)
DANGEROUS_PY_CALLS = {
    "eval",
    "exec",
    "os.system",
    "os.popen",
    "pickle.loads",
    "pickle.load",
    "marshal.loads",
}
SUBPROCESS_FUNCS = {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call", "subprocess.check_output"}


def _is_dynamic_sql_expr(expr: ast.AST) -> bool:
    if isinstance(expr, (ast.JoinedStr, ast.BinOp)):
        return True
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
        return True
    return False


def _python_sast(fp: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        source = fp.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(source, filename=rel)
    except (SyntaxError, OSError):
        return findings

    aliases: dict[str, str] = {}
    for stmt in ast.walk(tree):
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                local = alias.asname or alias.name
                aliases[local] = alias.name
        elif isinstance(stmt, ast.ImportFrom) and stmt.module:
            for alias in stmt.names:
                local = alias.asname or alias.name
                aliases[local] = f"{stmt.module}.{alias.name}"

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            func_name = ""
            attr_name = ""
            if isinstance(func, ast.Name):
                func_name = aliases.get(func.id, func.id)
            elif isinstance(func, ast.Attribute):
                attr_name = func.attr
                if isinstance(func.value, ast.Name):
                    mod = aliases.get(func.value.id, func.value.id)
                    func_name = f"{mod}.{func.attr}"

            # Dangerous code execution
            if func_name in DANGEROUS_PY_CALLS:
                findings.append(
                    Finding(
                        rule_id="SEC-PY-DANGEROUS-CALL",
                        pillar="Code Quality & Security",
                        severity=Severity.HIGH if func_name in ("os.system", "os.popen") else Severity.CRITICAL,
                        title=f"Dangerous Dynamic Execution `{func_name}()`",
                        message=f"Unsafe call to `{func_name}()` risks remote code execution / deserialization exploits.",
                        file_path=rel,
                        line_number=node.lineno,
                        remediation="Use safe alternatives (`ast.literal_eval`, `subprocess.run` with arg list, JSON).",
                    )
                )

            # yaml.load without SafeLoader or yaml.unsafe_load
            if func_name == "yaml.unsafe_load":
                findings.append(
                    Finding(
                        rule_id="SEC-PY-YAML-UNSAFE",
                        pillar="Code Quality & Security",
                        severity=Severity.CRITICAL,
                        title="Unsafe `yaml.unsafe_load()`",
                        message="Calling `yaml.unsafe_load()` permits arbitrary Python object instantiation.",
                        file_path=rel,
                        line_number=node.lineno,
                        remediation="Use `yaml.safe_load()` instead.",
                    )
                )
            elif func_name == "yaml.load":
                has_safe = any(
                    kw.arg == "Loader" and "SafeLoader" in ast.dump(kw.value)
                    for kw in node.keywords
                )
                if not has_safe:
                    findings.append(
                        Finding(
                            rule_id="SEC-PY-YAML-UNSAFE",
                            pillar="Code Quality & Security",
                            severity=Severity.HIGH,
                            title="Unsafe `yaml.load()` Without SafeLoader",
                            message="Calling `yaml.load()` without `SafeLoader` permits arbitrary Python object execution.",
                            file_path=rel,
                            line_number=node.lineno,
                            remediation="Use `yaml.safe_load()` instead.",
                        )
                    )

            # subprocess shell=True (including aliased `from subprocess import run`)
            if (func_name.startswith("subprocess.") or func_name in SUBPROCESS_FUNCS) and any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            ):
                findings.append(
                    Finding(
                        rule_id="SEC-PY-SHELL-INJECTION",
                        pillar="Code Quality & Security",
                        severity=Severity.CRITICAL,
                        title="Subprocess Invoked With `shell=True`",
                        message="Invoking subprocess with `shell=True` risks command injection.",
                        file_path=rel,
                        line_number=node.lineno,
                        remediation="Pass an argument list with `shell=False`.",
                    )
                )

            # verify=False TLS bypass
            if any(
                kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                for kw in node.keywords
            ):
                findings.append(
                    Finding(
                        rule_id="SEC-TLS-BYPASS",
                        pillar="Code Quality & Security",
                        severity=Severity.HIGH,
                        title="TLS Certificate Verification Disabled (`verify=False`)",
                        message="Disabling TLS verification exposes traffic to MITM interception.",
                        file_path=rel,
                        line_number=node.lineno,
                        remediation="Remove `verify=False` and configure trusted CA bundle.",
                    )
                )

            # SQL string formatting / f-strings / .format() in .execute(...) (positional or sql= keyword)
            if attr_name in ("execute", "executemany"):
                sql_expr = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg in ("sql", "statement", "query")), None)
                if sql_expr is not None and _is_dynamic_sql_expr(sql_expr):
                    findings.append(
                        Finding(
                            rule_id="SEC-PY-SQLI",
                            pillar="Code Quality & Security",
                            severity=Severity.CRITICAL,
                            title="Potential SQL Injection in `.execute()`",
                            message="SQL query constructed dynamically via string formatting/concatenation.",
                            file_path=rel,
                            line_number=node.lineno,
                            remediation="Use parameterized query bindings (`?` or `%s` tuples).",
                        )
                    )

            # Flask debug=True hardcoded
            if attr_name == "run" and any(
                kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            ):
                findings.append(
                    Finding(
                        rule_id="SEC-FLASK-DEBUG",
                        pillar="Code Quality & Security",
                        severity=Severity.HIGH,
                        title="Flask Server Started With Hardcoded `debug=True`",
                        message="Werkzeug interactive debugger exposed when `debug=True` is hardcoded.",
                        file_path=rel,
                        line_number=node.lineno,
                        remediation="Drive debug flag solely via environment variable defaulting to False.",
                    )
                )

    return findings


def _js_ts_sast(lines: list[str], rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(lines, 1):
        s = line.strip()
        if s.startswith(("//", "*")):
            continue
        if re.search(r"\b(?:eval|new\s+Function)\s*\(", s):
            findings.append(
                Finding(
                    rule_id="SEC-JS-EVAL",
                    pillar="Code Quality & Security",
                    severity=Severity.CRITICAL,
                    title="Unsafe Dynamic JS Evaluation",
                    message=f"Found `eval()` or `new Function()`: `{s[:80]}`",
                    file_path=rel,
                    line_number=idx,
                    remediation="Remove dynamic code evaluation.",
                )
            )
        if ".innerHTML" in s or "dangerouslySetInnerHTML" in s:
            findings.append(
                Finding(
                    rule_id="SEC-JS-XSS",
                    pillar="Code Quality & Security",
                    severity=Severity.HIGH,
                    title="Potential DOM XSS Sink",
                    message=f"Direct HTML injection sink (`innerHTML`/`dangerouslySetInnerHTML`): `{s[:80]}`",
                    file_path=rel,
                    line_number=idx,
                    remediation="Use `textContent` / React JSX escaping or DOMPurify sanitization.",
                )
            )
        if re.search(r"cors\s*\(\s*\)", s):
            findings.append(
                Finding(
                    rule_id="SEC-CORS-WILDCARD",
                    pillar="Code Quality & Security",
                    severity=Severity.MEDIUM,
                    title="Unrestricted CORS Middleware (`cors()`)",
                    message="Permits cross-origin requests from any origin by default.",
                    file_path=rel,
                    line_number=idx,
                    remediation="Configure `ALLOWED_ORIGINS` allowlist in `cors({ origin: ... })`.",
                )
            )
    return findings


def _go_sast(lines: list[str], rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(lines, 1):
        s = line.strip()
        if s.startswith("//"):
            continue
        if "InsecureSkipVerify: true" in s:
            findings.append(
                Finding(
                    rule_id="SEC-GO-TLS-BYPASS",
                    pillar="Code Quality & Security",
                    severity=Severity.CRITICAL,
                    title="TLS Verification Disabled in Go",
                    message="`InsecureSkipVerify: true` disables certificate validation.",
                    file_path=rel,
                    line_number=idx,
                    remediation="Enforce strict TLS certificate verification.",
                )
            )
        if re.search(r'\.(?:Query|Exec)(?:Context)?\s*\(\s*.*fmt\.Sprintf', s):
            findings.append(
                Finding(
                    rule_id="SEC-GO-SQLI",
                    pillar="Code Quality & Security",
                    severity=Severity.CRITICAL,
                    title="Potential Go SQL Injection via `fmt.Sprintf`",
                    message=f"Query built via `fmt.Sprintf`: `{s[:80]}`",
                    file_path=rel,
                    line_number=idx,
                    remediation="Use parameterized `$1`/`?` query arguments.",
                )
            )
    return findings


def audit_security(inv: ProjectInventory) -> list[Finding]:
    findings: list[Finding] = []
    root = Path(inv.root_path)

    # 1. Tracked sensitive / junk artifact scan via git
    for tracked in inv.tracked_files:
        if SENSITIVE_FILENAME_RE.search(tracked):
            findings.append(
                Finding(
                    rule_id="SEC-TRACKED-SECRET-FILE",
                    pillar="Code Quality & Security",
                    severity=Severity.CRITICAL,
                    title="Sensitive Credential File Tracked in Git",
                    message=f"Tracked file `{tracked}` may expose live secrets or private keys.",
                    file_path=tracked,
                    remediation="Remove from git (`git rm --cached`), rotate credentials, and add to `.gitignore`.",
                )
            )
        elif JUNK_TRACKED_RE.search(tracked):
            findings.append(
                Finding(
                    rule_id="SEC-TRACKED-JUNK",
                    pillar="Code Quality & Security",
                    severity=Severity.HIGH,
                    title="Build/Environment Artifact Tracked in Git",
                    message=f"Tracked generated/OS file `{tracked}` pollutes repository.",
                    file_path=tracked,
                    remediation="Untrack generated files (`node_modules`, `.venv`, `__pycache__`, `.DS_Store`) and ignore in `.gitignore`.",
                )
            )

    # 2. Scan source, config, notebook, and doc files for hardcoded secrets
    extra_secret_files: list[str] = []
    skip_scan_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", ".next", "dist", "build"}
    for dp, dirnames, fnames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_scan_dirs]
        for fn in fnames:
            if fn.endswith((".json", ".yaml", ".yml", ".toml", ".ipynb", ".md")) or (fn.startswith(".env") and not fn.endswith(".example")):
                if fn in ("package-lock.json", "tsconfig.tsbuildinfo"):
                    continue
                rel_extra = str((Path(dp) / fn).relative_to(root))
                if (Path(dp) / fn).stat().st_size <= 512_000:
                    extra_secret_files.append(rel_extra)

    scan_candidates = list(dict.fromkeys(inv.source_files + inv.infra_files + extra_secret_files))
    for rel in scan_candidates:
        fp = root / rel
        if not fp.exists() or fp.name.endswith(".example"):
            continue
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        lines = text.splitlines()

        for idx, line in enumerate(lines, 1):
            for rule_id, pat, msg in SECRET_PATTERNS:
                m = pat.search(line)
                if m and not PLACEHOLDER_VALUE_RE.search(m.group(0)):
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            pillar="Code Quality & Security",
                            severity=Severity.CRITICAL,
                            title="Hardcoded Secret / Credential Leak",
                            message=msg,
                            file_path=rel,
                            line_number=idx,
                            remediation="Revoke exposed key, load from `.env` / Secret Manager, and scrub git history.",
                        )
                    )

            m_fb = HARDCODED_FALLBACK_SECRET_RE.search(line)
            if m_fb and not PLACEHOLDER_VALUE_RE.search(m_fb.group(0)):
                findings.append(
                    Finding(
                        rule_id="SEC-HARDCODED-SECRET",
                        pillar="Code Quality & Security",
                        severity=Severity.HIGH,
                        title="Hardcoded Signing/Session Secret",
                        message="Hardcoded secret or fallback secret string in source/config.",
                        file_path=rel,
                        line_number=idx,
                        remediation="Generate CSPRNG secret at runtime via environment variable without fallback literals.",
                    )
                )

        # Language-specific SAST checks on source files
        if rel in inv.source_files:
            if rel.endswith(".py"):
                findings.extend(_python_sast(fp, rel))
            elif rel.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs")) and not rel.endswith(".min.js"):
                findings.extend(_js_ts_sast(lines, rel))
            elif rel.endswith(".go"):
                findings.extend(_go_sast(lines, rel))

    return findings
