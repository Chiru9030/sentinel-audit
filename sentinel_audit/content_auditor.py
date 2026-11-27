"""Deep content, architecture, anti-stub, persistence, auth, and usability auditor."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from .models import Finding, ProjectInventory, ProjectKind, Severity

PLACEHOLDER_RE = re.compile(
    r"(?:#|//|/\*|\*)\s*(?:TODO|FIXME|XXX|HACK|WIP)\b|\b(?:COMING\s+SOON|PLACEHOLDER\s+TEXT|DUMMY\s+DATA)\b",
    re.IGNORECASE,
)
MOCK_FUNC_RE = re.compile(
    r"^\s*(?:async\s+)?(?:def|function|const)\s+(generate_mock\w*|mock_\w*|fake_\w*|dummy_\w*|simulate_\w*)\b",
    re.IGNORECASE,
)
SAMPLE_DATA_TOKENS = (
    "mock_data",
    "sample_data",
    "dummy_users",
    "fake_users",
    "in_memory_store",
    "use_mock",
    "fallbackStore",
    "memoryStore",
)
SAMPLE_DATA_RE = re.compile(r"\b(?:" + "|".join(SAMPLE_DATA_TOKENS) + r")\b", re.IGNORECASE)
NOT_IMPL_RE = re.compile(r"^\s*(?:raise\s+NotImplementedError|throw\s+new\s+Error\([^)]*not\s+implement)", re.IGNORECASE)
HARDCODED_FALLBACK_URL_RE = re.compile(r"""['"]https?://(?:localhost|127\.0\.0\.1):\d+[^'"]*['"]""")
HTML_BLOB_RE = re.compile(r"<html[\s>][\s\S]{80,}</html>", re.IGNORECASE)
COMMENT_STRIP_RE = re.compile(r"/\*[\s\S]*?\*/|(?:^|\s)(?:#|//).*$", re.MULTILINE)


def _strip_comments(text: str) -> str:
    return COMMENT_STRIP_RE.sub("", text)


def _check_python_ast_quality(fp: Path, rel: str, kind: ProjectKind) -> list[Finding]:
    findings: list[Finding] = []
    try:
        source = fp.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(source, filename=rel)
    except SyntaxError as exc:
        findings.append(
            Finding(
                rule_id="CONT-PY-SYNTAX",
                pillar="Architecture & Depth",
                severity=Severity.CRITICAL,
                title="Python Syntax Error",
                message=f"File fails Python AST parsing: {exc.msg}",
                file_path=rel,
                line_number=exc.lineno or 0,
                remediation="Fix Python syntax error immediately.",
            )
        )
        return findings
    except OSError:
        return findings

    print_calls = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                findings.append(
                    Finding(
                        rule_id="CONT-SWALLOWED-ERROR",
                        pillar="Code Quality & Security",
                        severity=Severity.HIGH,
                        title="Swallowed Exception (except: pass)",
                        message="Exception is silently swallowed with `pass`, masking production failures.",
                        file_path=rel,
                        line_number=node.lineno,
                        remediation="Log error with stack context and return or raise structured failure.",
                    )
                )
        elif isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call):
            if getattr(node.exc.func, "id", "") == "NotImplementedError":
                findings.append(
                    Finding(
                        rule_id="CONT-NOT-IMPLEMENTED",
                        pillar="Architecture & Depth",
                        severity=Severity.CRITICAL,
                        title="Unimplemented Production Path",
                        message="Raises NotImplementedError inside runtime source file.",
                        file_path=rel,
                        line_number=node.lineno,
                        remediation="Implement full production logic before V1 release.",
                    )
                )
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "print":
            print_calls += 1

    if kind in (ProjectKind.API_SERVICE, ProjectKind.FULLSTACK_WEB) and print_calls > 3:
        findings.append(
            Finding(
                rule_id="CONT-PRINT-LOGGING",
                pillar="Architecture & Depth",
                severity=Severity.MEDIUM,
                title="Raw print() Debugging in Production Service",
                message=f"Found {print_calls} raw print() calls in web/API service instead of structured logging.",
                file_path=rel,
                remediation="Replace print() with structured Python `logging` / JSON logger.",
            )
        )

    return findings


def _check_js_empty_catch(lines: list[str], rel: str) -> list[Finding]:
    findings: list[Finding] = []
    joined = "\n".join(lines)
    for m in re.finditer(r"catch\s*(?:\([^)]*\))?\s*\{\s*(?://[^\n]*)?\s*\}", joined):
        line_no = joined[: m.start()].count("\n") + 1
        findings.append(
            Finding(
                rule_id="CONT-EMPTY-CATCH",
                pillar="Code Quality & Security",
                severity=Severity.HIGH,
                title="Empty Catch Block in JS/TS",
                message="Empty catch block silently drops runtime errors.",
                file_path=rel,
                line_number=line_no,
                remediation="Handle or rethrow error cleanly and log failure telemetry.",
            )
        )
    for m in re.finditer(r"\.catch\(\s*\(\s*(?:_|\w+)?\s*\)\s*=>\s*\{\s*\}\s*\)", joined):
        line_no = joined[: m.start()].count("\n") + 1
        findings.append(
            Finding(
                rule_id="CONT-SWALLOWED-PROMISE",
                pillar="Code Quality & Security",
                severity=Severity.HIGH,
                title="Swallowed Promise Rejection",
                message="Empty `.catch(() => {})` masks asynchronous failures.",
                file_path=rel,
                line_number=line_no,
                remediation="Surface async errors cleanly with structured error handling.",
            )
        )
    return findings


def audit_content(inv: ProjectInventory) -> tuple[list[Finding], dict[str, bool]]:
    findings: list[Finding] = []
    root = Path(inv.root_path)

    signals = {
        "has_auth": False,
        "has_validation": False,
        "has_healthcheck": False,
        "has_db_schema": False,
        "has_rate_limit": False,
        "has_security_headers": False,
        "has_structured_logging": False,
        "has_mock_only_runtime": False,
        "has_external_api_or_llm": False,
        "has_real_ui": False,
    }

    if inv.project_kind == ProjectKind.PROFILE_OR_DOCS:
        return findings, {**signals, "is_docs_only": True}

    # 1. Scale & Modularity Check (Uncompromising Anti-Toy Gate)
    if inv.source_loc < 150:
        findings.append(
            Finding(
                rule_id="CONT-TOY-SCALE",
                pillar="Architecture & Depth",
                severity=Severity.CRITICAL,
                title="College-Scale / Single-Script Codebase",
                message=f"Only {inv.source_loc} non-comment source lines across {len(inv.source_files)} files (minimum V1 threshold: 150+ LoC across modular architecture).",
                remediation="Architect into modular packages (API, domain core, persistence, auth, validation, CLI/UI) with real-world capabilities.",
            )
        )
    elif inv.source_loc < 400 and inv.project_kind in (ProjectKind.FULLSTACK_WEB, ProjectKind.API_SERVICE):
        findings.append(
            Finding(
                rule_id="CONT-THIN-SERVICE",
                pillar="Architecture & Depth",
                severity=Severity.HIGH,
                title="Thin Application Codebase",
                message=f"Service/Web app contains only {inv.source_loc} source LoC, indicating minimal real-world business workflows.",
                remediation="Expand domain workflows, authentication, persistence, error handling, and UI views.",
            )
        )

    if inv.module_count < 2 and inv.project_kind not in (ProjectKind.NOTEBOOK_OR_COURSEWORK, ProjectKind.BROWSER_EXTENSION):
        findings.append(
            Finding(
                rule_id="CONT-NO-MODULARITY",
                pillar="Architecture & Depth",
                severity=Severity.HIGH,
                title="Monolithic Flat File Layout",
                message=f"All source files reside in {inv.module_count} directory; lacks modular separation (routes/services/models/core).",
                remediation="Refactor into modular domain packages (`core/`, `api/`, `models/`, `auth/`, `ui/`).",
            )
        )

    all_text_parts: list[str] = []
    mock_hits: list[str] = []
    real_io_hits = 0

    for rel in inv.source_files:
        fp = root / rel
        if not fp.exists():
            continue
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        all_text_parts.append(text)
        lines = text.splitlines()
        code_only = _strip_comments(text)
        lower = code_only.lower()

        # Track real-world I/O / persistence / crypto / API usage (comment-stripped)
        if any(
            tok in lower
            for tok in (
                "sqlite3",
                "postgresql",
                "postgres",
                "mongoose",
                "prisma",
                "sqlalchemy",
                "supabase",
                "create_engine",
                "requests.",
                "httpx.",
                "fetch(",
                "axios.",
                "urllib.",
                "socket.",
                "fastapi",
                "express()",
                "http.listenandserve",
                "gin.",
                "read_csv(",
                "read_parquet(",
                "read_excel(",
                "pandas",
            )
        ):
            real_io_hits += 1

        # Auth signals (token-boundary & import-aware, comment-stripped)
        if re.search(
            r"\b(?:jwt|jsonwebtoken|pyjwt|jose|oauth|nextauth|bcrypt|argon2|passlib|pbkdf2|scrypt|requireauth|authmiddleware|verifytoken|verifysession)\b|supabase\.auth",
            lower,
        ) or (
            any(ct in lower for ct in ("constanttimecompare", "compare_digest", "timingsafeequal"))
            and any(hdr in lower for hdr in ("x-api-key", "authorization", "x-webhook-signature", "api_key"))
        ):
            signals["has_auth"] = True

        # Validation signals
        if re.search(
            r"\b(?:basemodel|pydantic|zod|joi|express-validator|validator|dataclass|marshmallow|class-validator)\b",
            lower,
        ):
            signals["has_validation"] = True

        # Healthcheck signals
        rel_l = rel.lower()
        if (
            re.search(r"/(?:healthz?|readyz?|livez?)\b", lower)
            or "/health/" in f"/{rel_l}"
            or rel_l.endswith(("health.ts", "health.js", "health.py", "health.go"))
        ):
            signals["has_healthcheck"] = True

        # DB schema/persistence signals
        if re.search(
            r"create\s+table|\b(?:mongoose\.schema|sqlalchemy|prisma|drizzle|typeorm|sqlite3\.connect|better-sqlite3|pg\.pool|create_engine|supabase|database/sql|jackc/pgx)\b",
            lower,
        ) or rel.endswith(".sql"):
            signals["has_db_schema"] = True

        # Rate limit signals
        if any(tok in lower for tok in ("ratelimit", "rate_limit", "limiter", "slowapi", "token_bucket", "sliding_window")):
            signals["has_rate_limit"] = True

        # Security headers signals
        if any(tok in lower for tok in ("helmet", "x-content-type-options", "x-frame-options", "content-security-policy", "strict-transport-security", "secureheaders")):
            signals["has_security_headers"] = True

        # Structured logging signals
        if any(tok in lower for tok in ("logging.getlogger", "structlog", "winston", "pino", "log/slog", "zap.", "zerolog")):
            signals["has_structured_logging"] = True

        # LLM / External API signals
        if any(tok in lower for tok in ("gemini", "google.genai", "google.generativeai", "@google/genai", "generativelanguage", "openai", "jikan", "virustotal", "osv.dev", "nvd.nist")):
            signals["has_external_api_or_llm"] = True

        # Placeholder / TODO / Mock checks
        for idx, line in enumerate(lines, 1):
            stripped_line = line.strip()
            if PLACEHOLDER_RE.search(line):
                findings.append(
                    Finding(
                        rule_id="CONT-PLACEHOLDER",
                        pillar="Architecture & Depth",
                        severity=Severity.MEDIUM,
                        title="Unresolved TODO/Placeholder Marker",
                        message=f"Found unresolved marker: `{stripped_line[:100]}`",
                        file_path=rel,
                        line_number=idx,
                        remediation="Complete the pending implementation and remove placeholder comments.",
                    )
                )
            if MOCK_FUNC_RE.search(line):
                mock_hits.append(f"{rel}:{idx}: {stripped_line[:80]}")
            if SAMPLE_DATA_RE.search(line) and not stripped_line.startswith(("#", "//", "*")) and "SAMPLE_DATA_TOKENS" not in line and not stripped_line.startswith('"'):
                mock_hits.append(f"{rel}:{idx}: {stripped_line[:80]}")
            if NOT_IMPL_RE.search(line) and rel.endswith((".js", ".ts", ".tsx")) and not stripped_line.startswith("//"):
                findings.append(
                    Finding(
                        rule_id="CONT-NOT-IMPLEMENTED",
                        pillar="Architecture & Depth",
                        severity=Severity.CRITICAL,
                        title="Unimplemented Code Stub",
                        message=f"Stub throws not-implemented error: `{stripped_line[:80]}`",
                        file_path=rel,
                        line_number=idx,
                        remediation="Replace stub with complete working implementation.",
                    )
                )
            if (
                HARDCODED_FALLBACK_URL_RE.search(line)
                and not stripped_line.startswith(("#", "//", "*"))
                and "os.getenv" not in line
                and "os.environ" not in line
                and "process.env" not in line
            ):
                context_window = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 2)])
                if "env" not in context_window.lower():
                    findings.append(
                        Finding(
                            rule_id="CONT-HARDCODED-LOCALHOST",
                            pillar="Cloud & Infra",
                            severity=Severity.MEDIUM,
                            title="Hardcoded Localhost URL",
                            message=f"Hardcoded localhost URL without environment override: `{stripped_line[:90]}`",
                            file_path=rel,
                            line_number=idx,
                            remediation="Load host/port from environment variables (`process.env` / `os.getenv`) for Docker/K8s/Cloud parity.",
                        )
                    )

        # Inline HTML template inside backend server
        if rel.endswith((".py", ".js", ".ts")) and HTML_BLOB_RE.search(text) and len(lines) > 120:
            findings.append(
                Finding(
                    rule_id="CONT-INLINE-HTML-MONOLITH",
                    pillar="Architecture & Depth",
                    severity=Severity.MEDIUM,
                    title="Inline Monolithic HTML Inside Backend File",
                    message=f"Backend file `{rel}` embeds raw HTML template instead of cleanly separating templates/static assets or SPA frontend.",
                    file_path=rel,
                    remediation="Separate UI views into `templates/` + `static/` (or Next.js/React frontend).",
                )
            )

        if rel.endswith(".py"):
            findings.extend(_check_python_ast_quality(fp, rel, inv.project_kind))
        elif rel.endswith((".js", ".jsx", ".ts", ".tsx")) and not rel.endswith(".min.js"):
            findings.extend(_check_js_empty_catch(lines, rel))

    # Detect mock-only runtime behavior
    if mock_hits or ("np.random" in "\n".join(all_text_parts) and real_io_hits == 0):
        signals["has_mock_only_runtime"] = True
        findings.append(
            Finding(
                rule_id="CONT-MOCK-RUNTIME",
                pillar="Usability, Auth & Persistence",
                severity=Severity.CRITICAL,
                title="Mock/Synthetic Data Masquerading as Production Runtime",
                message=f"Primary runtime relies on mock/random generators instead of real input/API/DB persistence ({'; '.join(mock_hits[:3]) or 'np.random with zero real I/O'}).",
                remediation="Replace mock generators with real file/stream/API ingestion, persistent storage, and optional `--demo` seed mode clearly separated from production logic.",
            )
        )

    # Check UI presence
    signals["has_real_ui"] = bool({"Next.js", "React", "Vue", "Streamlit", "jQuery"} & set(inv.frameworks)) or any(
        p.endswith((".html", ".tsx", ".jsx")) for p in inv.source_files
    )

    # Enforce Auth, Validation, Persistence, Healthcheck on App/Service categories
    needs_web_hardening = inv.project_kind in (ProjectKind.FULLSTACK_WEB, ProjectKind.API_SERVICE)
    if needs_web_hardening:
        if not signals["has_auth"]:
            findings.append(
                Finding(
                    rule_id="USAB-NO-AUTH",
                    pillar="Usability, Auth & Persistence",
                    severity=Severity.HIGH,
                    title="Missing Authentication & Access Control",
                    message="Web/API service exposes endpoints with no JWT/OAuth2/Session/API-Key authentication layer.",
                    remediation="Add real authentication (JWT/Argon2id/OAuth2 or Google/GitHub Auth + API Key protection) with protected routes.",
                )
            )
        if not signals["has_validation"]:
            findings.append(
                Finding(
                    rule_id="USAB-NO-VALIDATION",
                    pillar="Usability, Auth & Persistence",
                    severity=Severity.HIGH,
                    title="Missing Request Schema Validation",
                    message="No Pydantic/Zod/Joi/request validator schema layer detected.",
                    remediation="Validate all API inputs using strict Pydantic or Zod schemas returning 422/400 structured errors.",
                )
            )
        if not signals["has_healthcheck"]:
            findings.append(
                Finding(
                    rule_id="USAB-NO-HEALTHCHECK",
                    pillar="Usability, Auth & Persistence",
                    severity=Severity.HIGH,
                    title="Missing `/health` Endpoint",
                    message="Service lacks `/health` or `/healthz` readiness probe endpoint required by Docker & Kubernetes.",
                    remediation="Implement `/healthz` and `/readyz` returning service version & backing dependency status.",
                )
            )
        if not signals["has_db_schema"]:
            findings.append(
                Finding(
                    rule_id="USAB-NO-PERSISTENCE",
                    pillar="Usability, Auth & Persistence",
                    severity=Severity.HIGH,
                    title="Missing Persistent Database Schema",
                    message="No SQLite/PostgreSQL/MongoDB/Supabase schema or ORM layer found; data may vanish on restart.",
                    remediation="Add persistent DB storage with migrations/schemas (e.g., PostgreSQL/Neon or SQLite WAL).",
                )
            )
        if not signals["has_rate_limit"]:
            findings.append(
                Finding(
                    rule_id="SEC-NO-RATE-LIMIT",
                    pillar="Code Quality & Security",
                    severity=Severity.MEDIUM,
                    title="Missing API Rate Limiting",
                    message="No request rate-limiting middleware detected on HTTP endpoints.",
                    remediation="Add rate limiting (`express-rate-limit`, `slowapi`, or Redis token bucket).",
                )
            )
        if not signals["has_security_headers"]:
            findings.append(
                Finding(
                    rule_id="SEC-NO-SECURITY-HEADERS",
                    pillar="Code Quality & Security",
                    severity=Severity.MEDIUM,
                    title="Missing HTTP Security Headers",
                    message="No HTTP security headers (`helmet`, CSP, `X-Frame-Options`, `X-Content-Type-Options`) configured.",
                    remediation="Add `helmet()` / Next.js security headers / FastAPI security header middleware.",
                )
            )
        if not signals["has_structured_logging"]:
            findings.append(
                Finding(
                    rule_id="OBS-NO-STRUCTURED-LOGS",
                    pillar="Architecture & Depth",
                    severity=Severity.MEDIUM,
                    title="Missing Structured Observability Logging",
                    message="Service lacks structured logging (`logging`/`structlog`/`pino`/`winston`/`slog`).",
                    remediation="Configure JSON structured request & audit logging.",
                )
            )

    return findings, signals
