"""Scoring engine, uncompromising veto-gate evaluator, and upgrade roadmap generator."""

from __future__ import annotations

from datetime import datetime, timezone

from .content_auditor import audit_content
from .discovery import discover_project
from .infra_auditor import audit_infrastructure
from .models import (
    AuditReport,
    Finding,
    PillarScore,
    ProjectInventory,
    ProjectKind,
    RuntimeExecutionResult,
    Severity,
    Verdict,
    VetoGate,
)
from .readme_auditor import audit_readme
from .runtime_auditor import audit_runtime
from .security_auditor import audit_security

PILLAR_WEIGHTS: dict[str, float] = {
    "Architecture & Depth": 0.20,
    "Usability, Auth & Persistence": 0.20,
    "Code Quality & Security": 0.20,
    "Testing & Verification": 0.20,
    "Cloud & Infra": 0.10,
    "Documentation & Truth": 0.10,
}

SEVERITY_PENALTY: dict[Severity, float] = {
    Severity.CRITICAL: 40.0,
    Severity.HIGH: 20.0,
    Severity.MEDIUM: 8.0,
    Severity.LOW: 2.0,
    Severity.INFO: 0.0,
}


def _score_pillars(findings: list[Finding], rt: RuntimeExecutionResult) -> list[PillarScore]:
    pillars: list[PillarScore] = []
    for name, weight in PILLAR_WEIGHTS.items():
        p_findings = [f for f in findings if f.pillar == name]
        penalty = sum(SEVERITY_PENALTY[f.severity] for f in p_findings)
        raw = max(0.0, 100.0 - penalty)
        if name == "Testing & Verification" and not rt.tests_passed:
            raw = min(raw, 45.0 if rt.compile_passed else 15.0)
        weighted = raw * weight
        summary = (
            "All checks passed cleanly"
            if not p_findings and (name != "Testing & Verification" or rt.tests_passed)
            else f"{len(p_findings)} finding(s): "
            + ", ".join(sorted({f.rule_id for f in p_findings})[:4])
        )
        pillars.append(
            PillarScore(
                name=name,
                weight=weight,
                raw_score=round(raw, 1),
                weighted_score=round(weighted, 2),
                checks_passed=1 if raw >= 90.0 else 0,
                checks_total=1,
                summary=summary,
            )
        )
    return pillars


def _evaluate_veto_gates(
    inv: ProjectInventory,
    findings: list[Finding],
    rt: RuntimeExecutionResult,
) -> list[VetoGate]:
    by_rule = {f.rule_id for f in findings}
    crit_high = [f for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]

    def matching_rules(*prefixes: str) -> list[str]:
        return [
            f"{f.rule_id} ({f.file_path or 'repo'}): {f.title}"
            for f in findings
            if any(f.rule_id == p or f.rule_id.startswith(p) for p in prefixes)
        ]

    if inv.project_kind == ProjectKind.PROFILE_OR_DOCS:
        return [
            VetoGate("VETO-01", "Zero Secret Leaks", not matching_rules("SEC-LEAK", "SEC-TRACKED-SECRET"), "Secret hygiene check", matching_rules("SEC-LEAK")),
            VetoGate("VETO-08", "Zero High/Critical Findings", len(crit_high) == 0, "Overall critical/high check", [f.rule_id for f in crit_high]),
        ]

    gates: list[VetoGate] = []

    sec_leaks = matching_rules("SEC-LEAK-", "SEC-TRACKED-SECRET-FILE")
    gates.append(
        VetoGate(
            "VETO-01",
            "Zero Secret & Credential Leaks",
            len(sec_leaks) == 0,
            "All credential scans clean" if not sec_leaks else f"Blocked by {len(sec_leaks)} secret leak finding(s)",
            sec_leaks,
        )
    )

    toy_issues = matching_rules("CONT-TOY-SCALE", "CONT-THIN-SERVICE", "CONT-NO-MODULARITY", "CONT-NOT-IMPLEMENTED", "CONT-MOCK-RUNTIME")
    gates.append(
        VetoGate(
            "VETO-02",
            "Production Depth (Zero Toy/Mock/Stub Gate)",
            len(toy_issues) == 0,
            "Real modular architecture & production I/O verified" if not toy_issues else f"Blocked by {len(toy_issues)} scale/stub/mock finding(s)",
            toy_issues,
        )
    )

    doc_issues = matching_rules("DOC-NO-README", "DOC-THIN-README", "DOC-CLAIM-MISMATCH", "DOC-INFLATED-README", "DOC-BROKEN-LINK")
    gates.append(
        VetoGate(
            "VETO-03",
            "README-to-Code Truthfulness",
            len(doc_issues) == 0,
            "README accurately matches code & valid links" if not doc_issues else f"Blocked by {len(doc_issues)} documentation integrity issue(s)",
            doc_issues,
        )
    )

    test_issues = matching_rules("TEST-", "BUILD-")
    tests_ok = len(test_issues) == 0 and rt.tests_passed and rt.compile_passed and rt.build_passed
    gates.append(
        VetoGate(
            "VETO-04",
            "Real Build, Compilation & Executed Test Pass",
            tests_ok,
            f"Compiled, built, and passed {rt.passed_count} test(s) with {rt.assertion_count} assertion(s)"
            if tests_ok
            else "Failed compile/build/test execution or missing verified test coverage",
            test_issues or (["Tests not executed or 0 passed"] if not tests_ok else []),
        )
    )

    sec_hygiene = matching_rules("SEC-PY-", "SEC-JS-", "SEC-GO-", "SEC-TRACKED-JUNK", "SEC-TLS-", "SEC-FLASK-", "INFRA-NO-GITIGNORE", "INFRA-GITIGNORE-NO-ENV", "SEC-HARDCODED-SECRET", "USAB-NO-AUTH")
    gates.append(
        VetoGate(
            "VETO-05",
            "Security, Auth & SAST Zero-Tolerance",
            len(sec_hygiene) == 0,
            "SAST, Auth, and git hygiene clean" if not sec_hygiene else f"Blocked by {len(sec_hygiene)} security/auth violation(s)",
            sec_hygiene,
        )
    )

    contract_issues = matching_rules("USAB-NO-VALIDATION", "USAB-NO-PERSISTENCE", "USAB-NO-HEALTHCHECK", "CONT-SWALLOWED-", "CONT-EMPTY-CATCH")
    gates.append(
        VetoGate(
            "VETO-06",
            "API Validation, Persistence & Error Handling",
            len(contract_issues) == 0,
            "Schema validation, persistence, healthcheck, and error handling verified" if not contract_issues else f"Blocked by {len(contract_issues)} usability/persistence issue(s)",
            contract_issues,
        )
    )

    infra_issues = matching_rules("INFRA-DOCKERFILE-INVALID", "INFRA-NO-DOCKERFILE", "INFRA-NO-ENV-EXAMPLE", "INFRA-NO-K8S", "INFRA-K8S-YAML-ERROR", "INFRA-K8S-NO-RESOURCES", "INFRA-COMPOSE-INVALID", "INFRA-NO-CI", "INFRA-CI-INVALID")
    gates.append(
        VetoGate(
            "VETO-07",
            "Docker, Kubernetes & CI/CD Readiness",
            len(infra_issues) == 0,
            "Docker, Kubernetes manifests, and CI pipeline verified" if not infra_issues else f"Blocked by {len(infra_issues)} infrastructure/CI gap(s)",
            infra_issues,
        )
    )

    gates.append(
        VetoGate(
            "VETO-08",
            "Zero Critical/High Defects Remaining",
            len(crit_high) == 0,
            "Zero Critical or High severity findings" if not crit_high else f"{len(crit_high)} Critical/High findings remain",
            [f"{f.rule_id} [{f.severity.value}]: {f.title}" for f in crit_high[:8]],
        )
    )

    _ = by_rule
    return gates


def _build_required_upgrades(
    inv: ProjectInventory,
    findings: list[Finding],
    content_signals: dict[str, bool],
    infra_status: dict[str, bool],
    rt: RuntimeExecutionResult,
) -> list[str]:
    upgrades: list[str] = []
    rules = {f.rule_id for f in findings}

    if inv.project_kind == ProjectKind.PROFILE_OR_DOCS:
        return upgrades

    if "CONT-TOY-SCALE" in rules or "CONT-NO-MODULARITY" in rules or "CONT-THIN-SERVICE" in rules:
        upgrades.append(
            "[Architecture] Refactor single-script/thin prototype into multi-module production architecture (`core/`, `api/`, `persistence/`, `auth/`, `ui/`)."
        )
    if "CONT-MOCK-RUNTIME" in rules:
        upgrades.append(
            "[Real Data & APIs] Replace synthetic/mock primary flows with real data ingestion, free external APIs or Gemini Pro reasoning, keeping `--demo` clearly separate."
        )
    if "CONT-INLINE-HTML-MONOLITH" in rules or (inv.project_kind in (ProjectKind.SECURITY_TOOL, ProjectKind.ML_PIPELINE, ProjectKind.CLI_OR_ENGINE) and not content_signals.get("has_real_ui")):
        upgrades.append(
            "[UI/Dashboard] Add interactive production UI (React/Next.js or jQuery + REST dashboard) cleanly decoupled from backend API routes."
        )
    if "USAB-NO-AUTH" in rules or (inv.project_kind in (ProjectKind.API_SERVICE, ProjectKind.FULLSTACK_WEB) and not content_signals.get("has_auth")):
        upgrades.append(
            "[Authentication] Implement free production Auth (JWT + Argon2id / Supabase Auth / GitHub-Google OAuth) with RBAC middleware on protected endpoints."
        )
    if "USAB-NO-PERSISTENCE" in rules or (inv.project_kind in (ProjectKind.API_SERVICE, ProjectKind.FULLSTACK_WEB) and not content_signals.get("has_db_schema")):
        upgrades.append(
            "[Persistence] Add persistent SQLite WAL / PostgreSQL (Neon/Supabase free tier) database schema, migrations, and repository layer."
        )
    if "USAB-NO-VALIDATION" in rules or "USAB-NO-HEALTHCHECK" in rules or "SEC-NO-RATE-LIMIT" in rules:
        upgrades.append(
            "[API Hardening] Add strict Pydantic/Zod request schemas, `/healthz` + `/readyz` probes, rate limiting, and structured JSON logging."
        )
    if any(r.startswith("SEC-") for r in rules):
        upgrades.append(
            "[Security & Hygiene] Scrub all tracked artifacts/secrets, resolve SAST findings, restrict CORS allowlists, and enforce `.env.example` coverage."
        )
    if not rt.tests_passed or "TEST-ZERO-TESTS" in rules or "TEST-DEPS-UNVERIFIED" in rules:
        upgrades.append(
            "[Testing & Quality Gate] Build comprehensive unit + integration + smoke test suite (0 skipped, real assertions) and verify 100% pass locally and in CI."
        )
    if not infra_status.get("has_dockerfile") or not infra_status.get("has_dockerignore") or not infra_status.get("has_k8s"):
        upgrades.append(
            "[Containers & Kubernetes] Add hardened non-root multi-stage `Dockerfile`, `.dockerignore`, `docker-compose.yml`, and full `k8s/` manifests (Deployment, Service, ConfigMap, Probes, Resource Limits, SecurityContext)."
        )
    if not infra_status.get("has_cloud_or_vm") or not infra_status.get("has_ci"):
        upgrades.append(
            "[Cloud, VM & CI/CD] Add free-tier Cloud deploy descriptor (`vercel.json`/`render.yaml`/Cloud Run), VM provisioning script (`deploy/vm/` or `Vagrantfile` + systemd), and `.github/workflows/ci.yml`."
        )
    if any(r.startswith("DOC-") for r in rules):
        upgrades.append(
            "[Documentation Truth] Update `README.md` only after all code & infra upgrades pass, documenting verified endpoints, architecture, env vars, test results, and cloud/K8s/VM setup."
        )

    return upgrades


def audit_project(
    project_path: str,
    project_name: str | None = None,
    run_exec: bool = True,
) -> AuditReport:
    inv = discover_project(project_path, project_name=project_name)

    findings: list[Finding] = []
    content_findings, content_signals = audit_content(inv)
    sec_findings = audit_security(inv)
    infra_findings, infra_status = audit_infrastructure(inv)
    readme_findings = audit_readme(inv, content_signals, infra_status)
    rt_findings, rt_result = audit_runtime(inv, run_exec=run_exec)

    findings.extend(content_findings)
    findings.extend(sec_findings)
    findings.extend(infra_findings)
    findings.extend(readme_findings)
    findings.extend(rt_findings)

    # Deduplicate identical findings
    seen: set[tuple[str, str, int]] = set()
    deduped: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.file_path, f.line_number)
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    # Sort findings by severity
    sev_order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}
    deduped.sort(key=lambda f: (sev_order[f.severity], f.rule_id, f.file_path))

    pillars = _score_pillars(deduped, rt_result)
    overall = sum(p.weighted_score for p in pillars)
    veto_gates = _evaluate_veto_gates(inv, deduped, rt_result)
    failed_gates = [g for g in veto_gates if not g.passed]
    crit_high_count = sum(1 for f in deduped if f.severity in (Severity.CRITICAL, Severity.HIGH))

    v1_ready = len(failed_gates) == 0 and crit_high_count == 0 and overall >= 90.0

    if v1_ready:
        verdict = Verdict.PRODUCTION_V1_READY
    elif any(f.rule_id in ("CONT-TOY-SCALE", "CONT-MOCK-RUNTIME", "DOC-INFLATED-README") for f in deduped) or overall < 40.0:
        verdict = Verdict.COLLEGE_TOY_OR_STUB
    elif overall < 70.0 or len(failed_gates) >= 3:
        verdict = Verdict.PROTOTYPE_INCOMPLETE
    else:
        verdict = Verdict.NEEDS_HARDENING

    upgrades = _build_required_upgrades(inv, deduped, content_signals, infra_status, rt_result)

    return AuditReport(
        project_name=inv.project_name,
        audited_at=datetime.now(timezone.utc).isoformat(),
        overall_score=round(overall, 2),
        verdict=verdict,
        v1_ready=v1_ready,
        inventory=inv,
        runtime=rt_result,
        pillars=pillars,
        veto_gates=veto_gates,
        findings=deduped,
        required_upgrades=upgrades,
    )
