"""README quality, structural completeness, link verification, and Code-vs-Claims truth auditor."""

from __future__ import annotations

import re
from pathlib import Path

from .models import Finding, ProjectInventory, ProjectKind, Severity

LOCAL_MD_LINK_RE = re.compile(r"\[[^\]]+\]\((?!https?://|mailto:|#)([^)\s#]+)")

SECTION_GROUPS: list[tuple[str, tuple[str, ...]]] = [
    ("Architecture / Design", ("architecture", "system design", "project structure", "how it works")),
    ("Setup / Installation", ("install", "quick start", "getting started", "setup", "prerequisites")),
    ("Testing", ("test", "pytest", "go test", "npm test", "verification")),
    ("Deployment / Docker", ("deploy", "docker", "kubernetes", "k8s", "cloud")),
]


def audit_readme(
    inv: ProjectInventory,
    content_signals: dict[str, bool],
    infra_status: dict[str, bool],
) -> list[Finding]:
    findings: list[Finding] = []
    root = Path(inv.root_path)
    readme_path = root / "README.md"

    if not readme_path.exists():
        findings.append(
            Finding(
                rule_id="DOC-NO-README",
                pillar="Documentation & Truth",
                severity=Severity.CRITICAL,
                title="Missing Root README.md",
                message="Repository has no root `README.md`.",
                remediation="Add comprehensive root README accurately matching implemented architecture and commands.",
            )
        )
        return findings

    text = readme_path.read_text(encoding="utf-8", errors="ignore")
    lower = text.lower()
    lines = text.splitlines()

    if inv.project_kind == ProjectKind.PROFILE_OR_DOCS:
        return findings

    if len(lines) < 35:
        findings.append(
            Finding(
                rule_id="DOC-THIN-README",
                pillar="Documentation & Truth",
                severity=Severity.HIGH,
                title="Insufficient README Documentation",
                message=f"`README.md` only has {len(lines)} lines and lacks comprehensive engineering documentation.",
                file_path="README.md",
                remediation="Document architecture, setup, API/CLI usage, testing, and deployment.",
            )
        )

    # Check required production sections
    missing_sections: list[str] = []
    for label, keywords in SECTION_GROUPS:
        if not any(kw in lower for kw in keywords):
            missing_sections.append(label)
    if missing_sections:
        findings.append(
            Finding(
                rule_id="DOC-MISSING-SECTIONS",
                pillar="Documentation & Truth",
                severity=Severity.MEDIUM,
                title="README Missing Key Engineering Sections",
                message=f"`README.md` lacks coverage for: {', '.join(missing_sections)}.",
                file_path="README.md",
                remediation="Update README to include Architecture, Setup, Testing, and Deployment instructions.",
            )
        )

    # Check broken local markdown links & block path traversal outside repository root
    root_resolved = root.resolve()
    for m in LOCAL_MD_LINK_RE.finditer(text):
        target = m.group(1).strip()
        if not target or target.startswith("<"):
            continue
        target_path = (root / target).resolve()
        if not target_path.is_relative_to(root_resolved) or not target_path.exists():
            findings.append(
                Finding(
                    rule_id="DOC-BROKEN-LINK",
                    pillar="Documentation & Truth",
                    severity=Severity.HIGH,
                    title="Broken Local File Link in README.md",
                    message=f"README links to `{target}`, which does not exist in the repository.",
                    file_path="README.md",
                    remediation=f"Create `{target}` or fix the broken Markdown path.",
                )
            )

    # Code-vs-Claims Truth Verification!
    all_source_blob = ""
    for rel in inv.source_files:
        fp = root / rel
        if fp.exists():
            all_source_blob += "\n" + fp.read_text(encoding="utf-8", errors="ignore").lower()

    claim_checks: list[tuple[str, bool, bool, str]] = [
        ("Docker", "dockerfile" in lower or "docker build" in lower, infra_status.get("has_dockerfile", False), "README documents Docker usage but no `Dockerfile` exists."),
        ("Docker Compose", "docker-compose" in lower or "docker compose" in lower, infra_status.get("has_compose", False), "README documents Docker Compose but no compose file exists."),
        ("Kubernetes", any(k in lower for k in ("kubernetes", "kubectl apply", "`k8s/")), infra_status.get("has_k8s", False), "README mentions Kubernetes deployment without actual `k8s/` manifests."),
        ("Automated Tests", any(k in lower for k in ("pytest", "go test", "npm test", "unittest")), len(inv.test_files) > 0, "README mentions running automated tests, but no test files exist in repository."),
        ("PostgreSQL", "postgresql" in lower or "postgres" in lower, "pg" in inv.dependencies or "psycopg2" in inv.dependencies or "psycopg2-binary" in inv.dependencies or "asyncpg" in inv.dependencies or "postgres" in all_source_blob, "README claims PostgreSQL without driver/usage in code."),
        ("Redis", "redis" in lower, "redis" in inv.dependencies or "ioredis" in inv.dependencies or "redis" in all_source_blob, "README claims Redis without Redis client dependency/usage."),
        ("MongoDB", "mongodb" in lower, "mongoose" in inv.dependencies or "pymongo" in inv.dependencies or "mongodb" in all_source_blob, "README claims MongoDB without driver dependency/usage."),
        ("Authentication", any(k in lower for k in ("jwt", "oauth", "rbac", "authentication")), content_signals.get("has_auth", False), "README claims Authentication/JWT/RBAC, but no auth logic was found in source code."),
    ]

    for tech, claimed, actual_ok, msg in claim_checks:
        if claimed and not actual_ok:
            findings.append(
                Finding(
                    rule_id="DOC-CLAIM-MISMATCH",
                    pillar="Documentation & Truth",
                    severity=Severity.CRITICAL,
                    title=f"README Claim Contradicts Code Reality ({tech})",
                    message=msg,
                    file_path="README.md",
                    remediation=f"Implement real `{tech}` support or remove misleading claims from `README.md`.",
                )
            )

    # Inflation ratio detector (Enterprise README wrapping a tiny college script)
    if len(lines) >= 75 and inv.source_loc < 150:
        findings.append(
            Finding(
                rule_id="DOC-INFLATED-README",
                pillar="Documentation & Truth",
                severity=Severity.CRITICAL,
                title="Inflated Enterprise README Over Tiny Script",
                message=f"`README.md` has {len(lines)} lines while source code is only {inv.source_loc} lines.",
                file_path="README.md",
                remediation="Upgrade actual application implementation to match documented enterprise architecture.",
            )
        )

    return findings
