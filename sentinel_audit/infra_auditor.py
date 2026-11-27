"""Infrastructure, Docker, Kubernetes, Cloud, VM, and CI/CD configuration auditor."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from .models import Finding, ProjectInventory, ProjectKind, Severity

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    yaml = None

ENV_REF_PATTERNS = (
    re.compile(r"""os\.(?:getenv|environ\.get)\(\s*['"]([A-Z][A-Z0-9_]{2,})['"]"""),
    re.compile(r"""os\.environ\[\s*['"]([A-Z][A-Z0-9_]{2,})['"]\s*\]"""),
    re.compile(r"""process\.env\.([A-Z][A-Z0-9_]{2,})\b"""),
    re.compile(r"""os\.Getenv\(\s*['"]([A-Z][A-Z0-9_]{2,})['"]\s*\)"""),
)

STD_ENV_VARS = {"PORT", "HOST", "NODE_ENV", "PATH", "HOME", "PWD", "TERM", "CI", "TZ", "PYTHONUNBUFFERED", "NEXT_RUNTIME"}


def _load_yaml_docs(fp: Path) -> tuple[list[Any] | None, str | None]:
    text = fp.read_text(encoding="utf-8", errors="ignore")
    if yaml is not None:
        try:
            docs = list(yaml.safe_load_all(text))
            return [d for d in docs if d is not None], None
        except Exception as exc:
            return None, str(exc)
    # Minimal structural fallback if PyYAML unavailable
    if ":" not in text:
        return None, "Invalid YAML structure (no key-value mappings found)"
    return [{"_raw": text}], None


def _audit_dockerfile(fp: Path, rel: str, kind: ProjectKind) -> list[Finding]:
    findings: list[Finding] = []
    text = fp.read_text(encoding="utf-8", errors="ignore")
    lower = text.lower()
    lines = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]

    if not any(l.upper().startswith("FROM ") for l in lines):
        findings.append(
            Finding(
                rule_id="INFRA-DOCKERFILE-INVALID",
                pillar="Cloud & Infra",
                severity=Severity.CRITICAL,
                title="Invalid Dockerfile",
                message=f"`{rel}` does not define a valid `FROM` base image.",
                file_path=rel,
                remediation="Add valid pinned base image (`FROM python:3.11-slim` or `node:20-alpine`).",
            )
        )
        return findings

    if ":latest" in lower:
        findings.append(
            Finding(
                rule_id="INFRA-DOCKER-LATEST",
                pillar="Cloud & Infra",
                severity=Severity.MEDIUM,
                title="Unpinned `:latest` Base Image in Dockerfile",
                message=f"`{rel}` uses `:latest`, causing non-reproducible builds.",
                file_path=rel,
                remediation="Pin explicit version tag (e.g., `3.11-slim` or `20-alpine`).",
            )
        )

    if not any(l.upper().startswith("USER ") and "root" not in l.lower() for l in lines):
        findings.append(
            Finding(
                rule_id="INFRA-DOCKER-ROOT",
                pillar="Code Quality & Security",
                severity=Severity.MEDIUM,
                title="Container Runs as `root` User",
                message=f"`{rel}` lacks a non-root `USER` instruction.",
                file_path=rel,
                remediation="Create dedicated unprivileged user (`adduser`/`useradd`) and switch via `USER`.",
            )
        )

    if kind in (ProjectKind.FULLSTACK_WEB, ProjectKind.API_SERVICE) and "HEALTHCHECK" not in text.upper():
        findings.append(
            Finding(
                rule_id="INFRA-DOCKER-NO-HEALTHCHECK",
                pillar="Cloud & Infra",
                severity=Severity.MEDIUM,
                title="Dockerfile Missing `HEALTHCHECK`",
                message=f"`{rel}` defines a service without Docker `HEALTHCHECK` probe.",
                file_path=rel,
                remediation="Add `HEALTHCHECK CMD ...` probing `/health`.",
            )
        )

    return findings


def _audit_k8s_manifests(root: Path, k8s_files: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    has_deployment = False
    has_long_running = False
    has_service = False

    for rel in k8s_files:
        fp = root / rel
        docs, err = _load_yaml_docs(fp)
        if err:
            findings.append(
                Finding(
                    rule_id="INFRA-K8S-YAML-ERROR",
                    pillar="Cloud & Infra",
                    severity=Severity.CRITICAL,
                    title="Invalid Kubernetes YAML Syntax",
                    message=f"Failed parsing `{rel}`: {err}",
                    file_path=rel,
                    remediation="Fix YAML indentation and schema syntax.",
                )
            )
            continue

        for doc in docs or []:
            if not isinstance(doc, dict) or "_raw" in doc:
                continue
            kind = str(doc.get("kind", ""))
            api_ver = str(doc.get("apiVersion", ""))
            meta = doc.get("metadata") or {}
            if not kind or not api_ver or not isinstance(meta, dict) or not meta.get("name"):
                findings.append(
                    Finding(
                        rule_id="INFRA-K8S-SCHEMA",
                        pillar="Cloud & Infra",
                        severity=Severity.HIGH,
                        title="Incomplete Kubernetes Resource Header",
                        message=f"`{rel}` missing `apiVersion`, `kind`, or `metadata.name`.",
                        file_path=rel,
                        remediation="Include full standard Kubernetes object headers.",
                    )
                )
                continue

            if kind in ("Deployment", "StatefulSet", "DaemonSet", "CronJob", "Job"):
                has_deployment = True
                if kind in ("Deployment", "StatefulSet"):
                    has_long_running = True
                if kind == "CronJob":
                    pod_spec = (doc.get("spec") or {}).get("jobTemplate", {}).get("spec", {}).get("template", {}).get("spec", {})
                else:
                    pod_spec = (doc.get("spec") or {}).get("template", {}).get("spec", {})
                containers = pod_spec.get("containers") or []
                pod_sec = pod_spec.get("securityContext") or {}
                for c in containers:
                    cname = c.get("name", "unnamed")
                    res = c.get("resources") or {}
                    if not res.get("requests") or not res.get("limits"):
                        findings.append(
                            Finding(
                                rule_id="INFRA-K8S-NO-RESOURCES",
                                pillar="Cloud & Infra",
                                severity=Severity.HIGH,
                                title="Kubernetes Container Missing Resource Limits/Requests",
                                message=f"`{rel}` container `{cname}` lacks `resources.requests` or `resources.limits`.",
                                file_path=rel,
                                remediation="Define CPU/memory requests and limits to protect cluster stability.",
                            )
                        )
                    if kind in ("Deployment", "StatefulSet") and (not c.get("livenessProbe") or not c.get("readinessProbe")):
                        findings.append(
                            Finding(
                                rule_id="INFRA-K8S-NO-PROBES",
                                pillar="Cloud & Infra",
                                severity=Severity.MEDIUM,
                                title="Kubernetes Container Missing Health Probes",
                                message=f"`{rel}` container `{cname}` lacks `livenessProbe` or `readinessProbe`.",
                                file_path=rel,
                                remediation="Configure liveness and readiness probes targeting health endpoints.",
                            )
                        )
                    c_sec = c.get("securityContext") or {}
                    if not (pod_sec.get("runAsNonRoot") or c_sec.get("runAsNonRoot")):
                        findings.append(
                            Finding(
                                rule_id="INFRA-K8S-ROOT",
                                pillar="Code Quality & Security",
                                severity=Severity.MEDIUM,
                                title="Kubernetes Pod Missing `runAsNonRoot: true`",
                                message=f"`{rel}` container `{cname}` does not enforce `runAsNonRoot: true`.",
                                file_path=rel,
                                remediation="Set `securityContext.runAsNonRoot: true` and `allowPrivilegeEscalation: false`.",
                            )
                        )
                    if str(c.get("image", "")).endswith(":latest"):
                        findings.append(
                            Finding(
                                rule_id="INFRA-K8S-LATEST",
                                pillar="Cloud & Infra",
                                severity=Severity.MEDIUM,
                                title="Kubernetes Image Uses `:latest` Tag",
                                message=f"`{rel}` references mutable `:latest` image tag.",
                                file_path=rel,
                                remediation="Pin immutable release image tag (e.g., `v1.0.0`).",
                            )
                        )
            elif kind == "Service":
                has_service = True

    if k8s_files and (not has_deployment or (has_long_running and not has_service)):
        findings.append(
            Finding(
                rule_id="INFRA-K8S-INCOMPLETE",
                pillar="Cloud & Infra",
                severity=Severity.MEDIUM,
                title="Incomplete Kubernetes Manifest Set",
                message="Kubernetes manifests missing workload Deployment/CronJob or Service for long-running pods.",
                remediation="Provide complete workload manifest plus Service (for Deployment/StatefulSet) and ConfigMap.",
            )
        )

    return findings


def audit_infrastructure(inv: ProjectInventory) -> tuple[list[Finding], dict[str, bool]]:
    findings: list[Finding] = []
    root = Path(inv.root_path)

    status = {
        "has_gitignore": (root / ".gitignore").exists(),
        "has_env_example": (root / ".env.example").exists(),
        "has_dockerfile": any(f.endswith("Dockerfile") for f in inv.infra_files),
        "has_dockerignore": (root / ".dockerignore").exists(),
        "has_compose": any(f.endswith(("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")) for f in inv.infra_files),
        "has_k8s": False,
        "has_ci": False,
        "has_cloud_or_vm": False,
    }

    if inv.project_kind == ProjectKind.PROFILE_OR_DOCS and not inv.infra_files:
        return findings, status

    is_docs_only = inv.project_kind == ProjectKind.PROFILE_OR_DOCS

    # 1. .gitignore check
    if not status["has_gitignore"] and not is_docs_only:
        findings.append(
            Finding(
                rule_id="INFRA-NO-GITIGNORE",
                pillar="Code Quality & Security",
                severity=Severity.HIGH,
                title="Missing `.gitignore`",
                message="Repository has no `.gitignore` protecting secrets and build caches.",
                remediation="Add comprehensive `.gitignore` ignoring `.env`, `.venv`, `node_modules`, `.DS_Store`.",
            )
        )
    else:
        gi = (root / ".gitignore").read_text(encoding="utf-8", errors="ignore")
        if ".env" not in gi:
            findings.append(
                Finding(
                    rule_id="INFRA-GITIGNORE-NO-ENV",
                    pillar="Code Quality & Security",
                    severity=Severity.CRITICAL,
                    title="`.gitignore` Does Not Ignore `.env`",
                    message="`.env` is not excluded in `.gitignore`, risking credential commits.",
                    file_path=".gitignore",
                    remediation="Add `.env` and `.env.*` (except `.env.example`) to `.gitignore`.",
                )
            )

    # 2. Referenced environment variables vs .env.example check
    referenced_env: set[str] = set()
    for rel in inv.source_files:
        fp = root / rel
        if not fp.exists():
            continue
        text = fp.read_text(encoding="utf-8", errors="ignore")
        for pat in ENV_REF_PATTERNS:
            for m in pat.findall(text):
                if m not in STD_ENV_VARS:
                    referenced_env.add(m)

    if referenced_env and not status["has_env_example"]:
        findings.append(
            Finding(
                rule_id="INFRA-NO-ENV-EXAMPLE",
                pillar="Cloud & Infra",
                severity=Severity.HIGH,
                title="Missing `.env.example` Template",
                message=f"Code reads {len(referenced_env)} env var(s) ({', '.join(sorted(referenced_env)[:5])}) without `.env.example`.",
                remediation="Add `.env.example` documenting all required configuration keys.",
            )
        )
    elif referenced_env and status["has_env_example"]:
        env_ex_text = (root / ".env.example").read_text(encoding="utf-8", errors="ignore")
        missing_keys = [k for k in sorted(referenced_env) if k not in env_ex_text]
        if missing_keys:
            findings.append(
                Finding(
                    rule_id="INFRA-ENV-UNDOCUMENTED",
                    pillar="Cloud & Infra",
                    severity=Severity.MEDIUM,
                    title="Undocumented Environment Variables",
                    message=f"Env vars used in code missing from `.env.example`: {', '.join(missing_keys[:6])}",
                    file_path=".env.example",
                    remediation="Document every runtime environment variable in `.env.example`.",
                )
            )

    # 3. Dockerfiles & .dockerignore
    dockerfiles = [f for f in inv.infra_files if os.path.basename(f) == "Dockerfile"]
    if not dockerfiles and not is_docs_only and inv.project_kind not in (ProjectKind.NOTEBOOK_OR_COURSEWORK, ProjectKind.BROWSER_EXTENSION):
        findings.append(
            Finding(
                rule_id="INFRA-NO-DOCKERFILE",
                pillar="Cloud & Infra",
                severity=Severity.HIGH,
                title="Missing Dockerfile",
                message="Project lacks containerization specification (`Dockerfile`).",
                remediation="Add production multi-stage `Dockerfile` with non-root user and healthcheck.",
            )
        )
    else:
        if dockerfiles and not status["has_dockerignore"]:
            findings.append(
                Finding(
                    rule_id="INFRA-NO-DOCKERIGNORE",
                    pillar="Code Quality & Security",
                    severity=Severity.MEDIUM,
                    title="Missing `.dockerignore`",
                    message="Container build lacks `.dockerignore`, risking baking `.env`/`.git` into image layers.",
                    remediation="Add `.dockerignore` excluding `.git`, `.env`, `.venv`, `node_modules`.",
                )
            )
        for df in dockerfiles:
            findings.extend(_audit_dockerfile(root / df, df, inv.project_kind))

    # 4. Docker Compose validation
    compose_files = [f for f in inv.infra_files if os.path.basename(f) in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")]
    for cf in compose_files:
        docs, err = _load_yaml_docs(root / cf)
        if err:
            findings.append(
                Finding(
                    rule_id="INFRA-COMPOSE-INVALID",
                    pillar="Cloud & Infra",
                    severity=Severity.CRITICAL,
                    title="Invalid Docker Compose YAML",
                    message=f"`{cf}` syntax error: {err}",
                    file_path=cf,
                    remediation="Fix compose YAML syntax.",
                )
            )

    # 5. Kubernetes manifests check
    k8s_files = [
        f
        for f in inv.infra_files
        if (f.startswith(("k8s/", "manifests/", "deploy/k8s/", "helm/")) or "/k8s/" in f)
        and f.endswith((".yml", ".yaml"))
    ]
    status["has_k8s"] = len(k8s_files) > 0
    if not status["has_k8s"] and not is_docs_only and inv.project_kind not in (ProjectKind.NOTEBOOK_OR_COURSEWORK, ProjectKind.BROWSER_EXTENSION):
        findings.append(
            Finding(
                rule_id="INFRA-NO-K8S",
                pillar="Cloud & Infra",
                severity=Severity.MEDIUM,
                title="Missing Kubernetes Deployment Manifests",
                message="No Kubernetes (`k8s/`) Deployment/Service/ConfigMap/Probes manifests found.",
                remediation="Add production `k8s/` manifests with resource limits, probes, and securityContext.",
            )
        )
    elif k8s_files:
        findings.extend(_audit_k8s_manifests(root, k8s_files))

    # 6. GitHub Actions CI/CD workflows
    ci_files = [f for f in inv.infra_files if f.startswith(".github/workflows/") and f.endswith((".yml", ".yaml"))]
    status["has_ci"] = len(ci_files) > 0
    if not status["has_ci"] and not is_docs_only and inv.project_kind != ProjectKind.NOTEBOOK_OR_COURSEWORK:
        findings.append(
            Finding(
                rule_id="INFRA-NO-CI",
                pillar="Cloud & Infra",
                severity=Severity.HIGH,
                title="Missing CI/CD Pipeline",
                message="No `.github/workflows/*.yml` automated test & security pipeline exists.",
                remediation="Add GitHub Actions CI workflow executing lint, unit/integration tests, and Docker build.",
            )
        )
    else:
        for wf in ci_files:
            docs, err = _load_yaml_docs(root / wf)
            if err:
                findings.append(
                    Finding(
                        rule_id="INFRA-CI-INVALID",
                        pillar="Cloud & Infra",
                        severity=Severity.CRITICAL,
                        title="Invalid GitHub Actions YAML",
                        message=f"`{wf}` syntax error: {err}",
                        file_path=wf,
                        remediation="Fix workflow YAML formatting.",
                    )
                )

    # 7. Cloud / PaaS / VM deployment setup
    cloud_vm_markers = (
        "vercel.json",
        "render.yaml",
        "fly.toml",
        "Vagrantfile",
        "deploy_cloud_run.sh",
        "cloudrun.yaml",
    )
    status["has_cloud_or_vm"] = any(os.path.basename(f) in cloud_vm_markers or f.startswith("deploy/vm/") for f in inv.infra_files)
    if not status["has_cloud_or_vm"] and inv.project_kind in (ProjectKind.FULLSTACK_WEB, ProjectKind.API_SERVICE, ProjectKind.ML_PIPELINE, ProjectKind.CLI_OR_ENGINE, ProjectKind.SECURITY_TOOL):
        findings.append(
            Finding(
                rule_id="INFRA-NO-CLOUD-OR-VM",
                pillar="Cloud & Infra",
                severity=Severity.MEDIUM,
                title="Missing Cloud Deployment or VM Provisioning Config",
                message="No cloud descriptor (`vercel.json`/`render.yaml`/`fly.toml`/`cloudrun.yaml`) or VM bootstrap (`deploy/vm/` / `Vagrantfile`) found.",
                remediation="Add free-tier cloud deploy config (Vercel/Render/Cloud Run) and/or hardened VM provisioning script.",
            )
        )

    return findings, status
