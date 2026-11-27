"""Strictly typed data models for Sentinel Audit findings, gates, pillars, and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Verdict(str, Enum):
    PRODUCTION_V1_READY = "PRODUCTION_V1_READY"
    NEEDS_HARDENING = "NEEDS_HARDENING"
    PROTOTYPE_INCOMPLETE = "PROTOTYPE_INCOMPLETE"
    COLLEGE_TOY_OR_STUB = "COLLEGE_TOY_OR_STUB"


class ProjectKind(str, Enum):
    FULLSTACK_WEB = "fullstack_web"
    API_SERVICE = "api_service"
    CLI_OR_ENGINE = "cli_or_engine"
    ML_PIPELINE = "ml_pipeline"
    SECURITY_TOOL = "security_tool"
    BROWSER_EXTENSION = "browser_extension"
    NOTEBOOK_OR_COURSEWORK = "notebook_or_coursework"
    PROFILE_OR_DOCS = "profile_or_docs"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    pillar: str
    severity: Severity
    title: str
    message: str
    file_path: str = ""
    line_number: int = 0
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass(frozen=True)
class VetoGate:
    gate_id: str
    name: str
    passed: bool
    reason: str
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PillarScore:
    name: str
    weight: float
    raw_score: float
    weighted_score: float
    checks_passed: int
    checks_total: int
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProjectInventory:
    project_name: str
    root_path: str
    project_kind: ProjectKind
    languages: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    source_files: list[str] = field(default_factory=list)
    test_files: list[str] = field(default_factory=list)
    infra_files: list[str] = field(default_factory=list)
    doc_files: list[str] = field(default_factory=list)
    tracked_files: list[str] = field(default_factory=list)
    source_loc: int = 0
    test_loc: int = 0
    module_count: int = 0
    is_git_repo: bool = False
    git_remote: str = ""
    dependencies: set[str] = field(default_factory=set)

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_name": self.project_name,
            "root_path": self.root_path,
            "project_kind": self.project_kind.value,
            "languages": self.languages,
            "frameworks": self.frameworks,
            "source_file_count": len(self.source_files),
            "test_file_count": len(self.test_files),
            "infra_files": self.infra_files,
            "doc_files": self.doc_files,
            "source_loc": self.source_loc,
            "test_loc": self.test_loc,
            "module_count": self.module_count,
            "is_git_repo": self.is_git_repo,
            "git_remote": self.git_remote,
            "dependency_count": len(self.dependencies),
        }


@dataclass
class RuntimeExecutionResult:
    checks_executed: list[str] = field(default_factory=list)
    compile_passed: bool = False
    tests_executed: bool = False
    tests_passed: bool = False
    passed_count: int = 0
    failed_count: int = 0
    skipped_count: int = 0
    assertion_count: int = 0
    build_executed: bool = False
    build_passed: bool = False
    logs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditReport:
    project_name: str
    audited_at: str
    overall_score: float
    verdict: Verdict
    v1_ready: bool
    inventory: ProjectInventory
    runtime: RuntimeExecutionResult
    pillars: list[PillarScore] = field(default_factory=list)
    veto_gates: list[VetoGate] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    required_upgrades: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_name": self.project_name,
            "audited_at": self.audited_at,
            "overall_score": round(self.overall_score, 2),
            "verdict": self.verdict.value,
            "v1_ready": self.v1_ready,
            "inventory": self.inventory.to_dict(),
            "runtime": self.runtime.to_dict(),
            "pillars": [p.to_dict() for p in self.pillars],
            "veto_gates": [g.to_dict() for g in self.veto_gates],
            "findings_summary": {
                sev.value: sum(1 for f in self.findings if f.severity == sev)
                for sev in Severity
            },
            "findings": [f.to_dict() for f in self.findings],
            "required_upgrades": self.required_upgrades,
        }
