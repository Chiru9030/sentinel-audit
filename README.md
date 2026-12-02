# Sentinel Audit — Uncompromising Production Readiness Auditor

[![CI Pipeline](https://github.com/Chiru9030/sentinel-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Chiru9030/sentinel-audit/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Docker](https://img.shields.io/badge/Docker-Non--Root_UID_1000-2496ED?logo=docker&logoColor=white)](Dockerfile)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-CronJob-326CE5?logo=kubernetes&logoColor=white)](k8s/cronjob.yaml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

`sentinel-audit` is a strict, zero-tolerance audit and gating engine built to evaluate software repositories across **architecture depth**, **security/SAST**, **README-to-Code truthfulness**, **infrastructure/Docker/Kubernetes/CI readiness**, and **live compilation & test execution**.

No project passes its `V1_READY` gate if **any** Critical/High finding or **any** of its 8 Veto Gates fail.

---

## Live Interactive HTML Report Demo

![Sentinel Audit Report Demo](docs/demo.gif)

![Sentinel Audit Dashboard](docs/screenshot.png)

---

## System Architecture

```mermaid
flowchart LR
    CLI["sentinel-audit CLI (audit / portfolio / github)"] --> DISC["Repo Discovery & Stack Fingerprint"]
    DISC --> SEC["Secrets & AST/JS/Go SAST Scanner"]
    DISC --> CONT["Architecture & Anti-Stub Depth Gate"]
    DISC --> INFRA["Docker / K8s / CI / Env Auditor"]
    DISC --> README["README Truth & Link Verifier"]
    DISC --> RT["Live Build & Test Executor"]
    SEC & CONT & INFRA & README & RT --> SCORE["Weighted Scorer & 8 Veto Gates"]
    SCORE -->|Exit 2 on Veto| UI["Markdown / JSON / Interactive HTML Dashboard"]
```

```text
sentinel_audit/
├── models.py           # Typed findings, 8 VetoGates, 6 PillarScores, AuditReport
├── discovery.py        # Stack fingerprinting, dependency parsing, LoC & git tracking inventory
├── content_auditor.py  # Modularity, anti-toy/mock/stub detection, auth/DB/validation/healthcheck gates
├── security_auditor.py # Secret scanner, tracked credential/junk check, Python AST / JS / Go SAST
├── infra_auditor.py    # Dockerfile, Compose, Kubernetes YAML, CI/CD, Env, Cloud/VM audits
├── readme_auditor.py   # Local link integrity & README-vs-Code claim truth verification
├── runtime_auditor.py  # Executes compile checks & real test suites (`unittest`, `pytest`, `go test`, `npm`)
├── scorer.py           # 6-pillar weighted scorer + zero-tolerance veto evaluator + upgrade planner
├── dashboard.py        # Markdown dossier & interactive jQuery/Tailwind HTML report exporter
└── cli.py              # CLI (`audit`, `portfolio`, `github`) with `--strict` CI exit code 2
```

---

## Eight Uncompromising Veto Gates

1. **`VETO-01` Zero Secret & Credential Leaks:** Blocks any embedded API keys, private keys, DB credentials, or tracked `.env` files.
2. **`VETO-02` Production Depth (Zero Toy/Mock/Stub):** Blocks sub-150 LoC scripts, flat unmodular files, `NotImplementedError`, or mock/random-only primary runtimes.
3. **`VETO-03` README-to-Code Truthfulness:** Blocks missing/thin READMEs, inflated READMEs wrapping toy scripts, broken local links, or README claims (`PostgreSQL`, `Redis`, `Kubernetes`, `Tests`, `Auth`) unsupported by actual dependencies and code.
4. **`VETO-04` Real Build & Executed Tests:** Blocks 0 tests, assertionless tests, skipped tests, uninstalled JS dependencies blocking verification, or compilation/test failures.
5. **`VETO-05` Security, Auth & SAST Zero-Tolerance:** Blocks critical Python AST / JS / Go SAST bugs, tracked artifacts (`node_modules`, `.DS_Store`, `.venv`), missing `.gitignore`, or unauthenticated Web/API apps.
6. **`VETO-06` Validation, Persistence & Error Handling:** Blocks missing request validation, volatile storage on stateful Web/API apps, missing `/health` probes, and swallowed exceptions.
7. **`VETO-07` Docker, Kubernetes & CI/CD Readiness:** Blocks invalid/missing Dockerfiles, missing Kubernetes manifests or unbounded pods, missing `.env.example`, or missing GitHub Actions CI.
8. **`VETO-08` Zero Critical/High Findings Remaining:** Blocks V1 approval if any `CRITICAL` or `HIGH` finding persists.

---

## Quick Start & Installation

### Prerequisites
- Python 3.10+
- `PyYAML>=6.0.1` (`pip install -r requirements.txt` inside `.venv`)
- `gh` CLI (optional, for `github` portfolio mode)

### Environment Variables
See [`.env.example`](.env.example):
- `GITHUB_AUDIT_USER` — GitHub username for portfolio sync
- `GH_TOKEN` / `GITHUB_TOKEN` — Optional GitHub token for private repositories and REST API rate limits
- `SENTINEL_CACHE_DIR` — Local cache directory for cloned repos (defaults to `~/.cache/sentinel_github_cache`)
- `SENTINEL_STRICT` — Enforce strict exit code `2` on veto failure

### Usage Examples

```bash
# Audit a single local project with strict gating
python3 -m sentinel_audit audit /path/to/project --strict --md-out audit.md

# Audit every subfolder inside a workspace and generate interactive HTML dashboard
python3 -m sentinel_audit portfolio /path/to/projects --json-out report.json --html-out dashboard.html

# Clone/update and audit every repository on a GitHub account
python3 -m sentinel_audit github Chiru9030 --md-out portfolio_audit.md --html-out dashboard.html
```

---

## Testing

Run the full automated unit, SAST, and end-to-end fixture suite:

```bash
python3 -m unittest discover -s tests -v
```

---

## Deployment (Docker, Kubernetes & VM)

### Docker
```bash
docker build -t ghcr.io/chiru9030/sentinel-audit:v1.0.0 .
docker compose up
```

### Kubernetes & VM Provisioning
- Kubernetes manifests live under [`k8s/cronjob.yaml`](k8s/cronjob.yaml), [`k8s/configmap.yaml`](k8s/configmap.yaml), and [`k8s/secret.example.yaml`](k8s/secret.example.yaml) with non-root `securityContext`, resource requests/limits, and pinned `v1.0.0` images.
- Hardened Ubuntu/Debian VM setup script lives at [`deploy/vm/provision.sh`](deploy/vm/provision.sh).
- Automated CI test and self-audit pipeline runs via [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
