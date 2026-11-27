"""Repository discovery, language/framework fingerprinting, and dependency inventory."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python < 3.11 fallback
    tomllib = None  # type: ignore[assignment]

from .models import ProjectInventory, ProjectKind

logger = logging.getLogger(__name__)


def _read_text_safe(fp: Path) -> str:
    try:
        return fp.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        logger.debug("Unable to read %s: %s", fp, exc)
        return ""

IGNORE_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".next",
    "dist",
    "build",
    "target",
    ".pytest_cache",
    ".mypy_cache",
    "coverage",
    ".turbo",
    ".cache",
}

SOURCE_EXTS = {
    ".py",
    ".go",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".sol",
    ".sql",
    ".lua",
    ".sh",
    ".html",
    ".css",
}

CODE_ONLY_EXTS = {".py", ".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".sol"}

LANG_MAP = {
    ".py": "Python",
    ".go": "Go",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".sol": "Solidity",
}

INFRA_NAMES = {
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
    "Vagrantfile",
    "vercel.json",
    "render.yaml",
    "fly.toml",
    "Procfile",
    "Jenkinsfile",
    ".dockerignore",
    ".gitignore",
    ".env.example",
}

TEST_PATTERNS = (
    re.compile(r"(^|/)tests?/"),
    re.compile(r"(^|/)__tests__/"),
    re.compile(r"_test\.(go|py|js|ts|tsx)$"),
    re.compile(r"^test_.*\.py$"),
    re.compile(r"\.(test|spec)\.(js|jsx|ts|tsx|mjs)$"),
)


def is_test_file(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    base = os.path.basename(norm)
    return any(p.search(norm) or p.search(base) for p in TEST_PATTERNS)


def count_nonempty_lines(file_path: Path) -> int:
    text = _read_text_safe(file_path)
    if not text:
        return 0
    count = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith(("#", "//", "/*", "*", "<!--")):
            continue
        count += 1
    return count


def parse_dependencies(root: Path) -> tuple[set[str], list[str]]:
    deps: set[str] = set()
    frameworks: set[str] = set()

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        dp = Path(dirpath)

        for fname in filenames:
            fp = dp / fname
            if fname.startswith("requirements") and fname.endswith(".txt"):
                for raw in _read_text_safe(fp).splitlines():
                    line = raw.split("#", 1)[0].strip()
                    if not line or line.startswith("-"):
                        continue
                    pkg = re.split(r"[=<>!~\[\];\s]", line, maxsplit=1)[0].lower()
                    if pkg:
                        deps.add(pkg)
            elif fname == "package.json":
                try:
                    data = json.loads(_read_text_safe(fp) or "{}")
                    for section in ("dependencies", "devDependencies", "peerDependencies"):
                        section_deps = data.get(section)
                        if isinstance(section_deps, dict):
                            for k in section_deps:
                                deps.add(k.lower())
                except json.JSONDecodeError as exc:
                    logger.debug("Malformed package.json at %s: %s", fp, exc)
            elif fname == "go.mod":
                for raw in _read_text_safe(fp).splitlines():
                    line = raw.strip()
                    if not line or line.startswith(("module ", "go ", "//", "require (", ")")):
                        continue
                    parts = line.split()
                    if parts[0] == "require" and len(parts) > 1:
                        deps.add(parts[1].lower())
                    elif "/" in parts[0]:
                        deps.add(parts[0].lower())
            elif fname == "pyproject.toml":
                raw_toml = _read_text_safe(fp)
                parsed_toml = False
                if tomllib is not None and raw_toml:
                    try:
                        data = tomllib.loads(raw_toml)
                        proj = data.get("project") or {}
                        raw_list: list[str] = []
                        if isinstance(proj.get("dependencies"), list):
                            raw_list.extend(str(d) for d in proj["dependencies"])
                        opt = proj.get("optional-dependencies")
                        if isinstance(opt, dict):
                            for grp in opt.values():
                                if isinstance(grp, list):
                                    raw_list.extend(str(d) for d in grp)
                        poetry_deps = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies")
                        if isinstance(poetry_deps, dict):
                            raw_list.extend(k for k in poetry_deps if k.lower() != "python")
                        for entry in raw_list:
                            pkg = re.split(r"[=<>!~\[\];\s]", entry.strip(), maxsplit=1)[0].lower()
                            if pkg:
                                deps.add(pkg)
                        parsed_toml = True
                    except Exception as exc:
                        logger.debug("Malformed pyproject.toml at %s: %s", fp, exc)
                if not parsed_toml:
                    for m in re.finditer(r"""['"]([a-zA-Z0-9][a-zA-Z0-9._-]*)(?:\[[^\]]*\])?(?:[<>=!~].*?)?['"]""", raw_toml):
                        deps.add(m.group(1).lower())

    framework_markers = {
        "next": "Next.js",
        "react": "React",
        "vue": "Vue",
        "express": "Express",
        "fastapi": "FastAPI",
        "flask": "Flask",
        "django": "Django",
        "streamlit": "Streamlit",
        "gin-gonic/gin": "Gin",
        "github.com/gin-gonic/gin": "Gin",
        "langgraph": "LangGraph",
        "langchain": "LangChain",
        "torch": "PyTorch",
        "scikit-learn": "Scikit-Learn",
        "xgboost": "XGBoost",
        "@supabase/supabase-js": "Supabase",
        "supabase": "Supabase",
        "pg": "PostgreSQL",
        "psycopg2": "PostgreSQL",
        "psycopg2-binary": "PostgreSQL",
        "asyncpg": "PostgreSQL",
        "mongoose": "MongoDB",
        "pymongo": "MongoDB",
        "redis": "Redis",
        "ioredis": "Redis",
        "github.com/redis/go-redis": "Redis",
        "jquery": "jQuery",
    }
    for dep in deps:
        for marker, label in framework_markers.items():
            if dep == marker or marker in dep:
                frameworks.add(label)

    return deps, sorted(frameworks)


def _git_info(root: Path) -> tuple[bool, str, list[str]]:
    if not (root / ".git").exists():
        return False, "", []
    git_bin = shutil.which("git")
    if not git_bin:
        return True, "", []
    try:
        remote_res = subprocess.run(
            [git_bin, "-C", str(root), "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=15,
        )
        remote = remote_res.stdout.strip() if remote_res.returncode == 0 else ""

        files_res = subprocess.run(
            [git_bin, "-C", str(root), "ls-files"],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=15,
        )
        tracked = (
            [line.strip() for line in files_res.stdout.splitlines() if line.strip()]
            if files_res.returncode == 0
            else []
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("git inspection failed for %s: %s", root, exc)
        return True, "", []
    return True, remote, tracked


def _classify_project(
    name: str,
    root: Path,
    source_files: list[str],
    deps: set[str],
    frameworks: list[str],
) -> ProjectKind:
    lower_name = name.lower()
    all_files = {p.lower() for p in source_files}
    has_notebooks = any(
        not any(part in IGNORE_DIRS for part in p.relative_to(root).parts)
        for p in root.rglob("*.ipynb")
    )

    if lower_name == "chiru9030" or (not source_files and not has_notebooks):
        return ProjectKind.PROFILE_OR_DOCS

    if re.search(r"(?:^|[-_\s])(lab|labs|experiment|experiments|coursework|assignment)(?:$|[-_\s])", lower_name) or (
        has_notebooks and len(source_files) <= 2
    ):
        return ProjectKind.NOTEBOOK_OR_COURSEWORK

    if (root / "manifest.json").exists() or any(p.endswith("manifest.json") for p in all_files):
        if "fastapi" in deps or "flask" in deps or "express" in deps:
            return ProjectKind.FULLSTACK_WEB
        return ProjectKind.BROWSER_EXTENSION

    has_ui = bool({"Next.js", "React", "Vue", "Streamlit", "jQuery"} & set(frameworks)) or any(
        p.endswith((".tsx", ".jsx", "index.html")) for p in all_files
    )
    has_backend = bool({"Express", "FastAPI", "Flask", "Gin", "Django"} & set(frameworks)) or any(
        d in deps for d in ("http", "fastify", "hono")
    )

    if has_ui and (has_backend or "Next.js" in frameworks):
        return ProjectKind.FULLSTACK_WEB
    if has_backend:
        return ProjectKind.API_SERVICE

    name_tokens = set(re.findall(r"[a-z0-9]+", lower_name))
    sec_substrings = ("vuln", "auditor", "proxy", "ransomware", "phishing", "threat", "encrypt", "security")
    sec_tokens = {"ids", "sec"}
    if any(k in lower_name for k in sec_substrings) or bool(sec_tokens & name_tokens):
        return ProjectKind.SECURITY_TOOL

    if {"PyTorch", "Scikit-Learn", "XGBoost"} & set(frameworks) or "ml" in name_tokens or "bank" in name_tokens:
        return ProjectKind.ML_PIPELINE

    return ProjectKind.CLI_OR_ENGINE


def discover_project(project_path: str | Path, project_name: str | None = None) -> ProjectInventory:
    root = Path(project_path).resolve()
    name = project_name or root.name

    is_git, git_remote, tracked_files = _git_info(root)
    deps, frameworks = parse_dependencies(root)

    source_files: list[str] = []
    test_files: list[str] = []
    infra_files: list[str] = []
    doc_files: list[str] = []
    langs: set[str] = set()
    modules: set[str] = set()

    source_loc = 0
    test_loc = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        dp = Path(dirpath)

        for fname in filenames:
            fp = dp / fname
            rel = str(fp.relative_to(root)).replace("\\", "/")
            ext = fp.suffix.lower()

            if fname in INFRA_NAMES or "/.github/" in f"/{rel}" or rel.startswith(("k8s/", "deploy/", ".github/")):
                if ext in {".yml", ".yaml", ".sh", ".json", ""} or fname in INFRA_NAMES:
                    infra_files.append(rel)

            if ext in {".md", ".rst", ".txt"} and "requirements" not in fname.lower():
                doc_files.append(rel)

            if ext in SOURCE_EXTS:
                if is_test_file(rel):
                    test_files.append(rel)
                    test_loc += count_nonempty_lines(fp)
                else:
                    source_files.append(rel)
                    if ext in CODE_ONLY_EXTS:
                        source_loc += count_nonempty_lines(fp)
                        modules.add(os.path.dirname(rel) or ".")
                    if ext in LANG_MAP:
                        langs.add(LANG_MAP[ext])

    # Detect jQuery in HTML script tags even without npm package.json
    for rel in source_files:
        if rel.endswith(".html"):
            content = _read_text_safe(root / rel).lower()
            if "jquery" in content:
                frameworks.append("jQuery")
    frameworks = sorted(set(frameworks))

    packaged_modules = [
        f
        for f in source_files
        if os.path.splitext(f)[1].lower() in CODE_ONLY_EXTS
        and "/" in f
        and os.path.basename(f) != "__init__.py"
    ]
    effective_module_count = max(len(modules), len(packaged_modules) if packaged_modules else 0)

    kind = _classify_project(name, root, source_files, deps, frameworks)

    return ProjectInventory(
        project_name=name,
        root_path=str(root),
        project_kind=kind,
        languages=sorted(langs),
        frameworks=frameworks,
        source_files=sorted(source_files),
        test_files=sorted(test_files),
        infra_files=sorted(set(infra_files)),
        doc_files=sorted(doc_files),
        tracked_files=tracked_files,
        source_loc=source_loc,
        test_loc=test_loc,
        module_count=effective_module_count,
        is_git_repo=is_git,
        git_remote=git_remote,
        dependencies=deps,
    )
