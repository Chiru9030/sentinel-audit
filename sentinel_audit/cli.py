"""Command-line entrypoint for Sentinel Audit (`python3 -m sentinel_audit`)."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

from .dashboard import render_markdown_report, render_portfolio_html, render_portfolio_markdown
from .models import AuditReport
from .scorer import audit_project

GITHUB_USER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
SAFE_CLONE_URL_RE = re.compile(r"^(?:https://|ssh://|git@)[A-Za-z0-9._:/@-]+$")


def _write_outputs(
    reports: list[AuditReport],
    json_out: str | None,
    md_out: str | None,
    html_out: str | None,
) -> None:
    if json_out:
        Path(json_out).write_text(
            json.dumps(reports[0].to_dict() if len(reports) == 1 else [r.to_dict() for r in reports], indent=2),
            encoding="utf-8",
        )
    if md_out:
        content = (
            render_markdown_report(reports[0])
            if len(reports) == 1
            else render_portfolio_markdown(reports)
        )
        Path(md_out).write_text(content, encoding="utf-8")
    if html_out:
        Path(html_out).write_text(render_portfolio_html(reports), encoding="utf-8")


def _print_summary(report: AuditReport) -> None:
    status = "PASS (V1 READY)" if report.v1_ready else f"REJECTED ({report.verdict.value})"
    failed_gates = [g.gate_id for g in report.veto_gates if not g.passed]
    print(
        f"[{report.project_name}] Score={report.overall_score:5.1f}/100 | "
        f"LoC={report.inventory.source_loc:5d} | Tests={len(report.inventory.test_files)} "
        f"(pass={report.runtime.passed_count}) | Vetoes={failed_gates or 'NONE'} -> {status}"
    )


def _list_github_repos_rest(username: str) -> list[dict[str, object]]:
    """Fetch public (or token-accessible) repositories via GitHub REST API v3."""
    url = f"https://api.github.com/users/{username}/repos?per_page=100&type=owner&sort=updated"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "sentinel-audit/1.0",
    }
    token = (os.getenv("GH_TOKEN") or os.getenv("GITHUB_TOKEN") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # nosec B310 - fixed https://api.github.com URL
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Failed to list GitHub repositories via REST API: {exc}") from exc

    if not isinstance(payload, list):
        raise RuntimeError("Unexpected response format from GitHub REST API")
    return [
        {
            "name": item.get("name", ""),
            "url": item.get("clone_url", ""),
            "sshUrl": item.get("ssh_url", ""),
            "isPrivate": bool(item.get("private", False)),
        }
        for item in payload
        if isinstance(item, dict)
    ]


def _sync_github_repos(username: str, cache_dir: Path) -> list[tuple[str, Path]]:
    if not GITHUB_USER_RE.match(username):
        raise ValueError(f"Invalid GitHub username: '{username}'")
    gh_bin = shutil.which("gh")
    git_bin = shutil.which("git")
    if not git_bin:
        raise RuntimeError("`git` binary is required in PATH for `github` mode")

    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_root = cache_dir.resolve()

    repos: list[dict[str, object]] | None = None
    if gh_bin:
        res = subprocess.run(
            [gh_bin, "repo", "list", username, "--limit", "100", "--json", "name,sshUrl,url,isPrivate"],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=60,
            check=False,
        )
        if res.returncode == 0:
            repos = json.loads(res.stdout)

    if repos is None:
        repos = _list_github_repos_rest(username)
    synced: list[tuple[str, Path]] = []
    for repo in sorted(repos, key=lambda r: r["name"].lower()):
        name = str(repo.get("name", "")).strip()
        if not name or "/" in name or "\\" in name or name in (".", ".."):
            continue
        target = (cache_root / name).resolve()
        if not target.is_relative_to(cache_root):
            continue

        # Prefer HTTPS clone URL when available so CI/containers without SSH keys work out of the box
        clone_url = str(repo.get("url") or repo.get("sshUrl") or "").strip()
        if not SAFE_CLONE_URL_RE.match(clone_url):
            continue

        if (target / ".git").exists():
            subprocess.run(
                [git_bin, "-C", str(target), "pull", "--ff-only"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=60,
            )
        else:
            clone_res = subprocess.run(
                [git_bin, "clone", "--depth", "1", "--", clone_url, str(target)],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=90,
            )
            if clone_res.returncode != 0:
                ssh_url = str(repo.get("sshUrl") or "").strip()
                if ssh_url and ssh_url != clone_url and SAFE_CLONE_URL_RE.match(ssh_url):
                    subprocess.run(
                        [git_bin, "clone", "--depth", "1", "--", ssh_url, str(target)],
                        capture_output=True,
                        text=True,
                        stdin=subprocess.DEVNULL,
                        timeout=90,
                        check=True,
                    )
                else:
                    raise RuntimeError(f"git clone failed for {name}: {clone_res.stderr.strip()}")
        synced.append((name, target))
    return synced


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel-audit",
        description="Uncompromising zero-tolerance production readiness & security auditor.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Audit a single project directory.")
    p_audit.add_argument("path", help="Path to project root directory")
    p_audit.add_argument("--name", help="Override project name")
    p_audit.add_argument("--no-exec", action="store_true", help="Skip runtime test/compile execution")
    p_audit.add_argument("--strict", action="store_true", help="Exit with code 2 unless V1 Ready (or set SENTINEL_STRICT=1)")
    p_audit.add_argument("--json-out", help="Write JSON report file")
    p_audit.add_argument("--md-out", help="Write Markdown report file")
    p_audit.add_argument("--html-out", help="Write interactive HTML report file")

    p_port = sub.add_parser("portfolio", help="Audit every subdirectory inside a workspace.")
    p_port.add_argument("directory", help="Parent folder containing multiple project folders")
    p_port.add_argument("--no-exec", action="store_true", help="Skip runtime execution")
    p_port.add_argument("--strict", action="store_true", help="Exit with code 2 if any project fails V1")
    p_port.add_argument("--json-out", help="Write portfolio JSON report")
    p_port.add_argument("--md-out", help="Write portfolio Markdown report")
    p_port.add_argument("--html-out", help="Write interactive jQuery/Tailwind HTML dashboard")

    p_gh = sub.add_parser("github", help="Clone/update and audit all GitHub repositories for a user.")
    p_gh.add_argument("username", nargs="?", help="GitHub username (defaults to GITHUB_AUDIT_USER env var)")
    p_gh.add_argument(
        "--cache-dir",
        default=os.getenv("SENTINEL_CACHE_DIR", str(Path.home() / ".cache" / "sentinel_github_cache")),
        help="Local clone cache path (defaults to SENTINEL_CACHE_DIR)",
    )
    p_gh.add_argument("--no-exec", action="store_true", help="Skip runtime execution")
    p_gh.add_argument("--strict", action="store_true", help="Exit with code 2 if any repo fails V1")
    p_gh.add_argument("--json-out", help="Write portfolio JSON report")
    p_gh.add_argument("--md-out", help="Write portfolio Markdown report")
    p_gh.add_argument("--html-out", help="Write interactive HTML dashboard")

    return parser


def _is_strict(flag_value: bool) -> bool:
    if flag_value:
        return True
    return os.getenv("SENTINEL_STRICT", "").strip().lower() in ("1", "true", "yes")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    run_exec = not args.no_exec
    strict_mode = _is_strict(bool(args.strict))
    reports: list[AuditReport] = []

    if args.command == "audit":
        target = Path(args.path).expanduser().resolve()
        if not target.is_dir():
            print(f"Error: project directory does not exist: {args.path}", file=sys.stderr)
            return 2
        rep = audit_project(str(target), project_name=args.name, run_exec=run_exec)
        reports.append(rep)
        _print_summary(rep)
        _write_outputs(reports, args.json_out, args.md_out, args.html_out)
        if strict_mode and not rep.v1_ready:
            return 2
        return 0

    if args.command == "portfolio":
        base = Path(args.directory).expanduser().resolve()
        if not base.is_dir():
            print(f"Error: portfolio directory does not exist: {args.directory}", file=sys.stderr)
            return 2
        for entry in sorted(base.iterdir(), key=lambda p: p.name.lower()):
            if entry.is_dir() and not entry.name.startswith("."):
                rep = audit_project(str(entry), project_name=entry.name, run_exec=run_exec)
                reports.append(rep)
                _print_summary(rep)
        if not reports:
            print(f"Error: no auditable project directories found under {base}", file=sys.stderr)
            if strict_mode:
                return 2
        _write_outputs(reports, args.json_out, args.md_out, args.html_out)
        if strict_mode and any(not r.v1_ready for r in reports):
            return 2
        return 0

    if args.command == "github":
        username = (args.username or os.getenv("GITHUB_AUDIT_USER", "")).strip()
        if not username:
            print("Error: GitHub username must be passed as argument or GITHUB_AUDIT_USER env var", file=sys.stderr)
            return 2
        cache = Path(os.path.expanduser(args.cache_dir))
        try:
            targets = _sync_github_repos(username, cache)
        except (ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            print(f"Error syncing GitHub repositories: {exc}", file=sys.stderr)
            return 2
        for name, target in targets:
            rep = audit_project(str(target), project_name=name, run_exec=run_exec)
            reports.append(rep)
            _print_summary(rep)
        if not reports:
            print(f"Error: no GitHub repositories synced for '{username}'", file=sys.stderr)
            if strict_mode:
                return 2
        _write_outputs(reports, args.json_out, args.md_out, args.html_out)
        if strict_mode and any(not r.v1_ready for r in reports):
            return 2
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
