"""Runtime execution, compile/lint validation, and real test-suite verification."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .models import Finding, ProjectInventory, ProjectKind, RuntimeExecutionResult, Severity

ASSERT_PATTERNS = (
    re.compile(r"\bassert\b"),
    re.compile(r"\bself\.assert[A-Za-z]+\("),
    re.compile(r"\bexpect\("),
    re.compile(r"\bt\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\("),
    re.compile(r"\b(?:assert|require)\.[A-Za-z]+\("),
)


def _run_cmd(cmd: list[str], cwd: Path, timeout: int = 90, env: dict[str, str] | None = None) -> tuple[int, str]:
    try:
        merged_env = {**os.environ, "CI": "true", "NEXT_TELEMETRY_DISABLED": "1"}
        if env:
            merged_env.update(env)
        res = subprocess.run(
            cmd,
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=merged_env,
        )
        out = (res.stdout + "\n" + res.stderr).strip()
        return res.returncode, out
    except subprocess.TimeoutExpired:
        return 124, f"Command timed out after {timeout}s: {' '.join(cmd)}"
    except OSError as exc:
        return 127, str(exc)


def _python_exec(root: Path) -> str:
    for candidate in (root / ".venv" / "bin" / "python", root / "venv" / "bin" / "python"):
        if candidate.exists():
            return str(candidate)
    return sys.executable


def _count_assertions(root: Path, test_files: list[str]) -> int:
    count = 0
    for rel in test_files:
        fp = root / rel
        if not fp.exists():
            continue
        text = fp.read_text(encoding="utf-8", errors="ignore")
        for line in text.splitlines():
            s = line.strip()
            if s.startswith(("#", "//")):
                continue
            if any(p.search(s) for p in ASSERT_PATTERNS):
                count += 1
    return count


def audit_runtime(inv: ProjectInventory, run_exec: bool = True) -> tuple[list[Finding], RuntimeExecutionResult]:
    findings: list[Finding] = []
    rt = RuntimeExecutionResult()
    root = Path(inv.root_path)

    if inv.project_kind == ProjectKind.PROFILE_OR_DOCS:
        rt.compile_passed = True
        rt.tests_passed = True
        rt.build_passed = True
        return findings, rt

    # 1. Test existence and authentic assertions check
    if not inv.test_files:
        findings.append(
            Finding(
                rule_id="TEST-ZERO-TESTS",
                pillar="Testing & Verification",
                severity=Severity.CRITICAL,
                title="Zero Automated Test Files",
                message="Repository contains 0 unit or integration test files.",
                remediation="Create real automated tests with strict assertions covering domain, auth, DB, and edge cases.",
            )
        )
    else:
        rt.assertion_count = _count_assertions(root, inv.test_files)
        if rt.assertion_count == 0:
            findings.append(
                Finding(
                    rule_id="TEST-NO-ASSERTIONS",
                    pillar="Testing & Verification",
                    severity=Severity.CRITICAL,
                    title="Sham Test Suite With Zero Assertions",
                    message=f"Found {len(inv.test_files)} test file(s) but 0 real assertions (`assert`/`expect`/`t.Fatal`).",
                    remediation="Add explicit behavioral assertions verifying success and error paths.",
                )
            )

    if not run_exec:
        return findings, rt

    compile_ok = True
    build_ok = True

    # 2. Python checks
    if "Python" in inv.languages:
        py_bin = _python_exec(root)
        py_sources = [f for f in inv.source_files if f.endswith(".py")]
        if py_sources:
            rt.checks_executed.append("python_compileall")
            with tempfile.TemporaryDirectory() as tmp_pycache:
                code, out = _run_cmd(
                    [py_bin, "-m", "compileall", "-q", *[str(root / f) for f in py_sources]],
                    root,
                    env={"PYTHONPYCACHEPREFIX": tmp_pycache},
                )
            if code != 0:
                compile_ok = False
                findings.append(
                    Finding(
                        rule_id="BUILD-PY-COMPILE-FAIL",
                        pillar="Testing & Verification",
                        severity=Severity.CRITICAL,
                        title="Python Compilation Failure",
                        message=out[:400],
                        remediation="Fix syntax or indentation failures across Python modules.",
                    )
                )

        py_tests = [f for f in inv.test_files if f.endswith(".py")]
        if py_tests:
            # Prefer pytest if installed inside env, else fallback to unittest discover
            has_pytest, _ = _run_cmd([py_bin, "-c", "import pytest"], root, timeout=15)
            if has_pytest == 0:
                rt.checks_executed.append("pytest")
                code, out = _run_cmd([py_bin, "-m", "pytest", "-q", "--tb=short"], root, timeout=120)
                rt.tests_executed = True
                rt.logs.append(f"[pytest] exit={code}: {out[-350:]}")
                m_pass = re.search(r"(\d+)\s+passed", out)
                m_fail = re.search(r"(\d+)\s+(?:failed|error)", out)
                m_skip = re.search(r"(\d+)\s+skipped", out)
                rt.passed_count += int(m_pass.group(1)) if m_pass else 0
                rt.failed_count += int(m_fail.group(1)) if m_fail else (1 if code != 0 else 0)
                rt.skipped_count += int(m_skip.group(1)) if m_skip else 0
                if code != 0:
                    rt.tests_passed = False
                    findings.append(
                        Finding(
                            rule_id="TEST-PYTEST-FAIL",
                            pillar="Testing & Verification",
                            severity=Severity.CRITICAL,
                            title="Pytest Execution Failed",
                            message=out[-400:],
                            remediation="Install missing dependencies cleanly in `.venv` and fix failing tests.",
                        )
                    )
                elif rt.skipped_count > 0:
                    findings.append(
                        Finding(
                            rule_id="TEST-SKIPPED",
                            pillar="Testing & Verification",
                            severity=Severity.HIGH,
                            title="Skipped Tests Detected",
                            message=f"{rt.skipped_count} test(s) were skipped during pytest run.",
                            remediation="Zero-skip policy: eliminate skipped tests or run against real/sandbox fixtures.",
                        )
                    )
            else:
                rt.checks_executed.append("unittest")
                # Deduplicate child test dirs whose ancestor dir is already discovered
                raw_dirs = sorted({(root / f).parent.resolve() for f in py_tests}, key=lambda p: len(p.parts))
                top_dirs: list[Path] = []
                for cand in raw_dirs:
                    if not any(cand.is_relative_to(parent) for parent in top_dirs):
                        top_dirs.append(cand)
                total_ran = 0
                all_ok = True
                for td in top_dirs:
                    code, out = _run_cmd([py_bin, "-m", "unittest", "discover", "-s", str(td), "-v"], root, timeout=120)
                    rt.tests_executed = True
                    rt.logs.append(f"[unittest {td.name}] exit={code}: {out[-300:]}")
                    m_ran = re.search(r"Ran\s+(\d+)\s+test", out)
                    ran_n = int(m_ran.group(1)) if m_ran else 0
                    m_skip_u = re.search(r"skipped=(\d+)", out)
                    skip_u = int(m_skip_u.group(1)) if m_skip_u else 0
                    rt.skipped_count += skip_u
                    total_ran += ran_n
                    if code != 0 or ran_n == 0:
                        all_ok = False
                        rt.failed_count += max(1, ran_n) if code != 0 else 0
                        findings.append(
                            Finding(
                                rule_id="TEST-UNITTEST-FAIL",
                                pillar="Testing & Verification",
                                severity=Severity.CRITICAL if code != 0 else Severity.HIGH,
                                title="Python Unittest Execution Failed or Discovered 0 Tests",
                                message=out[-400:],
                                remediation="Install dependencies in `.venv` and use standard unittest/pytest test discovery.",
                            )
                        )
                    elif skip_u > 0:
                        findings.append(
                            Finding(
                                rule_id="TEST-SKIPPED",
                                pillar="Testing & Verification",
                                severity=Severity.HIGH,
                                title="Skipped Tests Detected",
                                message=f"{skip_u} test(s) were skipped during unittest run.",
                                remediation="Zero-skip policy: remove @unittest.skip / skipTest() or run against sandbox fixtures.",
                            )
                        )
                if all_ok and total_ran > 0:
                    rt.passed_count += max(0, total_ran - rt.skipped_count)

    _SKIP_PARTS = {".git", ".venv", "venv", "node_modules", ".next", "dist", "build", "target", "__pycache__"}

    # 3. Go checks
    go_mods = [p.parent for p in root.rglob("go.mod") if not (_SKIP_PARTS & set(p.parts))]
    for gdir in go_mods:
        go_bin = shutil.which("go")
        if not go_bin:
            break
        rt.checks_executed.append("go_vet_build_test")
        vcode, vout = _run_cmd([go_bin, "vet", "./..."], gdir, timeout=90)
        bcode, bout = _run_cmd([go_bin, "build", "./..."], gdir, timeout=90)
        if vcode != 0 or bcode != 0:
            compile_ok = False
            build_ok = False
            findings.append(
                Finding(
                    rule_id="BUILD-GO-FAIL",
                    pillar="Testing & Verification",
                    severity=Severity.CRITICAL,
                    title="Go Vet / Build Failure",
                    message=(vout + "\n" + bout)[:400],
                    file_path=str(gdir.relative_to(root)) if gdir != root else ".",
                    remediation="Fix Go compilation and static vet errors.",
                )
            )
        tcode, tout = _run_cmd([go_bin, "test", "-race", "-count=1", "-v", "./..."], gdir, timeout=150)
        rt.tests_executed = True
        rt.logs.append(f"[go test] exit={tcode}: {tout[-350:]}")
        passed_go = len(re.findall(r"--- PASS:", tout))
        failed_go = len(re.findall(r"--- FAIL:", tout))
        skipped_go = len(re.findall(r"--- SKIP:", tout))
        rt.passed_count += passed_go
        rt.failed_count += failed_go
        rt.skipped_count += skipped_go
        if tcode != 0 or (passed_go == 0 and inv.test_files):
            findings.append(
                Finding(
                    rule_id="TEST-GO-FAIL",
                    pillar="Testing & Verification",
                    severity=Severity.CRITICAL,
                    title="Go Test Execution Failed or Ran Zero Tests",
                    message=tout[-400:],
                    remediation="Fix failing Go unit/integration tests and verify non-empty test cases.",
                )
            )
        elif skipped_go > 0:
            findings.append(
                Finding(
                    rule_id="TEST-SKIPPED",
                    pillar="Testing & Verification",
                    severity=Severity.HIGH,
                    title="Skipped Tests Detected",
                    message=f"{skipped_go} test(s) were skipped during `go test`.",
                    remediation="Zero-skip policy: eliminate `t.Skip()` calls and verify full coverage.",
                )
            )

    # 4. Node / TypeScript package checks
    pkg_files = [
        p
        for p in root.rglob("package.json")
        if not (_SKIP_PARTS & set(p.parts))
    ]
    for pkg_fp in pkg_files:
        pdir = pkg_fp.parent
        rel_dir = "." if pdir == root else str(pdir.relative_to(root))
        try:
            pkg_json = json.loads(pkg_fp.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, json.JSONDecodeError):
            continue
        scripts = pkg_json.get("scripts") or {}
        test_script = str(scripts.get("test", ""))
        if "no test specified" in test_script.lower():
            findings.append(
                Finding(
                    rule_id="TEST-PLACEHOLDER-SCRIPT",
                    pillar="Testing & Verification",
                    severity=Severity.HIGH,
                    title="Default Placeholder `npm test` Script",
                    message=f"`{rel_dir}/package.json` still has default placeholder test script.",
                    file_path=f"{rel_dir}/package.json",
                    remediation="Configure real Vitest/Jest/Node test runner in `package.json`.",
                )
            )

        has_node_mods = (pdir / "node_modules").exists()
        if has_node_mods:
            npm_bin = shutil.which("npm")
            npx_bin = shutil.which("npx")
            if (pdir / "tsconfig.json").exists() and npx_bin:
                rt.checks_executed.append(f"tsc:{rel_dir}")
                code, out = _run_cmd([npx_bin, "tsc", "--noEmit"], pdir, timeout=90)
                if code != 0:
                    compile_ok = False
                    findings.append(
                        Finding(
                            rule_id="BUILD-TS-FAIL",
                            pillar="Testing & Verification",
                            severity=Severity.CRITICAL,
                            title="TypeScript Typecheck Failed",
                            message=out[-400:],
                            file_path=rel_dir,
                            remediation="Fix all TypeScript compilation and type errors.",
                        )
                    )
            if "test" in scripts and "no test specified" not in test_script.lower() and npm_bin:
                rt.checks_executed.append(f"npm_test:{rel_dir}")
                code, out = _run_cmd([npm_bin, "test", "--if-present"], pdir, timeout=120)
                rt.tests_executed = True
                rt.logs.append(f"[npm test {rel_dir}] exit={code}: {out[-300:]}")
                if code != 0:
                    rt.failed_count += 1
                    findings.append(
                        Finding(
                            rule_id="TEST-NPM-FAIL",
                            pillar="Testing & Verification",
                            severity=Severity.CRITICAL,
                            title=f"npm test Failed in `{rel_dir}`",
                            message=out[-400:],
                            file_path=rel_dir,
                            remediation="Resolve failing JS/TS test assertions.",
                        )
                    )
                else:
                    skip_npm = 0
                    for pat in (
                        r"(?:skipped|todo)\s+(\d+)",
                        r"(\d+)\s+(?:skipped|pending)",
                        r"#\s*skipped\s+(\d+)",
                    ):
                        m_s = re.search(pat, out, re.IGNORECASE)
                        if m_s and int(m_s.group(1)) > 0:
                            skip_npm = max(skip_npm, int(m_s.group(1)))
                    rt.skipped_count += skip_npm
                    if skip_npm > 0:
                        findings.append(
                            Finding(
                                rule_id="TEST-SKIPPED",
                                pillar="Testing & Verification",
                                severity=Severity.HIGH,
                                title=f"Skipped JS/TS Tests Detected in `{rel_dir}`",
                                message=f"{skip_npm} test(s) were skipped/pending in `{rel_dir}`.",
                                file_path=rel_dir,
                                remediation="Zero-skip policy: enable and pass all test cases without `.skip`/`.todo`.",
                            )
                        )
                    pass_npm = 0
                    for p_pat in (
                        r"Tests\s+(\d+)\s+passed",
                        r"pass\s+(\d+)",
                        r"(\d+)\s+passing",
                        r"Tests:\s+.*\b(\d+)\s+passed",
                    ):
                        m_p = re.search(p_pat, out, re.IGNORECASE)
                        if m_p:
                            pass_npm = int(m_p.group(1))
                            break
                    rt.passed_count += pass_npm if pass_npm > 0 else max(1, rt.assertion_count)

            if "build" in scripts and npm_bin:
                rt.checks_executed.append(f"npm_build:{rel_dir}")
                rt.build_executed = True
                code, out = _run_cmd([npm_bin, "run", "build"], pdir, timeout=150)
                rt.logs.append(f"[npm build {rel_dir}] exit={code}: {out[-250:]}")
                if code != 0:
                    build_ok = False
                    findings.append(
                        Finding(
                            rule_id="BUILD-NPM-FAIL",
                            pillar="Testing & Verification",
                            severity=Severity.CRITICAL,
                            title=f"Production Build Failed in `{rel_dir}`",
                            message=out[-400:],
                            file_path=rel_dir,
                            remediation="Fix production bundle / build errors.",
                        )
                    )
        else:
            # Even without node_modules installed locally (e.g. fresh clone), check pure JS syntax if small files exist
            node_bin = shutil.which("node")
            if node_bin:
                js_files = [
                    f
                    for f in inv.source_files
                    if f.endswith((".js", ".mjs", ".cjs")) and not f.endswith(".min.js")
                ]
                for jf in js_files[:20]:
                    if (root / jf).exists():
                        c, o = _run_cmd([node_bin, "--check", str(root / jf)], root, timeout=15)
                        if c != 0 and "import " not in o and "export " not in o:
                            compile_ok = False
                            findings.append(
                                Finding(
                                    rule_id="BUILD-JS-SYNTAX-FAIL",
                                    pillar="Testing & Verification",
                                    severity=Severity.CRITICAL,
                                    title="JavaScript Syntax Error",
                                    message=o[:300],
                                    file_path=jf,
                                    remediation="Fix JS syntax error.",
                                )
                            )
            if inv.test_files and any(f.endswith((".js", ".ts", ".tsx")) for f in inv.test_files):
                rt.logs.append(f"[npm {rel_dir}] runtime test/build unverified: node_modules not installed locally")
                findings.append(
                    Finding(
                        rule_id="TEST-DEPS-UNVERIFIED",
                        pillar="Testing & Verification",
                        severity=Severity.HIGH,
                        title="JS/TS Test Suite Could Not Be Executed (`node_modules` Absent)",
                        message=f"Directory `{rel_dir}` lacks installed `node_modules`, so build/typecheck/tests remain unverified at runtime.",
                        file_path=rel_dir,
                        remediation="Run `npm ci && npm test && npm run build` cleanly to verify runtime pass.",
                    )
                )

    rt.compile_passed = compile_ok
    rt.build_passed = build_ok
    rt.tests_passed = (
        bool(inv.test_files)
        and rt.tests_executed
        and rt.failed_count == 0
        and rt.skipped_count == 0
        and rt.passed_count > 0
        and rt.assertion_count > 0
    )

    return findings, rt
