from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

from .fuzzer import SANITIZER_RE, build_exec_cmd, build_sanitizer_env, run_fuzz_campaign
from .harness_gen import compile_fuzz_binary
from .models import CrashArtifact, FuzzMetrics, GateResult, PatchCandidate, ProofReport, TargetSurface
from .patcher import prepare_worktree

ALLOWED_PATCH_EXTS = {".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx"}
TEST_PATH_RE = re.compile(r"(^|/)(tests?|spec|fuzz|examples?)(/|$)", re.IGNORECASE)
SUPPRESSION_RE = re.compile(
    r"(NO_SANITIZE|no_sanitize|__asan_|__lsan_|__ubsan_|ASAN_OPTIONS|"
    r"UBSAN_OPTIONS|disable_leak_detection|sanitizer_ignorelist)",
    re.IGNORECASE,
)


def _run_native_tests(repo_dir: Path, test_cmd_override: str | None = None) -> tuple[bool, str]:
    if test_cmd_override:
        proc = subprocess.run(
            test_cmd_override,
            shell=True,
            cwd=repo_dir,
            capture_output=True,
            text=True,
            timeout=300,
        )
        return proc.returncode == 0, (proc.stdout + "\n" + proc.stderr)[-1500:]

    if (repo_dir / "CMakeLists.txt").exists() and shutil.which("cmake") and shutil.which("ctest"):
        build_dir = repo_dir / "build_verify"
        cfg = ["cmake", "-S", str(repo_dir), "-B", str(build_dir)]
        if shutil.which("ninja"):
            cfg.extend(["-G", "Ninja"])
        r_cfg = subprocess.run(cfg, capture_output=True, text=True, timeout=180)
        if r_cfg.returncode != 0:
            return False, f"cmake configure failed: {r_cfg.stderr[-1000:]}"
        r_bld = subprocess.run(
            ["cmake", "--build", str(build_dir), "--parallel"],
            capture_output=True,
            text=True,
            timeout=300,
        )
        if r_bld.returncode != 0:
            return False, f"cmake build failed: {r_bld.stderr[-1000:]}"
        r_tst = subprocess.run(
            ["ctest", "--test-dir", str(build_dir), "--output-on-failure"],
            capture_output=True,
            text=True,
            timeout=300,
        )
        return r_tst.returncode == 0, (r_tst.stdout + "\n" + r_tst.stderr)[-1500:]

    if (repo_dir / "Makefile").exists() and shutil.which("make"):
        makefile = (repo_dir / "Makefile").read_text(encoding="utf-8", errors="ignore")
        if re.search(r"^test\s*:", makefile, re.MULTILINE):
            r_tst = subprocess.run(
                ["make", "test"],
                cwd=repo_dir,
                capture_output=True,
                text=True,
                timeout=300,
            )
            return r_tst.returncode == 0, (r_tst.stdout + "\n" + r_tst.stderr)[-1500:]

    if any(repo_dir.glob("test_*.py")) and shutil.which("pytest"):
        r_tst = subprocess.run(
            ["pytest", "-q"],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            timeout=300,
        )
        return r_tst.returncode == 0, (r_tst.stdout + "\n" + r_tst.stderr)[-1500:]

    return False, "No native test suite detected (pass --test-cmd to verify Gate 4 explicitly)."


def _check_minimality_and_hygiene(
    patch: PatchCandidate, aegis_repo_root: Path, max_changed_lines: int = 120
) -> tuple[bool, str]:
    issues: list[str] = []
    if not patch.touched_files:
        issues.append("Patch touches zero files.")
    if "deleted file mode" in patch.diff_text:
        issues.append("Patch deletes one or more files.")
    if "GIT binary patch" in patch.diff_text:
        issues.append("Patch contains binary data.")
    total_changed = patch.lines_added + patch.lines_removed
    if total_changed == 0:
        issues.append("Patch makes no line changes.")
    if total_changed > max_changed_lines:
        issues.append(f"Patch modifies {total_changed} lines (threshold: {max_changed_lines}).")

    for f in patch.touched_files:
        if TEST_PATH_RE.search(f):
            issues.append(f"Patch modifies test/fuzz/example path: {f}")
        if Path(f).suffix.lower() not in ALLOWED_PATCH_EXTS:
            issues.append(f"Patch modifies non-C/C++ file: {f}")

    # Inspect only added lines so context/removed comments do not false-trigger
    for line in patch.diff_text.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            m = SUPPRESSION_RE.search(line[1:])
            if m:
                issues.append(f"Added line contains sanitizer suppression token: {m.group(1)}")

    if (aegis_repo_root / ".git").exists():
        tracked = subprocess.run(
            ["git", "-C", str(aegis_repo_root), "ls-files", "workspaces", "corpus"],
            capture_output=True,
            text=True,
        )
        if tracked.stdout.strip():
            issues.append(f"Tracked workspace/corpus files detected: {tracked.stdout.strip()}")

    if issues:
        return False, "; ".join(issues)
    return True, (
        f"Touched {len(patch.touched_files)} file(s), "
        f"+{patch.lines_added}/-{patch.lines_removed} lines; no suppressions or test deletions."
    )


def verify_five_gates(
    repo_url: str,
    target_name: str,
    commit_ref: str,
    resolved_commit: str,
    base_repo: Path,
    aegis_repo_root: Path,
    surface: TargetSurface,
    metrics: FuzzMetrics,
    crash: CrashArtifact,
    patch: PatchCandidate,
    harness_path: Path,
    unpatched_bin: Path,
    workspace_dir: Path,
    compiler: str = "clang-21",
    detect_leaks: bool = False,
    smoke_budget_sec: int = 15,
    test_cmd_override: str | None = None,
    cpu_mask: str | None = "0xf0",
) -> ProofReport:
    gates: list[GateResult] = []
    env = build_sanitizer_env(detect_leaks=detect_leaks)
    poc = Path(crash.poc_path)

    # Gate 1: Deterministic crash reproduction on unpatched binary
    g1_run = subprocess.run(
        build_exec_cmd(unpatched_bin, [str(poc)]),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    g1_has_san = bool(SANITIZER_RE.search(g1_run.stderr))
    g1_ok = g1_run.returncode != 0 and g1_has_san
    gates.append(
        GateResult(
            gate_id=1,
            name="Deterministic Crash Reproduction (Unpatched)",
            passed=g1_ok,
            detail=f"exit={g1_run.returncode}, sanitizer_report={g1_has_san}, poc_sha256={crash.poc_sha256[:16]}",
        )
    )

    # Gate 2: Clean patch application on pristine checkout
    verify_wt = workspace_dir / "verify_clean_wt"
    prepare_worktree(base_repo, resolved_commit, verify_wt)
    patch_file = workspace_dir / "verified_patch.diff"
    patch_file.write_text(patch.diff_text, encoding="utf-8")

    g2_chk = subprocess.run(
        ["git", "-C", str(verify_wt), "apply", "--check", str(patch_file)],
        capture_output=True,
        text=True,
    )
    g2_ok = g2_chk.returncode == 0
    gates.append(
        GateResult(
            gate_id=2,
            name="Patch Clean Application",
            passed=g2_ok,
            detail="git apply --check exited 0" if g2_ok else f"exit={g2_chk.returncode}: {g2_chk.stderr.strip()[:200]}",
        )
    )

    # Gate 3: Crash elimination on patched binary
    patched_bin = workspace_dir / "fuzz_patched_verify"
    g3_ok = False
    g3_detail = "Skipped due to Gate 2 failure."
    if g2_ok:
        subprocess.run(["git", "-C", str(verify_wt), "apply", str(patch_file)], check=True, capture_output=True)
        comp_ok, comp_log = compile_fuzz_binary(
            harness_path=harness_path,
            repo_dir=verify_wt,
            output_bin=patched_bin,
            compiler=compiler,
        )
        if not comp_ok:
            g3_detail = f"Patched compile failed: {comp_log[:200]}"
        else:
            g3_run = subprocess.run(
                build_exec_cmd(patched_bin, [str(poc)]),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            san_hit = bool(SANITIZER_RE.search(g3_run.stderr))
            g3_ok = g3_run.returncode == 0 and not san_hit
            g3_detail = f"exit={g3_run.returncode}, sanitizer_warnings={san_hit}"
    gates.append(
        GateResult(
            gate_id=3,
            name="Crash Elimination (Patched)",
            passed=g3_ok,
            detail=g3_detail,
        )
    )

    # Gate 4: Regression safety (native tests + 15s smoke fuzz)
    g4_ok = False
    g4_detail = "Skipped due to Gate 3 failure."
    if g3_ok:
        tests_ok, tests_log = _run_native_tests(verify_wt, test_cmd_override=test_cmd_override)
        smoke_metrics, smoke_crash, _ = run_fuzz_campaign(
            fuzz_bin=patched_bin,
            corpus_dir=workspace_dir / "smoke_corpus",
            artifact_dir=workspace_dir / "smoke_artifacts",
            budget_sec=smoke_budget_sec,
            cpu_mask=cpu_mask,
            detect_leaks=detect_leaks,
        )
        smoke_ok = smoke_crash is None and smoke_metrics.exit_code == 0
        g4_ok = tests_ok and smoke_ok
        g4_detail = (
            f"native_tests={'PASS' if tests_ok else 'FAIL'} ({tests_log.strip()[:120]}); "
            f"smoke_fuzz_{smoke_budget_sec}s={'PASS' if smoke_ok else 'FAIL'} "
            f"(cov={smoke_metrics.cov}, ft={smoke_metrics.ft}, exec/s={smoke_metrics.exec_per_sec})"
        )
    gates.append(
        GateResult(
            gate_id=4,
            name="Regression Safety",
            passed=g4_ok,
            detail=g4_detail,
        )
    )

    # Gate 5: Minimality & hygiene
    g5_ok, g5_detail = _check_minimality_and_hygiene(patch, aegis_repo_root)
    gates.append(
        GateResult(
            gate_id=5,
            name="Minimality & Hygiene",
            passed=g5_ok,
            detail=g5_detail,
        )
    )

    return ProofReport(
        repo_url=repo_url,
        target_name=target_name,
        commit_ref=commit_ref,
        resolved_commit=resolved_commit,
        surface=surface,
        metrics=metrics,
        crash=crash,
        patch=patch,
        gates=gates,
        all_passed=all(g.passed for g in gates),
    )
