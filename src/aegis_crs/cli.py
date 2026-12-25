from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

from .fuzzer import run_fuzz_campaign
from .harness_gen import compile_fuzz_binary, generate_and_compile_harness
from .models import PatchCandidate
from .patcher import parse_diff_stats, synthesize_patch
from .publish import export_bundle, publish_to_github
from .scout import clone_target, scout_surfaces
from .triager import triage_crash
from .verify import verify_five_gates


def _safe_target_name(repo_url: str) -> str:
    stem = repo_url.rstrip("/").split("/")[-1]
    if stem.endswith(".git"):
        stem = stem[:-4]
    return re.sub(r"[^A-Za-z0-9._-]+", "_", stem) or "target"


def cmd_hunt(args: argparse.Namespace) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    root = Path(args.root).resolve()
    target_name = _safe_target_name(args.repo)
    workspace_dir = root / "workspaces" / target_name
    target_dir = workspace_dir / "repo"

    print(f"[1/6] Cloning {args.repo} @ {args.commit} ...")
    resolved_commit = clone_target(args.repo, args.commit, target_dir)
    include_dirs = [Path(p) for p in args.include_dir] if args.include_dir else None

    print(f"[2/6] Scouting source-level attack surfaces ({resolved_commit[:10]}) ...")
    surfaces = scout_surfaces(
        target_dir,
        include_dirs=include_dirs,
        compiler=args.compiler,
        function_filter=args.function,
    )
    if not surfaces:
        print("No suitable public C/C++ parser surfaces found.")
        return 0
    surface = surfaces[0]
    print(f"      Selected: {surface.function_name} ({surface.file_path}:{surface.line_number}) score={surface.risk_score}")

    print(f"[3/6] Generating & compiling LibFuzzer + ASan/UBSan harness ...")
    if args.harness_file:
        src_harness = Path(args.harness_file).resolve()
        harness_path = workspace_dir / src_harness.name
        shutil.copy2(src_harness, harness_path)
        unpatched_bin = workspace_dir / "fuzz_unpatched"
        ok, diag = compile_fuzz_binary(
            harness_path=harness_path,
            repo_dir=target_dir,
            output_bin=unpatched_bin,
            include_dirs=include_dirs,
            compiler=args.compiler,
        )
        if not ok:
            raise RuntimeError(f"Failed to compile provided harness {src_harness}:\n{diag}")
    else:
        harness_path, unpatched_bin = generate_and_compile_harness(
            surface=surface,
            repo_dir=target_dir,
            workspace_dir=workspace_dir,
            model_url=args.model_url,
            compiler=args.compiler,
            include_dirs=include_dirs,
        )

    cpu_mask = None if args.skip_taskset else args.cpu_mask
    print(f"[4/6] Running bounded fuzz campaign ({args.budget}s) ...")
    metrics, crash_file, raw_stderr = run_fuzz_campaign(
        fuzz_bin=unpatched_bin,
        corpus_dir=root / "corpus" / target_name,
        artifact_dir=workspace_dir / "artifacts",
        budget_sec=args.budget,
        cpu_mask=cpu_mask,
        detect_leaks=args.detect_leaks,
    )
    print(
        f"      Coverage: cov={metrics.cov} ft={metrics.ft} "
        f"exec/s={metrics.exec_per_sec} duration={metrics.duration_sec}s exit={metrics.exit_code}"
    )
    if crash_file is None:
        print("No sanitizer crash discovered within budget. Stopping cleanly.")
        return 0

    print(f"[5/6] Triaging crash & synthesizing minimal patch via {args.model_url} ...")
    crash = triage_crash(
        fuzz_bin=unpatched_bin,
        crash_file=crash_file,
        raw_stderr=raw_stderr,
        repo_dir=target_dir,
        workspace_dir=workspace_dir,
    )
    print(f"      Confirmed {crash.sanitizer}: {crash.crash_type} ({crash.cwe}) at {crash.crashing_file}:{crash.crashing_line}")

    if args.patch_file:
        diff_text = Path(args.patch_file).resolve().read_text(encoding="utf-8")
        touched, added, removed = parse_diff_stats(diff_text)
        patch = PatchCandidate(
            diff_text=diff_text,
            touched_files=touched,
            lines_added=added,
            lines_removed=removed,
            attempt=1,
        )
    else:
        patch = synthesize_patch(
            crash=crash,
            base_repo=target_dir,
            resolved_commit=resolved_commit,
            harness_path=harness_path,
            workspace_dir=workspace_dir,
            model_url=args.model_url,
            compiler=args.compiler,
            include_dirs=include_dirs,
            detect_leaks=args.detect_leaks,
        )

    print("[6/6] Running 5-Gate Proof Engine ...")
    report = verify_five_gates(
        repo_url=args.repo,
        target_name=target_name,
        commit_ref=args.commit,
        resolved_commit=resolved_commit,
        base_repo=target_dir,
        aegis_repo_root=root,
        surface=surface,
        metrics=metrics,
        crash=crash,
        patch=patch,
        harness_path=harness_path,
        unpatched_bin=unpatched_bin,
        workspace_dir=workspace_dir,
        compiler=args.compiler,
        detect_leaks=args.detect_leaks,
        smoke_budget_sec=15,
        test_cmd_override=args.test_cmd,
        cpu_mask=cpu_mask,
    )

    for g in report.gates:
        print(f"      Gate {g.gate_id} ({g.name}): {'PASS' if g.passed else 'FAIL'} — {g.detail}")

    if not report.all_passed:
        print("One or more verification gates failed; refusing to export or publish.")
        return 1

    bundle_dir = export_bundle(report, root)
    print(f"Exported verified bundle to {bundle_dir}")

    if not args.no_publish:
        commit_url, issue_url = publish_to_github(
            report=report,
            bundle_dir=bundle_dir,
            aegis_repo_root=root,
            advisory_repo=args.advisory_repo,
            allow_public=args.allow_public,
        )
        print(f"Published commit: {commit_url}")
        print(f"Published issue:  {issue_url}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegis-crs")
    sub = parser.add_subparsers(dest="command", required=True)

    hunt = sub.add_parser("hunt", help="Run Find -> Prove -> Patch -> Verify pipeline")
    hunt.add_argument("--repo", required=True, help="Target open-source git URL or local repo path")
    hunt.add_argument("--commit", default="HEAD", help="Git commit/tag/ref to check out")
    hunt.add_argument("--function", default=None, help="Optional exact function name filter for scouting")
    hunt.add_argument("--budget", type=int, default=120, help="Fuzzing time budget in seconds")
    hunt.add_argument("--root", default=".", help="Path to aegis-crs repository root")
    hunt.add_argument("--compiler", default="clang-21", help="C compiler binary (default: clang-21)")
    hunt.add_argument("--model-url", default="http://127.0.0.1:11435", help="llama-server base URL")
    hunt.add_argument("--advisory-repo", default="scratchmess-hue/aegis-crs-advisories")
    hunt.add_argument("--include-dir", action="append", help="Extra include directory (repeatable)")
    hunt.add_argument("--harness-file", default=None, help="Optional pre-authored C/C++ LibFuzzer harness file")
    hunt.add_argument("--patch-file", default=None, help="Optional pre-authored unified diff patch to verify")
    hunt.add_argument("--test-cmd", default=None, help="Explicit native test command for Gate 4")
    hunt.add_argument("--cpu-mask", default="0xf0", help="CPU affinity mask for taskset")
    hunt.add_argument("--skip-taskset", action="store_true", help="Run without taskset pinning")
    hunt.add_argument("--detect-leaks", action="store_true", help="Enable LeakSanitizer if supported")
    hunt.add_argument("--no-publish", action="store_true", help="Export bundle locally without pushing")
    hunt.add_argument("--allow-public", action="store_true", help="Allow pushing to a public advisory repo")
    hunt.set_defaults(func=cmd_hunt)
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
