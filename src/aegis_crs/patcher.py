from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

from .fuzzer import build_exec_cmd, build_sanitizer_env
from .harness_gen import compile_fuzz_binary, llm_chat
from .models import CrashArtifact, PatchCandidate

DIFF_BLOCK_RE = re.compile(r"```(?:diff|patch)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$")


def normalize_unified_diff(raw: str) -> str:
    """Strip markdown fences, ensure trailing newline, and fix hunk line counts."""
    m = DIFF_BLOCK_RE.search(raw)
    text = m.group(1) if m else raw
    lines = text.splitlines()

    # Drop any leading prose before the first diff header
    start = 0
    for i, line in enumerate(lines):
        if line.startswith(("diff --git ", "--- ")):
            start = i
            break
    lines = lines[start:]

    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        hm = HUNK_HEADER_RE.match(line)
        if not hm:
            out.append(line)
            i += 1
            continue

        old_start = int(hm.group(1))
        new_start = int(hm.group(2))
        suffix = hm.group(3)
        body: list[str] = []
        old_count = 0
        new_count = 0
        i += 1
        while i < len(lines) and not lines[i].startswith(("diff --git ", "@@ ", "--- ")):
            bline = lines[i]
            if bline.startswith("+"):
                new_count += 1
                body.append(bline)
            elif bline.startswith("-"):
                old_count += 1
                body.append(bline)
            elif bline.startswith(" "):
                old_count += 1
                new_count += 1
                body.append(bline)
            elif bline.startswith("\\ No newline"):
                body.append(bline)
            else:
                break
            i += 1
        out.append(f"@@ -{old_start},{old_count} +{new_start},{new_count} @@{suffix}")
        out.extend(body)

    return "\n".join(out).rstrip() + "\n"


def parse_diff_stats(diff_text: str) -> tuple[list[str], int, int]:
    files: list[str] = []
    added = 0
    removed = 0
    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            files.append(line[6:].strip())
        elif line.startswith("+") and not line.startswith("+++"):
            added += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed += 1
    return sorted(set(files)), added, removed


def prepare_worktree(base_repo: Path, commit: str, worktree_dir: Path) -> None:
    if worktree_dir.exists():
        subprocess.run(
            ["git", "-C", str(base_repo), "worktree", "remove", "--force", str(worktree_dir)],
            capture_output=True,
        )
        if worktree_dir.exists():
            shutil.rmtree(worktree_dir)
    subprocess.run(
        ["git", "-C", str(base_repo), "worktree", "add", "--detach", str(worktree_dir), commit],
        check=True,
        capture_output=True,
        text=True,
    )


def synthesize_patch(
    crash: CrashArtifact,
    base_repo: Path,
    resolved_commit: str,
    harness_path: Path,
    workspace_dir: Path,
    model_url: str = "http://127.0.0.1:11435",
    compiler: str = "clang-21",
    include_dirs: list[Path] | None = None,
    max_repair_loops: int = 3,
    detect_leaks: bool = False,
) -> PatchCandidate:
    system_prompt = (
        "You are a Principal C/C++ Security Engineer writing a minimal surgical bug fix. "
        "Output ONLY a valid unified git diff (`--- a/path` / `+++ b/path` / `@@ ... @@`). "
        "Fix the root cause (e.g., missing bounds check, null check, lifetime issue, integer overflow). "
        "Do NOT disable sanitizers, do NOT delete tests, do NOT add NO_SANITIZE attributes, "
        "and keep the change as small as possible."
    )
    user_prompt = (
        f"Crash type: {crash.crash_type} ({crash.cwe}) detected by {crash.sanitizer}\n"
        f"Location: {crash.crashing_file}:{crash.crashing_line}\n\n"
        f"Stack frames:\n" + "\n".join(crash.stack_frames[:8]) + "\n\n"
        f"Source context (`>>` marks crashing line):\n{crash.source_context}\n"
    )

    last_feedback = ""
    worktree = workspace_dir / "patch_trial_wt"
    patched_bin = workspace_dir / "fuzz_patched_trial"

    for attempt in range(1, max_repair_loops + 2):
        prompt = user_prompt
        if attempt > 1:
            prompt += f"\nPrevious patch attempt failed:\n{last_feedback[:2500]}\nProduce a corrected unified diff."

        raw = llm_chat(model_url, system_prompt, prompt, temperature=0.1, max_tokens=360)
        diff_text = normalize_unified_diff(raw)
        if "--- a/" not in diff_text or "+++ b/" not in diff_text or "@@ " not in diff_text:
            last_feedback = "Output was not a valid unified git diff."
            continue

        patch_file = workspace_dir / "candidate.diff"
        patch_file.write_text(diff_text, encoding="utf-8")
        prepare_worktree(base_repo, resolved_commit, worktree)

        chk = subprocess.run(
            ["git", "-C", str(worktree), "apply", "--check", str(patch_file)],
            capture_output=True,
            text=True,
        )
        if chk.returncode != 0:
            last_feedback = f"git apply --check failed:\n{chk.stderr}"
            continue

        subprocess.run(
            ["git", "-C", str(worktree), "apply", str(patch_file)],
            check=True,
            capture_output=True,
            text=True,
        )

        # Copy include_dirs relative to worktree if they pointed inside base_repo
        wt_incs = None
        if include_dirs:
            wt_incs = []
            for inc in include_dirs:
                if inc.resolve().is_relative_to(base_repo.resolve()):
                    wt_incs.append(worktree / inc.resolve().relative_to(base_repo.resolve()))
                else:
                    wt_incs.append(inc)

        ok, diag = compile_fuzz_binary(
            harness_path=harness_path,
            repo_dir=worktree,
            output_bin=patched_bin,
            include_dirs=wt_incs,
            compiler=compiler,
        )
        if not ok:
            last_feedback = f"Patched binary failed to compile:\n{diag}"
            continue

        repro = subprocess.run(
            build_exec_cmd(patched_bin, [crash.poc_path]),
            env=build_sanitizer_env(detect_leaks=detect_leaks),
            capture_output=True,
            text=True,
            timeout=30,
        )
        if repro.returncode != 0:
            last_feedback = f"Crash still reproduces on patched binary (exit {repro.returncode}):\n{repro.stderr[-2000:]}"
            continue

        touched, added, removed = parse_diff_stats(diff_text)
        return PatchCandidate(
            diff_text=diff_text,
            touched_files=touched,
            lines_added=added,
            lines_removed=removed,
            attempt=attempt,
        )

    raise RuntimeError(
        f"Could not synthesize a valid patch after {max_repair_loops + 1} attempts:\n{last_feedback[:2000]}"
    )
