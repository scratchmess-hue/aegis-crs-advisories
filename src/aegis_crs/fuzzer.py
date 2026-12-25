from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from .models import FuzzMetrics

COV_RE = re.compile(r"\bcov:\s*(\d+)")
FT_RE = re.compile(r"\bft:\s*(\d+)")
EXEC_S_RE = re.compile(r"\bexec/s:\s*(\d+)")
FINAL_UNITS_RE = re.compile(r"stat::number_of_executed_units:\s*(\d+)")
FINAL_EXEC_S_RE = re.compile(r"stat::average_exec_per_sec:\s*(\d+)")
ARTIFACT_RE = re.compile(r"Test unit written to\s+(\S+)")
SANITIZER_RE = re.compile(
    r"(ERROR:\s*(?:AddressSanitizer|LeakSanitizer)|SUMMARY:\s*AddressSanitizer|runtime error:)"
)


LINKER64 = Path("/system/bin/linker64")
PC_LIB_DIRS = [
    "/data/data/com.vscodroid/pc/usr/lib/clang/21/lib/linux",
    "/data/data/com.vscodroid/pc/usr/lib",
]


def build_exec_cmd(
    binary: Path, args: list[str], cpu_mask: str | None = None
) -> list[str]:
    """Build an execution command compatible with Android 15 SELinux (linker64) and toybox taskset."""
    cmd: list[str] = []
    if cpu_mask and shutil.which("taskset"):
        mask = cpu_mask
        if LINKER64.exists() and mask.lower().startswith("0x"):
            mask = mask[2:]
        cmd.extend(["taskset", mask])
    if LINKER64.exists():
        cmd.extend([str(LINKER64), str(binary.resolve())])
    else:
        cmd.append(str(binary.resolve()))
    cmd.extend(args)
    return cmd


def build_sanitizer_env(detect_leaks: bool = False) -> dict[str, str]:
    env = os.environ.copy()
    # detect_leaks=0 is commonly required on Android Bionic ARM64 where LSan is unavailable.
    leaks_flag = "1" if detect_leaks else "0"
    env["ASAN_OPTIONS"] = (
        f"halt_on_error=1:abort_on_error=0:symbolize=1:"
        f"detect_leaks={leaks_flag}:detect_stack_use_after_return=1"
    )
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1:silence_unsigned_overflow=0"
    existing_ld = env.get("LD_LIBRARY_PATH", "")
    extra_ld = [d for d in PC_LIB_DIRS if Path(d).exists()]
    if extra_ld:
        env["LD_LIBRARY_PATH"] = ":".join(extra_ld + ([existing_ld] if existing_ld else []))
    return env


def parse_fuzz_metrics(stderr: str, duration_sec: float, exit_code: int) -> FuzzMetrics:
    cov_matches = COV_RE.findall(stderr)
    ft_matches = FT_RE.findall(stderr)
    exec_matches = EXEC_S_RE.findall(stderr)
    final_units = FINAL_UNITS_RE.findall(stderr)
    final_exec_s = FINAL_EXEC_S_RE.findall(stderr)

    cov = int(cov_matches[-1]) if cov_matches else 0
    ft = int(ft_matches[-1]) if ft_matches else 0
    exec_s = (
        int(final_exec_s[-1])
        if final_exec_s
        else (int(exec_matches[-1]) if exec_matches else 0)
    )
    total_execs = int(final_units[-1]) if final_units else 0

    return FuzzMetrics(
        duration_sec=round(duration_sec, 2),
        exec_per_sec=exec_s,
        total_execs=total_execs,
        cov=cov,
        ft=ft,
        exit_code=exit_code,
        raw_stderr_tail=stderr[-2500:],
    )


def run_fuzz_campaign(
    fuzz_bin: Path,
    corpus_dir: Path,
    artifact_dir: Path,
    budget_sec: int = 120,
    cpu_mask: str | None = "0xf0",
    detect_leaks: bool = False,
) -> tuple[FuzzMetrics, Path | None, str]:
    corpus_dir.mkdir(parents=True, exist_ok=True)
    artifact_dir.mkdir(parents=True, exist_ok=True)

    # Seed with a minimal non-empty file if corpus is empty
    if not any(corpus_dir.iterdir()):
        (corpus_dir / "seed0").write_bytes(b"{}\n")

    prefix = str(artifact_dir) + os.sep
    cmd = build_exec_cmd(
        fuzz_bin,
        [
            str(corpus_dir),
            f"-max_total_time={budget_sec}",
            f"-artifact_prefix={prefix}",
            "-print_final_stats=1",
            "-max_len=4096",
        ],
        cpu_mask=cpu_mask,
    )

    env = build_sanitizer_env(detect_leaks=detect_leaks)
    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=budget_sec + 30,
        )
        stderr = proc.stderr
        rc = proc.returncode
    except subprocess.TimeoutExpired as exc:
        stderr = (exc.stderr or b"").decode("utf-8", errors="ignore") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        rc = 124
    duration = time.monotonic() - start

    # If taskset failed due to SELinux/affinity restrictions on Android, retry unpinned
    if cpu_mask and rc != 0 and "taskset" in stderr.lower() and not SANITIZER_RE.search(stderr):
        return run_fuzz_campaign(
            fuzz_bin=fuzz_bin,
            corpus_dir=corpus_dir,
            artifact_dir=artifact_dir,
            budget_sec=budget_sec,
            cpu_mask=None,
            detect_leaks=detect_leaks,
        )

    metrics = parse_fuzz_metrics(stderr, duration, rc)
    crash_file: Path | None = None
    if SANITIZER_RE.search(stderr):
        m = ARTIFACT_RE.findall(stderr)
        if m:
            cand = Path(m[-1].strip())
            if cand.exists() and cand.name.startswith("crash-"):
                crash_file = cand
        if crash_file is None:
            crashes = sorted(artifact_dir.glob("crash-*"), key=lambda p: p.stat().st_mtime)
            if crashes:
                crash_file = crashes[-1]

    return metrics, crash_file, stderr
