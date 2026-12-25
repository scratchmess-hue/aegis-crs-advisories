from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
from pathlib import Path
from typing import Literal

from .fuzzer import build_exec_cmd, build_sanitizer_env
from .models import CrashArtifact

ASAN_ERROR_RE = re.compile(
    r"ERROR:\s*(AddressSanitizer|LeakSanitizer):\s*([^\s\n]+)"
)
UBSAN_ERROR_RE = re.compile(r"runtime error:\s*([^\n]+)")
FRAME_RE = re.compile(r"^\s*#\d+\s+0x[0-9a-fA-F]+\s+in\s+(.+?)\s+([^\s:()]+):(\d+)", re.MULTILINE)
RAW_FRAME_RE = re.compile(r"^\s*#(\d+)\s+0x[0-9a-fA-F]+\s+\(([^+()]+)\+(0x[0-9a-fA-F]+)\)", re.MULTILINE)
PC_SYMBOLIZER = Path("/data/data/com.vscodroid/pc/usr/bin/llvm-symbolizer")

CWE_MAP = {
    "heap-buffer-overflow": "CWE-122",
    "stack-buffer-overflow": "CWE-121",
    "global-buffer-overflow": "CWE-120",
    "heap-use-after-free": "CWE-416",
    "stack-use-after-return": "CWE-416",
    "stack-use-after-scope": "CWE-416",
    "double-free": "CWE-415",
    "stack-overflow": "CWE-674",
    "SEGV": "CWE-476",
    "null": "CWE-476",
    "integer overflow": "CWE-190",
    "shift exponent": "CWE-682",
    "division by zero": "CWE-369",
    "memory leaks": "CWE-401",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _map_cwe(crash_type: str) -> str:
    low = crash_type.lower()
    for key, cwe in CWE_MAP.items():
        if key.lower() in low:
            return cwe
    return "CWE-119"


def _extract_source_context(repo_dir: Path, file_path: Path, line_no: int, radius: int = 20) -> str:
    if not file_path.exists():
        return ""
    lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    start = max(1, line_no - radius)
    end = min(len(lines), line_no + radius)
    out = []
    for idx in range(start, end + 1):
        marker = ">>" if idx == line_no else "  "
        out.append(f"{marker} {idx:5d} | {lines[idx - 1]}")
    return "\n".join(out)


def _run_lldb_backtrace(fuzz_bin: Path, poc_path: Path) -> str:
    if Path("/system/bin/linker64").exists():
        return "Skipped lldb on Android (SELinux/linker64); symbolized via llvm-symbolizer."
    if not shutil.which("lldb"):
        return "lldb not installed in PATH."
    cmd = [
        "lldb",
        "--batch",
        "-o",
        f"run {poc_path}",
        "-o",
        "bt",
        "-o",
        "quit",
        "--",
        str(fuzz_bin),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
        return (proc.stdout + "\n" + proc.stderr).strip()[-4000:]
    except Exception as exc:
        return f"lldb backtrace failed: {exc}"


def _symbolize_raw_frames(raw_stderr: str, fuzz_bin: Path) -> list[tuple[str, str, str]]:
    """Resolve unsymbolized Android ASan frames `(<bin>+0x<off>)` using llvm-symbolizer."""
    sym_bin = PC_SYMBOLIZER if PC_SYMBOLIZER.exists() else (
        Path(shutil.which("llvm-symbolizer")) if shutil.which("llvm-symbolizer") else None
    )
    if sym_bin is None:
        return []

    resolved_bin = fuzz_bin.resolve()
    offsets: list[str] = []
    # Only symbolize frames from the primary crash stack (before "allocated by" / "freed by")
    head_section = raw_stderr.split("allocated by thread")[0]
    for _, mod_path, offset in RAW_FRAME_RE.findall(head_section):
        try:
            if Path(mod_path).resolve() == resolved_bin:
                offsets.append(offset)
        except Exception:
            continue
    if not offsets:
        return []

    cmd = build_exec_cmd(sym_bin, ["-e", str(resolved_bin), "--no-inlines", *offsets[:12]])
    try:
        proc = subprocess.run(
            cmd,
            env=build_sanitizer_env(detect_leaks=False),
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode != 0:
            return []
    except Exception:
        return []

    frames: list[tuple[str, str, str]] = []
    blocks = [b.strip().splitlines() for b in proc.stdout.strip().split("\n\n") if b.strip()]
    for blk in blocks:
        if len(blk) >= 2:
            func = blk[0].strip()
            loc = blk[1].strip()
            m = re.match(r"^(.+?):(\d+)(?::\d+)?$", loc)
            if m and m.group(1) != "??" and int(m.group(2)) > 0:
                frames.append((func, m.group(1), m.group(2)))
    return frames


def triage_crash(
    fuzz_bin: Path,
    crash_file: Path,
    raw_stderr: str,
    repo_dir: Path,
    workspace_dir: Path,
) -> CrashArtifact:
    poc_path = workspace_dir / "poc.bin"
    shutil.copy2(crash_file, poc_path)
    poc_hash = sha256_file(poc_path)

    sanitizer: Literal["AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"]
    m_asan = ASAN_ERROR_RE.search(raw_stderr)
    m_ubsan = UBSAN_ERROR_RE.search(raw_stderr)
    if m_asan:
        san_name = m_asan.group(1)
        sanitizer = "LeakSanitizer" if san_name == "LeakSanitizer" else "AddressSanitizer"
        crash_type = m_asan.group(2)
    elif m_ubsan:
        sanitizer = "UndefinedBehaviorSanitizer"
        crash_type = m_ubsan.group(1).strip()
    else:
        raise ValueError("No verified ASan/LSan/UBSan crash signature found in stderr.")

    repo_resolved = repo_dir.resolve()
    raw_frames = FRAME_RE.findall(raw_stderr)
    if not raw_frames:
        raw_frames = _symbolize_raw_frames(raw_stderr, fuzz_bin)
    repo_frames: list[tuple[str, Path, int]] = []
    formatted_frames: list[str] = []

    for func, fpath_str, line_str in raw_frames:
        formatted_frames.append(f"{func} at {fpath_str}:{line_str}")
        p = Path(fpath_str)
        if not p.is_absolute():
            p = (repo_dir / p).resolve()
        else:
            p = p.resolve()
        if p.is_relative_to(repo_resolved) and "fuzz_" not in p.name:
            repo_frames.append((func, p, int(line_str)))

    if repo_frames:
        _, target_file, target_line = repo_frames[0]
        rel_file = str(target_file.relative_to(repo_resolved))
        context = _extract_source_context(repo_dir, target_file, target_line, radius=20)
        sig_basis = "|".join(
            [crash_type] + [f"{f}:{p.relative_to(repo_resolved)}:{ln}" for f, p, ln in repo_frames[:3]]
        )
    else:
        rel_file = "unknown"
        target_line = 1
        context = ""
        sig_basis = "|".join([crash_type] + formatted_frames[:3])

    crash_hash = hashlib.sha256(sig_basis.encode("utf-8")).hexdigest()[:12]
    lldb_bt = _run_lldb_backtrace(fuzz_bin, poc_path)

    # Redact raw libFuzzer Base64 crash payload lines from persisted reports (keep SHA-256 only)
    sanitized_report = re.sub(r"^Base64:\s*\S+.*$", "Base64: [redacted; see local poc.bin SHA-256]", raw_stderr[-6000:], flags=re.MULTILINE)

    return CrashArtifact(
        crash_hash=crash_hash,
        crash_type=crash_type,
        cwe=_map_cwe(crash_type),
        sanitizer=sanitizer,
        poc_path=str(poc_path),
        poc_sha256=poc_hash,
        crashing_file=rel_file,
        crashing_line=target_line,
        stack_frames=formatted_frames[:12],
        source_context=context,
        lldb_backtrace=lldb_bt,
        raw_report=sanitized_report,
    )
