from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

from .models import TargetSurface
from .scout import list_source_files

MAIN_RE = re.compile(r"\bint\s+main\s*\(")
CODE_BLOCK_RE = re.compile(r"```(?:c|cpp|c\+\+)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)


def llm_chat(
    base_url: str,
    system_prompt: str,
    user_prompt: str,
    temperature: float = 0.1,
    max_tokens: int = 384,
    timeout: int = 480,
) -> str:
    url = base_url.rstrip("/") + "/v1/chat/completions"
    payload = {
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": temperature,
        "max_tokens": max_tokens,
        "stream": True,
    }
    last_exc: Exception | None = None
    for attempt in range(1, 4):
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "text/event-stream"},
            method="POST",
        )
        chunks: list[str] = []
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                ctype = resp.headers.get("Content-Type", "")
                if "text/event-stream" not in ctype:
                    data = json.loads(resp.read().decode("utf-8"))
                    choices = data.get("choices", [])
                    if not choices:
                        raise RuntimeError(f"Local LLM returned empty choices: {data}")
                    return choices[0]["message"]["content"]
                for raw_line in resp:
                    line = raw_line.decode("utf-8", errors="ignore").strip()
                    if not line or not line.startswith("data:"):
                        continue
                    body = line[5:].strip()
                    if body == "[DONE]":
                        break
                    try:
                        ev = json.loads(body)
                    except json.JSONDecodeError:
                        continue
                    delta = ev.get("choices", [{}])[0].get("delta", {})
                    piece = delta.get("content")
                    if piece:
                        chunks.append(piece)
            content = "".join(chunks).strip()
            if content:
                return content
            last_exc = RuntimeError(f"Local LLM stream returned empty content from {url}")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
        if attempt < 3:
            time.sleep(5)
    raise RuntimeError(f"Local LLM request failed at {url}: {last_exc}") from last_exc


def extract_code_block(text: str) -> str:
    m = CODE_BLOCK_RE.search(text)
    if m:
        return m.group(1).strip() + "\n"
    return text.strip() + "\n"


def detect_compiler(repo_dir: Path, preferred_c: str = "clang-21") -> tuple[str, bool]:
    sources = list_source_files(repo_dir)
    is_cpp = any(p.suffix.lower() in {".cc", ".cpp", ".cxx"} for p in sources)
    if is_cpp:
        for cand in ("clang++-21", "clang++"):
            if shutil.which(cand):
                return cand, True
        raise RuntimeError("No clang++ compiler found for C++ target.")
    for cand in (preferred_c, "clang"):
        if shutil.which(cand):
            return cand, False
    raise RuntimeError(f"Compiler {preferred_c!r} (or fallback 'clang') not found in PATH.")


def collect_library_sources(repo_dir: Path) -> list[Path]:
    lib_sources: list[Path] = []
    for p in list_source_files(repo_dir):
        txt = p.read_text(encoding="utf-8", errors="ignore")
        if MAIN_RE.search(txt):
            continue
        lib_sources.append(p)
    return lib_sources


def compile_fuzz_binary(
    harness_path: Path,
    repo_dir: Path,
    output_bin: Path,
    include_dirs: list[Path] | None = None,
    compiler: str = "clang-21",
    extra_flags: list[str] | None = None,
) -> tuple[bool, str]:
    cc, is_cpp = detect_compiler(repo_dir, preferred_c=compiler)
    lib_sources = collect_library_sources(repo_dir)
    if not lib_sources:
        return False, "No non-main library source files found to link."

    incs = include_dirs or [repo_dir, repo_dir / "include", repo_dir / "src"]
    cmd = [
        cc,
        "-g",
        "-O1",
        "-fno-omit-frame-pointer",
        "-fsanitize=fuzzer,address,undefined",
    ]
    pc_clang_res = Path("/data/data/com.vscodroid/pc/usr/lib/clang/21")
    if (pc_clang_res / "lib/linux/libclang_rt.fuzzer-aarch64-android.a").exists():
        cmd.extend([f"-resource-dir={pc_clang_res}", "--target=aarch64-linux-android24"])
    if is_cpp:
        cmd.append("-std=c++17")
    for inc in incs:
        if inc.exists():
            cmd.extend(["-I", str(inc)])
    if extra_flags:
        cmd.extend(extra_flags)

    output_bin.parent.mkdir(parents=True, exist_ok=True)
    cmd.extend([str(harness_path), *[str(s) for s in lib_sources], "-o", str(output_bin)])

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode == 0, combined


def _read_header_excerpt(repo_dir: Path, header_rel: str | None, max_chars: int = 1200) -> str:
    if not header_rel:
        return ""
    p = (repo_dir / header_rel).resolve()
    if not p.is_relative_to(repo_dir.resolve()) or not p.exists():
        return ""
    return p.read_text(encoding="utf-8", errors="ignore")[:max_chars]


def generate_and_compile_harness(
    surface: TargetSurface,
    repo_dir: Path,
    workspace_dir: Path,
    model_url: str = "http://127.0.0.1:11435",
    compiler: str = "clang-21",
    include_dirs: list[Path] | None = None,
    max_repair_loops: int = 3,
) -> tuple[Path, Path]:
    _, is_cpp = detect_compiler(repo_dir, preferred_c=compiler)
    harness_ext = ".cc" if is_cpp else ".c"
    harness_path = workspace_dir / f"fuzz_{surface.function_name}{harness_ext}"
    output_bin = workspace_dir / "fuzz_unpatched"

    header_excerpt = _read_header_excerpt(repo_dir, surface.header_path)
    lang_rule = (
        'Write valid C++ implementing extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size).'
        if is_cpp
        else "Write valid pure C (DO NOT use extern \"C\"). Implement int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)."
    )
    system_prompt = (
        "You are a C/C++ defensive fuzz-testing engineer. "
        f"{lang_rule} "
        "Pass the fuzz input directly to the target function (do NOT manually copy data into target output structs before calling the function), "
        "free any memory allocated by the harness, include necessary standard headers (<stdint.h>, <stddef.h>, <stdlib.h>, <string.h>), "
        "and return 0. Output ONLY a single code block with no explanations."
    )
    user_prompt = (
        f"Write a libFuzzer harness targeting:\n"
        f"- Header: {surface.header_path or 'unknown'}\n"
        f"- Function: {surface.signature}\n"
        f"- File: {surface.file_path}:{surface.line_number}\n\n"
        f"Header excerpt:\n```c\n{header_excerpt}\n```\n"
    )

    last_err = ""
    for attempt in range(1, max_repair_loops + 2):
        if attempt > 1:
            user_prompt = (
                f"The previous harness failed to compile/link. Fix the errors and output the full corrected source.\n\n"
                f"Previous harness:\n```c\n{harness_path.read_text(encoding='utf-8')}\n```\n\n"
                f"Compiler stderr:\n{last_err[:3000]}\n"
            )
        raw = llm_chat(model_url, system_prompt, user_prompt, max_tokens=320)
        code = extract_code_block(raw)
        if "LLVMFuzzerTestOneInput" not in code:
            last_err = "Generated code did not define LLVMFuzzerTestOneInput."
            continue
        harness_path.write_text(code, encoding="utf-8")

        ok, diag = compile_fuzz_binary(
            harness_path=harness_path,
            repo_dir=repo_dir,
            output_bin=output_bin,
            include_dirs=include_dirs,
            compiler=compiler,
        )
        if ok and output_bin.exists():
            return harness_path, output_bin
        last_err = diag

    raise RuntimeError(
        f"Failed to compile harness for {surface.function_name} after "
        f"{max_repair_loops + 1} attempts:\n{last_err[:2000]}"
    )
