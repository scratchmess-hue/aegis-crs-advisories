from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlparse

from .models import TargetSurface

SKIP_DIRS = {
    ".git",
    "test",
    "tests",
    "fuzz",
    "fuzzing",
    "example",
    "examples",
    "bench",
    "benchmark",
    "docs",
    "doc",
    "build",
    "third_party",
    "vendor",
}

SOURCE_EXTS = {".c", ".cc", ".cpp", ".cxx"}
HEADER_EXTS = {".h", ".hh", ".hpp", ".hxx"}

DANGEROUS_SINKS = re.compile(
    r"\b(memcpy|memmove|strcpy|strncpy|strcat|strncat|sprintf|vsprintf|"
    r"snprintf|sscanf|realloc|malloc|calloc|free|atoi|atol|strtol|fread)\s*\("
)

HIGH_RISK_FUNC_NAME = re.compile(
    r"(parse|decode|deserialize|unmarshal|read|load|ingest|unpack|extract|process)",
    re.IGNORECASE,
)

# Simple C/C++ function definition matcher used as fallback when AST flags are absent
FUNC_DEF_RE = re.compile(
    r"^(?!\s*(?:if|for|while|switch|else|return)\b)"
    r"[\t ]*([A-Za-z_][\w\s\*&:<>]*?)\s+"
    r"([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*\{",
    re.MULTILINE,
)

SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/\-~^]+$")


def validate_repo_url(repo_url: str) -> str:
    if repo_url.startswith("-"):
        raise ValueError(f"Unsafe repository URL: {repo_url!r}")
    parsed = urlparse(repo_url)
    if parsed.scheme in {"https", "http", "file", "ssh"}:
        return repo_url
    local_path = Path(repo_url)
    if local_path.exists():
        return str(local_path.resolve())
    raise ValueError(
        f"Unsupported repo URL scheme (expected https/http/ssh/file or existing path): {repo_url!r}"
    )


def validate_ref(ref: str) -> str:
    if ref.startswith("-") or not SAFE_REF_RE.match(ref):
        raise ValueError(f"Invalid git ref: {ref!r}")
    return ref


def clone_target(repo_url: str, commit_ref: str, dest_dir: Path) -> str:
    url = validate_repo_url(repo_url)
    ref = validate_ref(commit_ref)
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.parent.mkdir(parents=True, exist_ok=True)

    subprocess.run(
        ["git", "clone", "--no-single-branch", "--", url, str(dest_dir)],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "-C", str(dest_dir), "checkout", "--detach", ref],
        check=True,
        capture_output=True,
        text=True,
    )
    head = subprocess.run(
        ["git", "-C", str(dest_dir), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    )
    return head.stdout.strip()


def _should_skip(path: Path, repo_dir: Path) -> bool:
    rel_parts = path.relative_to(repo_dir).parts[:-1]
    return any(part.lower() in SKIP_DIRS for part in rel_parts)


def list_source_files(repo_dir: Path, include_tests: bool = False) -> list[Path]:
    files: list[Path] = []
    for p in sorted(repo_dir.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in SOURCE_EXTS:
            continue
        if not include_tests and _should_skip(p, repo_dir):
            continue
        files.append(p)
    return files


def list_header_files(repo_dir: Path) -> list[Path]:
    headers: list[Path] = []
    for p in sorted(repo_dir.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in HEADER_EXTS:
            continue
        if _should_skip(p, repo_dir):
            continue
        headers.append(p)
    return headers


def _extract_body_snippet(text: str, start_idx: int, max_chars: int = 3500) -> str:
    depth = 0
    end_idx = min(len(text), start_idx + max_chars)
    for i in range(start_idx, end_idx):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start_idx : i + 1]
    return text[start_idx:end_idx]


def _find_matching_header(
    func_name: str, source_path: Path, headers: list[Path], repo_dir: Path
) -> str | None:
    stem_match = source_path.with_suffix(".h")
    if stem_match.exists():
        txt = stem_match.read_text(encoding="utf-8", errors="ignore")
        if re.search(rf"\b{re.escape(func_name)}\s*\(", txt):
            return str(stem_match.relative_to(repo_dir))

    pat = re.compile(rf"\b{re.escape(func_name)}\s*\(")
    for hdr in headers:
        txt = hdr.read_text(encoding="utf-8", errors="ignore")
        if pat.search(txt):
            return str(hdr.relative_to(repo_dir))
    return None


def _clang_ast_functions(
    source_path: Path, repo_dir: Path, include_dirs: list[Path], compiler: str
) -> list[tuple[str, str, int]]:
    """Best-effort source-level clang AST dump; returns (name, type_sig, line)."""
    if not shutil.which(compiler):
        return []
    cmd = [compiler, "-Xclang", "-ast-dump=json", "-fsyntax-only"]
    for inc in include_dirs:
        cmd.extend(["-I", str(inc)])
    cmd.append(str(source_path))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        ast = json.loads(proc.stdout)
    except Exception:
        return []

    found: list[tuple[str, str, int]] = []
    for node in ast.get("inner", []):
        if node.get("kind") != "FunctionDecl":
            continue
        loc_file = node.get("loc", {}).get("file")
        if loc_file and Path(loc_file).resolve() != source_path.resolve():
            continue
        if not any(child.get("kind") == "CompoundStmt" for child in node.get("inner", [])):
            continue
        name = node.get("name", "")
        if not name or name == "main":
            continue
        line = int(node.get("loc", {}).get("line", 1))
        qual_type = node.get("type", {}).get("qualType", "")
        found.append((name, qual_type, line))
    return found


def scout_surfaces(
    repo_dir: Path,
    include_dirs: list[Path] | None = None,
    compiler: str = "clang-21",
    max_results: int = 12,
    function_filter: str | None = None,
) -> list[TargetSurface]:
    incs = include_dirs or [repo_dir, repo_dir / "include", repo_dir / "src"]
    incs = [p for p in incs if p.exists()]
    headers = list_header_files(repo_dir)
    surfaces: list[TargetSurface] = []

    for src in list_source_files(repo_dir):
        text = src.read_text(encoding="utf-8", errors="ignore")
        lines = text.splitlines()
        rel_src = str(src.relative_to(repo_dir))

        ast_funcs = _clang_ast_functions(src, repo_dir, incs, compiler)
        candidates: list[tuple[str, str, int, int]] = []
        if ast_funcs:
            for name, qtype, line_no in ast_funcs:
                offset = sum(len(l) + 1 for l in lines[: max(0, line_no - 1)])
                brace = text.find("{", offset)
                if brace != -1:
                    candidates.append((name, f"{name}: {qtype}", line_no, brace))
        else:
            for m in FUNC_DEF_RE.finditer(text):
                ret, name, args = m.group(1).strip(), m.group(2).strip(), m.group(3).strip()
                if name == "main" or ret.startswith("static"):
                    continue
                line_no = text.count("\n", 0, m.start()) + 1
                candidates.append((name, f"{ret} {name}({args})", line_no, m.end() - 1))

        for name, sig, line_no, brace_idx in candidates:
            if function_filter and name != function_filter:
                continue
            body = _extract_body_snippet(text, brace_idx)
            sinks = sorted(set(DANGEROUS_SINKS.findall(body)))
            score = len(sinks) * 2
            reasons: list[str] = []
            if sinks:
                reasons.append(f"sinks={','.join(sinks[:5])}")
            if HIGH_RISK_FUNC_NAME.search(name):
                score += 6
                reasons.append("parser/decoder entrypoint name")
            if re.search(r"\b(char|uint8_t|unsigned char)\s*\*", sig):
                score += 4
                reasons.append("raw byte/string buffer param")
            header_rel = _find_matching_header(name, src, headers, repo_dir)
            if header_rel:
                score += 5
                reasons.append(f"declared in {header_rel}")
            if re.search(r"\bstatic\b", sig):
                score -= 5

            if function_filter or (score >= 5 and header_rel):
                surfaces.append(
                    TargetSurface(
                        file_path=rel_src,
                        function_name=name,
                        signature=sig,
                        header_path=header_rel,
                        line_number=line_no,
                        risk_score=max(0, score),
                        matched_sinks=sinks,
                        reason="; ".join(reasons) or "explicit --function match",
                    )
                )

    surfaces.sort(key=lambda s: s.risk_score, reverse=True)
    return surfaces[:max_results]
