# aegis-crs Mobile ARM64 Tutorial & 5-Gate Proof Walkthrough

This guide documents how to run **aegis-crs** locally on Android 15 (`aarch64` / VSCodroid) with `clang-21`, `libFuzzer + ASan/UBSan`, `llvm-symbolizer`, and local `llama-server` (`ascend-qwen2.5-7b-Q4_K_M.gguf`), verified end-to-end against the bundled synthetic C QA target (`examples/qa_tlv_parser`).

---

## 1. Architecture & Defensive Design

`aegis-crs` executes a 6-stage local defensive auditing loop:

1. **Clone (`scout.py`)**: Clones an authorized git repository or local path into a gitignored `workspaces/<target>/repo` checkout at a pinned commit.
2. **Source-Level AST Scout (`scout.py`)**: Runs `clang-21 -Xclang -ast-dump=json -fsyntax-only` (with regex fallback) to rank public header-declared C/C++ parser entrypoints. Supports `--function <name>` to target a specific symbol.
3. **Harness Generation & Sanitizer Build (`harness_gen.py`)**: Calls the local OpenAI-compatible `llama-server` (`http://127.0.0.1:11435/v1/chat/completions`, SSE streaming) — or compiles a pre-authored `--harness-file` — with `clang-21 -fsanitize=fuzzer,address,undefined`.
4. **Bounded Fuzz Campaign (`fuzzer.py`)**: Runs the instrumented binary pinned to performance cores (`taskset f0` on Android toybox) via `/system/bin/linker64` with `ASAN_OPTIONS=detect_leaks=0`.
5. **Triage & Minimal Patch Synthesis (`triager.py`, `patcher.py`)**: Symbolizes crash frames via `llvm-symbolizer`, records only the SHA-256 digest of `poc.bin` (never committing crash inputs or Base64 dumps), and synthesizes a minimal unified diff via `llama-server` (or validates `--patch-file`).
6. **5-Gate Proof Engine (`verify.py`, `publish.py`)**: Refuses to export or publish unless all 5 gates pass:
   - **Gate 1**: Deterministic crash reproduction on unpatched binary.
   - **Gate 2**: Clean `git apply --check` on a pristine worktree.
   - **Gate 3**: Crash elimination on patched binary (exit 0, zero sanitizer warnings).
   - **Gate 4**: Native regression test suite + 15-second patched smoke fuzz.
   - **Gate 5**: Minimality & hygiene (no sanitizer suppressions, no test edits, no tracked workspace/corpus files).

---

## 2. Android 15 (`aarch64`) Toolchain Adaptations

Four mobile-specific fixes were verified and built into `aegis-crs`:

- **Clang 21 Sanitizer Runtime Path (`harness_gen.py`)**: Auto-detects `/data/data/com.vscodroid/pc/usr/lib/clang/21/lib/linux/libclang_rt.fuzzer-aarch64-android.a` and appends `-resource-dir=/data/data/com.vscodroid/pc/usr/lib/clang/21 --target=aarch64-linux-android24`.
- **SELinux `noexec` Execution (`fuzzer.py`)**: Invokes compiled fuzz binaries through `/system/bin/linker64 <abs_path>` with `LD_LIBRARY_PATH` including the Clang 21 runtime directory.
- **Toybox `taskset` Mask Normalization (`fuzzer.py`)**: Strips `0x` prefixes (`0xf0` -> `f0`) so Android toybox `taskset` pins cleanly to cores 4–7.
- **Offline ASan Symbolization (`triager.py`)**: Resolves raw `(<binary>+0x<offset>)` ASan stack frames via `/system/bin/linker64 /data/data/com.vscodroid/pc/usr/bin/llvm-symbolizer -e <bin> --no-inlines`.

---

## 3. Quick Start on Mobile

`aegis-crs` is wired directly into `PATH`:

```bash
# Verify CLI & unit tests
aegis-crs --help
/data/user/0/com.vscodroid/files/projects/.venv/bin/python -m pytest -v

# Run the reproducible synthetic QA walkthrough (deterministic CI mode)
cd /data/user/0/com.vscodroid/files/projects/aegis-crs
rm -rf workspaces/_origin/qa_tlv_parser
mkdir -p workspaces/_origin && cp -r examples/qa_tlv_parser workspaces/_origin/qa_tlv_parser
git -C workspaces/_origin/qa_tlv_parser init -b main
git -C workspaces/_origin/qa_tlv_parser add .
git -C workspaces/_origin/qa_tlv_parser commit -m "Initial synthetic QA TLV parser fixture"

aegis-crs hunt \
  --repo /data/user/0/com.vscodroid/files/projects/aegis-crs/workspaces/_origin/qa_tlv_parser \
  --commit main \
  --function parse_tlv_record \
  --harness-file examples/qa_reference/fuzz_tlv.c \
  --patch-file examples/qa_reference/fix_tlv.diff \
  --budget 30 \
  --no-publish
```

To run with full autonomous local LLM harness & patch generation (via `llama-server` on `http://127.0.0.1:11435`), omit `--harness-file` and `--patch-file`:

```bash
aegis-crs hunt \
  --repo <authorized_git_url_or_local_path> \
  --commit <commit_sha> \
  --function <parser_entrypoint> \
  --budget 90 \
  --no-publish
```

---

## 4. Verified 5-Gate QA Proof (`qa_tlv_parser`)

Real execution output captured on Android 15 (`aarch64`, `clang-21` 21.1.8, `pytest` 4/4 passed):

```text
[1/6] Cloning /data/user/0/com.vscodroid/files/projects/aegis-crs/workspaces/_origin/qa_tlv_parser @ main ...
[2/6] Scouting source-level attack surfaces (cf31293d03) ...
      Selected: parse_tlv_record (tlv.c:5) score=17
[3/6] Generating & compiling LibFuzzer + ASan/UBSan harness ...
[4/6] Running bounded fuzz campaign (30s) ...
      Coverage: cov=7 ft=8 exec/s=0 duration=0.04s exit=1
[5/6] Triaging crash & synthesizing minimal patch via http://127.0.0.1:11435 ...
      Confirmed AddressSanitizer: stack-buffer-overflow (CWE-121) at tlv.c:20
[6/6] Running 5-Gate Proof Engine ...
      Gate 1 (Deterministic Crash Reproduction (Unpatched)): PASS — exit=1, sanitizer_report=True, poc_sha256=ace1af71832c070f
      Gate 2 (Patch Clean Application): PASS — git apply --check exited 0
      Gate 3 (Crash Elimination (Patched)): PASS — exit=0, sanitizer_warnings=False
      Gate 4 (Regression Safety): PASS — native_tests=PASS; smoke_fuzz_15s=PASS (cov=8, ft=9, exec/s=615391)
      Gate 5 (Minimality & Hygiene): PASS — Touched 1 file(s), +1/-1 lines; no suppressions or test deletions.
```

![aegis-crs 5-Gate Verification Proof](docs/proof_dashboard.svg)
