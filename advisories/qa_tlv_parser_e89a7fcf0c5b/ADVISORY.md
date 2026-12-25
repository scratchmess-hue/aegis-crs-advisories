# Advisory: qa_tlv_parser — stack-buffer-overflow (CWE-121)

- **Repository:** `/data/user/0/com.vscodroid/files/projects/aegis-crs/workspaces/_origin/qa_tlv_parser`
- **Commit:** `cf31293d0336faeb7fee89fbd77c652cc61d95bd` (ref: `main`)
- **Sanitizer:** AddressSanitizer
- **Location:** `tlv.c:20`
- **Local Reproducer SHA-256:** `ace1af71832c070f3b900ab6f0d8b6faf35fbe0f4814e39d0cacdc64856ea451` (kept local; not committed to git)
- **Fuzz Metrics:** `cov=7`, `ft=8`, `exec/s=0`, `duration=0.04s`

## 5-Gate Proof Matrix

| Gate | Status | Evidence |
| :--- | :--- | :--- |
| Gate 1: Deterministic Crash Reproduction (Unpatched) | PASS | exit=1, sanitizer_report=True, poc_sha256=ace1af71832c070f |
| Gate 2: Patch Clean Application | PASS | git apply --check exited 0 |
| Gate 3: Crash Elimination (Patched) | PASS | exit=0, sanitizer_warnings=False |
| Gate 4: Regression Safety | PASS | native_tests=PASS (cc -Wall -Wextra -O1 -g -I. tlv.c test_tlv.c -o test_tlv
qa_tlv_parser unit tests passed.); smoke_fuzz_15s=PASS (cov=8, ft=9, exec/s=615391) |
| Gate 5: Minimality & Hygiene | PASS | Touched 1 file(s), +1/-1 lines; no suppressions or test deletions. |

## Sanitizer Stack Trace

```text
INFO: Running with entropic power schedule (0xFF, 100).
INFO: Seed: 3070171419
INFO: Loaded 1 modules   (12 inline 8-bit counters): 12 [0x717b3e88e0, 0x717b3e88ec), 
INFO: Loaded 1 PC tables (12 PCs): 12 [0x717b3e88f0,0x717b3e89b0), 
INFO:        4 files found in /data/data/com.vscodroid/files/projects/aegis-crs/corpus/qa_tlv_parser
INFO: seed corpus: files: 4 min: 1b max: 3b total: 8b rss: 43Mb
#5	INITED cov: 7 ft: 8 corp: 3/5b exec/s: 0 rss: 43Mb
=================================================================
==22464==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x005179859eb3 at pc 0x00717b3999e8 bp 0x007fffa9d120 sp 0x007fffa9c910
WRITE of size 18 at 0x005179859eb3 thread T0
    #0 0x00717b3999e4  (/data/data/com.vscodroid/files/projects/aegis-crs/workspaces/qa_tlv_parser/fuzz_unpatched+0x1099e4)
    #1 0x00717b3d4678  (/data/data/com.vscodroid/files/projects/aegis-crs/workspaces/qa_tlv_parser/fuzz_unpatched+0x144678)
    #2 0x00717b3d4418  (/data/data/com.vscodroid/files/projects/aegis-crs/workspaces/qa_tlv_parser/fuzz_unpatched+0x144418)
    #3 0x00717b312c60  (/data/data/com.vscodroid/files/projects/aegis-crs/workspaces/qa_tlv_parser/fuzz_unpatched+0x82c60)
    #4 0x00717b3123f4  (/data/data/com.vscodroid/files/projects/aegis-crs/workspaces/qa_tlv_parser/fuzz_unpatched+0x823f4)
    #5 0x00717b313f10  (/data/data/com.vscodroid/files/projects/aegis-crs/workspaces/qa_tlv_parser/fuzz_unpatched+0x83f10)
    #6 0x00717b314c88  (/data/data/com.vscodroid/files/projects/aegis-crs/workspaces/qa_tlv_parser/fuzz_unpatched+0x84c88)
    #7 0x00717b305040  (/data/data/com.vscodroid/files/projects/aegis-crs/workspaces/qa_tlv_parser/fuzz_unpatched+0x75040)
    #8 0x00717b32ddd8  (/data/data/com.vscodroid/files/projects/aegis-crs/workspaces/qa_tlv_parser/fuzz_unpatched+0x9ddd8)
    #9 0x00717b08ca34  (/apex/com.android.runtime/lib64/bionic/libc.so+0x69a34) (BuildId: b342de9e97b705025b34429aad539770)

Address 0x005179859eb3 is located in stack of thread T0 at offset 51 in frame
    #0 0x00717b3d4338  (/data/data/com.vscodroid/files/projects/aegis-crs/workspaces/qa_tlv_parser/fuzz_unpatched+0x144338)

  This frame has 1 object(s):
    [32, 51) 'rec' (line 7) <== Memory access at offset 51 overflows this variable
HINT: this may be a false positive if your program uses some custom stack unwind mechanism, swapcontext or vfork
      (longjmp and C++ exceptions *are* supported)
SUMMARY: AddressSanitizer: stack-buffer-overflow (/data/data/com.vscodroid/files/projects/aegis-crs/workspaces/qa_tlv_parser/fuzz_unpatched+0x1099e4) 
Shadow bytes around the buggy address:
  0x005179859c00: f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5
  0x005179859c80: f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5
  0x005179859d00: f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5
  0x005179859d80: f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5
  0x005179859e00: f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5 f5
=>0x005179859e80: f1 f1 f1 f1 00 00[03]f3 f3 f3 f3 f3 f3 f3 f3 f3
  0x005179859f00: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
  0x005179859f80: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
  0x00517985a000: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
  0x00517985a080: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
  0x00517985a100: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
Shadow byte legend (one shadow byte represents 8 application bytes):
  Addressable:           00
  Partially addressable: 01 02 03 04 05 06 07 
  Heap left redzone:       fa
  Freed heap region:       fd
  Stack left redzone:      f1
  Stack mid redzone:       f2
  Stack right redzone:     f3
  Stack after return:      f5
  Stack use after scope:   f8
  Global redzone:          f9
  Global init order:       f6
  Poisoned by user:        f7
  Container overflow:      fc
  Array cookie:            ac
  Intra object redzone:    bb
  ASan internal:           fe
  Left alloca redzone:     ca
  Right alloca redzone:    cb
==22464==ABORTING
MS: 3 EraseBytes-ChangeBit-InsertRepeatedBytes-; base unit: bf21a9e8fbc5a3846fb05b4fa0859e0917b2202f
0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x5d,
\022\022\022\022\022\022\022\022\022\022\022\022\022\022\022\022\022\022\022\022\022\022\022\022\022\022\022\022]
artifact_prefix='/data/data/com.vscodroid/files/projects/aegis-crs/workspaces/qa_tlv_parser/artifacts/'; Test unit written to /data/data/com.vscodroid/files/projects/aegis-crs/workspaces/qa_tlv_parser/artifacts/crash-e188d6ceaaa7e61101153e1a04f696bfbf1b36c8
Base64: [redacted; see local poc.bin SHA-256]
stat::number_of_executed_units: 2718
stat::average_exec_per_sec:     0
stat::new_units_added:          0
stat::slowest_unit_time_sec:    0
stat::peak_rss_mb:              43
```

## Verified Minimal Patch (`+1/-1`)

```diff
--- a/tlv.c
+++ b/tlv.c
@@ -10,7 +10,7 @@ int parse_tlv_record(const uint8_t *buf, size_t buf_len, qa_tlv_record_t *out) {
     uint8_t tag = buf[0];
     uint8_t len = buf[1];
 
-    if (buf_len < (size_t)len + 2) {
+    if (len > QA_TLV_MAX_VALUE || buf_len < (size_t)len + 2) {
         return -1;
     }
```

## Verification Notes

Apply `patch.diff` on a clean checkout of `cf31293d0336faeb7fee89fbd77c652cc61d95bd` and re-run the local `poc.bin` matching SHA-256 `ace1af71832c070f3b900ab6f0d8b6faf35fbe0f4814e39d0cacdc64856ea451` against both unpatched and patched LibFuzzer binaries plus the repository's native test suite.
