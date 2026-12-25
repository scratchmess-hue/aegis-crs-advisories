# aegis-crs

Local autonomous fuzzing, crash triage, minimal patch synthesis, and 5-gate verification engine for authorized open-source C/C++ source auditing.

See [TUTORIAL.md](TUTORIAL.md) for the complete Android 15 (`aarch64`) setup, CLI reference, and verified 5-gate proof walkthrough.

## Advisory & Patch Index

<!-- INDEX_START -->
| Advisory ID | Target | Commit | Crash Type | Location | Reproducer SHA-256 | Gates |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `qa_tlv_parser_e89a7fcf0c5b` | `qa_tlv_parser` | `cf31293d` | `stack-buffer-overflow` | `tlv.c:20` | `ace1af71832c` | 5/5 PASS |
<!-- INDEX_END -->
