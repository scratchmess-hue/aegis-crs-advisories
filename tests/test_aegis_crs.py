from __future__ import annotations

from pathlib import Path

from aegis_crs.fuzzer import parse_fuzz_metrics
from aegis_crs.models import PatchCandidate
from aegis_crs.patcher import normalize_unified_diff, parse_diff_stats
from aegis_crs.scout import scout_surfaces
from aegis_crs.verify import _check_minimality_and_hygiene


def test_scout_surfaces_and_function_filter() -> None:
    fixture = Path(__file__).resolve().parent.parent / "examples" / "qa_tlv_parser"
    surfaces = scout_surfaces(fixture, compiler="clang-21")
    assert surfaces, "Expected scout_surfaces to find parse_tlv_record"
    assert surfaces[0].function_name == "parse_tlv_record"
    assert surfaces[0].header_path == "tlv.h"

    filtered = scout_surfaces(fixture, compiler="clang-21", function_filter="parse_tlv_record")
    assert len(filtered) == 1
    assert filtered[0].function_name == "parse_tlv_record"

    missing = scout_surfaces(fixture, compiler="clang-21", function_filter="nonexistent_fn")
    assert missing == []


def test_normalize_unified_diff_and_stats() -> None:
    raw = (
        "Here is the fix:\n```diff\n"
        "--- a/tlv.c\n"
        "+++ b/tlv.c\n"
        "@@ -12,99 +12,99 @@\n"
        "     uint8_t len = buf[1];\n"
        "-    if (buf_len < (size_t)len + 2) {\n"
        "+    if (len > QA_TLV_MAX_VALUE || buf_len < (size_t)len + 2) {\n"
        "         return -1;\n"
        "     }\n"
        "```\n"
    )
    norm = normalize_unified_diff(raw)
    assert "@@ -12,4 +12,4 @@" in norm
    files, added, removed = parse_diff_stats(norm)
    assert files == ["tlv.c"]
    assert added == 1
    assert removed == 1


def test_minimality_hygiene_rejects_suppressions(tmp_path: Path) -> None:
    bad_patch = PatchCandidate(
        diff_text=(
            "--- a/tlv.c\n+++ b/tlv.c\n@@ -1,1 +1,2 @@\n"
            "+__attribute__((no_sanitize(\"address\")))\n"
            " int f(void) { return 0; }\n"
        ),
        touched_files=["tlv.c"],
        lines_added=1,
        lines_removed=0,
    )
    ok, detail = _check_minimality_and_hygiene(bad_patch, tmp_path)
    assert not ok
    assert "suppression" in detail.lower()


def test_parse_fuzz_metrics() -> None:
    sample = (
        "#524288 pulse cov: 12 ft: 19 corp: 4/21b exec/s: 150000 rss: 42Mb\n"
        "stat::number_of_executed_units: 600000\n"
        "stat::average_exec_per_sec: 120000\n"
    )
    m = parse_fuzz_metrics(sample, 5.0, 0)
    assert m.cov == 12
    assert m.ft == 19
    assert m.exec_per_sec == 120000
    assert m.total_execs == 600000
