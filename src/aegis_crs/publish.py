from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from .models import ProofReport

INDEX_START = "<!-- INDEX_START -->"
INDEX_END = "<!-- INDEX_END -->"


def _build_sarif(report: ProofReport) -> dict:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "aegis-crs",
                        "version": "0.1.0",
                        "rules": [
                            {
                                "id": f"AEGIS/{report.crash.crash_type}",
                                "shortDescription": {
                                    "text": f"{report.crash.sanitizer}: {report.crash.crash_type}"
                                },
                                "properties": {"tags": ["security", report.crash.cwe]},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f"AEGIS/{report.crash.crash_type}",
                        "level": "error",
                        "message": {
                            "text": (
                                f"{report.crash.crash_type} ({report.crash.cwe}) reproduced on "
                                f"{report.target_name}@{report.resolved_commit[:10]} "
                                f"(local reproducer SHA-256: {report.crash.poc_sha256}). "
                                f"All 5 verification gates passed."
                            )
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": report.crash.crashing_file,
                                        "uriBaseId": "%SRCROOT%",
                                    },
                                    "region": {"startLine": max(1, report.crash.crashing_line)},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }


def _build_advisory_md(report: ProofReport) -> str:
    gate_rows = "\n".join(
        f"| Gate {g.gate_id}: {g.name} | {'PASS' if g.passed else 'FAIL'} | {g.detail} |"
        for g in report.gates
    )
    return (
        f"# Advisory: {report.target_name} — {report.crash.crash_type} ({report.crash.cwe})\n\n"
        f"- **Repository:** `{report.repo_url}`\n"
        f"- **Commit:** `{report.resolved_commit}` (ref: `{report.commit_ref}`)\n"
        f"- **Sanitizer:** {report.crash.sanitizer}\n"
        f"- **Location:** `{report.crash.crashing_file}:{report.crash.crashing_line}`\n"
        f"- **Local Reproducer SHA-256:** `{report.crash.poc_sha256}` "
        f"(kept local; not committed to git)\n"
        f"- **Fuzz Metrics:** `cov={report.metrics.cov}`, `ft={report.metrics.ft}`, "
        f"`exec/s={report.metrics.exec_per_sec}`, `duration={report.metrics.duration_sec}s`\n\n"
        f"## 5-Gate Proof Matrix\n\n"
        f"| Gate | Status | Evidence |\n"
        f"| :--- | :--- | :--- |\n"
        f"{gate_rows}\n\n"
        f"## Sanitizer Stack Trace\n\n"
        f"```text\n{report.crash.raw_report.strip()}\n```\n\n"
        f"## Verified Minimal Patch (`+{report.patch.lines_added}/-{report.patch.lines_removed}`)\n\n"
        f"```diff\n{report.patch.diff_text.strip()}\n```\n\n"
        f"## Verification Notes\n\n"
        f"Apply `patch.diff` on a clean checkout of `{report.resolved_commit}` and re-run "
        f"the local `poc.bin` matching SHA-256 `{report.crash.poc_sha256}` against both "
        f"unpatched and patched LibFuzzer binaries plus the repository's native test suite.\n"
    )


def _update_readme_index(readme_path: Path, advisory_id: str, report: ProofReport) -> None:
    if not readme_path.exists():
        return
    content = readme_path.read_text(encoding="utf-8")
    if INDEX_START not in content or INDEX_END not in content:
        return
    row = (
        f"| `{advisory_id}` | `{report.target_name}` | `{report.resolved_commit[:8]}` | "
        f"`{report.crash.crash_type}` | `{report.crash.crashing_file}:{report.crash.crashing_line}` | "
        f"`{report.crash.poc_sha256[:12]}` | 5/5 PASS |"
    )
    if f"`{advisory_id}`" in content:
        return
    pattern = re.compile(rf"({re.escape(INDEX_START)}.*?)({re.escape(INDEX_END)})", re.DOTALL)
    updated = pattern.sub(rf"\1{row}\n\2", content, count=1)
    readme_path.write_text(updated, encoding="utf-8")


def export_bundle(report: ProofReport, aegis_repo_root: Path) -> Path:
    if not report.all_passed:
        raise RuntimeError("Refusing to export advisory bundle: not all 5 proof gates passed.")

    advisory_id = f"{report.target_name}_{report.crash.crash_hash}"
    bundle_dir = aegis_repo_root / "advisories" / advisory_id
    bundle_dir.mkdir(parents=True, exist_ok=True)

    (bundle_dir / "ADVISORY.md").write_text(_build_advisory_md(report), encoding="utf-8")
    (bundle_dir / "patch.diff").write_text(report.patch.diff_text, encoding="utf-8")
    (bundle_dir / "report.sarif").write_text(
        json.dumps(_build_sarif(report), indent=2) + "\n", encoding="utf-8"
    )
    (bundle_dir / "verification.json").write_text(
        report.model_dump_json(indent=2) + "\n", encoding="utf-8"
    )

    _update_readme_index(aegis_repo_root / "README.md", advisory_id, report)
    return bundle_dir


def publish_to_github(
    report: ProofReport,
    bundle_dir: Path,
    aegis_repo_root: Path,
    advisory_repo: str = "scratchmess-hue/aegis-crs-advisories",
    allow_public: bool = False,
) -> tuple[str | None, str | None]:
    if not report.all_passed:
        raise RuntimeError("Refusing to publish: not all 5 proof gates passed.")
    if not shutil.which("gh"):
        raise RuntimeError("GitHub CLI ('gh') not found in PATH.")

    vis = subprocess.run(
        ["gh", "repo", "view", advisory_repo, "--json", "isPrivate"],
        capture_output=True,
        text=True,
    )
    if vis.returncode != 0:
        raise RuntimeError(f"Advisory repo {advisory_repo!r} check failed: {vis.stderr.strip()}")
    is_private = bool(json.loads(vis.stdout).get("isPrivate", False))
    if not is_private and not allow_public:
        raise RuntimeError(
            f"Refusing to push to non-private repo {advisory_repo!r}. "
            "Keep advisories private or explicitly pass --allow-public after human review."
        )

    rel_bundle = str(bundle_dir.relative_to(aegis_repo_root))
    subprocess.run(
        ["git", "-C", str(aegis_repo_root), "add", "--", rel_bundle, "README.md"],
        check=True,
        capture_output=True,
    )
    msg = (
        f"advisory({report.target_name}): {report.crash.crash_type} "
        f"({report.crash.crash_hash}) [5/5 gates]"
    )
    subprocess.run(
        ["git", "-C", str(aegis_repo_root), "commit", "-m", msg],
        check=True,
        capture_output=True,
        text=True,
    )
    sha = subprocess.run(
        ["git", "-C", str(aegis_repo_root), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    subprocess.run(
        ["git", "-C", str(aegis_repo_root), "push", "origin", "main"],
        check=True,
        capture_output=True,
        text=True,
    )
    commit_url = f"https://github.com/{advisory_repo}/commit/{sha}"

    issue_title = (
        f"[{report.target_name}] {report.crash.crash_type} ({report.crash.cwe}) — "
        f"5/5 verified patch"
    )
    issue_body = (bundle_dir / "ADVISORY.md").read_text(encoding="utf-8") + f"\nCommit: {commit_url}\n"
    issue = subprocess.run(
        [
            "gh",
            "issue",
            "create",
            "--repo",
            advisory_repo,
            "--title",
            issue_title,
            "--body",
            issue_body,
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return commit_url, issue.stdout.strip()
