from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class TargetSurface(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_path: str
    function_name: str
    signature: str
    header_path: str | None = None
    line_number: int = Field(ge=1)
    risk_score: int = Field(ge=0)
    matched_sinks: list[str] = Field(default_factory=list)
    reason: str = ""


class FuzzMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    duration_sec: float = Field(ge=0.0)
    exec_per_sec: int = Field(default=0, ge=0)
    total_execs: int = Field(default=0, ge=0)
    cov: int = Field(default=0, ge=0)
    ft: int = Field(default=0, ge=0)
    exit_code: int
    raw_stderr_tail: str = ""


class CrashArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    crash_hash: str
    crash_type: str
    cwe: str
    sanitizer: Literal["AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"]
    poc_path: str
    poc_sha256: str
    crashing_file: str
    crashing_line: int = Field(ge=1)
    stack_frames: list[str] = Field(default_factory=list)
    source_context: str = ""
    lldb_backtrace: str = ""
    raw_report: str = ""


class PatchCandidate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    diff_text: str
    touched_files: list[str] = Field(default_factory=list)
    lines_added: int = Field(default=0, ge=0)
    lines_removed: int = Field(default=0, ge=0)
    attempt: int = Field(default=1, ge=1)


class GateResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    gate_id: int = Field(ge=1, le=5)
    name: str
    passed: bool
    detail: str


class ProofReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repo_url: str
    target_name: str
    commit_ref: str
    resolved_commit: str
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    surface: TargetSurface
    metrics: FuzzMetrics
    crash: CrashArtifact
    patch: PatchCandidate
    gates: list[GateResult]
    all_passed: bool
