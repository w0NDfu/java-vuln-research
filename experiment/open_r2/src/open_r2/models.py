"""Core data structures, hashing, and budgets for Open-R2."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path
from typing import Any


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_obj(value: Any) -> str:
    return sha256_text(canonical_json(value))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def atomic_write_json(path: Path, value: Any, *, indent: int | None = 2) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, indent=indent) + "\n"
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def append_jsonl(path: Path, row: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(canonical_json(row) + "\n")
        f.flush()


@dataclass
class RunBudget:
    max_requests: int = 170
    max_tokens: int = 2_400_000
    max_tool_calls: int = 550
    max_seconds: int = 4200
    max_output_tokens: int = 8192
    max_focuses: int = 18
    max_turns_per_focus: int = 4
    max_candidates: int = 32
    max_retained_candidates: int = 3
    max_paths_per_cluster: int = 2
    max_judge_turns: int = 4
    reserve_critic_requests: int = 34
    reserve_classify_requests: int = 3
    reserve_post_explorer_tokens: int = 540_000


@dataclass
class MethodRecord:
    method_id: str
    file: str
    enclosing_type: str
    simple_name: str
    qualified_name: str
    signature: str
    kind: str  # METHOD | CONSTRUCTOR
    start_line: int
    end_line: int
    return_type: str
    modifiers: list[str] = field(default_factory=list)
    annotations: list[str] = field(default_factory=list)
    parameters: list[str] = field(default_factory=list)
    calls: list[dict[str, Any]] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    is_test: bool = False
    surface_score: float = 0.0
    surface_tags: list[str] = field(default_factory=list)
    native_alert_ids: list[str] = field(default_factory=list)

    def brief(self) -> dict[str, Any]:
        return {
            "method_id": self.method_id,
            "file": self.file,
            "name": self.qualified_name,
            "signature": self.signature,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "annotations": self.annotations[:4],
            "surface_tags": self.surface_tags,
            "surface_score": round(self.surface_score, 2),
            "calls": sorted({c["name"] for c in self.calls})[:14],
            "native_alert": bool(self.native_alert_ids),
        }


@dataclass
class SourceWindow:
    evidence_id: str
    kind: str  # JAVA_METHOD | RESOURCE
    file: str
    start_line: int
    end_line: int
    source: str  # numbered lines "  12 | ..."
    content_sha256: str
    method_id: str | None = None
    resource_id: str | None = None
    file_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "evidence_id": self.evidence_id,
            "kind": self.kind,
            "file": self.file,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "source": self.source,
            "content_sha256": self.content_sha256,
        }
        if self.method_id:
            data["method_id"] = self.method_id
        if self.resource_id:
            data["resource_id"] = self.resource_id
        if self.file_sha256:
            data["file_sha256"] = self.file_sha256
        return data


@dataclass
class ProjectSpec:
    """CWE-agnostic project security specification inferred by Agent 1."""
    project_summary: str = ""
    framework_hints: list[str] = field(default_factory=list)
    custom_sources: list[dict[str, str]] = field(default_factory=list)
    custom_sinks: list[dict[str, str]] = field(default_factory=list)
    custom_guards: list[dict[str, str]] = field(default_factory=list)
    trust_boundaries: list[str] = field(default_factory=list)
    focus_leads: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CandidateFinding:
    """Grounded security finding hypothesis (CWE-agnostic until Stage 4)."""
    candidate_id: str
    title: str
    mechanism_type: str  # DATAFLOW | CONTROL_AUTH | API_MISUSE | STATE_LOGIC
    security_property: str
    input_reason: str
    effect_reason: str
    guard_analysis: str
    conditions: list[str]
    uncertainties: list[str]
    ordered_nodes: list[dict[str, Any]]
    evidence_refs: list[str]
    focus_method_id: str
    critic_verdict: str = "PENDING"  # PENDING | RETAIN | REJECT
    critic_status: str = "LIKELY"  # CONFIRMED | LIKELY | REJECT
    critic_impact_tier: str = "HIGH_IMPACT"  # HIGH_IMPACT | LOW_IMPACT
    critic_confidence: str = "MEDIUM"  # HIGH | MEDIUM | LOW
    critic_severity: str = "MEDIUM"  # CRITICAL | HIGH | MEDIUM | LOW
    critic_exploitability: str = "CONDITIONAL"  # DIRECT | CONDITIONAL | SPECULATIVE
    triage_tier: str = "PRIMARY"  # PRIMARY | SECONDARY | DROP
    triage_cluster: str = ""
    triage_rank: int = 99
    parent_candidate_id: str = ""
    static_support: str = "UNKNOWN"  # CODEQL_TAINT_CONFIRMED | CODEQL_GRAPH_CONNECTED | SINGLE_METHOD_LOCAL | DISCONNECTED_MULTI_METHOD
    critic_reason: str = ""
    critic_evidence_refs: list[str] = field(default_factory=list)
    exploit_sketch: str = ""
    guard_verdict: str = "UNVERIFIED"  # NO_GUARD | BYPASSED | BLOCKED | UNVERIFIED
    cwe: str = "UNCLASSIFIED"
    cwe_alternatives: list[str] = field(default_factory=list)
    root_cause_category: str = ""
    cwe_rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_iris_compatible(self) -> dict[str, Any]:
        """Convert to exact schema expected by unmodified IRIS SARIF adapter."""
        return {
            "candidate_path_id": self.candidate_id,
            "cwe": self.cwe if self.cwe.startswith("CWE-") else "CWE-0",
            "status": "UNCONFIRMED",
            "title": self.title,
            "input_reason": self.input_reason,
            "effect_reason": self.effect_reason,
            "guard_analysis": self.guard_analysis,
            "conditions": self.conditions[:8] or ["Reachable with caller-controlled input"],
            "uncertainties": self.uncertainties[:8],
            "ordered_nodes": self.ordered_nodes,
            "evidence_refs": self.evidence_refs,
            "mechanism_type": self.mechanism_type,
            "security_property": self.security_property,
            "filter_verdict": "RETAIN_UNCONFIRMED" if self.critic_verdict == "RETAIN" else self.critic_verdict,
            "root_cause_category": self.root_cause_category,
            "cwe_alternatives": self.cwe_alternatives,
            "path_semantics": "OPEN_R2_SOURCE_GROUNDED_FINDING",
        }
