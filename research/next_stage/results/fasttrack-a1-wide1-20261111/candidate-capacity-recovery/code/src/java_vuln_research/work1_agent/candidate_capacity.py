"""Wide-run admission: frozen A1 validation/deduplication, no count limits."""
from dataclasses import replace
from types import MethodType

from .benchmark import digest
from .harness import SUPPORTED_CWES


def candidate(self, draft):
    cwe = draft.get("cwe")
    if cwe not in SUPPORTED_CWES:
        raise ValueError("Unsupported CWE.")
    for field in ("title", "input_reason", "effect_reason", "guard_analysis"):
        if not isinstance(draft.get(field), str) or not 8 <= len(draft[field].strip()) <= 2400:
            raise ValueError(field + " needs a concrete source-based explanation.")
    for field in ("conditions", "uncertainties"):
        if (not isinstance(draft.get(field), list) or len(draft[field]) > 8
                or not all(isinstance(v, str) and 0 < len(v) <= 1200 for v in draft[field])):
            raise ValueError(field + " must be a bounded list of strings.")
    if not draft["conditions"]:
        raise ValueError("State at least one input/use condition.")
    steps = draft.get("steps")
    if not isinstance(steps, list) or not 2 <= len(steps) <= 12:
        raise ValueError("A candidate requires 2-12 source steps.")
    if steps[0].get("role") != "SOURCE" or steps[-1].get("role") != "SINK":
        raise ValueError("Ordered steps must start SOURCE and end SINK.")
    nodes, refs, seen = [], [], set()
    for step in steps:
        proof = self.evidence.get(step.get("evidence_id"))
        line, expression = step.get("line"), step.get("expression")
        if (proof is None or step.get("method_id") != proof["method_id"] or type(line) is not int
                or not proof["start_line"] <= line <= proof["end_line"]
                or step.get("role") not in {"SOURCE", "PROPAGATION", "GUARD", "SINK"}
                or not isinstance(expression, str) or not expression.strip() or len(expression) > 500):
            raise ValueError("Step must cite a read source line and its actual method.")
        raw = self.sources[proof["file"]][line - 1]
        if expression not in raw:
            raise ValueError("Expression is not an exact substring of the cited source line.")
        key = proof["file"], line, expression
        if key in seen:
            raise ValueError("Duplicate source step.")
        seen.add(key)
        refs.append(proof["evidence_id"])
        nodes.append({"repository_relative_path": proof["file"], "start_line": line, "end_line": line,
                      "entity_id": proof["method_id"], "role": step["role"], "expression": expression,
                      "evidence_id": proof["evidence_id"], "content_sha256": proof["content_sha256"]})
    # Same frozen endpoint identity; different descriptions cannot multiply a finding.
    key = [cwe, [(n["repository_relative_path"], n["entity_id"], n["start_line"]) for n in (nodes[0], nodes[-1])]]
    identity = "bcand-" + digest(key)[:24]
    if identity in self.candidates:
        return identity
    candidate = {"candidate_path_id": identity, "cwe": cwe, "status": "UNCONFIRMED",
                 **{k: draft[k] for k in ("title", "input_reason", "effect_reason", "guard_analysis", "conditions", "uncertainties")},
                 "ordered_nodes": nodes, "evidence_refs": sorted(set(refs)),
                 "path_semantics": "SOURCE_GROUNDED_HYPOTHESIS_NOT_INDEPENDENT_TAINT_PROOF"}
    self.candidates[identity] = candidate
    self.event("candidate_submitted", candidate=candidate)
    return identity


def install(runner):
    """Only wide/recovery callers opt in; frozen A1 keeps its original function."""
    runner.limits = replace(runner.limits, max_candidates=None, per_cwe=None)
    runner.candidate = MethodType(candidate, runner)


def bounded_archive_context(context, archive_size):
    """Bound model metadata, while admission/checkpoints/exports stay unbounded."""
    entries = context.get('existing_candidates', [])
    return {**context, 'existing_candidates': entries[-4:],
            'candidate_archive': {'total': archive_size, 'included_metadata': min(4, len(entries)),
                                  'context_selection': 'latest four metadata entries; global endpoint dedup remains active',
                                  'full_archive_retained': True}}


def review_pending(runner, identities):
    """Use frozen four-item review batches; checkpoint the entire archive."""
    archive, checkpoint = runner.candidates, runner.checkpoint
    def archive_checkpoint():
        current = runner.candidates
        runner.candidates = archive
        try:
            return checkpoint()
        finally:
            runner.candidates = current
    runner.checkpoint = archive_checkpoint
    runner.candidates = {i: archive[i] for i in identities}
    try:
        return runner.review()
    finally:
        runner.candidates = archive
        runner.checkpoint = checkpoint
        runner.checkpoint()
