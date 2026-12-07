"""Prepare zero-model K ablation inputs from the verified A1 experiment."""
from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re


TRACE_INDEX = 71
MODEL = "gpt-6.1-sol"
ENDPOINT = "https://api.openlux.ai/v1/chat/completions"
OUTPUT_LIMIT = 4096
PROMPTS_SHA256 = "f4bb22a4457742b99ae08ade40c079165ecc75aed8fb0cb483d1a529b7890034"
TRACE_SHA256 = "0f6226497e718c88c28630696d50683dc142d1c058d36d124f9f48e267056aca"
JOURNAL_SHA256 = "02ac2b018ef7ce80fead7c074f7e54127f269cd708bc9a4345665a70d744436a"
GAPS = {
    "controllability": "What observed external input can reach this callable's argument?",
    "value_relation": "Which observed caller or binding carries the returned value onward?",
    "execution_effect": "Which concrete consumer interprets the returned value?",
    "security_context": "Which outer parser context and effective guard apply at that consumer?",
    "framework_contract": "Which framework binding or versioned dependency contract supports the consumer relationship?",
}


def jsonl(path, expected_sha):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha:
        raise ValueError(f"Frozen file hash mismatch: {path.name}")
    return [json.loads(line) for line in raw.splitlines() if line.strip()]


def get_prompts(path):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != PROMPTS_SHA256:
        raise ValueError("Frozen A1 prompt module hash mismatch")
    for node in ast.parse(raw).body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "PROMPTS" for target in node.targets
        ):
            return ast.literal_eval(node.value)
    raise ValueError("Frozen prompt assignment missing")


def request_key(context, prompt):
    request = {"context": context, "system": prompt, "model": MODEL,
               "endpoint": ENDPOINT, "output_limit": OUTPUT_LIMIT}
    return hashlib.sha256(json.dumps(request, ensure_ascii=False, sort_keys=True).encode()).hexdigest()


def prepared_body(context, prompt):
    return {"model": MODEL, "messages": [{"role": "system", "content": prompt},
             {"role": "user", "content": json.dumps(context, ensure_ascii=False)}],
            "max_completion_tokens": OUTPUT_LIMIT, "response_format": {"type": "json_object"}}


def check_context(event):
    data = json.dumps(event["context"], ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    if hashlib.sha256(data.encode()).hexdigest() != event["context_sha256"]:
        raise ValueError("Trace context hash mismatch")


def offline_encoder():
    try:
        import tiktoken
        import tiktoken.load
    except ImportError:
        return None

    original_read = tiktoken.load.read_file

    def no_network(_):
        raise OSError("Tokenizer is not cached")

    tiktoken.load.read_file = no_network
    try:
        return tiktoken.get_encoding("o200k_base")
    except OSError:
        return None
    finally:
        tiktoken.load.read_file = original_read


def audit_contexts(pairs):
    encoding = offline_encoder()
    seen = defaultdict(set)
    counts = Counter()
    amounts = Counter()
    buckets = {
        "source": ("source_evidence",),
        "navigation": ("related_methods", "evidence_catalog"),
        "history": ("existing_candidates", "recent_observations"),
        "retrieval_result": ("retrieval_results",),
        "recovery_feedback": ("feedback",),
        "response_error": ("response_error",),
    }
    for event, _ in pairs:
        if event["role"] != "reasoning":
            continue
        for bucket, keys in buckets.items():
            context = event["context"]
            for key in keys:
                values = context.get(key) or []
                for value in values if isinstance(values, list) else [values]:
                    if key == "source_evidence":
                        material = value["source"]
                    else:
                        material = json.dumps(value, ensure_ascii=False, sort_keys=True)
                    category = bucket + ("_repeat" if material in seen[bucket] else "_new")
                    counts[category] += 1
                    amounts[category] += (len(encoding.encode(material, disallowed_special=()))
                                          if encoding else len(material.encode()))
                    seen[bucket].add(material)
    return {"items": dict(counts), "amounts": dict(amounts),
            "unit": "estimated_o200k_tokens" if encoding else "utf8_bytes",
            "method": "Per-item estimate, independent of provider framing; nested retrieval results may repeat source."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--history", required=True, type=Path)
    parser.add_argument("--run", required=True, type=Path)
    args = parser.parse_args()
    history, run = args.history.resolve(), args.run.resolve()
    if run.is_relative_to(history) or not run.name.startswith("a1-evidence-driven-"):
        raise ValueError("Use a dedicated evidence-driven run directory outside the A1 freeze")
    job = history / "experiment/runs/case_k"
    prompts = get_prompts(history / "experiment/code/frozen-r12-benchmark.py")
    trace = jsonl(job / "attempt-0001/trace.jsonl", TRACE_SHA256)
    journal = jsonl(job / "request-journal.jsonl", JOURNAL_SHA256)
    starts = [row for row in journal if row["event"] == "request_started"]
    settled = [row for row in journal if row["event"] == "response"]
    pairs = [(event, trace[i + 1]) for i, event in enumerate(trace[:-1])
             if event["event"] == "model_input" and trace[i + 1]["event"] == "model_response"]
    if not len(starts) == len(settled) == len(pairs) == 28:
        raise ValueError("K frozen trace and request ledger counts differ")

    roles = defaultdict(Counter)
    for (event, response), start, row in zip(pairs, starts, settled):
        check_context(event)
        role = event["role"]
        if (role != response["role"] or role != row["role"] or row["model"] != MODEL
                or start["request_key"] != row["request_key"]
                or request_key(event["context"], prompts[role]) != row["request_key"]
                or response["content"] != row["content"] or response["usage"] != row["usage"]):
            raise ValueError("K frozen trace, provider response and request key differ")
        roles[role].update(requests=1, input_tokens=row["usage"]["prompt_tokens"],
                           output_tokens=row["usage"]["completion_tokens"], charged_tokens=row["charged_tokens"])

    event, response = trace[TRACE_INDEX:TRACE_INDEX + 2]
    context = event["context"]
    if (event["role"] != "reasoning" or response["event"] != "model_response"
            or not context["final_for_focus"]
            or not any("Encode.forJavaScriptSource" in p["source"] for p in context["source_evidence"])):
        raise ValueError("E1 requires the frozen final synthesis window for the encoder")
    original = prepared_body(context, prompts["reasoning"])
    if re.search(r"\bCVE-\d{4}-\d+\b|\"(?:fix_info|fix_commit|target_cwe|ground_truth|vulnerable_locations)\"\s*:",
                 original["messages"][1]["content"], re.IGNORECASE):
        raise ValueError("Check incidental label fields before preparing model inputs")

    augmented = prepared_body({**context, "e1_missing_evidence": [
        {"dimension": key, "status": "unknown", "question": question} for key, question in GAPS.items()
    ]}, prompts["reasoning"])
    output = run / "e1"
    output.mkdir(mode=0o700)
    payloads = {"A.request.json": original, "B.request.json": augmented,
                "A.historical-response.json": {"content": response["content"], "usage": response["usage"]}}
    for filename, payload in payloads.items():
        (output / filename).write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    receipt = {
        "model_requests": 0,
        "model_tokens": 0,
        "selected_trace_index": TRACE_INDEX,
        "historical_context_sha256": event["context_sha256"],
        "historical_request_key": request_key(context, prompts["reasoning"]),
        "historical_prefix_requests_before_selected": next(i for i, pair in enumerate(pairs) if pair[0] is event),
        "historical_roles": {role: dict(usage) for role, usage in roles.items()},
        "reasoning_context_audit": audit_contexts(pairs),
        "arms": {"A": "EXACT_FROZEN_RESPONSE_REUSED", "B": "PREPARED_PENDING_AUTHORIZATION",
                 "C": "BLOCKED_MISSING_SUFFICIENT_SUPPLEMENT", "D": "BLOCKED_MISSING_SUFFICIENT_SUPPLEMENT"},
    }
    (output / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    manifest = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(output.iterdir()))
    (output / "frozen.sha256").write_text(manifest, encoding="utf-8")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()

