"""Run and independently score the six frozen HECV-1 benchmark cases."""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
from collections import Counter
from pathlib import Path

from java_vuln_research.work1_agent.codeql_evidence import CodeQLEvidenceProvider, sha
from java_vuln_research.work1_agent.fasttrack import R12_SHA256, baseline
from java_vuln_research.work1_agent.fasttrack_supplement import seal_files, verify_seal, write_json
from java_vuln_research.work1_agent.hecv_a1 import run_a1_hecv
from java_vuln_research.work1_agent.hecv_defensive import EXPLORER_PROMPT, INVESTIGATOR_PROMPT
from java_vuln_research.work1_agent.run_harness import OPENLUX_ENDPOINT, OpenLuxChatPolicy


CASES = ("pool_0077", "pool_0081", "pool_0087", "pool_0032", "pool_0062", "pool_0114")
STATIC_SHA = "9e0738f1934a20a10018a284a3e74ba733c2df0822d552a67923368849cf77f0"
ROSTER_SHA = "5f486e718ebd87b8052caa88991cf9b44845bd0973b807f717e0758e6eeb5e88"
HISTORY_SHA = "482c990036defa81029f45ca81668ae65627b27d262f7c757fe85ee3d5bd5ba0"
IRIS_SHA = "9556b699be88e0c33201f53291dc584d5a93994fa15bfb5704eee44bfee86404"
ADAPTER_SHA = "61a63a30b3c5a55c40953361183339a68c79aebc78a004ee2c3c47517ba4c16b"
LABELS_SHA = "ae61bcafba7ceeec826c8a42ab887be69f6d319e588a5504f04c322ef297f26f"
MODEL = "gpt-6.1-sol"
CVE_ID = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)


def pinned(path: Path, digest: str) -> Path:
    if sha(path) != digest:
        raise ValueError(f"Frozen hash mismatch: {path.name}")
    return path


def load(path: Path):
    return json.loads(path.read_bytes())


class RecordedReviewPolicy(OpenLuxChatPolicy):
    """Archive the exact sanitized request without persisting credentials."""

    def __init__(self, key: str, prompt: str, output: Path):
        super().__init__(OPENLUX_ENDPOINT, MODEL, key, system_prompt=prompt,
                         max_output_tokens=4096, json_mode=True)
        self.output = output
        self.requests = 0

    def __call__(self, context):
        redacted = json.loads(CVE_ID.sub("[identifier removed]", json.dumps(context, ensure_ascii=False)))
        self.requests += 1
        archive = self.output / "messages"
        archive.mkdir(exist_ok=True)
        role = redacted["role"]
        write_json(archive / f"{role}-{self.requests:03d}.request.json", self.request_body(redacted))
        return super().__call__(redacted)


def provider_for(manifest, entries, case):
    return CodeQLEvidenceProvider(manifest, STATIC_SHA, case, entries[case]["source_root"])


def close(directory):
    seal_files(directory, [p for p in directory.rglob("*") if p.is_file()], "SHA256SUMS")
    verify_seal(directory, "SHA256SUMS")


def accounting(path):
    requests = Counter()
    tokens = Counter()
    pending = {}
    if path.is_file():
        for line in path.read_bytes().splitlines():
            row = json.loads(line)
            key, role = row["request_key"], row["role"]
            if row["event"] == "request_started":
                requests[role] += 1
                pending[key] = row["reserved_tokens"]
            elif row["event"] == "response":
                total = row["usage"].get("total_tokens")
                if type(total) is int and total >= 0:
                    tokens[role] += total
                    pending.pop(key)
    return {"requests_by_role": dict(requests), "reported_tokens_by_role": dict(tokens),
            "unknown_usage_reserved_tokens": sum(pending.values())}


def detect(lab, session, cases, *, preflight):
    work = lab / "agentic-path-builder-20261109"
    historical = work / "a1-selective-ceg-20261112/final-01"
    manifest = pinned(historical / "codeql-evidence-manifest.json", STATIC_SHA)
    entries = load(manifest)["projects"]
    frozen = pinned(work / "fasttrack-a1-12-20261110/run-01/experiment/code/frozen-r12-benchmark.py", R12_SHA256)
    baseline(frozen)
    verify_seal(session, "snapshot.sha256")
    parent = session / ("preflight" if preflight else "detection")
    if not preflight:
        from dotenv import dotenv_values

        proof = session / "preflight"
        verify_seal(proof, "SHA256SUMS")
        checks = load(proof / "summary.json")
        if (tuple(p["project_id"] for p in checks) != cases
                or any(p["status"] != "STATIC_INPUTS_VERIFIED" for p in checks)):
            raise ValueError("A frozen static input failed the preflight.")
        key = os.environ.get("WORK1_AGENT_API_KEY") or dotenv_values(lab / "vEcho/.env").get("OPENLUX_API_KEY")
        if not key:
            raise ValueError("Configured model credential missing.")
    parent.mkdir()
    results = []
    for case in cases:
        folder = parent / case
        try:
            provider = provider_for(manifest, entries, case)
            if preflight:
                item = {"project_id": case, "status": "STATIC_INPUTS_VERIFIED",
                        "graph_sha256": provider.graph_sha256, "report_sha256": provider.report_sha256}
            else:
                def policy(prompt):
                    return RecordedReviewPolicy(key, prompt, folder)

                item = run_a1_hecv(
                    project_id=case, root=provider.repository, provider=provider,
                    expected_source_hash=entries[case]["source_tree_sha256"], output=folder, frozen_a1=frozen,
                    investigator=policy(INVESTIGATOR_PROMPT), explorer=policy(EXPLORER_PROMPT),
                    policy_factory=policy, binding=f"{sha(session / 'snapshot.sha256')}:{STATIC_SHA}:{case}:{MODEL}",
                )
                verify_seal(folder, "SHA256SUMS")
        except (OSError, ValueError, KeyError, TypeError, ImportError) as error:
            item = {"project_id": case, "status": "BLOCKED", "eligible_for_scoring": False,
                    "detail": str(error)}
        item.update(accounting(folder / "requests.jsonl"))
        print(case, item["status"], sum(item["requests_by_role"].values()), flush=True)
        results.append(item)
        write_json(parent / "summary.json", results)
    close(parent)


def score(lab, session, cases):
    # The detection entry point never loads the scorer or label files.
    import sys

    import pandas as pd
    from score_closed_pair import load_module, score as score_case

    detection = session / "detection"
    verify_seal(session, "snapshot.sha256")
    verify_seal(detection, "SHA256SUMS")
    results = load(detection / "summary.json")
    if tuple(row["project_id"] for row in results) != cases:
        raise ValueError("Incomplete run closure.")
    work = lab / "agentic-path-builder-20261109"
    historical = work / "a1-selective-ceg-20261112/final-01"
    manifest = pinned(historical / "codeql-evidence-manifest.json", STATIC_SHA)
    entries = load(manifest)["projects"]
    eligible = []
    for row in results:
        if row.get("eligible_for_scoring"):
            case = row["project_id"]
            folder = detection / case
            verify_seal(folder, "SHA256SUMS")
            provider_for(manifest, entries, case)
            eligible.append((row, folder))
    output = session / "scoring"
    output.mkdir()
    if not eligible:
        write_json(output / "summary.json", results)
        close(output)
        return

    roster = {p["pool_id"]: p for p in load(pinned(historical / "samples.json", ROSTER_SHA))["projects"]}
    history = {p["pool_id"]: p["history_A1"]["#Detected"] for p in load(
        pinned(historical / "offline-scoring/summary.json", HISTORY_SHA))["projects"]}
    iris = load_module("hecv_original_iris", pinned(
        work / "r12-benchmark-first/scorer-reference/evaluation_pipeline.py", IRIS_SHA))
    sys.path.insert(0, str(work / "fasttrack-a1-12-20261110/run-01/experiment/code/reproduction"))
    adapter = load_module("hecv_scorer_adapter", pinned(historical.parent /
        "recovery-02/runtime/reproduction/agentic_detection/scorer_conformance.py", ADAPTER_SHA))
    with pinned(lab / "dataset/metadata/fix_info.csv", LABELS_SHA).open(encoding="utf-8-sig", newline="") as handle:
        fixes = list(csv.DictReader(handle))
    for row, folder in eligible:
        case = row["project_id"]
        sample = roster[case]
        source = Path(entries[case]["source_root"])
        project_fixes = [fix for fix in fixes if fix["project_slug"] == sample["project_slug"]]
        if not project_fixes:
            raise ValueError(f"Missing frozen scorer labels for {case}.")
        destination = output / case
        destination.mkdir()
        classes, methods = adapter.declaration_ranges(source)
        columns = ["file", "name", "start_line", "end_line"]
        class_frame = pd.DataFrame(classes, columns=columns)
        method_frame = pd.DataFrame(methods, columns=columns)
        classes_csv, methods_csv = destination / "classes.csv", destination / "methods.csv"
        class_frame.to_csv(classes_csv, index=False)
        method_frame.to_csv(methods_csv, index=False)
        pipeline = iris.EvaluationPipeline(pd.DataFrame(project_fixes), str(classes_csv), str(methods_csv), str(source))
        cwe = f"CWE-{int(sample['cwe_id'].split('-')[-1])}"
        row["history_A1_detected"] = history[case]
        row["score"] = score_case(folder, destination, pipeline, adapter, project_fixes, cwe, class_frame, method_frame)
        print(case, "IRIS", row["score"]["#Detected"], flush=True)
    verify_seal(detection, "SHA256SUMS")
    write_json(output / "summary.json", results)
    close(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("preflight", "detect", "score"))
    parser.add_argument("lab", type=Path)
    parser.add_argument("session", type=Path)
    parser.add_argument("--case", action="append", choices=CASES)
    args = parser.parse_args()
    cases = tuple(case for case in CASES if not args.case or case in args.case)
    if args.phase == "score":
        score(args.lab.resolve(), args.session.resolve(), cases)
    else:
        detect(args.lab.resolve(), args.session.resolve(), cases, preflight=args.phase == "preflight")
