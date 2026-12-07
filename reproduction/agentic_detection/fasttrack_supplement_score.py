"""Score two outputs from a single, sealed A1 lifecycle; never launches detection."""
import argparse
import importlib.util
import json
from pathlib import Path

from java_vuln_research.work1_agent.fasttrack_supplement import (
    json_rows, sha, source_digest, verify_seal, write_json,
)


def verified_outputs(root, source):
    required = {"plan.json", "plan.sha256", "supplement.json", "a1_only/SHA256SUMS",
                "a1_only/benchmark-candidates.jsonl"}
    members = verify_seal(root, "SHA256SUMS")
    if not required <= members:
        raise ValueError("Incomplete A1 output seal.")
    verify_seal(root, "plan.sha256")
    verify_seal(root / "a1_only", "SHA256SUMS")
    plan = json.loads((root / "plan.json").read_bytes())
    if source_digest(source) != plan["input_binding"]["source_sha256"]:
        raise ValueError("Source no longer matches detection input.")
    for path, digest in plan["input_binding"]["files"].items():
        if sha(path) != digest:
            raise ValueError("Static input no longer matches detection input.")
    state = json.loads((root / "supplement.json").read_bytes())
    if not state["main_scorable"]:
        raise ValueError("The A1 main chain did not finish normally.")
    if state["plus_scorable"] and "a1_plus/benchmark-candidates.jsonl" not in members:
        raise ValueError("Incomplete A1-plus output seal.")
    return state


def score(root, source, dataset, project_file, reference, output):
    state = verified_outputs(root, source)
    # The verified detection seal precedes any label-dependent import or read.
    import pandas as pd
    from agentic_detection.scorer_conformance import REFERENCE_SHA256, declaration_ranges, to_sarif
    from vecho_experiment.evaluation import labels

    if sha(reference) != REFERENCE_SHA256:
        raise ValueError("IRIS evaluator differs from the pinned original.")
    if output.resolve().is_relative_to(root.resolve()) or output.resolve().is_relative_to(source.resolve()):
        raise ValueError("Offline scoring output must stay outside frozen detection and source directories.")
    spec = importlib.util.spec_from_file_location("a1_supplement_original_iris", reference)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    project = json.loads(project_file.read_bytes())
    fixes, _ = labels(dataset, project)
    expected_cwe = "CWE-" + str(int(project["cwe_id"].split("-")[-1]))
    targets = {(row["file"], row["class"], row["method"]) for row in fixes if "src/test" not in row["file"]}
    if not targets:
        raise ValueError("No applicable target methods in the offline label binding.")
    classes, methods = declaration_ranges(source)
    columns = ["file", "name", "start_line", "end_line"]
    output.mkdir(parents=True, exist_ok=False)
    class_file, method_file = output / "classes.csv", output / "methods.csv"
    class_frame = pd.DataFrame(classes, columns=columns)
    method_frame = pd.DataFrame(methods, columns=columns)
    class_frame.to_csv(class_file, index=False)
    method_frame.to_csv(method_file, index=False)
    pipeline = module.EvaluationPipeline(pd.DataFrame(fixes, columns=["file", "class", "method"]),
                                         str(class_file), str(method_file), str(source))
    target_keys = {":".join(target) for target in targets}

    def coverage(windows):
        indexed, read = set(), set()
        for file, owner, method in targets:
            for item in methods:
                if item["file"] != file or item["name"] != method:
                    continue
                first, last = item["start_line"], item["end_line"]
                enclosing = [c for c in classes if c["file"] == file
                             and c["start_line"] <= first <= last <= c["end_line"]]
                if not enclosing or min(enclosing, key=lambda c: c["end_line"] - c["start_line"])["name"] != owner:
                    continue
                indexed.add((file, owner, method))
                if any(f == file and lo <= last and hi >= first for f, lo, hi in windows):
                    read.add((file, owner, method))
        return {"target_count": len(targets), "indexed_declarations": sorted(indexed),
                "source_windows_sent_intersecting_targets": sorted(read)}

    def evaluate(name, windows):
        candidates = json_rows(root / name / "benchmark-candidates.jsonl")
        payload = to_sarif(candidates)
        sarif = output / (name + ".sarif")
        write_json(sarif, payload)
        raw = pipeline.evaluate_sarif_result(str(sarif))
        position_hits, aligned = [], []
        for candidate, row in zip(candidates, payload["runs"][0]["results"], strict=True):
            flow = row["codeFlows"][0]
            if pipeline.ignore_code_flow(flow):
                continue
            visited = pipeline.extract_code_flow_passing_methods(class_frame, method_frame, flow)
            hits = sorted(set(visited) & target_keys)
            if hits:
                value = {"candidate_id": candidate["candidate_path_id"], "matched_methods": hits}
                position_hits.append(value)
                if candidate["cwe"] == expected_cwe:
                    aligned.append(value)
        paths, tp = raw["num_paths"], raw["num_tp_paths_method"]
        recall = int(raw["recall_method"])
        precision = tp / paths if paths else 0
        return {"status": "SCORED", "original_iris": raw, "#Detected": recall,
                "FDR": 1 - precision if paths else None,
                "F1": 2 * precision * recall / (precision + recall) if precision + recall else 0,
                "position_hits": position_hits, "cwe_aligned_position_hits": aligned,
                "semantic_confirmation": {"confirmed": 0,
                    "unconfirmed": [c["candidate_path_id"] for c in candidates],
                    "basis": "Original A1 Verification only rejects or retains an unconfirmed path."},
                "target_coverage": coverage(windows)}

    main_windows = state.get("main_source_windows_sent", [])
    added = [(w["file"], w["start_line"], w["end_line"]) for w in state.get("source_windows_sent", [])]
    main = evaluate("a1_only", main_windows)
    plus = (evaluate("a1_plus", [*main_windows, *added]) if state["plus_scorable"]
            else {"status": "UNSCORABLE_INCREMENT", "reason": state["status"],
                  "target_coverage": coverage([*main_windows, *added])})
    result = {"reference_sha256": REFERENCE_SHA256, "a1_only": main, "a1_plus": plus,
              "expected_cwe_offline_only": expected_cwe, "supplement_status": state["status"],
              "started": state["started"], "source_sent": state["source_sent"],
              "explicit_proposal_evidence_use": state.get("evidence_cited_in_proposal", False),
              "explicit_disposition_evidence_use": state.get("evidence_cited_in_disposition", False),
              "proposals": len(state["proposals"]), "retained_added": len(state["retained_added"]),
              "proposal_states": {status: sum(p["status"] == status for p in state["proposals"])
                                  for status in sorted({p["status"] for p in state["proposals"]})},
              "main_tool_calls": state["main_tool_calls"],
              "incremental_tool_calls": state.get("incremental_tool_calls", 0),
              "main_resources": state["main_resources"], "incremental_resources": state["incremental_resources"],
              "total_resources": state["total_resources"]}
    if state["status"] == "COMPLETE" and plus["status"] == "SCORED":
        for field in ("position_hits", "cwe_aligned_position_hits"):
            previous = {(hit["candidate_id"], method) for hit in main[field] for method in hit["matched_methods"]}
            current = {(hit["candidate_id"], method) for hit in plus[field] for method in hit["matched_methods"]}
            result["new_" + field] = sorted(current - previous)
    verified_outputs(root, source)
    if sha(reference) != REFERENCE_SHA256:
        raise ValueError("IRIS evaluator changed during scoring.")
    write_json(output / "results.json", result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("root", "source", "dataset", "project-file", "reference", "output"):
        parser.add_argument("--" + argument, type=Path, required=True)
    args = parser.parse_args()
    score(args.root, args.source, args.dataset, args.project_file, args.reference, args.output)


if __name__ == "__main__":
    main()
