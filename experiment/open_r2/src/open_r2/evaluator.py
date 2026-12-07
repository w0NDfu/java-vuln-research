"""Strictly independent post-freeze IRIS evaluator and 5-Stage Funnel diagnostics.

NEVER imported by the detection pipeline. Reads ground-truth labels ONLY AFTER
verifying SHA256SUMS freeze integrity of detector outputs.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from typing import Any

from .models import atomic_write_json, sha256_file
from .pipeline import verify_freeze_manifest
from .repo_index import RepositoryIndex
from .static_engine import StaticGraph

REFERENCE_IRIS_SHA256 = "9556b699be88e0c33201f53291dc584d5a93994fa15bfb5704eee44bfee86404"


def _load_iris_reference(ref_path: Path):
    if not ref_path.is_file():
        raise FileNotFoundError(f"IRIS reference evaluator not found: {ref_path}")
    actual = sha256_file(ref_path)
    if actual != REFERENCE_IRIS_SHA256:
        raise ValueError(f"IRIS reference SHA-256 mismatch: {actual} != {REFERENCE_IRIS_SHA256}")
    spec = importlib.util.spec_from_file_location("open_r2_unmodified_iris_ref", ref_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def _load_ground_truth_for_cohort(evaluator_cfg: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Read ground-truth metadata strictly inside the independent evaluator."""
    import csv

    old_sel = Path(evaluator_cfg["old_selection_json"])
    new_sel = Path(evaluator_cfg["new_selection_json"])
    items = json.loads(old_sel.read_text(encoding="utf-8")) + json.loads(new_sel.read_text(encoding="utf-8"))
    by_case: dict[str, dict[str, Any]] = {}
    for row in items:
        key = str(row.get("cohort_key") or row.get("case") or row.get("key"))
        by_case[key] = {"source_kind": "cohort12", "row": row}

    # Optional CWE-Bench-Java-Extended cases (e.g., O, P) strictly inside evaluator_only
    ext_cases = evaluator_cfg.get("extended_cases") or {}
    if ext_cases:
        proj_csv = Path(evaluator_cfg["extended_project_info_csv"])
        fix_csv = Path(evaluator_cfg["extended_fix_info_csv"])
        with proj_csv.open(encoding="utf-8-sig") as f:
            projs = {r["project_slug"]: r for r in csv.DictReader(f)}
        fixes_by_slug: dict[str, list[dict[str, Any]]] = {}
        with fix_csv.open(encoding="utf-8-sig") as f:
            for r in csv.DictReader(f):
                slug = r.get("project_slug") or next(iter(r.values()))
                fixes_by_slug.setdefault(slug, []).append(
                    {
                        "file": r["file"],
                        "class": r["class"],
                        "method": r["method"],
                        "class_start": int(r["class_start"]) if str(r.get("class_start", "")).isdigit() else None,
                        "class_end": int(r["class_end"]) if str(r.get("class_end", "")).isdigit() else None,
                        "method_start": int(r["method_start"]) if str(r.get("method_start", "")).isdigit() else None,
                        "method_end": int(r["method_end"]) if str(r.get("method_end", "")).isdigit() else None,
                    }
                )
        for cid, slug in ext_cases.items():
            if slug in projs:
                fx_rows = fixes_by_slug.get(slug) or [
                    row for k, rows in fixes_by_slug.items() if k.startswith(f"{slug}_") for row in rows
                ]
                by_case[cid] = {
                    "source_kind": "extended",
                    "project": projs[slug],
                    "fixes": fx_rows,
                }
    return by_case


# Standard MITRE CWE parent-child relationships (child -> parent)
MITRE_PARENT_MAP: dict[int, set[int]] = {
    917: {94},       # EL Injection is-a Code Injection
    95: {94},        # Eval Injection is-a Code Injection
    96: {94},        # Static Code Injection is-a Code Injection
    59: {22},        # Symlink Resolution is closely related to Path Traversal
    73: {22},        # External Control of File Name/Path
    23: {22},        # Relative Path Traversal
    36: {22},        # Absolute Path Traversal
    80: {79},        # Basic XSS
    77: {78},        # Command Injection family
    863: {862, 284}, # Incorrect Authorization / Access Control
    284: {862},
    776: {611},      # XML Entity Expansion / XXE family
}


def _cwe_hierarchy_matches(predicted: str | None, target: str | None) -> bool:
    p = _cwe_num(predicted)
    t = _cwe_num(target)
    if p is None or t is None:
        return False
    return p == t or t in MITRE_PARENT_MAP.get(p, set()) or p in MITRE_PARENT_MAP.get(t, set())


def _extract_declarations_csv(repo_root: Path, work_dir: Path) -> tuple[Path, Path]:
    """Build independent AST classes.csv and methods.csv for IRIS EvaluationPipeline."""
    import pandas as pd
    from tree_sitter import Language, Parser
    import tree_sitter_java

    parser = Parser(Language(tree_sitter_java.language()))
    classes: list[list[Any]] = []
    methods: list[list[Any]] = []
    class_nodes = {"class_declaration", "interface_declaration", "enum_declaration", "record_declaration"}
    method_nodes = {"method_declaration", "constructor_declaration", "compact_constructor_declaration"}

    def visit(node: Any, rel: str) -> None:
        if node.type in class_nodes:
            nn = node.child_by_field_name("name")
            if nn is not None:
                classes.append([rel, nn.text.decode("utf-8", errors="replace"), node.start_point.row + 1, node.end_point.row + 1])
        elif node.type in method_nodes:
            nn = node.child_by_field_name("name")
            if nn is not None:
                methods.append([rel, nn.text.decode("utf-8", errors="replace"), node.start_point.row + 1, node.end_point.row + 1])
        for child in node.named_children:
            visit(child, rel)

    for path in sorted(repo_root.rglob("*.java")):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root).as_posix()
        try:
            tree = parser.parse(path.read_bytes())
        except OSError:
            continue
        visit(tree.root_node, rel)

    cls_csv = work_dir / "classes.csv"
    mtd_csv = work_dir / "methods.csv"
    cols = ["file", "name", "start_line", "end_line"]
    pd.DataFrame(classes, columns=cols).to_csv(cls_csv, index=False)
    pd.DataFrame(methods, columns=cols).to_csv(mtd_csv, index=False)
    return cls_csv, mtd_csv


def candidates_to_sarif(candidates: list[dict[str, Any]]) -> dict[str, Any]:
    """Convert Open-R2 candidates into standard SARIF 2.1.0 for unmodified IRIS evaluator."""
    results = []
    for cand in candidates:
        nodes = cand.get("ordered_nodes") or []
        if len(nodes) < 2:
            continue
        locations = []
        for n in nodes:
            locations.append(
                {
                    "location": {
                        "physicalLocation": {
                            "artifactLocation": {"uri": n["repository_relative_path"]},
                            "region": {
                                "startLine": int(n["start_line"]),
                                "endLine": int(n.get("end_line", n["start_line"])),
                            },
                        },
                        "message": {"text": str(n.get("expression", ""))},
                    }
                }
            )
        sink = nodes[-1]
        results.append(
            {
                "ruleId": f"open-r2/{cand.get('cwe', 'CWE-0')}",
                "message": {"text": str(cand.get("title", "Open-R2 finding"))},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": sink["repository_relative_path"]},
                            "region": {"startLine": int(sink["start_line"]), "endLine": int(sink.get("end_line", sink["start_line"]))},
                        }
                    }
                ],
                "codeFlows": [{"threadFlows": [{"locations": locations}]}],
            }
        )
    return {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Open-R2"}}, "results": results}],
    }


def _match_target_methods(index: RepositoryIndex, fixes: list[dict[str, Any]]) -> set[str]:
    """Map ground-truth fixed methods onto RepositoryIndex method IDs for funnel diagnostics."""
    targets: set[str] = set()
    for fx in fixes:
        fpath = str(fx.get("file", "")).replace("\\", "/").lstrip("/")
        if "src/test" in fpath:
            continue
        mname = str(fx.get("method", ""))
        cname = str(fx.get("class", ""))
        for m in index.by_file.get(fpath, []):
            if m.simple_name == mname and (not cname or m.enclosing_type.endswith(cname) or cname in m.enclosing_type):
                targets.add(m.method_id)
    return targets


def run_static_funnel_check(config: dict[str, Any], output_path: Path | None = None) -> dict[str, Any]:
    """Zero-model offline check: measures Stage-1 static surface Recall@K on all 12 cases."""
    ev_cfg = config["evaluator_only"]
    repro_path = Path(ev_cfg["vecho_repro_src"])
    for p in (repro_path, repro_path.parent / "src", repro_path.parent / "reproduction"):
        if p.is_dir() and str(p) not in sys.path:
            sys.path.insert(0, str(p))
    from vecho_experiment.evaluation import labels

    gt_map = _load_ground_truth_for_cohort(ev_cfg)
    dataset_dir = Path(ev_cfg["dataset_dir"])
    rows: list[dict[str, Any]] = []

    for case_id, entry in config["cases"].items():
        if case_id not in gt_map:
            continue
        gt = gt_map[case_id]
        if gt["source_kind"] == "cohort12":
            fixes, _ = labels(dataset_dir, gt["row"]["project"])
            target_cwe = gt["row"]["project"]["cwe_id"]
        else:
            fixes = gt["fixes"]
            target_cwe = gt["project"]["cwe_id"]
        repo = Path(entry["source_path"])
        index = RepositoryIndex(repo)
        graph = StaticGraph(index)
        if entry.get("static_graph"):
            graph.load_codeql_graph_csv(Path(entry["static_graph"]))
        else:
            graph.load_ast_call_fallback()
        if entry.get("native_report"):
            graph.load_native_alerts(Path(entry["native_report"]))
        graph.propagate_surface_scores()

        target_ids = _match_target_methods(index, fixes)
        ranked = sorted(index.production_methods.values(), key=lambda m: (-m.surface_score, m.file, m.start_line))
        rank_map = {m.method_id: idx + 1 for idx, m in enumerate(ranked)}
        recon_ids = {m["method_id"] for m in index.project_recon_summary(max_apis=50, max_methods=90)["candidate_methods"]}
        ranks = sorted(rank_map[tid] for tid in target_ids if tid in rank_map)

        rows.append(
            {
                "case": case_id,
                "cohort": gt["source_kind"],
                "target_cwe": target_cwe,
                "total_prod_methods": len(ranked),
                "graph_edges": graph.stats.get("mapped_edges", 0),
                "target_methods_resolved": len(target_ids),
                "best_static_rank": ranks[0] if ranks else None,
                "in_top_30": any(r <= 30 for r in ranks),
                "in_top_90": any(r <= 90 for r in ranks),
                "in_recon_packet": bool(target_ids & recon_ids),
            }
        )

    summary = {
        "cases_checked": len(rows),
        "top_30_hit_cases": sum(r["in_top_30"] for r in rows),
        "top_90_hit_cases": sum(r["in_top_90"] for r in rows),
        "recon_packet_hit_cases": sum(r["in_recon_packet"] for r in rows),
        "cases": rows,
    }
    if output_path:
        atomic_write_json(output_path, summary)
    return summary


def run_bundle_funnel_check(
    config: dict[str, Any],
    *,
    cases: list[str] | None = None,
    max_bundles: int = 32,
    codeql_threads: int = 4,
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Zero-model offline Stage-0 + GATS bundle-harvest Recall & track distribution check."""
    from .pipeline import DEFAULT_CODEQL_BIN
    from .slicer import GuardAugmentedThinSlicer

    ev_cfg = config["evaluator_only"]
    repro_path = Path(ev_cfg["vecho_repro_src"])
    for p in (repro_path, repro_path.parent / "src", repro_path.parent / "reproduction"):
        if p.is_dir() and str(p) not in sys.path:
            sys.path.insert(0, str(p))
    from vecho_experiment.evaluation import labels

    gt_map = _load_ground_truth_for_cohort(ev_cfg)
    dataset_dir = Path(ev_cfg["dataset_dir"])
    template_dir = Path(__file__).resolve().parents[2] / "codeql"
    cache_dir = Path(__file__).resolve().parents[2] / "codeql-cache"
    selected = set(cases) if cases else None
    rows: list[dict[str, Any]] = []

    for case_id, entry in config["cases"].items():
        if selected and case_id not in selected:
            continue
        if case_id not in gt_map:
            continue
        gt = gt_map[case_id]
        if gt["source_kind"] == "cohort12":
            fixes, _ = labels(dataset_dir, gt["row"]["project"])
            target_cwe = gt["row"]["project"]["cwe_id"]
        else:
            fixes = gt["fixes"]
            target_cwe = gt["project"]["cwe_id"]

        repo = Path(entry["source_path"])
        index = RepositoryIndex(repo)
        graph = StaticGraph(index)
        if entry.get("static_graph") and Path(entry["static_graph"]).is_file():
            graph.load_codeql_graph_csv(Path(entry["static_graph"]))
            graph.supplement_ast_calls()
        else:
            graph.load_ast_call_fallback()
        if entry.get("native_report") and Path(entry["native_report"]).is_file():
            graph.load_native_alerts(Path(entry["native_report"]))
        db_path = Path(entry["codeql_db"]) if entry.get("codeql_db") else None
        if db_path and db_path.is_dir() and DEFAULT_CODEQL_BIN.is_file():
            graph.run_codeql_security_suite(
                codeql_bin=DEFAULT_CODEQL_BIN,
                db_path=db_path,
                compilation_cache=cache_dir,
                threads=codeql_threads,
            )
            uql = template_dir / "UniversalJavaTaint.ql"
            sql_struct = template_dir / "CodeQLOverridesAndGuards.ql"
            sql_sb = template_dir / "UniversalSinkAndFieldBridge.ql"
            if uql.is_file():
                graph.run_universal_codeql_taint(
                    codeql_bin=DEFAULT_CODEQL_BIN,
                    db_path=db_path,
                    query_path=uql,
                    compilation_cache=cache_dir,
                    threads=codeql_threads,
                )
            if sql_struct.is_file():
                graph.run_codeql_structure_query(
                    codeql_bin=DEFAULT_CODEQL_BIN,
                    db_path=db_path,
                    query_path=sql_struct,
                    compilation_cache=cache_dir,
                    threads=codeql_threads,
                )
            if sql_sb.is_file():
                graph.run_codeql_sink_bridge_query(
                    codeql_bin=DEFAULT_CODEQL_BIN,
                    db_path=db_path,
                    query_path=sql_sb,
                    compilation_cache=cache_dir,
                    threads=codeql_threads,
                )
        graph.propagate_surface_scores()

        eff_bundles = min(max_bundles, 14) if len(index.production_methods) < 100 else max_bundles
        slicer = GuardAugmentedThinSlicer(index, graph)
        bundles, hstats = slicer.harvest_slice_bundles([], max_bundles=eff_bundles)
        target_ids = _match_target_methods(index, fixes)
        primary_ids = {b.primary_method_id for b in bundles}
        all_bundle_ids = {mid for b in bundles for mid in b.all_method_ids()}
        guard_hit = bool(target_ids & set(graph.codeql_guards))
        sink_ids = {s["sink_method_id"] for s in graph.codeql_sinks}
        bridge_ids = {m for b in graph.codeql_field_bridges for m in (b["sink_method_id"], b["mutator_method_id"])}
        taint_ids = {m for t in graph.dynamic_taint_paths for m in (t.get("source_method_id"), t.get("sink_method_id")) if m}
        rows.append(
            {
                "case": case_id,
                "target_cwe": target_cwe,
                "prod_methods": len(index.production_methods),
                "target_methods": len(target_ids),
                "cql_guards": len(graph.codeql_guards),
                "cql_sinks": len(graph.codeql_sinks),
                "cql_field_bridges": len(graph.codeql_field_bridges),
                "cql_remote_entries": len(graph.remote_entries),
                "cql_taint_remote": graph.stats.get("dynamic_taint_remote", 0),
                "target_in_cql_guards": guard_hit,
                "target_in_cql_sinks": bool(target_ids & sink_ids),
                "target_in_cql_bridges": bool(target_ids & bridge_ids),
                "target_in_cql_taint": bool(target_ids & taint_ids),
                "tracks": hstats,
                "primary_bundle_hit": bool(target_ids & primary_ids),
                "any_bundle_window_hit": bool(target_ids & all_bundle_ids),
                "bundles_built": len(bundles),
            }
        )

    summary = {
        "cases_checked": len(rows),
        "primary_bundle_hits": sum(r["primary_bundle_hit"] for r in rows),
        "any_bundle_window_hits": sum(r["any_bundle_window_hit"] for r in rows),
        "cases_with_guards_gt_0": sum(r["tracks"].get("from_guards", 0) > 0 for r in rows),
        "target_in_cql_guards_cases": sum(r["target_in_cql_guards"] for r in rows),
        "cases": rows,
    }
    if output_path:
        atomic_write_json(output_path, summary)
    return summary


def _cwe_num(cwe_str: str | None) -> int | None:
    if not isinstance(cwe_str, str) or not cwe_str.upper().startswith("CWE-"):
        return None
    tail = cwe_str.split("-", 1)[1]
    return int(tail) if tail.isdigit() else None


def evaluate_batch_run(config: dict[str, Any], run_root: Path) -> dict[str, Any]:
    """Verify freeze hashes, run unmodified IRIS scorer, and compute 5-Stage Funnel."""
    import pandas as pd

    ev_cfg = config["evaluator_only"]
    repro_path = Path(ev_cfg["vecho_repro_src"])
    for p in (repro_path, repro_path.parent / "src", repro_path.parent / "reproduction"):
        if p.is_dir() and str(p) not in sys.path:
            sys.path.insert(0, str(p))
    from vecho_experiment.evaluation import labels

    iris_mod = _load_iris_reference(Path(ev_cfg["iris_reference_py"]))
    gt_map = _load_ground_truth_for_cohort(ev_cfg)
    dataset_dir = Path(ev_cfg["dataset_dir"])

    case_reports: list[dict[str, Any]] = []
    for case_id, entry in config["cases"].items():
        case_dir = run_root / case_id
        if not case_dir.is_dir():
            continue
        if not verify_freeze_manifest(case_dir):
            raise ValueError(f"Freeze verification FAILED for {case_dir}; refusing to score.")

        summary = json.loads((case_dir / "run_summary.json").read_text(encoding="utf-8"))
        retained = [
            json.loads(line)
            for line in (case_dir / "benchmark-candidates.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        all_cands = [
            json.loads(line)
            for line in (case_dir / "candidates_all.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

        # Handle HTTP positive/negative controls separately
        if case_id in ("http_pos", "http_neg"):
            expected_positive = case_id == "http_pos"
            passed = (len(retained) >= 1) if expected_positive else (len(retained) == 0)
            case_reports.append(
                {
                    "case": case_id,
                    "kind": "HTTP_CONTROL",
                    "expected_positive": expected_positive,
                    "retained_candidates": len(retained),
                    "rejected_by_critic": summary.get("candidates_rejected_by_critic", 0),
                    "passed": passed,
                    "accounting": summary.get("accounting"),
                }
            )
            continue

        if case_id not in gt_map:
            continue
        gt = gt_map[case_id]
        if gt["source_kind"] == "cohort12":
            fixes, _ = labels(dataset_dir, gt["row"]["project"])
            target_cwe = gt["row"]["project"]["cwe_id"]
        else:
            fixes = gt["fixes"]
            target_cwe = gt["project"]["cwe_id"]
        repo = Path(entry["source_path"])
        index = RepositoryIndex(repo)
        target_ids = _match_target_methods(index, fixes)

        # 5-Stage Funnel measurements
        static_rank_data = json.loads((case_dir / "static_surface_ranking.json").read_text(encoding="utf-8"))
        top_ids = [m["method_id"] for m in static_rank_data.get("top_methods", [])]
        spec_data = json.loads((case_dir / "spec.json").read_text(encoding="utf-8")) if (case_dir / "spec.json").is_file() else {}
        focus_ids = {f["method_id"] for f in spec_data.get("focus_leads", [])}
        read_ids = set(summary.get("methods_read", []))

        # Build AST declarations once per project (shared across all 4 subset evaluations for 4x speedup)
        with tempfile.TemporaryDirectory(prefix="open_r2_eval_") as shared_tmp:
            shared_dir = Path(shared_tmp)
            cls_csv, mtd_csv = _extract_declarations_csv(repo, shared_dir)

            def score_subset(cand_list: list[dict[str, Any]], tag: str) -> dict[str, Any]:
                if not cand_list:
                    return {"paths": 0, "tp_paths": 0, "recall": 0, "precision": 0.0, "f1": 0.0, "fdr": None}
                sarif_file = shared_dir / f"out_{tag}.sarif"
                sarif_file.write_text(json.dumps(candidates_to_sarif(cand_list)), encoding="utf-8")
                pipe = iris_mod.EvaluationPipeline(pd.DataFrame(fixes), str(cls_csv), str(mtd_csv), str(repo))
                raw = pipe.evaluate_sarif_result(str(sarif_file))
                paths = int(raw["num_paths"])
                tp = int(raw["num_tp_paths_method"])
                rec = int(raw["recall_method"])
                prec = tp / paths if paths else 0.0
                f1 = (2 * rec * prec / (rec + prec)) if (rec + prec) else 0.0
                fdr = (1.0 - prec) if paths else None
                return {"paths": paths, "tp_paths": tp, "recall": rec, "precision": round(prec, 6), "f1": round(f1, 6), "fdr": round(fdr, 6) if fdr is not None else None}

            all_iris_input = [
                {
                    "candidate_path_id": c["candidate_id"],
                    "cwe": c.get("cwe", "CWE-0"),
                    "title": c.get("title", ""),
                    "ordered_nodes": c.get("ordered_nodes", []),
                }
                for c in all_cands
                if len(c.get("ordered_nodes", [])) >= 2
            ]
            proposal_score = score_subset(all_iris_input, "proposal")
            retained_score = score_subset(retained, "retained")
            target_num = _cwe_num(target_cwe)
            cwe_aligned_cands = [
                c for c in retained if target_num is not None and _cwe_num(c.get("cwe")) == target_num
            ]
            cwe_aligned_score = score_subset(cwe_aligned_cands, "cwe_exact")
            cwe_hier_cands = [
                c
                for c in retained
                if _cwe_hierarchy_matches(c.get("cwe"), target_cwe)
                or any(_cwe_hierarchy_matches(alt, target_cwe) for alt in (c.get("cwe_alternatives") or []))
            ]
            cwe_hier_score = score_subset(cwe_hier_cands, "cwe_hier")

        case_reports.append(
            {
                "case": case_id,
                "kind": "BENCHMARK_14",
                "cohort": gt["source_kind"],
                "target_cwe": target_cwe,
                "funnel": {
                    "target_methods_count": len(target_ids),
                    "stage1_static_top90_hit": bool(target_ids & set(top_ids[:90])),
                    "stage1_spec_focus_hit": bool(target_ids & focus_ids),
                    "stage2_read_methods_hit": len(target_ids & read_ids),
                    "stage2_proposal_detected": bool(proposal_score["recall"]),
                    "stage3_verified_detected": bool(retained_score["recall"]),
                    "stage4_cwe_aligned_detected": bool(cwe_aligned_score["recall"]),
                    "stage4_cwe_hierarchy_detected": bool(cwe_hier_score["recall"]),
                },
                "metrics": retained_score,
                "cwe_aligned_metrics": cwe_aligned_score,
                "cwe_hierarchy_metrics": cwe_hier_score,
                "detected_cwes": summary.get("detected_cwes", []),
                "rejected_by_critic": summary.get("candidates_rejected_by_critic", 0),
                "stop_reason": summary.get("stop_reason"),
                "accounting": summary.get("accounting"),
            }
        )

    bench = [r for r in case_reports if r["kind"] == "BENCHMARK_14"]
    fdrs = [r["metrics"]["fdr"] for r in bench if r["metrics"]["fdr"] is not None]
    agg = {
        "cases_evaluated": len(bench),
        "detected": sum(r["metrics"]["recall"] for r in bench),
        "cwe_aligned_detected": sum(r["cwe_aligned_metrics"]["recall"] for r in bench),
        "cwe_hierarchy_aligned_detected": sum(r["cwe_hierarchy_metrics"]["recall"] for r in bench),
        "avg_f1": round(sum(r["metrics"]["f1"] for r in bench) / len(bench), 6) if bench else 0.0,
        "avg_fdr": round(sum(fdrs) / len(fdrs), 6) if fdrs else None,
        "total_rejected_by_critic": sum(r.get("rejected_by_critic", 0) for r in bench),
        "funnel_summary": {
            "stage1_static_top90_cases": sum(r["funnel"]["stage1_static_top90_hit"] for r in bench),
            "stage1_spec_focus_cases": sum(r["funnel"]["stage1_spec_focus_hit"] for r in bench),
            "stage2_read_hit_cases": sum(r["funnel"]["stage2_read_methods_hit"] > 0 for r in bench),
            "stage2_proposal_detected_cases": sum(r["funnel"]["stage2_proposal_detected"] for r in bench),
            "stage3_verified_detected_cases": sum(r["funnel"]["stage3_verified_detected"] for r in bench),
            "stage4_cwe_aligned_cases": sum(r["funnel"]["stage4_cwe_aligned_detected"] for r in bench),
            "stage4_cwe_hierarchy_cases": sum(r["funnel"]["stage4_cwe_hierarchy_detected"] for r in bench),
        },
        "total_requests": sum((r.get("accounting") or {}).get("requests", 0) for r in case_reports),
        "total_tokens": sum((r.get("accounting") or {}).get("total_tokens", 0) for r in case_reports),
        "iris_reference_sha256": REFERENCE_IRIS_SHA256,
    }
    report = {"aggregate": agg, "cases": case_reports}
    atomic_write_json(run_root / "evaluation_report.json", report)
    return report
