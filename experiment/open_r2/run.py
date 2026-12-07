#!/usr/bin/env python3
"""Unified CLI for Open-R2 generalizable Java vulnerability discovery (v7.0, stateful multi-turn + concurrent batch)."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import subprocess
import sys
import threading

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from open_r2.llm_client import DEFAULT_MODEL, OPENLUX_ENDPOINT
from open_r2.models import RunBudget, atomic_write_json
from open_r2.pipeline import DEFAULT_CODEQL_BIN, DEFAULT_JOERN_CLI, STAGE_ORDER, run_detection, verify_freeze_manifest
from open_r2.repo_index import RepositoryIndex
from open_r2.static_engine import StaticGraph


def _precompile_universal_ql() -> None:
    """Warm up the shared CodeQL compilation cache once before spawning concurrent batch workers."""
    queries = [
        ROOT / "codeql" / "UniversalJavaTaint.ql",
        ROOT / "codeql" / "CodeQLOverridesAndGuards.ql",
        ROOT / "codeql" / "UniversalSinkAndFieldBridge.ql",
    ]
    existing = [str(q) for q in queries if q.is_file()]
    cache_dir = ROOT / "codeql-cache"
    if not DEFAULT_CODEQL_BIN.is_file() or not existing:
        return
    cache_dir.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(
            [
                str(DEFAULT_CODEQL_BIN),
                "query",
                "compile",
                "--compilation-cache",
                str(cache_dir),
                *existing,
            ],
            capture_output=True,
            text=True,
            timeout=180,
        )
    except (subprocess.TimeoutExpired, OSError):
        pass


def cmd_selfcheck(_args: argparse.Namespace) -> int:
    import tree_sitter
    import tree_sitter_java

    info = {
        "status": "OK",
        "version": "17.0.0",
        "python": sys.version.split()[0],
        "tree_sitter_ok": bool(tree_sitter and tree_sitter_java),
        "default_model": DEFAULT_MODEL,
        "codeql_bin_exists": DEFAULT_CODEQL_BIN.is_file(),
        "joern_cli_exists": (DEFAULT_JOERN_CLI / "joern-parse").is_file(),
        "zero_model_calls": True,
    }
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0


def cmd_preflight(args: argparse.Namespace) -> int:
    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    selected = set(args.cases.split(",")) if args.cases else None
    rows = []
    ok_all = True
    for cid, entry in cfg["cases"].items():
        if selected and cid not in selected:
            continue
        repo = Path(entry["source_path"])
        gpath = Path(entry["static_graph"]) if entry.get("static_graph") else None
        npath = Path(entry["native_report"]) if entry.get("native_report") else None
        dbpath = Path(entry["codeql_db"]) if entry.get("codeql_db") else None
        exists = {
            "source": repo.is_dir(),
            "graph": gpath.is_file() if gpath else False,
            "native": npath.is_file() if npath else False,
            "codeql_db": dbpath.is_dir() if dbpath else False,
        }
        item = {"case": cid, "exists": exists}
        if exists["source"]:
            idx = RepositoryIndex(repo)
            sg = StaticGraph(idx)
            if exists["graph"] and gpath is not None:
                sg.load_codeql_graph_csv(gpath)
            else:
                sg.load_ast_call_fallback()
            if exists["native"] and npath is not None:
                sg.load_native_alerts(npath)
            item.update(
                prod_methods=len(idx.production_methods),
                resources=len(idx.resource_files),
                graph_backend=sg.backend,
                mapped_edges=sg.stats.get("mapped_edges", 0),
                native_alerts=sg.stats.get("native_alerts", 0),
            )
        else:
            ok_all = False
        rows.append(item)
    print(json.dumps({"preflight_ok": ok_all, "cases": rows}, ensure_ascii=False, indent=2))
    return 0 if ok_all else 1


def _budget_from_args(args: argparse.Namespace) -> RunBudget:
    return RunBudget(
        max_requests=args.max_requests,
        max_tokens=args.max_tokens,
        max_tool_calls=args.max_tools,
        max_seconds=args.max_seconds,
        max_focuses=args.max_focuses,
        max_turns_per_focus=args.max_turns_per_focus,
        max_candidates=args.max_candidates,
        max_retained_candidates=args.max_retained_candidates,
        max_paths_per_cluster=args.max_paths_per_cluster,
        max_judge_turns=args.max_judge_turns,
    )


def cmd_detect(args: argparse.Namespace) -> int:
    budget = _budget_from_args(args)
    summary = run_detection(
        repo_path=Path(args.repo),
        output_dir=Path(args.output),
        static_graph_csv=Path(args.graph) if args.graph else None,
        native_report_json=Path(args.native_report) if args.native_report else None,
        codeql_db_path=Path(args.codeql_db) if args.codeql_db else None,
        enable_dynamic_codeql=args.enable_dynamic_codeql,
        enable_joern_fallback=args.enable_joern_fallback,
        model=args.model,
        endpoint=args.endpoint,
        reasoning_effort=args.reasoning_effort or None,
        budget=budget,
        from_stage=args.from_stage,
        upstream_case_dir=Path(args.upstream_dir) if args.upstream_dir else None,
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def cmd_batch(args: argparse.Namespace) -> int:
    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    out_root = Path(args.output_root).resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    upstream_root = Path(args.upstream_run_root).resolve() if args.upstream_run_root else None
    if args.from_stage != "0" and upstream_root is None:
        raise ValueError("--upstream-run-root is required when --from-stage != '0'.")
    selected = [c.strip() for c in args.cases.split(",") if c.strip()] if args.cases else list(cfg["cases"].keys())
    for cid in selected:
        if cid not in cfg["cases"]:
            raise ValueError(f"Unknown case id in config: {cid}")

    workers = max(1, min(int(args.workers), len(selected)))
    intra_workers = max(2, min(4, 12 // workers))
    codeql_threads = max(2, 8 // workers)

    # Pre-warm CodeQL query cache once before spawning concurrent workers to avoid compile races
    if workers > 1 and args.from_stage == "0" and any(cfg["cases"][cid].get("codeql_db") for cid in selected):
        print(f"[PRECOMPILE] Warming CodeQL query cache (Taint + Structure + Sink/Bridge) before launching {workers} workers...", flush=True)
        _precompile_universal_ql()

    lock = threading.Lock()
    results_by_cid: dict[str, dict] = {}

    def _run_one(cid: str) -> dict:
        case_budget = _budget_from_args(args)
        entry = cfg["cases"][cid]
        case_out = out_root / cid
        if (case_out / "FREEZE.json").exists():
            if not verify_freeze_manifest(case_out):
                raise ValueError(f"Existing frozen directory failed integrity check: {case_out}")
            with lock:
                print(f"[SKIP_FROZEN] {cid} -> {case_out}", flush=True)
            return {"case": cid, "reused_frozen": True, **json.loads((case_out / "run_summary.json").read_text(encoding="utf-8"))}

        with lock:
            print(f"[RUN] {cid} (from_stage={args.from_stage}, model={args.model}, workers={workers}) -> {case_out}", flush=True)
        summary = run_detection(
            repo_path=Path(entry["source_path"]),
            output_dir=case_out,
            static_graph_csv=Path(entry["static_graph"]) if entry.get("static_graph") else None,
            native_report_json=Path(entry["native_report"]) if entry.get("native_report") else None,
            codeql_db_path=Path(entry["codeql_db"]) if entry.get("codeql_db") else None,
            enable_dynamic_codeql=args.enable_dynamic_codeql,
            enable_joern_fallback=args.enable_joern_fallback,
            codeql_threads=codeql_threads,
            model=args.model,
            endpoint=args.endpoint,
            reasoning_effort=args.reasoning_effort or None,
            budget=case_budget,
            from_stage=args.from_stage,
            upstream_case_dir=(upstream_root / cid) if upstream_root is not None else None,
            intra_workers=intra_workers,
        )
        row = {"case": cid, "reused_frozen": False, **summary}
        d_acc = summary.get("stage_delta_accounting") or summary["accounting"]
        with lock:
            print(
                f"[DONE] {cid}: stage={args.from_stage} stop={summary['stop_reason']} "
                f"delta_reqs={d_acc['requests']} delta_tokens={d_acc['total_tokens']} "
                f"total_reqs={summary['accounting']['requests']} wall={summary['wall_seconds']}s "
                f"retained={summary['candidates_retained']} cwes={summary['detected_cwes']}",
                flush=True,
            )
            results_by_cid[cid] = row
            ordered_progress = [results_by_cid[c] for c in selected if c in results_by_cid]
            atomic_write_json(out_root / "batch_progress.json", {"model": args.model, "workers": workers, "results": ordered_progress})
        return row

    if workers == 1:
        for cid in selected:
            row = _run_one(cid)
            results_by_cid[cid] = row
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = {pool.submit(_run_one, cid): cid for cid in selected}
            for fut in as_completed(futs):
                cid = futs[fut]
                row = fut.result()
                with lock:
                    results_by_cid[cid] = row

    ordered_results = [results_by_cid[c] for c in selected if c in results_by_cid]
    atomic_write_json(out_root / "batch_summary.json", {"model": args.model, "workers": workers, "results": ordered_results})
    return 0


def cmd_evaluate(args: argparse.Namespace) -> int:
    # Evaluator imported lazily ONLY in this independent subcommand
    from open_r2.evaluator import evaluate_batch_run

    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    report = evaluate_batch_run(cfg, Path(args.run_root).resolve())
    print(json.dumps(report["aggregate"], ensure_ascii=False, indent=2))
    return 0


def cmd_static_funnel(args: argparse.Namespace) -> int:
    from open_r2.evaluator import run_static_funnel_check

    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    report = run_static_funnel_check(cfg, Path(args.output) if args.output else None)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def cmd_bundle_funnel(args: argparse.Namespace) -> int:
    from open_r2.evaluator import run_bundle_funnel_check

    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    selected = [c.strip() for c in args.cases.split(",") if c.strip()] if args.cases else None
    report = run_bundle_funnel_check(
        cfg,
        cases=selected,
        max_bundles=args.max_focuses,
        codeql_threads=args.threads,
        output_path=Path(args.output) if args.output else None,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Open-R2 v14.0: Agent-First Compiler-Assisted CWE-Agnostic Java Vulnerability Discovery")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("selfcheck", help="Offline import & toolchain check (0 model calls)")

    pf = sub.add_parser("preflight", help="Verify static inputs and build graphs for configured cases (0 model calls)")
    pf.add_argument("--config", required=True)
    pf.add_argument("--cases", default="", help="Comma-separated subset of cases")

    def add_run_flags(sp: argparse.ArgumentParser) -> None:
        defs = RunBudget()
        sp.add_argument("--model", default=DEFAULT_MODEL)
        sp.add_argument("--endpoint", default=OPENLUX_ENDPOINT)
        sp.add_argument("--reasoning-effort", default="medium")
        sp.add_argument("--max-requests", type=int, default=defs.max_requests)
        sp.add_argument("--max-tokens", type=int, default=defs.max_tokens)
        sp.add_argument("--max-tools", type=int, default=defs.max_tool_calls)
        sp.add_argument("--max-seconds", type=int, default=defs.max_seconds)
        sp.add_argument("--max-focuses", type=int, default=defs.max_focuses)
        sp.add_argument("--max-turns-per-focus", type=int, default=defs.max_turns_per_focus)
        sp.add_argument("--max-candidates", type=int, default=defs.max_candidates)
        sp.add_argument("--max-retained-candidates", type=int, default=defs.max_retained_candidates)
        sp.add_argument("--max-paths-per-cluster", type=int, default=defs.max_paths_per_cluster)
        sp.add_argument("--max-judge-turns", type=int, default=defs.max_judge_turns)
        sp.add_argument("--enable-dynamic-codeql", action="store_true")
        sp.add_argument("--enable-joern-fallback", action="store_true")
        sp.add_argument(
            "--from-stage",
            choices=list(STAGE_ORDER),
            default="0",
            help="Resume pipeline execution from a specific stage ('0' runs full pipeline; '2','3a','4a','3b','5' reuse upstream stage checkpoints).",
        )

    dt = sub.add_parser("detect", help="Run Open-R2 detection on a single Java repository")
    dt.add_argument("--repo", required=True)
    dt.add_argument("--output", required=True)
    dt.add_argument("--graph", default="")
    dt.add_argument("--native-report", default="")
    dt.add_argument("--codeql-db", default="")
    dt.add_argument("--upstream-dir", default="", help="Upstream frozen case directory when --from-stage != '0'")
    add_run_flags(dt)

    bt = sub.add_parser("batch", help="Run Open-R2 across configured cases concurrently with freeze-on-finish")
    bt.add_argument("--config", required=True)
    bt.add_argument("--output-root", required=True)
    bt.add_argument("--upstream-run-root", default="", help="Upstream batch run directory when --from-stage != '0'")
    bt.add_argument("--cases", default="", help="Comma-separated case IDs (default: all in config)")
    bt.add_argument("--workers", type=int, default=5, help="Number of concurrent projects to analyze in parallel (default: 5)")
    add_run_flags(bt)

    ev = sub.add_parser("evaluate", help="Independent post-freeze IRIS + 5-Stage Funnel evaluation")
    ev.add_argument("--config", required=True)
    ev.add_argument("--run-root", required=True)

    sf = sub.add_parser("static-funnel", help="Zero-model offline static surface Recall@K check")
    sf.add_argument("--config", required=True)
    sf.add_argument("--output", default="")

    bf = sub.add_parser("bundle-funnel", help="Zero-model offline Stage-0 + GATS bundle-harvest Recall & track check")
    bf.add_argument("--config", required=True)
    bf.add_argument("--cases", default="")
    bf.add_argument("--max-focuses", type=int, default=20)
    bf.add_argument("--threads", type=int, default=4)
    bf.add_argument("--output", default="")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    dispatch = {
        "selfcheck": cmd_selfcheck,
        "preflight": cmd_preflight,
        "detect": cmd_detect,
        "batch": cmd_batch,
        "evaluate": cmd_evaluate,
        "static-funnel": cmd_static_funnel,
        "bundle-funnel": cmd_bundle_funnel,
    }
    return dispatch[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
