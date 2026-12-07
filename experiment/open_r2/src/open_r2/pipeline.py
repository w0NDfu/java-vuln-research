"""Zero-leakage end-to-end Open-R2 detection pipeline with atomic freeze."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import replace as dc_replace
import hashlib
import json
from pathlib import Path
import time
from typing import Any, Callable

from .case_auditor import StatefulCaseAuditor
from .cwe_classifier import classify_retained
from .judge_agent import AdversarialJudgeAgent
from .llm_client import BudgetedLLMClient, DEFAULT_MODEL, OPENLUX_ENDPOINT
from .memory import AgentMemory
from .models import CandidateFinding, ProjectSpec, RunBudget, SourceWindow, atomic_write_json, canonical_json, sha256_file
from .path_closure import PathClosureEngine
from .portfolio_converger import PortfolioConverger
from .proof_obligations import focal_node_expression as _focal_node_expression
from .repo_index import RepositoryIndex
from .rescan_planner import GuidedRescanPlanner, _infer_candidate_theme
from .seed_scanner import ThematicSeedScanner
from .slicer import GuardAugmentedThinSlicer
from .static_engine import StaticGraph
from .surface_topology import apply_topology_report_to_graph, coalesce_overlapping_bundles, run_parallel_topology_routing
import shutil

DEFAULT_CODEQL_BIN = Path("/home/dcj/java_vuln_work1/experiment-output/tools/codeql-v2.26.4/codeql/codeql")
DEFAULT_JOERN_CLI = Path("/home/dcj/java_vuln_work1/fasttrack-open-world-20261120/toolchain/joern/v4.0.687/joern-cli")

STAGE_ORDER: tuple[str, ...] = ("0", "1", "2", "3", "3a", "4a", "3b", "5")
STAGE_INDEX: dict[str, int] = {"0": 0, "1": 1, "2": 2, "3": 3, "3a": 3, "4a": 4, "3b": 5, "5": 6}
_STAGE_EXCLUDED_ROLES: dict[str, set[str]] = {
    "1": {"topology_router", "seed_scanner", "recon", "case_auditor", "explorer", "judge", "rescan_planner", "entry_expander", "portfolio_synthesizer", "sibling_expander", "classifier"},
    "2": {"case_auditor", "explorer", "rescan_planner", "judge", "entry_expander", "portfolio_synthesizer", "sibling_expander", "classifier"},
    "3": {"judge", "entry_expander", "portfolio_synthesizer", "sibling_expander", "classifier"},
    "3a": {"judge", "entry_expander", "portfolio_synthesizer", "sibling_expander", "classifier"},
    "4a": {"entry_expander", "portfolio_synthesizer", "sibling_expander", "classifier"},
    "3b": {"portfolio_synthesizer", "sibling_expander", "classifier"},
    "5": {"sibling_expander", "classifier"},
}


def _count_file_lines(path: Path) -> int:
    if not path.is_file():
        return 0
    return sum(1 for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip())


def _load_evidence_into_index(index: RepositoryIndex, ev_path: Path) -> None:
    if not ev_path.is_file():
        return
    ev_fields = set(SourceWindow.__dataclass_fields__.keys())
    for line in ev_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        win = SourceWindow(**{k: row.get(k) for k in ev_fields})
        index.evidence[win.evidence_id] = win


def _hydrate_memory(memory: AgentMemory, data: dict[str, Any]) -> None:
    memory.method_summaries = dict(data.get("method_summaries") or {})
    memory.known_guards = list(data.get("known_guards") or [])
    memory.dead_ends = list(data.get("dead_ends") or [])
    memory.focus_outcomes = list(data.get("focus_outcomes") or [])


def _deserialize_candidates(rows: list[dict[str, Any]]) -> dict[str, CandidateFinding]:
    c_fields = set(CandidateFinding.__dataclass_fields__.keys())
    out_map: dict[str, CandidateFinding] = {}
    for r in rows:
        co = CandidateFinding(**{k: v for k, v in r.items() if k in c_fields})
        for nd in co.ordered_nodes:
            if isinstance(nd.get("expression"), str) and nd["expression"]:
                nd["expression"] = _focal_node_expression(nd["expression"])
        out_map[co.candidate_id] = co
    return out_map


def _compute_carried_accounting(
    upstream_dir: Path,
    stage_key: str,
    ledger_lines_cap: int | None,
) -> dict[str, Any]:
    acc: dict[str, Any] = {
        "requests": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "by_role": {},
    }
    lpath = upstream_dir / "requests.jsonl"
    if not lpath.is_file():
        return acc
    raw_lines = [ln for ln in lpath.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if ledger_lines_cap is not None:
        raw_lines = raw_lines[: max(0, ledger_lines_cap)]
    excluded = _STAGE_EXCLUDED_ROLES.get(stage_key, set())
    for ln in raw_lines:
        row = json.loads(ln)
        if row.get("event") not in {None, "response"}:
            continue
        role = str(row.get("role") or "unknown")
        if ledger_lines_cap is None and role in excluded:
            continue
        usage = row.get("usage") or row
        pt = int(usage.get("prompt_tokens") or 0)
        ct = int(usage.get("completion_tokens") or 0)
        tt = int(usage.get("total_tokens") or (pt + ct))
        acc["requests"] += 1
        acc["prompt_tokens"] += pt
        acc["completion_tokens"] += ct
        acc["total_tokens"] += tt
        r_stat = acc["by_role"].setdefault(role, {"requests": 0, "tokens": 0})
        r_stat["requests"] += 1
        r_stat["tokens"] += tt
    return acc


def _merge_accounting(carried: dict[str, Any], delta: dict[str, Any]) -> dict[str, Any]:
    merged_roles: dict[str, dict[str, int]] = {}
    for src in (carried.get("by_role") or {}, delta.get("by_role") or {}):
        for rname, rstat in src.items():
            dst = merged_roles.setdefault(rname, {"requests": 0, "tokens": 0})
            dst["requests"] += int(rstat.get("requests") or 0)
            dst["tokens"] += int(rstat.get("tokens") or 0)
    return {
        "model": delta.get("model"),
        "requests": int(carried.get("requests") or 0) + int(delta.get("requests") or 0),
        "prompt_tokens": int(carried.get("prompt_tokens") or 0) + int(delta.get("prompt_tokens") or 0),
        "completion_tokens": int(carried.get("completion_tokens") or 0) + int(delta.get("completion_tokens") or 0),
        "total_tokens": int(carried.get("total_tokens") or 0) + int(delta.get("total_tokens") or 0),
        "by_role": merged_roles,
    }


def write_freeze_manifest(output_dir: Path) -> dict[str, Any]:
    files = sorted(p for p in output_dir.rglob("*") if p.is_file() and p.name not in {"SHA256SUMS", "FREEZE.json"})
    lines: list[str] = []
    entries: dict[str, str] = {}
    for p in files:
        rel = p.relative_to(output_dir).as_posix()
        digest = sha256_file(p)
        entries[rel] = digest
        lines.append(f"{digest}  {rel}")
    sums_path = output_dir / "SHA256SUMS"
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    manifest = {
        "frozen_at": time.time(),
        "file_count": len(entries),
        "sums_sha256": sha256_file(sums_path),
    }
    atomic_write_json(output_dir / "FREEZE.json", manifest)
    return manifest


def verify_freeze_manifest(output_dir: Path) -> bool:
    sums_path = output_dir / "SHA256SUMS"
    freeze_path = output_dir / "FREEZE.json"
    if not sums_path.is_file() or not freeze_path.is_file():
        return False
    freeze = json.loads(freeze_path.read_text(encoding="utf-8"))
    if sha256_file(sums_path) != freeze.get("sums_sha256"):
        return False
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected, rel = line.split("  ", 1)
        target = output_dir / rel
        if not target.is_file() or sha256_file(target) != expected:
            return False
    return True


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.write_text("".join(canonical_json(r) + "\n" for r in rows), encoding="utf-8")


def run_detection(
    *,
    repo_path: Path,
    output_dir: Path,
    static_graph_csv: Path | None = None,
    native_report_json: Path | None = None,
    codeql_db_path: Path | None = None,
    codeql_bin: Path | None = None,
    joern_cli_dir: Path | None = None,
    enable_dynamic_codeql: bool = False,
    enable_joern_fallback: bool = False,
    codeql_threads: int = 2,
    model: str = DEFAULT_MODEL,
    endpoint: str = OPENLUX_ENDPOINT,
    api_key: str | None = None,
    reasoning_effort: str | None = "medium",
    budget: RunBudget | None = None,
    from_stage: str = "0",
    upstream_case_dir: Path | None = None,
    intra_workers: int = 4,
    mock_responder: Callable[[str, dict[str, Any], str], str] | None = None,
) -> dict[str, Any]:
    """Run Open-R2 detection (full or resumed from `from_stage`) with per-stage checkpoints and atomic freeze."""
    stage_key = str(from_stage or "0").strip().lower()
    if stage_key not in STAGE_INDEX:
        raise ValueError(f"Unsupported from_stage={from_stage!r}; expected one of {STAGE_ORDER}.")
    start_idx = STAGE_INDEX[stage_key]

    repo = Path(repo_path).resolve()
    out = Path(output_dir).resolve()
    if out.is_relative_to(repo):
        raise ValueError("Output directory must be outside repository source tree.")
    if (out / "FREEZE.json").exists():
        raise ValueError(f"Refusing to overwrite frozen output directory: {out}")

    u_dir: Path | None = None
    if start_idx > 0:
        if upstream_case_dir is None:
            raise ValueError(f"upstream_case_dir is required when from_stage={stage_key!r}.")
        u_dir = Path(upstream_case_dir).resolve()
        if not u_dir.is_dir():
            raise FileNotFoundError(f"Upstream case directory not found: {u_dir}")
        if u_dir == out:
            raise ValueError("Output directory must differ from upstream_case_dir to preserve upstream artifacts.")
        if (u_dir / "FREEZE.json").is_file() and not verify_freeze_manifest(u_dir):
            raise ValueError(f"Upstream frozen directory failed integrity verification: {u_dir}")

    out.mkdir(parents=True, exist_ok=True)
    ckpt_dir = out / "checkpoints"
    ckpt_dir.mkdir(parents=True, exist_ok=True)
    budget = budget or RunBudget()

    t0 = time.monotonic()
    # 1. Build AST repository index (CWE-agnostic, uniform scale-invariant budget — zero magic repo-size splits)
    index = RepositoryIndex(repo)
    graph = StaticGraph(index)

    # 2. Load static graph (CodeQL CSV streaming + non-overwriting AST call supplement -> optional Joern fallback -> AST fallback)
    if static_graph_csv and Path(static_graph_csv).is_file():
        graph.load_codeql_graph_csv(Path(static_graph_csv))
        graph.supplement_ast_calls()
    elif enable_joern_fallback:
        jdir = joern_cli_dir or DEFAULT_JOERN_CLI
        if not graph.run_joern_fallback(jdir):
            graph.load_ast_call_fallback()
    else:
        graph.load_ast_call_fallback()

    if native_report_json and Path(native_report_json).is_file():
        graph.load_native_alerts(Path(native_report_json))

    template_dir = Path(__file__).resolve().parents[2] / "codeql"
    # Stage 0 (v8.5): Run official CodeQL `java-security-extended.qls` (cached per DB) + MaD Global Taint + Overrides/Guards
    if codeql_db_path and Path(codeql_db_path).is_dir():
        cql_bin = codeql_bin or DEFAULT_CODEQL_BIN
        uql = template_dir / "UniversalJavaTaint.ql"
        sql_struct = template_dir / "CodeQLOverridesAndGuards.ql"
        sql_sb = template_dir / "UniversalSinkAndFieldBridge.ql"
        cache_dir = Path(__file__).resolve().parents[2] / "codeql-cache"
        if cql_bin.is_file():
            graph.run_codeql_security_suite(
                codeql_bin=cql_bin,
                db_path=Path(codeql_db_path),
                compilation_cache=cache_dir,
                threads=codeql_threads,
            )
        if cql_bin.is_file() and uql.is_file():
            graph.run_universal_codeql_taint(
                codeql_bin=cql_bin,
                db_path=Path(codeql_db_path),
                query_path=uql,
                compilation_cache=cache_dir,
                threads=codeql_threads,
            )
        if cql_bin.is_file() and sql_struct.is_file():
            graph.run_codeql_structure_query(
                codeql_bin=cql_bin,
                db_path=Path(codeql_db_path),
                query_path=sql_struct,
                compilation_cache=cache_dir,
                threads=codeql_threads,
            )
        if cql_bin.is_file() and sql_sb.is_file():
            graph.run_codeql_sink_bridge_query(
                codeql_bin=cql_bin,
                db_path=Path(codeql_db_path),
                query_path=sql_sb,
                compilation_cache=cache_dir,
                threads=codeql_threads,
            )

    # 1-hop call-graph risk propagation (boosts entry callers & security-guard callees across large repos)
    graph.propagate_surface_scores()

    # Save deterministic pre-model static surface ranking (for 5-stage funnel diagnostics)
    ranked_methods = sorted(
        index.production_methods.values(),
        key=lambda m: (-m.surface_score, m.file, m.start_line),
    )
    atomic_write_json(
        out / "static_surface_ranking.json",
        {
            "source_hash": index.source_hash(),
            "total_production_methods": len(ranked_methods),
            "static_backend": graph.backend,
            "static_stats": graph.stats,
            "codeql_taint_preview": graph.dynamic_taint_paths[:20],
            "top_methods": [m.brief() for m in ranked_methods[:120]],
        },
    )

    # 3. Scale-aware exploration & token budget for large monoliths (clone budget first so concurrent threads never share state!)
    budget = dc_replace(budget)
    n_prod_methods = len(index.production_methods)
    if n_prod_methods >= 4000 and budget.max_focuses == 18:
        budget.max_focuses = 30
        budget.max_requests = max(budget.max_requests, 240)
        budget.max_tokens = max(budget.max_tokens, 3_500_000)
        budget.max_tool_calls = max(budget.max_tool_calls, 750)
    elif n_prod_methods >= 1500 and budget.max_focuses == 18:
        budget.max_focuses = 26
        budget.max_requests = max(budget.max_requests, 215)
        budget.max_tokens = max(budget.max_tokens, 3_000_000)
        budget.max_tool_calls = max(budget.max_tool_calls, 650)

    # Initialize budgeted LLM client
    client = BudgetedLLMClient(
        ledger_path=out / "requests.jsonl",
        budget=budget,
        model=model,
        endpoint=endpoint,
        api_key=api_key,
        reasoning_effort=reasoning_effort,
        mock_responder=mock_responder,
    )

    memory = AgentMemory()
    stop_reason = "COMPLETE"
    error_info: dict[str, str] | None = None

    spec: ProjectSpec | None = None
    focus_leads: list[dict[str, Any]] = []
    slicing_stats: dict[str, Any] = {}
    explorer: StatefulCaseAuditor | None = None
    critic_results: dict[str, Any] = {}
    cwe_results: dict[str, Any] = {}
    expansion_stats: dict[str, Any] = {"expanded_paths": 0, "upgraded_leaves": 0}
    portfolio_stats: dict[str, Any] = {}
    rescan_ran = 0
    rescan_gap_analysis = ""
    carried_accounting: dict[str, Any] | None = None
    upstream_ledger_cap: int | None = None

    try:
        cur_src_hash = index.source_hash()
        max_bundles = min(budget.max_focuses, 16) if n_prod_methods < 100 else budget.max_focuses
        slicer = GuardAugmentedThinSlicer(index, graph)

        if start_idx > 0 and u_dir is not None:
            u_sum = json.loads((u_dir / "run_summary.json").read_text(encoding="utf-8")) if (u_dir / "run_summary.json").is_file() else {}
            if u_sum.get("source_hash") and u_sum["source_hash"] != cur_src_hash:
                raise ValueError(f"Source hash mismatch: upstream={u_sum['source_hash']} vs current={cur_src_hash}")
            _load_evidence_into_index(index, u_dir / "source_evidence.jsonl")
            if (u_dir / "agent_memory.json").is_file():
                _hydrate_memory(memory, json.loads((u_dir / "agent_memory.json").read_text(encoding="utf-8")))
            # Copy earlier checkpoints forward so the new directory maintains full stage lineage
            stage_ckpt_names = [
                (1, "stage1_recon.json"),
                (2, "stage2_explored.json"),
                (3, "stage3a_judged.json"),
                (4, "stage4a_closed.json"),
                (5, "stage3b_synthesized.json"),
            ]
            for s_i, fname in stage_ckpt_names:
                if s_i < start_idx and (u_dir / "checkpoints" / fname).is_file():
                    shutil.copy2(u_dir / "checkpoints" / fname, ckpt_dir / fname)

        # ================ STAGE 1: Horizontal Dual-Track Recon + Orthogonal Additive Slicing ================
        eff_intra_workers = 1 if mock_responder is not None else max(1, min(6, int(intra_workers or 1)))
        topology_report: dict[str, Any] = {}
        base_max_bundles = min(budget.max_focuses, 16) if n_prod_methods < 100 else max_bundles
        supp_topo_cap = 0 if n_prod_methods < 120 else (2 if n_prod_methods < 1500 else 5)
        total_bundle_cap = base_max_bundles + supp_topo_cap
        if start_idx <= 1:
            scanner = ThematicSeedScanner(index, graph, client, slicer=slicer)
            seed_cap = min(18 if n_prod_methods >= 1500 else 16, base_max_bundles)
            if eff_intra_workers >= 2:
                # True horizontal Stage-1 fan-out: Topology/Contract Router || 4-Surface Thematic Seed Scanner
                # Defer graph mutation until AFTER base_bundles are harvested so Topology Router NEVER scrambles or evicts Base slots!
                sub_w = max(2, eff_intra_workers // 2)
                with ThreadPoolExecutor(max_workers=2) as s1_pool:
                    fut_topo = s1_pool.submit(
                        run_parallel_topology_routing,
                        index,
                        graph,
                        client,
                        max_workers=sub_w,
                        defer_graph_apply=True,
                    )
                    fut_scan = s1_pool.submit(
                        scanner.run,
                        max_seeds=seed_cap,
                        max_workers=sub_w,
                    )
                    topology_report = fut_topo.result()
                    spec, spec_leads = fut_scan.result()
            else:
                topology_report = run_parallel_topology_routing(
                    index,
                    graph,
                    client,
                    max_workers=1,
                    defer_graph_apply=True,
                )
                spec, spec_leads = scanner.run(max_seeds=seed_cap, max_workers=1)

            if topology_report.get("summaries") and not spec.project_summary:
                spec.project_summary = " ".join(topology_report["summaries"][:2])[:500]

            demoted_cls_set = set(topology_report.get("demoted_business_classes") or [])

            def _is_valid_lead(ld_cand: dict[str, Any], seen_set: set[str]) -> bool:
                lmid = ld_cand.get("method_id")
                if not lmid or lmid in seen_set or lmid not in index.production_methods:
                    return False
                bcls = index.production_methods[lmid].enclosing_type.split("$anon@", 1)[0].split("$local@", 1)[0]
                return bcls not in graph.demoted_business_types and bcls not in demoted_cls_set

            # Step 1A: Harvest Protected Base Channel (`CodeQL + Entrypoints + SARIF + Guards + SeedScan + MaD`)
            # BEFORE applying topology dependency contracts to `graph` — 100% zero-eviction guarantee for Base focuses!
            seen_base_mids: set[str] = set()
            clean_spec_leads: list[dict[str, Any]] = []
            for ld in spec_leads:
                if _is_valid_lead(ld, seen_base_mids):
                    seen_base_mids.add(ld["method_id"])
                    clean_spec_leads.append(ld)
            base_raw_bundles, harvest_stats = slicer.harvest_slice_bundles(clean_spec_leads, max_bundles=base_max_bundles + 2)
            base_bundles = coalesce_overlapping_bundles(base_raw_bundles, target_max_width=base_max_bundles)

            # Step 1B: Apply Topology Report & Harvest Strictly Additive Supplemental Open-CWE Bundles (`supp_topo_cap`)
            topo_seeds = apply_topology_report_to_graph(index, graph, topology_report)
            covered_mids = {b.primary_method_id for b in base_bundles}
            covered_classes = {
                index.production_methods[b.primary_method_id].enclosing_type.split("$anon@", 1)[0].split("$local@", 1)[0]
                for b in base_bundles
                if b.primary_method_id in index.production_methods
            }
            supp_bundles = []
            if supp_topo_cap > 0 and topo_seeds:
                for pass_idx in (0, 1):
                    for ts in topo_seeds:
                        if len(supp_bundles) >= supp_topo_cap:
                            break
                        tmid = ts.get("method_id", "")
                        if not tmid or tmid in covered_mids or tmid not in index.production_methods:
                            continue
                        tcls = index.production_methods[tmid].enclosing_type.split("$anon@", 1)[0].split("$local@", 1)[0]
                        if tcls in graph.demoted_business_types:
                            continue
                        if pass_idx == 0 and tcls in covered_classes:
                            continue
                        tkind = str(ts.get("kind", "SINK")).upper()
                        torig = str(ts.get("origin", "TOPOLOGY_ROUTER"))
                        try:
                            tb = slicer.build_slice_bundle(
                                method_id=tmid,
                                criterion_line=int(ts["criterion_line"]) if ts.get("criterion_line") else None,
                                origin=f"{torig}:{tkind}" if not torig.endswith(f":{tkind}") else torig,
                                theme=str(ts.get("theme", "topology_router")),
                                security_question=str(ts.get("security_question", "")),
                                priority=float(ts.get("priority", 9.0)),
                                direction="forward" if tkind == "SOURCE" else "both",
                            )
                        except ValueError:
                            continue
                        covered_mids.add(tmid)
                        covered_classes.add(tcls)
                        supp_bundles.append(tb)

            raw_bundles = [*base_raw_bundles, *supp_bundles]
            slice_bundles = coalesce_overlapping_bundles([*base_bundles, *supp_bundles], target_max_width=total_bundle_cap)
            focus_leads = [
                {
                    "method_id": b.primary_method_id,
                    "criterion_line": b.criterion_line,
                    "theme": b.theme,
                    "kind": "GUARD" if "GUARD" in b.origin else ("SOURCE" if b.origin.endswith(":SOURCE") else "SINK"),
                    "priority": b.priority,
                    "security_question": b.security_question,
                    "origin": b.origin,
                    "bundle_id": b.bundle_id,
                }
                for b in slice_bundles
            ]
            spec.focus_leads = focus_leads
            atomic_write_json(out / "spec.json", spec.to_dict())
            raw_lines_tot = sum(b.total_raw_lines() for b in slice_bundles)
            sliced_lines_tot = sum(b.total_sliced_lines() for b in slice_bundles)
            slicing_stats = {
                **harvest_stats,
                "topology_routing": topology_report.get("stats", {}),
                "bundles_coalesced_from": len(raw_bundles),
                "bundles_built": len(slice_bundles),
                "total_raw_lines": raw_lines_tot,
                "total_sliced_lines": sliced_lines_tot,
                "avg_compression_pct": round(100.0 * (1.0 - sliced_lines_tot / max(1, raw_lines_tot)), 1) if raw_lines_tot else 0.0,
            }
            atomic_write_json(
                ckpt_dir / "stage1_recon.json",
                {
                    "source_hash": cur_src_hash,
                    "spec": spec.to_dict(),
                    "focus_leads": focus_leads,
                    "topology_routing": {k: v for k, v in topology_report.items() if not k.startswith("_")},
                    "slicing_stats": slicing_stats,
                    "ledger_lines": _count_file_lines(out / "requests.jsonl"),
                },
            )
            _write_jsonl(out / "source_evidence.jsonl", [w.to_dict() for w in index.evidence.values()])
        else:
            assert u_dir is not None
            s1_ckpt = u_dir / "checkpoints" / "stage1_recon.json"
            if s1_ckpt.is_file():
                s1_data = json.loads(s1_ckpt.read_text(encoding="utf-8"))
                spec = ProjectSpec(**{k: v for k, v in (s1_data.get("spec") or {}).items() if k in ProjectSpec.__dataclass_fields__})
                focus_leads = list(s1_data.get("focus_leads") or spec.focus_leads)
                slicing_stats = dict(s1_data.get("slicing_stats") or {})
                topology_report = dict(s1_data.get("topology_routing") or {})
                if topology_report:
                    apply_topology_report_to_graph(index, graph, topology_report)
                for dm_cls in topology_report.get("demoted_business_classes") or []:
                    if isinstance(dm_cls, str) and dm_cls:
                        graph.demoted_business_types.add(dm_cls)
                if start_idx == 2:
                    upstream_ledger_cap = s1_data.get("ledger_lines")
            else:
                spec_raw = json.loads((u_dir / "spec.json").read_text(encoding="utf-8")) if (u_dir / "spec.json").is_file() else {}
                spec = ProjectSpec(**{k: v for k, v in spec_raw.items() if k in ProjectSpec.__dataclass_fields__})
                focus_leads = list(spec.focus_leads)
                u_sum = json.loads((u_dir / "run_summary.json").read_text(encoding="utf-8")) if (u_dir / "run_summary.json").is_file() else {}
                slicing_stats = dict(u_sum.get("slicing_stats") or {})
            atomic_write_json(out / "spec.json", spec.to_dict())
            eff_resume_width = max(max_bundles, len(focus_leads))
            slice_bundles = coalesce_overlapping_bundles(
                slicer.harvest_slice_bundles(focus_leads, max_bundles=eff_resume_width + 4)[0],
                target_max_width=eff_resume_width,
            ) if start_idx == 2 else []

        # ================ STAGE 2: Horizontal Parallel CaseAuditor (Bounded Width, No Stage-3 Loopback) ================
        explorer = StatefulCaseAuditor(index, graph, client, memory, budget, spec, slicer=slicer)
        if start_idx <= 2:
            bundle_by_mid = {b.primary_method_id: b for b in slice_bundles}
            # Entry-First Wave Ordering ONLY for explicit server/view entrypoints (`PRIMARY_ENTRYPOINT_SLICE` /
            # `VIEW_CONTROLLER_BRIDGE`), leaving pure library/driver focus priority untouched!
            entry_wave = [
                ld for ld in focus_leads
                if str(ld.get("origin", "")).startswith(("PRIMARY_ENTRYPOINT_SLICE", "VIEW_CONTROLLER_BRIDGE"))
            ]
            entry_mids = {ld["method_id"] for ld in entry_wave}
            queue = [*entry_wave, *[ld for ld in focus_leads if ld["method_id"] not in entry_mids]]
            queued_ids = {item["method_id"] for item in queue}
            reserve = budget.reserve_critic_requests + budget.reserve_classify_requests
            max_total_explored = max(total_bundle_cap, len(focus_leads)) + 3

            def _run_auditor_wave(leads_batch: list[dict[str, Any]], *, rescan_mode: bool = False) -> None:
                if not leads_batch:
                    return
                if len(leads_batch) == 1 or eff_intra_workers <= 1:
                    for ld_one in leads_batch:
                        explorer.audit_seed(
                            ld_one,
                            queue if not rescan_mode else [],
                            queued_ids,
                            bundle=None if rescan_mode else bundle_by_mid.get(ld_one["method_id"]),
                            rescan_mode=rescan_mode,
                        )
                else:
                    # Wave-Barrier Memory Synchronization: buffer intra-wave updates and flush in deterministic order
                    wave_followups: dict[str, list[dict[str, Any]]] = {ld_i["method_id"]: [] for ld_i in leads_batch}
                    with ThreadPoolExecutor(max_workers=min(eff_intra_workers, len(leads_batch))) as s2_pool:
                        futs_s2 = [
                            s2_pool.submit(
                                explorer.audit_seed,
                                ld_item,
                                wave_followups[ld_item["method_id"]] if not rescan_mode else [],
                                queued_ids,
                                bundle=None if rescan_mode else bundle_by_mid.get(ld_item["method_id"]),
                                rescan_mode=rescan_mode,
                                buffer_memory=True,
                            )
                            for ld_item in leads_batch
                        ]
                        for fut_s2 in as_completed(futs_s2):
                            fut_s2.result()
                    explorer.flush_wave_memory([ld_i["method_id"] for ld_i in leads_batch])
                    if not rescan_mode:
                        for ld_i in leads_batch:
                            queue.extend(wave_followups[ld_i["method_id"]])

            while queue and len(explorer.explored_methods) < max_total_explored:
                dyn_req_reserve = max(reserve, len(explorer.candidates) * 4 + 12)
                dyn_tok_reserve = max(budget.reserve_post_explorer_tokens, len(explorer.candidates) * 65_000)
                if not client.can_spend(reserve_requests=dyn_req_reserve, reserve_tokens=dyn_tok_reserve, min_seconds=340.0):
                    stop_reason = "BUDGET_RESERVED_FOR_CRITIC"
                    break
                if index.tool_calls >= budget.max_tool_calls - 2:
                    stop_reason = "TOOL_BUDGET_REACHED"
                    break

                batch_cap = min(
                    eff_intra_workers,
                    len(queue),
                    max_total_explored - len(explorer.explored_methods),
                )
                batch_leads = [queue.pop(0) for _ in range(batch_cap)]
                _run_auditor_wave(batch_leads, rescan_mode=False)

                atomic_write_json(
                    ckpt_dir / "stage2_explored.json",
                    {
                        "source_hash": cur_src_hash,
                        "candidates": [c.to_dict() for c in explorer.candidates.values()],
                        "explored_methods": sorted(explorer.explored_methods),
                        "focus_evidence": explorer.focus_evidence,
                        "events": explorer.events,
                        "agent_memory": memory.to_dict(),
                        "stop_reason": stop_reason,
                        "ledger_lines": _count_file_lines(out / "requests.jsonl"),
                    },
                )

            # Bounded Horizontal Coverage-Gap Wave inside Stage 2 (before Stage 3 starts — zero Stage-3->2 loopback!)
            proposed_list = list(explorer.candidates.values())
            proposed_themes = {_infer_candidate_theme(c) for c in proposed_list}
            present_themes = [tid for tid, pkt in index.thematic_recon_packets().items() if pkt.get("top_methods")]
            uncovered_themes = [tid for tid in present_themes if tid not in proposed_themes]
            deep_unresolved_fids = {
                str(ev.get("focus"))
                for ev in explorer.events
                if int(ev.get("turn") or 0) >= 3 and int(ev.get("submitted") or 0) == 0 and ev.get("focus")
            }
            should_fill_gaps = (
                mock_responder is None
                and len(index.production_methods) >= 35
                and (
                    not proposed_list
                    or (
                        len(index.production_methods) >= 180
                        and (len(deep_unresolved_fids) >= 2 or len(uncovered_themes) >= 2)
                    )
                )
                and client.can_spend(reserve_requests=max(24, len(proposed_list) * 3 + 12), reserve_tokens=280_000, min_seconds=240.0)
                and index.tool_calls < budget.max_tool_calls - 20
            )
            if should_fill_gaps:
                planner = GuidedRescanPlanner(index, graph, client, slicer=slicer)
                rescan_gap_analysis, gap_seeds = planner.plan(
                    confirmed=proposed_list,
                    all_candidates=proposed_list,
                    explorer_events=explorer.events,
                    explored_methods=explorer.explored_methods,
                    judge_guidance=[],
                    max_seeds=4,
                )
                seen_rs = {s["method_id"] for s in gap_seeds}
                if not proposed_list and len(gap_seeds) < 3:
                    for fb in graph.codeql_field_bridges:
                        smid = fb.get("sink_method_id")
                        if smid in index.production_methods and smid not in explorer.explored_methods and smid not in seen_rs:
                            seen_rs.add(smid)
                            gap_seeds.append(
                                {
                                    "method_id": smid,
                                    "criterion_line": int(fb["sink_line"]),
                                    "theme": "rescan_field_bridge",
                                    "kind": "SINK",
                                    "priority": 10,
                                    "security_question": f"Audit CodeQL field-config bridge ({fb['detail']}): can external/remote input control this sink?",
                                    "origin": f"GAP_FIELD_BRIDGE:{fb['sink_kind']}",
                                }
                            )
                            if len(gap_seeds) >= 3:
                                break
                    for t in sorted(graph.dynamic_taint_paths, key=lambda x: (0 if x.get("is_remote") else 1, 0 if x.get("interprocedural") else 1)):
                        smid = t.get("sink_method_id")
                        if smid in index.production_methods and smid not in explorer.explored_methods and smid not in seen_rs:
                            seen_rs.add(smid)
                            gap_seeds.append(
                                {
                                    "method_id": smid,
                                    "criterion_line": int(t["sink_line"]),
                                    "theme": "rescan_codeql_taint",
                                    "kind": "SINK",
                                    "priority": 10,
                                    "security_question": f"Audit CodeQL {t.get('source_kind','PUBLIC_API')} flow to `{t.get('sink_callee','')}` at {t['sink_file']}:{t['sink_line']}.",
                                    "origin": "GAP_CODEQL_TAINT",
                                    "taint_source_method_id": t.get("source_method_id"),
                                }
                            )
                            if len(gap_seeds) >= 3:
                                break
                valid_gap = [gs for gs in gap_seeds[:4] if gs.get("method_id") not in explorer.explored_methods]
                if valid_gap:
                    rescan_ran = len(valid_gap)
                    queued_ids.update(gs["method_id"] for gs in valid_gap)
                    _run_auditor_wave(valid_gap, rescan_mode=True)

            atomic_write_json(
                ckpt_dir / "stage2_explored.json",
                {
                    "source_hash": cur_src_hash,
                    "candidates": [c.to_dict() for c in explorer.candidates.values()],
                    "explored_methods": sorted(explorer.explored_methods),
                    "focus_evidence": explorer.focus_evidence,
                    "events": explorer.events,
                    "agent_memory": memory.to_dict(),
                    "rescan_ran": rescan_ran,
                    "rescan_gap_analysis": rescan_gap_analysis,
                    "stop_reason": stop_reason,
                    "ledger_lines": _count_file_lines(out / "requests.jsonl"),
                },
            )
            _write_jsonl(out / "source_evidence.jsonl", [w.to_dict() for w in index.evidence.values()])
        else:
            assert u_dir is not None
            s2_ckpt = u_dir / "checkpoints" / "stage2_explored.json"
            if s2_ckpt.is_file():
                s2_data = json.loads(s2_ckpt.read_text(encoding="utf-8"))
                explorer.explored_methods = set(s2_data.get("explored_methods") or [])
                explorer.focus_evidence = {k: list(v) for k, v in (s2_data.get("focus_evidence") or {}).items()}
                explorer.events = list(s2_data.get("events") or [])
                rescan_ran = int(s2_data.get("rescan_ran") or 0)
                rescan_gap_analysis = str(s2_data.get("rescan_gap_analysis") or "")
                _hydrate_memory(memory, s2_data.get("agent_memory") or {})
                if start_idx == 3:
                    explorer.candidates = _deserialize_candidates(s2_data.get("candidates") or [])
                    upstream_ledger_cap = s2_data.get("ledger_lines")
            else:
                if start_idx == 3:
                    raise FileNotFoundError(f"Cannot resume from stage '3' without {s2_ckpt} in legacy run {u_dir}.")
                u_sum = json.loads((u_dir / "run_summary.json").read_text(encoding="utf-8")) if (u_dir / "run_summary.json").is_file() else {}
                explorer.explored_methods = set(u_sum.get("focuses_explored") or [])
                if (u_dir / "explorer_events.json").is_file():
                    explorer.events = json.loads((u_dir / "explorer_events.json").read_text(encoding="utf-8"))

        # ================ STAGE 3: Decoupled P1-P4 Judge -> AST Path Closure -> Boundary-Gated Convergence ================
        judge = AdversarialJudgeAgent(
            index,
            graph,
            client,
            budget,
            slicer=slicer,
            focus_evidence=explorer.focus_evidence,
        )
        closure_engine = PathClosureEngine(index, graph, client, budget, focus_evidence=explorer.focus_evidence)
        converger = PortfolioConverger(index, graph, client, slicer=slicer)
        if start_idx <= 3:
            critic_results = judge.judge_all(explorer.candidates, max_workers=eff_intra_workers)
            # Post-Judge Zero-Yield Guided Recovery (vEcho EVP loop):
            # When Stage-3A Judge rejects ALL candidates (0 CONFIRMED) while budget remains, feed Judge's
            # concrete `rescan_guidance` + high-priority unexplored/prematurely-closed Stage-1 leads into 1 bounded recovery wave!
            confirmed_after_s3a = [
                c for c in explorer.candidates.values()
                if c.critic_verdict != "REJECT" and c.critic_status == "CONFIRMED"
            ]
            if (
                not confirmed_after_s3a
                and mock_responder is None
                and client.can_spend(reserve_requests=10, reserve_tokens=150_000, post_explorer=True)
                and index.tool_calls < budget.max_tool_calls - 12
            ):
                j_guidance = [
                    str(rv.get("rescan_guidance") or rv.get("reason") or "")[:300]
                    for rv in critic_results.values()
                    if isinstance(rv, dict) and (rv.get("rescan_guidance") or rv.get("reason"))
                ][:6]
                post_planner = GuidedRescanPlanner(index, graph, client, slicer=slicer)
                post_gap_txt, post_seeds = post_planner.plan(
                    confirmed=[],
                    all_candidates=list(explorer.candidates.values()),
                    explorer_events=explorer.events,
                    explored_methods=explorer.explored_methods,
                    judge_guidance=j_guidance,
                    max_seeds=3,
                )
                valid_post = [ps for ps in post_seeds[:3] if ps.get("method_id") in index.production_methods]
                if valid_post:
                    before_ids = set(explorer.candidates.keys())
                    rescan_ran += len(valid_post)
                    if post_gap_txt:
                        rescan_gap_analysis = f"{rescan_gap_analysis} | POST_JUDGE: {post_gap_txt}".strip(" |")
                    _run_auditor_wave(valid_post, rescan_mode=True)
                    new_post_ids = set(explorer.candidates.keys()) - before_ids
                    if new_post_ids:
                        new_crit = judge.judge_all(explorer.candidates, only_ids=new_post_ids, max_workers=eff_intra_workers)
                        critic_results.update(new_crit)

            atomic_write_json(
                ckpt_dir / "stage3a_judged.json",
                {
                    "source_hash": cur_src_hash,
                    "candidates": [c.to_dict() for c in explorer.candidates.values()],
                    "critic_results": critic_results,
                    "rescan_ran": rescan_ran,
                    "rescan_gap_analysis": rescan_gap_analysis,
                    "explored_methods": sorted(explorer.explored_methods),
                    "focus_evidence": explorer.focus_evidence,
                    "events": explorer.events,
                    "agent_memory": memory.to_dict(),
                    "ledger_lines": _count_file_lines(out / "requests.jsonl"),
                },
            )
            _write_jsonl(out / "source_evidence.jsonl", [w.to_dict() for w in index.evidence.values()])
        elif start_idx == 4:
            assert u_dir is not None
            s3a_ckpt = u_dir / "checkpoints" / "stage3a_judged.json"
            if s3a_ckpt.is_file():
                s3a_data = json.loads(s3a_ckpt.read_text(encoding="utf-8"))
                explorer.candidates = _deserialize_candidates(s3a_data.get("candidates") or [])
                explorer.focus_evidence = {k: list(v) for k, v in (s3a_data.get("focus_evidence") or {}).items()}
                closure_engine.focus_evidence = explorer.focus_evidence
                critic_results = dict(s3a_data.get("critic_results") or {})
                for cid_n, rev_n in list(critic_results.items()):
                    co_n = explorer.candidates.get(cid_n)
                    po_n = rev_n.get("proof_obligations") if isinstance(rev_n, dict) else None
                    if (
                        co_n is not None
                        and isinstance(rev_n, dict)
                        and str(rev_n.get("judge_verdict") or "").upper() == "NEED_TOOLS"
                        and isinstance(po_n, dict)
                        and po_n
                        and all(str(v).upper() == "VERIFIED" for v in po_n.values())
                        and str(rev_n.get("impact_tier") or co_n.critic_impact_tier).upper() == "HIGH_IMPACT"
                        and co_n.critic_confidence != "LOW"
                        and co_n.critic_exploitability != "SPECULATIVE"
                        and len(co_n.exploit_sketch or "") >= 12
                        and judge._violates_trust_or_api_contract(co_n) is None
                    ):
                        if co_n.guard_verdict == "UNVERIFIED":
                            co_n.guard_verdict = "BYPASSED" if "bypass" in (co_n.critic_reason or "").casefold() else "NO_GUARD"
                        if co_n.guard_verdict in {"NO_GUARD", "BYPASSED"}:
                            co_n.critic_status = "CONFIRMED"
                            co_n.critic_verdict = "RETAIN"
                            critic_results[cid_n] = {**rev_n, "verdict": "RETAIN", "judge_verdict": "CONFIRMED_VULN", "guard_verdict": co_n.guard_verdict}
                rescan_ran = int(s3a_data.get("rescan_ran") or 0)
                rescan_gap_analysis = str(s3a_data.get("rescan_gap_analysis") or "")
                upstream_ledger_cap = s3a_data.get("ledger_lines")
            else:
                raw_rows = [
                    json.loads(ln)
                    for ln in (u_dir / "candidates_all.jsonl").read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                base_rows = [
                    r for r in raw_rows
                    if r.get("static_support") != "SIBLING_VERIFIED" and not r.get("parent_candidate_id")
                ]
                explorer.candidates = _deserialize_candidates(base_rows)
                for co in explorer.candidates.values():
                    if co.critic_status == "CONFIRMED":
                        co.critic_verdict = "RETAIN"
                u_cr = json.loads((u_dir / "critic_reviews.json").read_text(encoding="utf-8")) if (u_dir / "critic_reviews.json").is_file() else {}
                rescan_ran = int(u_cr.get("_rescan_seeds_run") or 0)
                rescan_gap_analysis = str(u_cr.get("_rescan_gap_analysis") or "")
                critic_results = {
                    cid: ({**v, "verdict": "CONFIRMED_VULN"} if explorer.candidates[cid].critic_status == "CONFIRMED" else v)
                    for cid, v in u_cr.items()
                    if cid in explorer.candidates and isinstance(v, dict)
                }

        # Verified AST/Graph Entry Closure (`PathClosureEngine`)
        if start_idx <= 4:
            expansion_stats = closure_engine.expand_confirmed_entry_and_wiring_paths(
                explorer.candidates,
                max_paths_per_cluster=budget.max_paths_per_cluster,
            )
            atomic_write_json(
                ckpt_dir / "stage4a_closed.json",
                {
                    "source_hash": cur_src_hash,
                    "candidates": [c.to_dict() for c in explorer.candidates.values()],
                    "critic_results": critic_results,
                    "expansion_stats": expansion_stats,
                    "ledger_lines": _count_file_lines(out / "requests.jsonl"),
                },
            )
            _write_jsonl(out / "source_evidence.jsonl", [w.to_dict() for w in index.evidence.values()])
        elif start_idx == 5:
            assert u_dir is not None
            s4a_ckpt = u_dir / "checkpoints" / "stage4a_closed.json"
            if s4a_ckpt.is_file():
                s4a_data = json.loads(s4a_ckpt.read_text(encoding="utf-8"))
                explorer.candidates = _deserialize_candidates(s4a_data.get("candidates") or [])
                critic_results = dict(s4a_data.get("critic_results") or {})
                expansion_stats = dict(s4a_data.get("expansion_stats") or {})
                upstream_ledger_cap = s4a_data.get("ledger_lines")
            else:
                raw_rows = [
                    json.loads(ln)
                    for ln in (u_dir / "candidates_all.jsonl").read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                base_rows = [r for r in raw_rows if r.get("static_support") != "SIBLING_VERIFIED"]
                explorer.candidates = _deserialize_candidates(base_rows)
                u_cr = json.loads((u_dir / "critic_reviews.json").read_text(encoding="utf-8")) if (u_dir / "critic_reviews.json").is_file() else {}
                expansion_stats = dict(u_cr.get("_entry_expansion") or {"expanded_paths": 0, "upgraded_leaves": 0})
                rescan_ran = int(u_cr.get("_rescan_seeds_run") or 0)
                rescan_gap_analysis = str(u_cr.get("_rescan_gap_analysis") or "")
                for co in explorer.candidates.values():
                    rev = u_cr.get(co.candidate_id) or {}
                    p_reason = str(rev.get("pruned_reason") or "")
                    if co.critic_status == "CONFIRMED" and (not p_reason or p_reason.startswith("PORTFOLIO_SYNTHESIS")):
                        co.critic_verdict = "RETAIN"
                upgraded = closure_engine.close_paths_to_public_facade(explorer.candidates)
                expansion_stats["upgraded_leaves"] = int(expansion_stats.get("upgraded_leaves") or 0) + upgraded
                critic_results = {
                    cid: v for cid, v in u_cr.items() if cid in explorer.candidates and isinstance(v, dict)
                }

        # ---------------- Stage 3B: Boundary-Gated Portfolio Convergence (`PortfolioConverger`) ----------------
        if start_idx <= 5:
            portfolio_stats = converger.synthesize_portfolio(
                explorer.candidates,
                project_summary=spec.project_summary if spec else "",
                max_retained_clusters=budget.max_retained_candidates,
                max_paths_per_cluster=budget.max_paths_per_cluster,
            )
            pruned_map = portfolio_stats.get("pruned") or {}
            for cid, reason in pruned_map.items():
                critic_results[cid] = {**(critic_results.get(cid) or {}), "verdict": "REJECT", "pruned_reason": reason}
            atomic_write_json(
                ckpt_dir / "stage3b_synthesized.json",
                {
                    "source_hash": cur_src_hash,
                    "candidates": [c.to_dict() for c in explorer.candidates.values()],
                    "critic_results": critic_results,
                    "portfolio_stats": {k: v for k, v in portfolio_stats.items() if k != "pruned"},
                    "ledger_lines": _count_file_lines(out / "requests.jsonl"),
                },
            )
        else:
            assert u_dir is not None
            s3b_ckpt = u_dir / "checkpoints" / "stage3b_synthesized.json"
            if s3b_ckpt.is_file():
                s3b_data = json.loads(s3b_ckpt.read_text(encoding="utf-8"))
                explorer.candidates = _deserialize_candidates(s3b_data.get("candidates") or [])
                critic_results = dict(s3b_data.get("critic_results") or {})
                portfolio_stats = dict(s3b_data.get("portfolio_stats") or {})
                upstream_ledger_cap = s3b_data.get("ledger_lines")
            else:
                raw_rows = [
                    json.loads(ln)
                    for ln in (u_dir / "candidates_all.jsonl").read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                explorer.candidates = _deserialize_candidates([r for r in raw_rows if r.get("static_support") != "SIBLING_VERIFIED"])
                u_cr = json.loads((u_dir / "critic_reviews.json").read_text(encoding="utf-8")) if (u_dir / "critic_reviews.json").is_file() else {}
                critic_results = {cid: v for cid, v in u_cr.items() if cid in explorer.candidates and isinstance(v, dict)}
                portfolio_stats = dict(u_cr.get("_portfolio_synthesis") or {})

        critic_results["_entry_expansion"] = expansion_stats
        critic_results["_portfolio_synthesis"] = {k: v for k, v in portfolio_stats.items() if k != "pruned"}
        critic_results["_sibling_expansion"] = {"sibling_paths": 0}
        critic_results["_rescan_seeds_run"] = rescan_ran
        if rescan_gap_analysis:
            critic_results["_rescan_gap_analysis"] = rescan_gap_analysis

        # ---------------- Stage 5: Post-Hoc Open CWE Classifier ----------------
        cwe_results = classify_retained(explorer.candidates, client)
        if start_idx > 0 and u_dir is not None:
            carried_accounting = _compute_carried_accounting(u_dir, stage_key, upstream_ledger_cap)

    except Exception as exc:
        stop_reason = f"ERROR:{type(exc).__name__}"
        error_info = {"type": type(exc).__name__, "message": str(exc)[:500]}

    # Persist all artifacts cleanly
    all_cands = list(explorer.candidates.values()) if explorer else []
    retained_cands = [c for c in all_cands if c.critic_verdict != "REJECT"]
    iris_compatible = [c.to_iris_compatible() for c in retained_cands if len(c.ordered_nodes) >= 2]
    non_path_findings = [c.to_dict() for c in retained_cands if len(c.ordered_nodes) < 2]

    _write_jsonl(out / "candidates_all.jsonl", [c.to_dict() for c in all_cands])
    _write_jsonl(out / "findings_retained.jsonl", [c.to_dict() for c in retained_cands])
    _write_jsonl(out / "benchmark-candidates.jsonl", iris_compatible)
    _write_jsonl(out / "non_path_findings.jsonl", non_path_findings)
    _write_jsonl(out / "source_evidence.jsonl", [w.to_dict() for w in index.evidence.values()])
    atomic_write_json(out / "agent_memory.json", memory.to_dict())
    atomic_write_json(out / "critic_reviews.json", critic_results)
    atomic_write_json(out / "cwe_classifications.json", cwe_results)
    atomic_write_json(out / "explorer_events.json", explorer.events if explorer else [])

    delta_acc = client.accounting_summary()
    final_acc = _merge_accounting(carried_accounting, delta_acc) if carried_accounting is not None else delta_acc

    summary = {
        "engine": "open_r2",
        "version": "17.0.0",
        "cwe_agnostic_discovery": True,
        "repo_path": str(repo),
        "source_hash": index.source_hash(),
        "resumed_from_stage": stage_key,
        "upstream_case_dir": str(u_dir) if u_dir is not None else None,
        "static_backend": graph.backend,
        "static_stats": graph.stats,
        "slicing_stats": slicing_stats,
        "stop_reason": stop_reason,
        "error": error_info,
        "accounting": final_acc,
        "stage_delta_accounting": delta_acc,
        "wall_seconds": round(time.monotonic() - t0, 2),
        "tool_calls": index.tool_calls,
        "read_failures": index.read_failures,
        "focuses_planned": len(focus_leads),
        "focuses_explored": sorted(explorer.explored_methods) if explorer else [],
        "source_windows_read": len(index.evidence),
        "methods_read": sorted({w.method_id for w in index.evidence.values() if w.method_id}),
        "candidates_submitted": len(all_cands),
        "candidates_retained": len(retained_cands),
        "candidates_rejected_by_critic": sum(c.critic_verdict == "REJECT" for c in all_cands),
        "iris_path_candidates": len(iris_compatible),
        "non_path_candidates": len(non_path_findings),
        "detected_cwes": sorted({c.cwe for c in retained_cands}),
    }
    atomic_write_json(out / "run_summary.json", summary)
    freeze = write_freeze_manifest(out)
    summary["freeze"] = freeze
    return summary
