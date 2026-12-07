"""Comprehensive offline unit & end-to-end tests for Open-R2."""
from __future__ import annotations

import ast
import json
from pathlib import Path
import sys
import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from open_r2.models import RunBudget
from open_r2.pipeline import run_detection, verify_freeze_manifest
from open_r2.repo_index import RepositoryIndex
from open_r2.static_engine import StaticGraph


def _make_sample_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "sample_java_repo"
    (repo / "src/main/java/com/demo").mkdir(parents=True)
    (repo / "src/main/resources/templates").mkdir(parents=True)
    (repo / "src/test/java/com/demo").mkdir(parents=True)

    (repo / "src/main/java/com/demo/FileController.java").write_text(
        """package com.demo;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;

public class FileController {
    private final File baseDir = new File("/srv/uploads");

    public byte[] download(String userFile) throws Exception {
        Path target = baseDir.toPath().resolve(userFile);
        return Files.readAllBytes(target);
    }

    public byte[] safeDownload(String userFile) throws Exception {
        if (!GuardHelper.isSafeName(userFile)) {
            throw new SecurityException("blocked");
        }
        Path target = baseDir.toPath().resolve(userFile);
        return Files.readAllBytes(target);
    }
}
""",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/demo/GuardHelper.java").write_text(
        """package com.demo;
public class GuardHelper {
    public static boolean isSafeName(String name) {
        return name != null && name.matches("[a-zA-Z0-9_-]+\\\\.txt");
    }
}
""",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/demo/SqlService.java").write_text(
        """package com.demo;
import java.sql.Connection;
import java.sql.Statement;

public class SqlService {
    public void findUser(Connection conn, String username) throws Exception {
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM users WHERE name = '" + username + "'");
    }
}
""",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/demo/TlsConfig.java").write_text(
        """package com.demo;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;

public class TlsConfig {
    public SSLContext insecureContext(TrustManager[] trustAll) throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, trustAll, null);
        return ctx;
    }
}
""",
        encoding="utf-8",
    )
    (repo / "src/main/resources/templates/view.html").write_text(
        "<div>Hello</div>\n<script>document.write(userInput);</script>\n",
        encoding="utf-8",
    )
    (repo / "src/test/java/com/demo/FileControllerTest.java").write_text(
        "package com.demo;\npublic class FileControllerTest { public void testX() {} }\n",
        encoding="utf-8",
    )
    return repo


def test_repo_index_cwe_agnostic_surfaces_and_safe_resources(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    idx = RepositoryIndex(repo)
    # Test files excluded from production methods
    assert all("Test" not in m.file for m in idx.production_methods.values())
    names = {m.simple_name: m for m in idx.production_methods.values()}
    assert "download" in names
    assert "findUser" in names
    assert "insecureContext" in names
    # Broad security domains scored without CWE hardcoding
    assert "filesystem_archive" in names["download"].surface_tags
    assert "database_query" in names["findUser"].surface_tags
    assert "auth_crypto_config" in names["insecureContext"].surface_tags

    # Resource reading works & blocks path traversal
    win = idx.read_resource("src/main/resources/templates/view.html", 1, 10)
    assert "document.write" in win.source
    with pytest.raises(ValueError):
        idx.read_resource("../../etc/passwd", 1, 10)


def test_codeql_csv_streaming_and_fanout_isolation(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    idx = RepositoryIndex(repo)
    csv_path = tmp_path / "graph.csv"
    csv_path.write_text(
        '"kind","col1","col2","col3","col4","col5","col6","detail"\n'
        '"CODEQL_CFG","src/main/java/com/demo/FileController.java",10,5,"src/main/java/com/demo/FileController.java",11,5,""\n'
        '"CODEQL_DIRECT_CALL","src/main/java/com/demo/FileController.java",15,14,"src/main/java/com/demo/GuardHelper.java",3,5,""\n',
        encoding="utf-8",
    )
    sg = StaticGraph(idx)
    sg.load_codeql_graph_csv(csv_path)
    assert sg.backend == "CODEQL_GRAPH"
    assert sg.stats["mapped_edges"] == 1
    safe_dl = next(m for m in idx.production_methods.values() if m.simple_name == "safeDownload")
    nbs = sg.neighbors(safe_dl.method_id, direction="out")
    assert len(nbs) == 1 and nbs[0]["name"].endswith("GuardHelper.isSafeName")


def test_end_to_end_pipeline_with_critic_followup_and_posthoc_cwe(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    idx_preview = RepositoryIndex(repo)
    by_name = {m.simple_name: m.method_id for m in idx_preview.production_methods.values()}
    judge_calls = {"n": 0}
    max_auditor_history = {"len": 0}

    def mock_llm(role: str, ctx: dict, _sys_prompt: str) -> str:
        if role == "seed_scanner":
            return json.dumps(
                {
                    "project_summary": "Demo Java service with file, SQL, and TLS helpers.",
                    "actions": [],
                    "seeds": [
                        {"method_id": by_name["download"], "theme": "theme_a_path_resource", "kind": "SOURCE", "priority": 10, "security_question": "Path containment check?"},
                        {"method_id": by_name["safeDownload"], "theme": "theme_a_path_resource", "kind": "GUARD", "priority": 9, "security_question": "Is GuardHelper.isSafeName sufficient?"},
                        {"method_id": by_name["findUser"], "theme": "theme_d_deser_xml_sql_net_auth", "kind": "SINK", "priority": 9, "security_question": "Dynamic SQL string concat?"},
                        {"method_id": by_name["insecureContext"], "theme": "theme_d_deser_xml_sql_net_auth", "kind": "SINK", "priority": 8, "security_question": "TrustManager validation?"},
                    ],
                }
            )

        if role == "case_auditor":
            msgs = ctx.get("_messages") or []
            max_auditor_history["len"] = max(max_auditor_history["len"], len(msgs))
            first_user = json.loads(msgs[1]["content"])
            focus_name = first_user["seed"]["name"].split(".")[-1]
            win = first_user["initial_source_windows"][0]
            eid = win["evidence_id"]
            if focus_name == "download":
                if ctx.get("turn") == 1:
                    return json.dumps(
                        {
                            "status": "EXPLORING",
                            "thought": "Checking if any callers validate userFile before download.",
                            "actions": [{"action": "search_code", "query": "download("}],
                            "findings": [],
                        }
                    )
                return json.dumps(
                    {
                        "status": "SUBMIT_AND_DONE",
                        "thought": "Confirmed no caller guard; submitting path traversal.",
                        "findings": [
                            {
                                "title": "Unchecked user path reaches Files.readAllBytes",
                                "mechanism_type": "DATAFLOW",
                                "security_property": "File access must stay inside baseDir",
                                "input_reason": "Public parameter userFile is caller-controlled.",
                                "effect_reason": "Files.readAllBytes reads arbitrary path outside baseDir.",
                                "guard_analysis": "No normalization or containment check.",
                                "exploit_sketch": "Pass userFile='../../etc/passwd' to download(); Path.resolve escapes /srv/uploads.",
                                "conditions": ["Caller passes ../ traversal sequence"],
                                "uncertainties": [],
                                "steps": [
                                    {"evidence_id": eid, "line": 9, "role": "SOURCE"},
                                    {"evidence_id": eid, "line": 10, "role": "PROPAGATION"},
                                    {"evidence_id": eid, "line": 11, "role": "SINK"},
                                ],
                            }
                        ],
                        "actions": [],
                        "new_seeds": [],
                        "method_summaries": {first_user["seed"]["method_id"]: "Reads baseDir.resolve(userFile) with no guard."},
                    }
                )
            if focus_name == "safeDownload":
                return json.dumps(
                    {
                        "status": "SUBMIT_AND_DONE",
                        "thought": "Submitting safeDownload for Judge verification of GuardHelper.isSafeName.",
                        "findings": [
                            {
                                "title": "Potential bypass in safeDownload",
                                "mechanism_type": "DATAFLOW",
                                "security_property": "Filename must be constrained",
                                "input_reason": "userFile parameter",
                                "effect_reason": "Files.readAllBytes",
                                "guard_analysis": "Calls GuardHelper.isSafeName, body not yet checked.",
                                "exploit_sketch": "If isSafeName allows ../, attacker escapes baseDir.",
                                "conditions": ["If isSafeName allows traversal"],
                                "uncertainties": ["GuardHelper.isSafeName implementation"],
                                "steps": [
                                    {"evidence_id": eid, "line": 14, "role": "SOURCE"},
                                    {"evidence_id": eid, "line": 19, "role": "SINK"},
                                ],
                            }
                        ],
                        "actions": [],
                        "new_seeds": [],
                    }
                )
            if focus_name == "findUser":
                return json.dumps(
                    {
                        "status": "SUBMIT_AND_DONE",
                        "thought": "Direct SQL concatenation in Statement.executeQuery.",
                        "findings": [
                            {
                                "title": "String concatenation in SQL executeQuery",
                                "mechanism_type": "DATAFLOW",
                                "security_property": "Untrusted input must not alter SQL syntax",
                                "input_reason": "Public parameter username",
                                "effect_reason": "Arbitrary SQL executed via Statement.executeQuery",
                                "guard_analysis": "No PreparedStatement or escaping.",
                                "exploit_sketch": "Pass username=\"' OR '1'='1\" to inject arbitrary SQL predicate into executeQuery.",
                                "conditions": ["Caller supplies untrusted username"],
                                "uncertainties": [],
                                "steps": [
                                    {"evidence_id": eid, "line": 6, "role": "SOURCE"},
                                    {"evidence_id": eid, "line": 8, "role": "SINK"},
                                ],
                            }
                        ],
                        "actions": [],
                        "new_seeds": [],
                    }
                )
            if focus_name == "insecureContext":
                return json.dumps(
                    {
                        "status": "SUBMIT_AND_DONE",
                        "thought": "TrustManager passed directly into SSLContext.init.",
                        "findings": [
                            {
                                "title": "TLS context initialized with caller-supplied TrustManager",
                                "mechanism_type": "API_MISUSE",
                                "security_property": "TLS certificate verification must not be bypassed",
                                "input_reason": "Caller supplies custom TrustManager[]",
                                "effect_reason": "SSLContext may accept untrusted certificates",
                                "guard_analysis": "No trust manager validation.",
                                "exploit_sketch": "Caller passes trust-all X509TrustManager[], enabling MITM on TLS connections.",
                                "conditions": ["Caller passes permissive TrustManager"],
                                "uncertainties": [],
                                "steps": [{"evidence_id": eid, "line": 8, "role": "SINK"}],
                            }
                        ],
                        "actions": [],
                        "new_seeds": [],
                    }
                )
            return json.dumps({"status": "DEAD_END", "thought": "clean", "findings": [], "actions": [], "new_seeds": []})

        if role == "judge":
            judge_calls["n"] += 1
            msgs = ctx.get("_messages") or []
            first_user = json.loads(msgs[1]["content"])
            cand = first_user["candidate"]
            if "safeDownload" in cand["title"]:
                if ctx.get("turn") == 1:
                    return json.dumps(
                        {
                            "verdict": "NEED_TOOLS",
                            "guard_verdict": "UNVERIFIED",
                            "impact_tier": "HIGH_IMPACT",
                            "severity": "HIGH",
                            "confidence": "MEDIUM",
                            "exploitability": "CONDITIONAL",
                            "reason": "Need to inspect GuardHelper.isSafeName implementation.",
                            "evidence_refs": [cand["steps"][0]["evidence_id"]],
                            "actions": [{"action": "resolve_method", "query": "GuardHelper.isSafeName"}],
                        }
                    )
                guard_win = ctx["tool_results"][0]["result"]["auto_read_windows"][0]
                return json.dumps(
                    {
                        "verdict": "FALSE_POSITIVE",
                        "guard_verdict": "BLOCKED",
                        "impact_tier": "HIGH_IMPACT",
                        "severity": "HIGH",
                        "confidence": "HIGH",
                        "exploitability": "SPECULATIVE",
                        "reason": "GuardHelper.isSafeName strictly enforces [a-zA-Z0-9_-]+\\.txt regex.",
                        "evidence_refs": [guard_win["evidence_id"]],
                        "actions": [],
                    }
                )
            return json.dumps(
                {
                    "verdict": "CONFIRMED_VULN",
                    "guard_verdict": "NO_GUARD",
                    "impact_tier": "HIGH_IMPACT",
                    "confidence": "HIGH",
                    "severity": "CRITICAL",
                    "exploitability": "DIRECT",
                    "root_cause_group": f"rc-{cand['candidate_id']}",
                    "exploit_sketch": cand.get("exploit_sketch") or "Concrete attacker payload reaches unguarded sink.",
                    "reason": "Source confirms unguarded sensitive operation.",
                    "evidence_refs": [cand["steps"][0]["evidence_id"]],
                    "additional_steps": [],
                    "actions": [],
                }
            )

        if role == "entry_expander":
            return json.dumps({"expansions": []})

        if role == "portfolio_synthesizer":
            cids = [item["candidate_id"] for item in ctx.get("confirmed_candidates", [])]
            return json.dumps(
                {
                    "portfolio_rationale": "Retain independent verified surfaces.",
                    "retained_clusters": [
                        {"cluster_id": f"cl-{idx_c}", "kept_candidate_ids": [cid], "why_retained": "Confirmed."}
                        for idx_c, cid in enumerate(cids[:3], 1)
                    ],
                    "dropped_candidates": [],
                }
            )

        if role == "sibling_expander":
            return json.dumps({"sibling_expansions": []})

        if role == "classifier":
            out = []
            for f in ctx["findings"]:
                if "readAllBytes" in f["title"]:
                    cwe, cat = "CWE-22", "path_traversal"
                elif "SQL" in f["title"]:
                    cwe, cat = "CWE-89", "sql_injection"
                else:
                    cwe, cat = "CWE-295", "improper_cert_validation"
                out.append(
                    {
                        "candidate_id": f["candidate_id"],
                        "cwe": cwe,
                        "alternatives": [],
                        "root_cause_category": cat,
                        "rationale": "Mapped from verified root cause.",
                    }
                )
            return json.dumps({"classifications": out})

        raise AssertionError(f"Unexpected role: {role}")

    out_dir = tmp_path / "out_run"
    summary = run_detection(
        repo_path=repo,
        output_dir=out_dir,
        budget=RunBudget(max_requests=40, max_focuses=6, max_turns_per_focus=3, max_retained_candidates=3, reserve_critic_requests=10),
        mock_responder=mock_llm,
    )
    assert summary["version"] == "17.0.0"
    assert summary["stop_reason"] == "COMPLETE"
    assert summary["candidates_submitted"] == 4
    assert summary["candidates_rejected_by_critic"] == 1  # safeDownload rejected after Judge read GuardHelper!
    assert summary["candidates_retained"] == 3
    assert summary["iris_path_candidates"] == 2  # CWE-22 + CWE-89
    assert summary["non_path_candidates"] == 1  # CWE-295 API_MISUSE preserved separately!
    assert set(summary["detected_cwes"]) == {"CWE-22", "CWE-89", "CWE-295"}
    assert judge_calls["n"] >= 4  # Pre-sliced guards let Judge resolve safeDownload cleanly!
    assert max_auditor_history["len"] >= 4  # True stateful multi-turn with selective folding!
    assert verify_freeze_manifest(out_dir)
    assert (out_dir / "checkpoints" / "stage1_recon.json").is_file()
    assert (out_dir / "checkpoints" / "stage2_explored.json").is_file()
    assert (out_dir / "checkpoints" / "stage3a_judged.json").is_file()
    assert (out_dir / "checkpoints" / "stage4a_closed.json").is_file()
    assert (out_dir / "checkpoints" / "stage3b_synthesized.json").is_file()

    # Layered Stage Resume (`--from-stage 3b` and `--from-stage 4a`): zero upstream Explorer/Judge LLM calls!
    called_3b: list[str] = []

    def mock_3b_only(role: str, ctx: dict, sys_p: str) -> str:
        called_3b.append(role)
        assert role in {"portfolio_synthesizer", "classifier"}, f"Unexpected upstream role in 3b resume: {role}"
        return mock_llm(role, ctx, sys_p)

    out_3b = tmp_path / "out_resumed_3b"
    sum_3b = run_detection(
        repo_path=repo,
        output_dir=out_3b,
        budget=RunBudget(max_requests=40, max_focuses=6, max_turns_per_focus=3, max_retained_candidates=3, reserve_critic_requests=10),
        from_stage="3b",
        upstream_case_dir=out_dir,
        mock_responder=mock_3b_only,
    )
    assert sum_3b["stop_reason"] == "COMPLETE"
    assert sum_3b["resumed_from_stage"] == "3b"
    assert sum_3b["candidates_retained"] == 3
    assert set(sum_3b["detected_cwes"]) == {"CWE-22", "CWE-89", "CWE-295"}
    assert sum_3b["stage_delta_accounting"]["requests"] == 2
    assert sum_3b["accounting"]["requests"] == summary["accounting"]["requests"]
    assert verify_freeze_manifest(out_3b)

    # Tampering breaks freeze check
    (out_dir / "run_summary.json").write_text('{"tampered": true}\n', encoding="utf-8")
    assert not verify_freeze_manifest(out_dir)


def test_zero_leakage_detector_never_imports_evaluator() -> None:
    detector_modules = [
        "models.py",
        "llm_client.py",
        "repo_index.py",
        "static_engine.py",
        "slicer.py",
        "memory.py",
        "spec_agent.py",
        "explorer_agent.py",
        "critic_agent.py",
        "seed_scanner.py",
        "rescan_planner.py",
        "case_auditor.py",
        "proof_obligations.py",
        "surface_topology.py",
        "path_closure.py",
        "portfolio_converger.py",
        "judge_agent.py",
        "cwe_classifier.py",
        "pipeline.py",
    ]
    for name in detector_modules:
        tree = ast.parse((SRC / "open_r2" / name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and "evaluator" in node.module:
                raise AssertionError(f"Detector module {name} must not import evaluator!")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if "evaluator" in alias.name:
                        raise AssertionError(f"Detector module {name} must not import evaluator!")


def test_cwe_zero_padding_normalization() -> None:
    from open_r2.evaluator import _cwe_num

    assert _cwe_num("CWE-022") == _cwe_num("CWE-22") == 22
    assert _cwe_num("CWE-094") == _cwe_num("CWE-94") == 94
    assert _cwe_num("CWE-OTHER") is None


def test_api_key_env_supports_both_openlux_and_legacy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from open_r2.llm_client import BudgetedLLMClient

    monkeypatch.delenv("OPENLUX_API_KEY", raising=False)
    monkeypatch.setenv("WORK1_AGENT_API_KEY", "legacy-dummy")
    c1 = BudgetedLLMClient(ledger_path=tmp_path / "l1.jsonl", budget=RunBudget())
    assert c1.api_key == "legacy-dummy"

    monkeypatch.setenv("OPENLUX_API_KEY", "openlux-dummy")
    c2 = BudgetedLLMClient(ledger_path=tmp_path / "l2.jsonl", budget=RunBudget())
    assert c2.api_key == "openlux-dummy"


def test_classifier_batching_and_mitre_hierarchy(tmp_path: Path) -> None:
    from open_r2.cwe_classifier import classify_retained
    from open_r2.evaluator import _cwe_hierarchy_matches
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.models import CandidateFinding

    cands = {
        f"cand-{i}": CandidateFinding(
            candidate_id=f"cand-{i}",
            title=f"Finding {i}",
            mechanism_type="DATAFLOW",
            security_property="prop",
            input_reason="in",
            effect_reason="eff",
            guard_analysis="none",
            conditions=["c"],
            uncertainties=[],
            ordered_nodes=[{"repository_relative_path": "A.java", "start_line": i + 1, "role": "SINK", "expression": "x"}],
            evidence_refs=["src-1"],
            focus_method_id="m-1",
            critic_verdict="RETAIN",
        )
        for i in range(7)
    }
    batches_seen = []

    def mock_cls(role: str, ctx: dict, _prompt: str) -> str:
        assert role == "classifier"
        batches_seen.append(len(ctx["findings"]))
        return json.dumps(
            {
                "classifications": [
                    {
                        "candidate_id": f["candidate_id"],
                        "cwe": "CWE-917",
                        "alternatives": ["CWE-94"],
                        "root_cause_category": "el_injection",
                        "rationale": "SpEL evaluation",
                    }
                    for f in ctx["findings"]
                ]
            }
        )

    client = BudgetedLLMClient(ledger_path=tmp_path / "cls.jsonl", budget=RunBudget(), mock_responder=mock_cls)
    res = classify_retained(cands, client, batch_size=5)
    assert batches_seen == [5, 2]
    assert len(res) == 7
    assert all(c.cwe == "CWE-917" for c in cands.values())
    assert _cwe_hierarchy_matches("CWE-917", "CWE-094")
    assert not _cwe_hierarchy_matches("CWE-079", "CWE-089")


def test_v3_auto_read_and_same_sink_deduplication(tmp_path: Path) -> None:
    from open_r2.critic_agent import CriticAgent
    from open_r2.explorer_agent import ExplorerAgent
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.memory import AgentMemory
    from open_r2.models import CandidateFinding, ProjectSpec

    repo = _make_sample_repo(tmp_path)
    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    client = BudgetedLLMClient(ledger_path=tmp_path / "exp.jsonl", budget=RunBudget(), mock_responder=lambda *a: "{}")
    explorer = ExplorerAgent(idx, sg, client, AgentMemory(), RunBudget(), ProjectSpec())
    res, wins = explorer._execute_action({"action": "resolve_method", "query": "GuardHelper.isSafeName"})
    assert len(wins) == 1 and "isSafeName" in wins[0].source
    assert len(res["auto_read"]) == 1

    # Same-sink deduplication & confidence Top-K retention
    def mk(cid: str, sink_id: str, conf: str, sev: str, steps: int) -> CandidateFinding:
        nodes = [
            {"repository_relative_path": "A.java", "start_line": i + 1, "entity_id": sink_id, "role": "SINK", "expression": "x"}
            for i in range(steps)
        ]
        return CandidateFinding(
            candidate_id=cid,
            title=cid,
            mechanism_type="DATAFLOW",
            security_property="p",
            input_reason="i",
            effect_reason="e",
            guard_analysis="g",
            conditions=["c"],
            uncertainties=[],
            ordered_nodes=nodes,
            evidence_refs=["src-1"],
            focus_method_id="m-1",
            critic_verdict="RETAIN",
            critic_confidence=conf,
            critic_severity=sev,
        )

    cands = {
        "c1": mk("c1", "sink-A", "HIGH", "CRITICAL", 4),
        "c2": mk("c2", "sink-A", "MEDIUM", "HIGH", 2),  # duplicate of sink-A
        "c3": mk("c3", "sink-B", "HIGH", "HIGH", 3),
        "c4": mk("c4", "sink-C", "LOW", "LOW", 2),      # low-confidence pruned
    }
    pruned = CriticAgent.deduplicate_and_rank(cands, max_retained=4)
    assert pruned["c2"] in {"SAME_SINK_DUPLICATE", "SAME_CLUSTER_DUPLICATE"}
    assert pruned["c4"] == "LOW_QUALITY_PRUNED"
    assert cands["c1"].critic_verdict == "RETAIN"
    assert cands["c3"].critic_verdict == "RETAIN"


def test_v32_global_triage_clustering_and_primary_gating() -> None:
    from open_r2.critic_agent import CriticAgent
    from open_r2.models import CandidateFinding

    def mk(
        cid: str,
        sink_id: str,
        tier: str,
        cluster: str,
        rank: int,
        sev: str = "HIGH",
        expl: str = "DIRECT",
        status: str = "CONFIRMED",
        src_id: str | None = None,
    ) -> CandidateFinding:
        nodes = [
            {"repository_relative_path": f"{src_id or sink_id}.java", "start_line": 10, "entity_id": src_id or sink_id, "role": "SOURCE", "expression": "a"},
            {"repository_relative_path": f"{sink_id}.java", "start_line": 20, "entity_id": sink_id, "role": "SINK", "expression": "b"},
        ]
        return CandidateFinding(
            candidate_id=cid,
            title=cid,
            mechanism_type="DATAFLOW",
            security_property="p",
            input_reason="i",
            effect_reason="e",
            guard_analysis="g",
            conditions=["c"],
            uncertainties=[],
            ordered_nodes=nodes,
            evidence_refs=["src-1"],
            focus_method_id="m-1",
            critic_verdict="RETAIN",
            critic_status=status,
            critic_impact_tier="HIGH_IMPACT",
            critic_confidence="HIGH",
            critic_severity=sev,
            critic_exploitability=expl,
            triage_tier=tier,
            triage_cluster=cluster,
            triage_rank=rank,
        )

    # v6.0: Within a confirmed cluster, distinct entry->sink paths ARE preserved (not self-killed!),
    # while SECONDARY/DROP/LOW_IMPACT clusters are pruned cleanly.
    cands = {
        "c1": mk("c1", "sink-A", "PRIMARY", "cluster-1", 1, sev="CRITICAL", expl="DIRECT", src_id="entry-1"),
        "c2": mk("c2", "sink-A", "PRIMARY", "cluster-1", 2, sev="HIGH", expl="DIRECT", src_id="entry-2"),  # distinct entry into same cluster!
        "c2_dup": mk("c2_dup", "sink-A", "PRIMARY", "cluster-1", 3, sev="HIGH", expl="DIRECT", src_id="entry-1"),  # exact dup endpoint pair
        "c3": mk("c3", "sink-C", "SECONDARY", "cluster-2", 4, sev="MEDIUM", expl="CONDITIONAL", status="LIKELY"),
        "c4": mk("c4", "sink-D", "DROP", "cluster-3", 5, sev="LOW", expl="SPECULATIVE", status="LIKELY"),
    }
    pruned = CriticAgent.deduplicate_and_rank(cands, max_retained=3, max_paths_per_cluster=3)
    assert cands["c1"].critic_verdict == "RETAIN"
    assert cands["c2"].critic_verdict == "RETAIN"
    assert pruned["c2_dup"] == "SAME_CLUSTER_DUPLICATE"
    assert pruned["c3"] == "SECONDARY_TIER_PRUNED"
    assert pruned["c4"] == "LOW_QUALITY_PRUNED"

    # v6.0: NO safety-floor garbage emission when ONLY low-impact/speculative candidates exist!
    junk = mk("j1", "sink-J", "PRIMARY", "cl-j", 1, sev="LOW", expl="SPECULATIVE", status="LIKELY")
    pruned_junk = CriticAgent.deduplicate_and_rank({"j1": junk}, max_retained=3)
    assert junk.critic_verdict == "REJECT"
    assert pruned_junk["j1"] == "LOW_QUALITY_PRUNED"

    # v6.0: Strong CONFIRMED HIGH-conf PRIMARY winner drops subordinate LIKELY cluster (protecting Avg FDR!)
    # while allowing up to 3 genuinely CONFIRMED HIGH-impact clusters (protecting Detected!).
    w1 = mk("w1", "sink-W1", "PRIMARY", "cl-1", 1, sev="CRITICAL", status="CONFIRMED")
    w2 = mk("w2", "sink-W2", "PRIMARY", "cl-2", 2, sev="CRITICAL", status="CONFIRMED")
    w3 = mk("w3", "sink-W3", "PRIMARY", "cl-3", 3, sev="HIGH", status="CONFIRMED")
    weak = mk("w4", "sink-W4", "PRIMARY", "cl-4", 4, sev="HIGH", status="LIKELY")
    pruned_conf = CriticAgent.deduplicate_and_rank({"w1": w1, "w2": w2, "w3": w3, "w4": weak}, max_retained=3)
    assert w1.critic_verdict == "RETAIN"
    assert w2.critic_verdict == "RETAIN"
    assert w3.critic_verdict == "RETAIN"
    assert pruned_conf["w4"] == "SECONDARY_TIER_PRUNED"

    # Subsumed 1-method leaf in same cluster is collapsed in favor of interprocedural path covering same sink
    leaf = mk("leaf", "sink-X", "PRIMARY", "cl-same", 1, sev="CRITICAL")
    inter = mk("inter", "sink-X", "DROP", "cl-same", 5, sev="HIGH", src_id="entry-A")
    pruned4 = CriticAgent.deduplicate_and_rank({"leaf": leaf, "inter": inter}, max_retained=3)
    assert inter.critic_verdict == "RETAIN"
    assert pruned4["leaf"] == "SAME_CLUSTER_DUPLICATE"

    # SAME_SINK_DUPLICATE inspects actual role=="SINK" node, NOT shared trailing propagation caller
    s_a = mk("s_a", "sink-A", "PRIMARY", "cl-a", 1, sev="CRITICAL")
    s_a.ordered_nodes.append({"repository_relative_path": "Caller.java", "start_line": 99, "entity_id": "caller-1", "role": "PROPAGATION", "expression": "callA"})
    s_b = mk("s_b", "sink-B", "PRIMARY", "cl-b", 2, sev="CRITICAL")
    s_b.ordered_nodes.append({"repository_relative_path": "Caller.java", "start_line": 99, "entity_id": "caller-1", "role": "PROPAGATION", "expression": "callB"})
    pruned6 = CriticAgent.deduplicate_and_rank({"s_a": s_a, "s_b": s_b}, max_retained=3)
    assert s_a.critic_verdict == "RETAIN"
    assert s_b.critic_verdict == "RETAIN"
    assert not pruned6

    # v6.1 invariants:
    # 1. CRITICAL HIGH_IMPACT finding is never evicted by a HIGH CONFIRMED finding via SECONDARY_TIER_PRUNED
    hi_conf = mk("hi1", "sink-H1", "PRIMARY", "cl-h", 1, sev="HIGH", status="CONFIRMED")
    crit_sec = mk("cr1", "sink-C1", "SECONDARY", "cl-c", 2, sev="CRITICAL", status="LIKELY")
    crit_sec.critic_confidence = "MEDIUM"
    pruned7 = CriticAgent.deduplicate_and_rank({"hi1": hi_conf, "cr1": crit_sec}, max_retained=3)
    assert hi_conf.critic_verdict == "RETAIN"
    assert crit_sec.critic_verdict == "RETAIN"
    assert not pruned7

    # 2. Multiple findings in the SAME file & mechanism share 1 cluster slot instead of evicting another class!
    m1 = mk("m1", "m1", "PRIMARY", "cl-m1", 1, sev="CRITICAL", src_id="e1")
    m2 = mk("m2", "m2", "PRIMARY", "cl-m2", 2, sev="CRITICAL", src_id="e2")
    m3 = mk("m3", "m3", "PRIMARY", "cl-m3", 3, sev="CRITICAL", src_id="e3")
    for mx in (m1, m2, m3):
        mx.ordered_nodes[1]["repository_relative_path"] = "SameMeta.java"
    other = mk("oth", "sink-O", "PRIMARY", "cl-o", 4, sev="HIGH", status="CONFIRMED")
    pruned8 = CriticAgent.deduplicate_and_rank({"m1": m1, "m2": m2, "m3": m3, "oth": other}, max_retained=3, max_paths_per_cluster=3)
    assert other.critic_verdict == "RETAIN"
    assert m1.critic_verdict == "RETAIN"
    assert not pruned8


def test_v6_verified_entry_expansion_and_sink_role_preservation(tmp_path: Path) -> None:
    from open_r2.critic_agent import CriticAgent
    from open_r2.explorer_agent import ExplorerAgent
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.memory import AgentMemory
    from open_r2.models import CandidateFinding, ProjectSpec

    repo = tmp_path / "exp_repo"
    (repo / "src/main/java/com/demo").mkdir(parents=True)
    (repo / "src/main/java/com/demo/Service.java").write_text(
        """package com.demo;
import java.nio.file.Files;
import java.nio.file.Paths;
public class Service {
    public byte[] entryOne(String p) throws Exception {
        return readInternal(p);
    }
    public byte[] entryTwo(String p) throws Exception {
        return readInternal(p);
    }
    byte[] readInternal(String p) throws Exception {
        return Files.readAllBytes(Paths.get(p));
    }
}
""",
        encoding="utf-8",
    )
    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    by_name = {m.simple_name: m.method_id for m in idx.production_methods.values()}
    w_int = idx.read_method(by_name["readInternal"])
    w_e1 = idx.read_method(by_name["entryOne"])

    # 1. Explorer preserves explicit SINK even if a PROPAGATION node trails
    client_noop = BudgetedLLMClient(ledger_path=tmp_path / "e.jsonl", budget=RunBudget(), mock_responder=lambda *a: "{}")
    exp = ExplorerAgent(idx, sg, client_noop, AgentMemory(), RunBudget(), ProjectSpec())
    cid = exp._admit_finding(
        {
            "title": "Internal path traversal",
            "mechanism_type": "DATAFLOW",
            "security_property": "confinement",
            "input_reason": "p is untrusted",
            "effect_reason": "arbitrary file read",
            "guard_analysis": "none",
            "steps": [
                {"evidence_id": w_int.evidence_id, "line": 11, "role": "SOURCE"},
                {"evidence_id": w_int.evidence_id, "line": 12, "role": "SINK"},
                {"evidence_id": w_e1.evidence_id, "line": 6, "role": "PROPAGATION"},
            ],
        },
        by_name["readInternal"],
        {w_int.evidence_id, w_e1.evidence_id},
    )
    assert cid is not None
    assert exp.candidates[cid].ordered_nodes[1]["role"] == "SINK"
    assert exp.candidates[cid].ordered_nodes[2]["role"] == "PROPAGATION"

    # 2. Stage 3C upgrades leaf finding in-place and adds 2nd verified entry path
    leaf = CandidateFinding(
        candidate_id="cand-leaf",
        title="Arbitrary file read in readInternal",
        mechanism_type="DATAFLOW",
        security_property="confinement",
        input_reason="p is caller-controlled",
        effect_reason="Files.readAllBytes",
        guard_analysis="none",
        conditions=["caller passes ../"],
        uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": w_int.file, "start_line": 11, "end_line": 11, "role": "SOURCE", "expression": "byte[] readInternal(String p)", "evidence_id": w_int.evidence_id, "entity_id": by_name["readInternal"]},
            {"repository_relative_path": w_int.file, "start_line": 12, "end_line": 12, "role": "SINK", "expression": "return Files.readAllBytes(Paths.get(p));", "evidence_id": w_int.evidence_id, "entity_id": by_name["readInternal"]},
        ],
        evidence_refs=[w_int.evidence_id],
        focus_method_id=by_name["readInternal"],
        critic_verdict="RETAIN",
        critic_status="CONFIRMED",
        critic_confidence="HIGH",
        critic_severity="CRITICAL",
        triage_cluster="cluster-fs",
    )

    def mock_expander(role: str, ctx: dict, _prompt: str) -> str:
        assert role == "entry_expander"
        f0 = ctx["findings"][0]
        return json.dumps(
            {
                "expansions": [
                    {
                        "candidate_id": f0["candidate_id"],
                        "confirmed_callers": [
                            {"caller_id": cc["caller_id"], "evidence_id": cc["evidence_id"], "call_line": cc["call_line"], "reason": "Direct public pass-through."}
                            for cc in f0["candidate_callers"]
                        ],
                    }
                ]
            }
        )

    client_exp = BudgetedLLMClient(ledger_path=tmp_path / "exp3c.jsonl", budget=RunBudget(), mock_responder=mock_expander)
    critic = CriticAgent(idx, sg, client_exp, RunBudget())
    cands = {"cand-leaf": leaf}
    stats = critic.expand_confirmed_entry_paths(cands, max_paths_per_cluster=3)
    assert stats["upgraded_leaves"] == 1
    assert stats["expanded_paths"] == 1
    assert len(cands) == 2
    assert len({n["entity_id"] for n in leaf.ordered_nodes}) == 2


def test_v6_concurrent_batch_workers_freeze_and_order(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib.util

    run_py = ROOT / "run.py"
    spec = importlib.util.spec_from_file_location("open_r2_cli_test", run_py)
    assert spec and spec.loader
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)

    repo = _make_sample_repo(tmp_path)
    cfg_path = tmp_path / "batch5.json"
    out_root = tmp_path / "out_batch"
    case_ids = ["P1", "P2", "P3", "P4", "P5"]
    cfg_path.write_text(
        json.dumps({"cases": {cid: {"source_path": str(repo)} for cid in case_ids}}),
        encoding="utf-8",
    )

    def fake_run_detection(**kwargs):
        out_dir = Path(kwargs["output_dir"])
        out_dir.mkdir(parents=True, exist_ok=True)
        summary = {
            "engine": "open_r2",
            "version": "6.0.0",
            "stop_reason": "COMPLETE",
            "wall_seconds": 0.01,
            "accounting": {"requests": 1, "total_tokens": 100},
            "candidates_retained": 1,
            "detected_cwes": ["CWE-22"],
        }
        (out_dir / "run_summary.json").write_text(json.dumps(summary), encoding="utf-8")
        from open_r2.pipeline import write_freeze_manifest
        write_freeze_manifest(out_dir)
        return summary

    monkeypatch.setattr(cli, "run_detection", fake_run_detection)
    rc = cli.main(["batch", "--config", str(cfg_path), "--output-root", str(out_root), "--workers", "5"])
    assert rc == 0
    summary = json.loads((out_root / "batch_summary.json").read_text(encoding="utf-8"))
    assert summary["workers"] == 5
    assert [r["case"] for r in summary["results"]] == case_ids
    for cid in case_ids:
        assert verify_freeze_manifest(out_root / cid)


def test_v7_type_references_wiring_recovery_and_judge_gating(tmp_path: Path) -> None:
    from open_r2.judge_agent import AdversarialJudgeAgent
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.models import CandidateFinding

    repo = tmp_path / "wiring_repo"
    (repo / "src/main/java/com/demo").mkdir(parents=True)
    (repo / "src/main/java/com/demo/Lookup.java").write_text(
        """package com.demo;
public interface Lookup {
    String lookup(String key);
}
""",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/demo/ScriptLookup.java").write_text(
        """package com.demo;
import javax.script.ScriptEngineManager;
public class ScriptLookup implements Lookup {
    public static final ScriptLookup INSTANCE = new ScriptLookup();
    public String lookup(String key) {
        try {
            return String.valueOf(new ScriptEngineManager().getEngineByName("js").eval(key));
        } catch (Exception e) {
            return null;
        }
    }
}
""",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/demo/DefaultRegistry.java").write_text(
        """package com.demo;
import java.util.HashMap;
import java.util.Map;
public class DefaultRegistry {
    public static final Lookup DEFAULT_SCRIPT = ScriptLookup.INSTANCE;
    public static Map<String, Lookup> createDefaults() {
        Map<String, Lookup> map = new HashMap<>();
        map.put("script", ScriptLookup.INSTANCE);
        return map;
    }
}
""",
        encoding="utf-8",
    )
    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    by_qname = {m.qualified_name.split(".")[-2] + "." + m.simple_name: m.method_id for m in idx.production_methods.values()}
    script_lookup_id = by_qname["ScriptLookup.lookup"]
    create_defaults_id = by_qname["DefaultRegistry.createDefaults"]

    # 1. read_file_window reads arbitrary Java file lines cleanly
    fw = idx.read_file_window("src/main/java/com/demo/DefaultRegistry.java", 1, 12)
    assert "ScriptLookup.INSTANCE" in fw.source

    # 2. find_type_references + find_upstream_callers_and_wirings recover virtual-dispatch factory registration!
    refs = idx.find_type_references("ScriptLookup", exclude_file="src/main/java/com/demo/ScriptLookup.java")
    assert any(r["file"].endswith("DefaultRegistry.java") for r in refs)
    wirings = sg.find_upstream_callers_and_wirings([script_lookup_id], limit=6)
    assert any(w["caller_id"] == create_defaults_id and w["edge_kind"] == "TYPE_FACTORY_WIRING" for w in wirings)

    # 3. AdversarialJudgeAgent rejects candidates that fail strict exploit_sketch / guard_verdict bar
    w_script = idx.read_method(script_lookup_id)
    c_good = CandidateFinding(
        candidate_id="cand-good",
        title="Default script lookup evaluates untrusted expression",
        mechanism_type="DATAFLOW",
        security_property="Untrusted input must not execute scripts",
        input_reason="key parameter",
        effect_reason="ScriptEngine.eval RCE",
        guard_analysis="None",
        exploit_sketch="Pass key='java.lang.Runtime.getRuntime().exec(\"id\")' via default script lookup.",
        conditions=["Caller interpolates untrusted string"],
        uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": w_script.file, "start_line": 5, "end_line": 5, "role": "SOURCE", "expression": "public String lookup(String key) {", "evidence_id": w_script.evidence_id, "entity_id": script_lookup_id},
            {"repository_relative_path": w_script.file, "start_line": 7, "end_line": 7, "role": "SINK", "expression": "return String.valueOf(new ScriptEngineManager().getEngineByName(\"js\").eval(key));", "evidence_id": w_script.evidence_id, "entity_id": script_lookup_id},
        ],
        evidence_refs=[w_script.evidence_id],
        focus_method_id=script_lookup_id,
    )
    c_weak = CandidateFinding(
        candidate_id="cand-weak",
        title="Weak unverified claim",
        mechanism_type="DATAFLOW",
        security_property="p",
        input_reason="i",
        effect_reason="e",
        guard_analysis="unknown",
        conditions=[],
        uncertainties=[],
        ordered_nodes=list(c_good.ordered_nodes),
        evidence_refs=[w_script.evidence_id],
        focus_method_id=script_lookup_id,
    )

    def mock_judge(role: str, ctx: dict, _sys: str) -> str:
        if role == "judge":
            cid = json.loads(ctx["_messages"][1]["content"])["candidate"]["candidate_id"]
            if cid == "cand-good":
                return json.dumps(
                    {
                        "verdict": "CONFIRMED_VULN",
                        "guard_verdict": "NO_GUARD",
                        "impact_tier": "HIGH_IMPACT",
                        "severity": "CRITICAL",
                        "confidence": "HIGH",
                        "exploitability": "DIRECT",
                        "root_cause_group": "default_script_lookup_rce",
                        "exploit_sketch": "key='java.lang.Runtime.getRuntime().exec(\"id\")' runs in ScriptEngine.eval.",
                        "reason": "Confirmed RCE via ScriptEngineManager.",
                        "evidence_refs": [w_script.evidence_id],
                        "actions": [],
                    }
                )
            # Even if LLM says CONFIRMED_VULN, guard_verdict=UNVERIFIED must be REJECTED!
            return json.dumps(
                {
                    "verdict": "CONFIRMED_VULN",
                    "guard_verdict": "UNVERIFIED",
                    "impact_tier": "HIGH_IMPACT",
                    "severity": "HIGH",
                    "confidence": "HIGH",
                    "exploitability": "DIRECT",
                    "exploit_sketch": "some payload",
                    "reason": "Unverified guard.",
                    "evidence_refs": [w_script.evidence_id],
                    "actions": [],
                }
            )
        if role == "entry_expander":
            f0 = ctx["findings"][0]
            return json.dumps(
                {
                    "expansions": [
                        {
                            "candidate_id": f0["candidate_id"],
                            "confirmed_callers": [
                                {"caller_id": cc["caller_id"], "evidence_id": cc["evidence_id"], "call_line": cc["call_line"], "reason": "Registers ScriptLookup in default map."}
                                for cc in f0["candidate_callers"]
                            ],
                        }
                    ]
                }
            )
        raise AssertionError(f"Unexpected role: {role}")

    client = BudgetedLLMClient(ledger_path=tmp_path / "j.jsonl", budget=RunBudget(), mock_responder=mock_judge)
    judge = AdversarialJudgeAgent(idx, sg, client, RunBudget())
    cands = {"cand-good": c_good, "cand-weak": c_weak}
    judge.judge_all(cands)
    assert c_good.critic_verdict == "RETAIN" and c_good.critic_status == "CONFIRMED"
    assert c_weak.critic_verdict == "REJECT"  # UNVERIFIED guard strictly blocked!
    judge.consolidate_confirmed(cands, max_retained_clusters=4, max_paths_per_cluster=4)
    stats = judge.expand_confirmed_entry_and_wiring_paths(cands, max_paths_per_cluster=4)
    assert stats["upgraded_leaves"] == 1
    assert any(n["entity_id"] == create_defaults_id for n in c_good.ordered_nodes)


def test_v8_window_folding_and_resolve_implementations(tmp_path: Path) -> None:
    from open_r2.llm_client import BudgetedLLMClient, _fold_old_turn_content

    # 1. Historical source-window folding compresses bulky raw source (>1200 chars) while preserving evidence_id
    big_src = "\n".join(f"{i:>5} | int x{i} = {i}; // padding comment to exceed compact slice threshold" for i in range(1, 50))
    raw_turn = json.dumps(
        {
            "turn": 1,
            "initial_source_windows": [
                {"evidence_id": "src-abc123", "file": "A.java", "start_line": 1, "end_line": 50, "source": big_src}
            ],
        }
    )
    folded = _fold_old_turn_content(raw_turn)
    assert len(folded) < len(raw_turn) // 2
    assert "src-abc123" in folded
    assert "folded previously read source" in folded

    # Verify call_messages_json folds old bulky turns for case_auditor, but NEVER folds for judge!
    seen_payloads: list[list[dict[str, str]]] = []

    def mock_chat(_role: str, ctx: dict, _sys: str) -> str:
        seen_payloads.append(ctx["_messages"])
        return json.dumps({"ok": True})

    client = BudgetedLLMClient(ledger_path=tmp_path / "fold.jsonl", budget=RunBudget(), mock_responder=mock_chat)
    msgs = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": raw_turn},
        {"role": "assistant", "content": '{"thought": "t1"}'},
        {"role": "user", "content": raw_turn},
        {"role": "assistant", "content": '{"thought": "t2"}'},
        {"role": "user", "content": raw_turn},
    ]
    client.call_messages_json("case_auditor", msgs)
    sent = seen_payloads[0]
    assert "int x49 = 49;" in sent[1]["content"]  # Turn-1 primary method (<=6500 chars) preserved verbatim!
    assert "folded previously read source" in sent[3]["content"]  # older bulky intermediate turn folded
    assert "int x49 = 49;" in sent[5]["content"]  # most-recent user turn verbatim

    client.call_messages_json("judge", msgs)
    sent_judge = seen_payloads[1]
    assert "int x49 = 49;" in sent_judge[1]["content"]  # Judge Turn-1 evidence NEVER folded!

    # 2. StaticGraph.resolve_implementations resolves interface -> concrete impl via overrides & AST fallback
    repo = tmp_path / "impl_repo"
    (repo / "src/main/java/com/demo").mkdir(parents=True)
    (repo / "src/main/java/com/demo/Handler.java").write_text(
        "package com.demo;\npublic interface Handler {\n    String handle(String x);\n}\n",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/demo/RealHandler.java").write_text(
        "package com.demo;\npublic class RealHandler implements Handler {\n    public String handle(String x) {\n        String y = x.trim();\n        return y;\n    }\n}\n",
        encoding="utf-8",
    )
    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    by_q = {m.qualified_name.split(".")[-2] + "." + m.simple_name: m.method_id for m in idx.production_methods.values()}
    impls = sg.resolve_implementations(by_q["Handler.handle"])
    assert any(m.method_id == by_q["RealHandler.handle"] for m in impls)


def test_v9_gats_program_slicing_compression_and_guard_inlining(tmp_path: Path) -> None:
    from open_r2.explorer_agent import _extract_exact_line
    from open_r2.slicer import GuardAugmentedThinSlicer

    repo = tmp_path / "slice_repo"
    (repo / "src/main/java/com/demo").mkdir(parents=True)
    noise_lines = "\n".join(f'        int metric{i} = {i} * 2; System.out.println("noise " + metric{i});' for i in range(1, 45))
    (repo / "src/main/java/com/demo/BigService.java").write_text(
        f"""package com.demo;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

public class BigService {{
    public byte[] handleDownload(String userPath) throws Exception {{
        String normalized = userPath.trim();
        if (!PathGuard.isAllowed(normalized)) {{
            throw new SecurityException("blocked");
        }}
{noise_lines}
        Path p = Paths.get("/srv/data").resolve(normalized);
        return Files.readAllBytes(p);
    }}

    public byte[] constantDownload() throws Exception {{
        return Files.readAllBytes(Paths.get("/srv/static/readme.txt"));
    }}
}}
""",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/demo/PathGuard.java").write_text(
        """package com.demo;
public class PathGuard {
    public static boolean isAllowed(String name) {
        return name != null && !name.contains("..");
    }
}
""",
        encoding="utf-8",
    )
    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    slicer = GuardAugmentedThinSlicer(idx, sg)
    by_name = {m.simple_name: m.method_id for m in idx.production_methods.values()}

    rec = idx.production_methods[by_name["handleDownload"]]
    sink_line = next(c["line"] for c in rec.calls if c["name"] == "readAllBytes")
    # 1a. Compact primary method (<=200L) is delivered verbatim (0 gaps!) with PathGuard auto-inlined
    bundle = slicer.build_slice_bundle(
        method_id=rec.method_id,
        criterion_line=sink_line,
        origin="TEST",
        theme="theme_a_path_resource",
        security_question="Does PathGuard block traversal?",
    )
    assert "non-dependent lines omitted" not in bundle.primary_slice.window.source
    # 1b. Thin slicing (used on >200L giant methods) achieves >=60% compression while preserving guard + flow + sink!
    thin = slicer.slice_method(rec.method_id, [sink_line], max_lines=44, preserve_full_under=20)
    assert thin.compression_ratio >= 0.60
    assert "PathGuard.isAllowed" in thin.window.source
    assert "Files.readAllBytes" in thin.window.source
    assert "noise 20" not in thin.window.source
    src = thin.window.source
    assert "String normalized = userPath.trim();" in src
    assert "PathGuard.isAllowed(normalized)" in src
    assert "Files.readAllBytes(p)" in src
    assert "non-dependent lines omitted" in src
    # 2. Exact line extraction works seamlessly on BOTH verbatim and sliced windows (`slc-...`)
    assert "Files.readAllBytes" in _extract_exact_line(thin.window, sink_line, sink_line)
    assert "Files.readAllBytes" in _extract_exact_line(bundle.primary_slice.window, sink_line, sink_line)
    # 3. Auto-inlines the invoked in-repo guard slice (`PathGuard.isAllowed`)!
    assert any(gs.method_id == by_name["isAllowed"] for gs in bundle.guard_slices)


def test_v5_sarif_native_alerts_and_static_support(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    sarif = tmp_path / "codeql.sarif"
    sarif.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "results": [
                            {
                                "ruleId": "java/path-injection",
                                "message": {"text": "Path traversal"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "src/main/java/com/demo/FileController.java"},
                                            "region": {"startLine": 11},
                                        }
                                    }
                                ],
                            }
                        ]
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    sg.load_native_alerts(sarif)
    assert sg.stats["native_alerts"] == 1
    dl = next(m for m in idx.production_methods.values() if m.simple_name == "download")
    sv = sg.verify_candidate_static_support([{"entity_id": dl.method_id}])
    assert sv["status"] == "CODEQL_TAINT_CONFIRMED"
    assert sv["native_alert_hit"] is True


def test_v31_spec_interleaved_merge(tmp_path: Path) -> None:
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.spec_agent import SpecTriageAgent

    repo = _make_sample_repo(tmp_path)
    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    by_name = {m.simple_name: m.method_id for m in idx.production_methods.values()}

    # Mock Spec Agent returning only 2 leads; deterministic static high-surface leads must interleave cleanly
    def mock_spec(*_a) -> str:
        return json.dumps(
            {
                "project_summary": "Demo",
                "framework_hints": [],
                "custom_sources": [],
                "custom_sinks": [],
                "custom_guards": [],
                "trust_boundaries": [],
                "focus_leads": [
                    {"method_id": by_name["download"], "priority": 10, "security_question": "q1"},
                    {"method_id": by_name["safeDownload"], "priority": 9, "security_question": "q2"},
                ],
            }
        )

    client = BudgetedLLMClient(ledger_path=tmp_path / "spec.jsonl", budget=RunBudget(), mock_responder=mock_spec)
    _spec, leads = SpecTriageAgent(idx, sg, client).run(max_focuses=6)
    origins = [x["origin"] for x in leads]
    assert origins[0] == "SPEC_AGENT"
    assert origins[1] == "SPEC_AGENT"
    assert "STATIC_SURFACE_INTERLEAVED" in origins
    assert by_name["findUser"] in {x["method_id"] for x in leads}


def test_v121_structural_entrypoint_multiturn_and_consolidation_fix(tmp_path: Path) -> None:
    from open_r2.case_auditor import StatefulCaseAuditor
    from open_r2.judge_agent import AdversarialJudgeAgent
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.memory import AgentMemory
    from open_r2.models import CandidateFinding, ProjectSpec
    from open_r2.seed_scanner import ThematicSeedScanner
    from open_r2.slicer import GuardAugmentedThinSlicer

    repo = tmp_path / "app_repo"
    (repo / "src/main/java/com/app").mkdir(parents=True)
    (repo / "src/main/java/com/app/UserController.java").write_text(
        """package com.app;
public class UserController {
    @RequestMapping("/save")
    public String save(HttpServletRequest req) {
        String name = req.getParameter("name");
        if (!NameValidator.isValid(name)) {
            return "bad";
        }
        String html = "<div>" + name + "</div>";
        return html;
    }
    @RequestMapping("/other")
    public String other(HttpServletRequest req) {
        String x = req.getParameter("x");
        if (!NameValidator.isValid(x)) {
            return "bad";
        }
        return "<span>" + x + "</span>";
    }
}
""",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/app/NameValidator.java").write_text(
        """package com.app;
public class NameValidator {
    public static boolean isValid(String s) {
        return s != null && !s.contains("<script>");
    }
}
""",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/app/Plugin.java").write_text(
        """package com.app;
public interface Plugin {
    String execute(String input);
}
""",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/app/HtmlPlugin.java").write_text(
        """package com.app;
public class HtmlPlugin implements Plugin {
    public String execute(String input) {
        String out = "<b>" + input + "</b>";
        return out;
    }
}
""",
        encoding="utf-8",
    )

    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    slicer = GuardAugmentedThinSlicer(idx, sg)
    by_name = {m.simple_name: m.method_id for m in idx.production_methods.values()}

    # 1. Track 0 purely structural entrypoint discovery (@RequestMapping) + Track 4 caller-weighted guard!
    bundles, stats = slicer.harvest_slice_bundles([], max_bundles=10)
    assert stats["from_entrypoints"] >= 1
    assert any(b.primary_method_id in {by_name["save"], by_name["other"]} and b.origin == "PRIMARY_ENTRYPOINT_SLICE" for b in bundles)
    assert any(b.primary_method_id == by_name["isValid"] and b.origin == "CODEQL_GUARD_SLICE" for b in bundles)

    # 2. SeedScanner OOP navigation: list_subclasses discovers Plugin -> HtmlPlugin without hardcoding!
    scanner_client = BudgetedLLMClient(ledger_path=tmp_path / "scan.jsonl", budget=RunBudget(), mock_responder=lambda *a: "{}")
    scanner = ThematicSeedScanner(idx, sg, scanner_client)
    sub_res = scanner._exec_tool({"action": "list_subclasses", "type_name": "Plugin"})
    assert any(m["name"].endswith("HtmlPlugin.execute") for m in sub_res["hits"])

    # 3. True multi-turn CaseAuditor preserves context across turns AND extends 3 -> 4 only when new evidence arrives!
    turns_seen: list[int] = []

    def mock_auditor(role: str, ctx: dict, _prompt: str) -> str:
        t = ctx.get("turn", 1)
        turns_seen.append(t)
        assert "_messages" in ctx
        if t == 1:
            return json.dumps({"status": "EXPLORING", "thought": "check neighbors", "actions": [{"action": "get_neighbors", "method_id": by_name["save"], "direction": "both"}], "findings": []})
        if t == 2:
            assert ctx["tool_results"][0]["result"]["auto_sliced_windows"]
            return json.dumps({"status": "EXPLORING", "thought": "search code", "actions": [{"action": "search_code", "query": "<span>"}], "findings": []})
        if t == 3:
            assert ctx.get("final_turn") is False
            assert ctx["tool_results"][0]["result"]["auto_sliced_windows"]
            return json.dumps({"status": "DEAD_END", "thought": "done after adaptive hop check", "actions": [], "findings": []})
        return json.dumps({"status": "DEAD_END", "thought": "stop", "actions": [], "findings": []})

    budget = RunBudget(max_requests=40, max_tokens=500_000, max_turns_per_focus=3, reserve_critic_requests=5, reserve_post_explorer_tokens=50_000)
    client = BudgetedLLMClient(ledger_path=tmp_path / "v121.jsonl", budget=budget, mock_responder=mock_auditor)
    auditor = StatefulCaseAuditor(idx, sg, client, AgentMemory(), budget, ProjectSpec(), slicer=slicer)
    auditor.audit_seed({"method_id": by_name["save"], "theme": "primary_entrypoint", "kind": "SOURCE"}, [], set())
    assert turns_seen == [1, 2, 3]

    # 4. consolidate_confirmed NEVER evicts a Judge-CONFIRMED HIGH_IMPACT + HIGH confidence finding (even if severity=MEDIUM)!
    def mk_c(cid: str, fpath: str, sev: str, expl: str) -> CandidateFinding:
        return CandidateFinding(
            candidate_id=cid,
            title=cid,
            mechanism_type="DATAFLOW",
            security_property="p",
            input_reason="i",
            effect_reason="e",
            guard_analysis="bypassed",
            conditions=["c"],
            uncertainties=[],
            ordered_nodes=[
                {"repository_relative_path": fpath, "start_line": 1, "entity_id": f"src-{cid}", "role": "SOURCE", "expression": "a"},
                {"repository_relative_path": fpath, "start_line": 2, "entity_id": f"snk-{cid}", "role": "SINK", "expression": "b"},
            ],
            evidence_refs=["src-1"],
            focus_method_id="m-1",
            critic_verdict="RETAIN",
            critic_status="CONFIRMED",
            critic_impact_tier="HIGH_IMPACT",
            critic_confidence="HIGH",
            critic_severity=sev,
            critic_exploitability=expl,
            triage_cluster=f"cl-{cid}",
        )

    c_direct = mk_c("c-direct", "A.java", "HIGH", "DIRECT")
    c_policy_bypass = mk_c("c-bypass", "B.java", "MEDIUM", "CONDITIONAL")
    pruned = AdversarialJudgeAgent.consolidate_confirmed({"c-direct": c_direct, "c-bypass": c_policy_bypass}, max_retained_clusters=3, max_paths_per_cluster=3)
    assert c_policy_bypass.critic_verdict == "RETAIN"
    assert "c-bypass" not in pruned


def test_v122_codeql_path_chopping_and_mad_round_robin_regression(tmp_path: Path) -> None:
    from open_r2.slicer import GuardAugmentedThinSlicer

    repo = tmp_path / "chop_repo"
    (repo / "src/main/java/com/demo").mkdir(parents=True)
    (repo / "src/main/java/com/demo/EntryA.java").write_text(
        """package com.demo;
public class EntryA {
    public byte[] handle(String p) throws Exception {
        String s = p.trim();
        return MidB.relay(s);
    }
}
""",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/demo/MidB.java").write_text(
        """package com.demo;
public class MidB {
    public static byte[] relay(String s) throws Exception {
        String q = s;
        return SinkC.read(q);
    }
}
""",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/demo/SinkC.java").write_text(
        """package com.demo;
import java.nio.file.Files;
import java.nio.file.Paths;
public class SinkC {
    public static byte[] read(String q) throws Exception {
        return Files.readAllBytes(Paths.get(q));
    }
}
""",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/demo/SinkD.java").write_text(
        """package com.demo;
import java.nio.file.Files;
import java.nio.file.Paths;
public class SinkD {
    public static byte[] readOther(String q) throws Exception {
        return Files.readAllBytes(Paths.get(q));
    }
}
""",
        encoding="utf-8",
    )

    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    by_name = {m.simple_name: m.method_id for m in idx.production_methods.values()}

    # 1. SARIF codeFlows multi-hop path -> load_native_alerts extracts full flow_hops + sink_line -> GATS chops EVERY hop!
    sarif = tmp_path / "flow.sarif"
    sarif.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "results": [
                            {
                                "ruleId": "java/path-injection",
                                "message": {"text": "Path traversal across 3 methods"},
                                "locations": [
                                    {"physicalLocation": {"artifactLocation": {"uri": "src/main/java/com/demo/SinkC.java"}, "region": {"startLine": 6}}}
                                ],
                                "codeFlows": [
                                    {
                                        "threadFlows": [
                                            {
                                                "locations": [
                                                    {"location": {"physicalLocation": {"artifactLocation": {"uri": "src/main/java/com/demo/EntryA.java"}, "region": {"startLine": 4}}}},
                                                    {"location": {"physicalLocation": {"artifactLocation": {"uri": "src/main/java/com/demo/MidB.java"}, "region": {"startLine": 5}}}},
                                                    {"location": {"physicalLocation": {"artifactLocation": {"uri": "src/main/java/com/demo/SinkC.java"}, "region": {"startLine": 6}}}},
                                                ]
                                            }
                                        ]
                                    }
                                ],
                            }
                        ]
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    sg.load_native_alerts(sarif)
    assert sg.native_alerts[0]["sink_line"] == 6
    assert [h["method_id"] for h in sg.native_alerts[0]["flow_hops"]] == [by_name["handle"], by_name["relay"], by_name["read"]]

    # 2. Regression test for MaD Track 3 `break` bug: even if row 0 (SinkC.read) is already in seen_methods from SARIF,
    # Track 3 MUST advance to row 1 (SinkD.readOther) instead of dropping the bucket!
    sg.dynamic_taint_paths = [
        {"sink_method_id": by_name["read"], "sink_file": "src/main/java/com/demo/SinkC.java", "sink_line": 6, "sink_callee": "path-injection", "source_method_id": by_name["handle"], "source_line": 4, "is_remote": False, "interprocedural": True},
        {"sink_method_id": by_name["readOther"], "sink_file": "src/main/java/com/demo/SinkD.java", "sink_line": 6, "sink_callee": "path-injection", "source_method_id": by_name["readOther"], "source_line": 5, "is_remote": False, "interprocedural": False},
    ]

    slicer = GuardAugmentedThinSlicer(idx, sg)
    bundles, stats = slicer.harvest_slice_bundles([], max_bundles=10)
    assert stats["from_sarif"] == 1
    assert stats["from_mad_taint"] == 1
    sarif_bundle = next(b for b in bundles if b.origin == "CODEQL_SARIF_SUITE")
    up_mids = {u.method_id for u in sarif_bundle.upstream_slices}
    assert by_name["handle"] in up_mids and by_name["relay"] in up_mids
    assert any(b.primary_method_id == by_name["readOther"] and b.origin == "CODEQL_MAD_TAINT" for b in bundles)


def test_v101_transitive_shaded_implementations_and_post_explorer_grace(tmp_path: Path) -> None:
    from open_r2.llm_client import BudgetedLLMClient

    repo = tmp_path / "shaded_repo"
    (repo / "shared/src/main/java/org/example/shared").mkdir(parents=True)
    (repo / "impl/src/main/java/org/example/impl").mkdir(parents=True)
    (repo / "shared/src/main/java/org/example/shared/BaseLoader.java").write_text(
        """package org.example.shared;
public abstract class BaseLoader {
    public abstract String getResourceURL(String name);
}
""",
        encoding="utf-8",
    )
    (repo / "shared/src/main/java/org/example/shared/ClassLoaderResourceLoader.java").write_text(
        """package org.example.shared;
public class ClassLoaderResourceLoader extends BaseLoader {
    public String getResourceURL(String name) {
        String p = "/res/" + name;
        return p;
    }
}
""",
        encoding="utf-8",
    )
    (repo / "impl/src/main/java/org/example/impl/InternalClassLoaderResourceLoader.java").write_text(
        """package org.example.impl;
import org.example.shared_shaded.ClassLoaderResourceLoader;
public class InternalClassLoaderResourceLoader extends ClassLoaderResourceLoader {
    public String getResourceURL(String name) {
        String p = "/internal/" + name;
        return p;
    }
}
""",
        encoding="utf-8",
    )

    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    base_m = next(m for m in idx.methods.values() if m.enclosing_type.endswith("BaseLoader") and m.simple_name == "getResourceURL")
    impls = sg.resolve_implementations(base_m.method_id, limit=8)
    impl_types = {m.enclosing_type.rsplit(".", 1)[-1] for m in impls}
    assert "ClassLoaderResourceLoader" in impl_types
    assert "InternalClassLoaderResourceLoader" in impl_types

    # Post-explorer grace window keeps Judge alive even if exploration wall-clock budget hit 0
    client = BudgetedLLMClient(ledger_path=tmp_path / "grace.jsonl", budget=RunBudget(max_seconds=10, max_requests=20))
    client.started_monotonic -= 15.0
    assert client.can_spend() is False
    assert client.can_spend(post_explorer=True) is True


def test_v130_guard_slot_reservation_global_ranking_and_gated_expansion(tmp_path: Path) -> None:
    from open_r2.judge_agent import AdversarialJudgeAgent
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.models import CandidateFinding
    from open_r2.slicer import GuardAugmentedThinSlicer

    # 1. Track 4 Guards NEVER starve to 0 even when Tracks 0/1/2/3 overflow max_bundles!
    repo = tmp_path / "big_repo"
    (repo / "src/main/java/com/big").mkdir(parents=True)
    for i in range(6):
        (repo / f"src/main/java/com/big/Ctrl{i}.java").write_text(
            f"""package com.big;
public class Ctrl{i} {{
    @RequestMapping("/ep{i}")
    public String handle{i}(HttpServletRequest req) {{
        String v = req.getParameter("q");
        return "<div>" + v + "</div>";
    }}
}}
""",
            encoding="utf-8",
        )
    for i in range(6):
        (repo / f"src/main/java/com/big/Sink{i}.java").write_text(
            f"""package com.big;
import java.nio.file.Files;
import java.nio.file.Paths;
public class Sink{i} {{
    public byte[] load{i}(String p) throws Exception {{
        return Files.readAllBytes(Paths.get(p));
    }}
}}
""",
            encoding="utf-8",
        )
    (repo / "src/main/java/com/big/PathGuard.java").write_text(
        """package com.big;
public class PathGuard {
    public static boolean isPathAllowed(String base, String candidate) {
        return candidate != null && candidate.startsWith(base);
    }
}
""",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/big/SwitchDispatcher.java").write_text(
        """package com.big;
public class SwitchDispatcher {
    public String processRequest(int code, String payload) {
        switch (code) {
            case 1:
                return deleteRoute(payload);
            case 2:
                return updateConfig(payload);
            case 3:
                return readLog(payload);
            default:
                return "ok";
        }
    }
    private String deleteRoute(String p) { return p; }
    private String updateConfig(String p) { return p; }
    private String readLog(String p) { return p; }
}
""",
        encoding="utf-8",
    )

    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    guard_m = next(m for m in idx.production_methods.values() if m.simple_name == "isPathAllowed")
    sg.codeql_guards.add(guard_m.method_id)
    # Flood SARIF + SeedScan + MaD with many classes so naive sum exceeds max_bundles=14
    sinks = [m for m in idx.production_methods.values() if m.simple_name.startswith("load")]
    sg.native_alerts = [
        {"alert_id": f"s-{i}", "rule": f"java/rule-{i}", "sink_method_id": s.method_id, "sink_line": s.start_line + 1, "method_ids": [s.method_id]}
        for i, s in enumerate(sinks)
    ]
    sg.dynamic_taint_paths = [
        {"sink_method_id": s.method_id, "sink_file": s.file, "sink_line": s.start_line + 1, "sink_callee": "path-injection", "is_remote": False, "interprocedural": False}
        for s in sinks
    ]
    fake_seeds = [{"method_id": m.method_id, "kind": "SINK", "theme": "t", "priority": 9} for m in idx.production_methods.values() if m.simple_name.startswith("handle")]
    slicer = GuardAugmentedThinSlicer(idx, sg)
    bundles, stats = slicer.harvest_slice_bundles(fake_seeds, max_bundles=14)
    assert stats["from_guards"] >= 1
    assert any(b.primary_method_id == guard_m.method_id and b.origin == "CODEQL_GUARD_SLICE" for b in bundles)

    # 2. Switch-dispatcher GATS preserves sibling high-signal case branches (e.g., updateConfig alongside deleteRoute)!
    disp_m = next(m for m in idx.production_methods.values() if m.simple_name == "processRequest")
    sr = slicer.slice_method(disp_m.method_id, [disp_m.start_line + 3], max_lines=30, direction="forward")
    assert "updateConfig" in sr.window.source and "deleteRoute" in sr.window.source

    # 3. consolidate_confirmed ranks 1-method HIGH/DIRECT ABOVE 2-method HIGH/CONDITIONAL (fixes H TOP_K_CAP!)
    def mk_f(cid: str, fpath: str, sev: str, expl: str, n_m: int, mech: str = "DATAFLOW") -> CandidateFinding:
        nodes = [
            {"repository_relative_path": fpath, "start_line": 10 + i, "entity_id": f"{cid}-m{i if i < n_m else 0}", "role": "SOURCE" if i == 0 else "SINK", "expression": "x"}
            for i in range(max(2, n_m))
        ]
        return CandidateFinding(
            candidate_id=cid,
            title=cid,
            mechanism_type=mech,
            security_property="p",
            input_reason="i",
            effect_reason="e",
            guard_analysis="bypassed",
            conditions=["c"],
            uncertainties=[],
            ordered_nodes=nodes,
            evidence_refs=["src-1"],
            focus_method_id="m-1",
            critic_verdict="RETAIN",
            critic_status="CONFIRMED",
            critic_impact_tier="HIGH_IMPACT",
            critic_confidence="HIGH",
            critic_severity=sev,
            critic_exploitability=expl,
            triage_cluster=f"cl-{cid}",
        )

    c_direct_1m = mk_f("c-dir-1m", "FileSec.java", "HIGH", "DIRECT", n_m=1)
    c_cond_a1 = mk_f("c-cond-a1", "Stream.java", "HIGH", "CONDITIONAL", n_m=2, mech="DATAFLOW")
    c_cond_a2 = mk_f("c-cond-a2", "Stream.java", "HIGH", "CONDITIONAL", n_m=2, mech="STATE_LOGIC")
    c_cond_b = mk_f("c-cond-b", "Other.java", "HIGH", "CONDITIONAL", n_m=2)
    c_cond_c = mk_f("c-cond-c", "Third.java", "HIGH", "CONDITIONAL", n_m=2)
    pruned = AdversarialJudgeAgent.consolidate_confirmed(
        {"c-dir-1m": c_direct_1m, "c-cond-a1": c_cond_a1, "c-cond-a2": c_cond_a2, "c-cond-b": c_cond_b, "c-cond-c": c_cond_c},
        max_retained_clusters=3,
        max_paths_per_cluster=3,
    )
    assert c_direct_1m.critic_verdict == "RETAIN"
    assert "c-dir-1m" not in pruned
    # Stream.java DATAFLOW & STATE_LOGIC share 1 cluster slot instead of occupying 2 slots
    retained_files = {c.ordered_nodes[-1]["repository_relative_path"] for c in (c_direct_1m, c_cond_a1, c_cond_a2, c_cond_b, c_cond_c) if c.critic_verdict == "RETAIN"}
    assert len(retained_files) == 3

    # 4. Pre-judge deduplication skips exact endpoint duplicate without burning Judge LLM call
    called_cids: list[str] = []

    def mock_j(role: str, ctx: dict, _sys: str) -> str:
        cid = json.loads(ctx["_messages"][1]["content"])["candidate"]["candidate_id"]
        called_cids.append(cid)
        return json.dumps(
            {
                "verdict": "CONFIRMED_VULN",
                "guard_verdict": "NO_GUARD",
                "impact_tier": "HIGH_IMPACT",
                "severity": "CRITICAL",
                "confidence": "HIGH",
                "exploitability": "DIRECT",
                "exploit_sketch": "Concrete payload triggers sink directly.",
                "reason": "Confirmed.",
                "evidence_refs": [],
                "actions": [],
            }
        )

    dup1 = mk_f("dup-1", "A.java", "HIGH", "DIRECT", n_m=1)
    dup2 = mk_f("dup-2", "A.java", "HIGH", "DIRECT", n_m=1)
    dup2.ordered_nodes[0]["entity_id"] = dup1.ordered_nodes[0]["entity_id"]
    dup2.ordered_nodes[1]["entity_id"] = dup1.ordered_nodes[1]["entity_id"]
    jclient = BudgetedLLMClient(ledger_path=tmp_path / "jdup.jsonl", budget=RunBudget(), mock_responder=mock_j)
    # Also verify tiered reasoning_effort downgrades lightweight roles to "low" while keeping judge "medium"
    assert jclient._effective_reasoning_effort("seed_scanner") == "low"
    assert jclient._effective_reasoning_effort("classifier") == "low"
    assert jclient._effective_reasoning_effort("judge") == "medium"
    assert jclient._effective_reasoning_effort("case_auditor") == "medium"

    judge = AdversarialJudgeAgent(idx, sg, jclient, RunBudget())
    jres = judge.judge_all({"dup-1": dup1, "dup-2": dup2})
    assert len(called_cids) == 1
    assert any(v.get("pruned_reason") == "PRE_JUDGE_DUPLICATE" for v in jres.values())


def test_v131_ripgrep_search_multiblock_seedscan_sarif_filter_and_line_align(tmp_path: Path) -> None:
    from open_r2.explorer_agent import _resolve_grounded_line
    from open_r2.judge_agent import AdversarialJudgeAgent
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.models import CandidateFinding
    from open_r2.seed_scanner import ThematicSeedScanner
    from open_r2.slicer import GuardAugmentedThinSlicer
    from open_r2.static_engine import _is_low_impact_sarif_rule

    # 1. SARIF low-impact rule filter drops non-security code-quality noise while preserving real security rules
    for noisy in (
        "java/unreleased-lock",
        "java/comparison-with-wider-type",
        "java/tainted-arithmetic",
        "java/uncontrolled-arithmetic",
        "java/implicit-cast-in-compound-assignment",
        "java/insecure-randomness",
        "java/sensitive-cookie-not-httponly",
        "java/trust-boundary-violation",
    ):
        assert _is_low_impact_sarif_rule(noisy) is True
    for real_sec in (
        "java/xss",
        "java/path-injection",
        "java/sql-injection",
        "java/xxe",
        "java/zipslip",
        "java/command-line-injection",
        "java/spel-expression-injection",
    ):
        assert _is_low_impact_sarif_rule(real_sec) is False

    # 2. Ripgrep-grade search_code: regex, path_prefix, file_kind, per-file cap, minified JS skip, non-truncated resources
    repo = tmp_path / "v131_repo"
    (repo / "mod-a/src/main/java/com/a").mkdir(parents=True)
    (repo / "mod-b/src/main/java/com/b").mkdir(parents=True)
    (repo / "mod-b/src/main/webapp/templates").mkdir(parents=True)

    # Create >=150 production methods across mod-a and mod-b to trigger 4-block SeedScan + module-diverse Track 0!
    methods_a = "\n".join(
        f'    public String helperA{i}(String x) {{ String y = x + "{i}"; return y; }}'
        for i in range(80)
    )
    (repo / "mod-a/src/main/java/com/a/ModAController.java").write_text(
        f"""package com.a;
public class ModAController {{
    @RequestMapping("/a1")
    public String handleA1(HttpServletRequest req) {{
        String v = req.getParameter("q");
        if (v == null) {{
            v = "";
        }}
        return "<div>" + v + "</div>";
    }}
    @RequestMapping("/a2")
    public String handleA2(HttpServletRequest req) {{
        String v = req.getParameter("q");
        if (v == null) {{
            v = "";
        }}
        return "<span>" + v + "</span>";
    }}
{methods_a}
}}
""",
        encoding="utf-8",
    )
    methods_b = "\n".join(
        f'    public String helperB{i}(String x) {{ String y = x + "{i}"; return y; }}'
        for i in range(80)
    )
    (repo / "mod-b/src/main/java/com/b/ModBController.java").write_text(
        f"""package com.b;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.sql.Statement;
public class ModBController {{
    @RequestMapping("/b1")
    public String handleB1(HttpServletRequest req) {{
        String cmd = req.getParameter("cmd");
        if (cmd == null) {{
            cmd = "";
        }}
        return "<b>" + cmd + "</b>";
    }}
    public byte[] loadFile(String p) throws Exception {{
        return Files.readAllBytes(Paths.get(p));
    }}
    public void queryDb(Statement st, String u) throws Exception {{
        st.executeQuery("SELECT * FROM t WHERE u='" + u + "'");
    }}
{methods_b}
}}
""",
        encoding="utf-8",
    )
    (repo / "mod-b/src/main/webapp/templates/page.jsp").write_text(
        "<div><%= request.getParameter(\"msg\") %></div>\n"
        "<div><%= request.getParameter(\"msg2\") %></div>\n"
        "<div><%= request.getParameter(\"msg3\") %></div>\n",
        encoding="utf-8",
    )
    # Minified JS bundle must be skipped by search_code
    (repo / "mod-b/src/main/webapp/templates/vendor.min.js").write_text(
        "var x='<%= request.getParameter(\"noise\") %>';" + "a=1;" * 300,
        encoding="utf-8",
    )

    idx = RepositoryIndex(repo)
    assert len(idx.production_methods) >= 160
    res_hits = idx.search_code(r"<%=\s*request\.getParameter", regex=True, file_kind="resource", max_per_file=2)
    assert len(res_hits) == 2
    assert all(h["file"].endswith("page.jsp") for h in res_hits)
    pref_hits = idx.search_code("handleB1", path_prefix="mod-b", file_kind="java")
    assert len(pref_hits) == 1 and pref_hits[0]["file"].startswith("mod-b/")

    # 3. Module-diverse Track 0 covers BOTH mod-a and mod-b even with small quota
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    slicer = GuardAugmentedThinSlicer(idx, sg)
    bundles, stats = slicer.harvest_slice_bundles([], max_bundles=12)
    t0_mods = {idx.production_methods[b.primary_method_id].file.split("/", 1)[0] for b in bundles if b.origin == "PRIMARY_ENTRYPOINT_SLICE"}
    assert t0_mods == {"mod-a", "mod-b"}

    # 4. Safe ±3 line grounding snaps off-by-1 line strictly inside delivered SourceWindow
    b1_mid = next(m.method_id for m in idx.production_methods.values() if m.simple_name == "handleB1")
    w_b1 = idx.read_method(b1_mid)
    target_ln = next(
        int(raw.split("|", 1)[0].strip())
        for raw in w_b1.source.splitlines()
        if "getParameter" in raw
    )
    resolved_s, resolved_e, expr = _resolve_grounded_line(w_b1, target_ln - 1, target_ln - 1, "req.getParameter(\"cmd\")", max_delta=3)
    assert resolved_s == target_ln and resolved_e == target_ln and "getParameter" in expr

    # 5. Multi-block SeedScan runs 4 independent theme blocks on repos with >=150 methods + supports peek_method
    seen_themes: list[str] = []

    def mock_seed(role: str, ctx: dict, _sys: str) -> str:
        assert role == "seed_scanner"
        first_user = json.loads(ctx["_messages"][1]["content"])
        theme = first_user["active_theme"]
        if ctx.get("turn") == 1:
            seen_themes.append(theme)
            return json.dumps({
                "project_summary": f"Checked {theme}",
                "actions": [{"action": "peek_method", "method_id": b1_mid}],
                "seeds": [],
            })
        assert "getParameter" in ctx["tool_results"][0]["source"]
        return json.dumps({
            "project_summary": f"Done {theme}",
            "actions": [],
            "seeds": [{"method_id": b1_mid, "theme": theme, "kind": "SOURCE", "priority": 9, "security_question": "XSS check"}],
        })

    sclient = BudgetedLLMClient(ledger_path=tmp_path / "seed4.jsonl", budget=RunBudget(max_requests=40), mock_responder=mock_seed)
    scanner = ThematicSeedScanner(idx, sg, sclient, slicer=slicer)
    _spec, seeds = scanner.run(max_seeds=12)
    assert len(seen_themes) == 4
    assert len(set(seen_themes)) == 4
    assert any(s["method_id"] == b1_mid for s in seeds)

    # 6. consolidate_confirmed keeps BOTH 6-method CRITICAL/CONDITIONAL (L) AND 1-method HIGH/DIRECT (H)
    def mk_cand(cid: str, fpath: str, sev: str, expl: str, n_m: int) -> CandidateFinding:
        nodes = [
            {"repository_relative_path": fpath, "start_line": 10 + i, "entity_id": f"{cid}-m{i if i < n_m else 0}", "role": "SOURCE" if i == 0 else "SINK", "expression": "x"}
            for i in range(max(2, n_m))
        ]
        return CandidateFinding(
            candidate_id=cid,
            title=cid,
            mechanism_type="DATAFLOW",
            security_property="p",
            input_reason="i",
            effect_reason="e",
            guard_analysis="bypassed",
            conditions=["c"],
            uncertainties=[],
            ordered_nodes=nodes,
            evidence_refs=["src-1"],
            focus_method_id="m-1",
            critic_verdict="RETAIN",
            critic_status="CONFIRMED",
            critic_impact_tier="HIGH_IMPACT",
            critic_confidence="HIGH",
            critic_severity=sev,
            critic_exploitability=expl,
            triage_cluster=f"cl-{cid}",
        )

    c_l_real = mk_cand("l-real", "Interpolator.java", "CRITICAL", "CONDITIONAL", n_m=6)
    c_l_u1 = mk_cand("l-u1", "Util1.java", "CRITICAL", "DIRECT", n_m=1)
    c_l_u2 = mk_cand("l-u2", "Util2.java", "CRITICAL", "DIRECT", n_m=1)
    c_l_u3 = mk_cand("l-u3", "Util3.java", "CRITICAL", "DIRECT", n_m=1)
    pruned_l = AdversarialJudgeAgent.consolidate_confirmed(
        {"l-real": c_l_real, "l-u1": c_l_u1, "l-u2": c_l_u2, "l-u3": c_l_u3},
        max_retained_clusters=3,
        max_paths_per_cluster=3,
    )
    assert c_l_real.critic_verdict == "RETAIN" and "l-real" not in pruned_l


def test_v132_guided_rescan_multi_surface_consolidation_and_filter_guards(tmp_path: Path) -> None:
    from open_r2.judge_agent import AdversarialJudgeAgent
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.models import CandidateFinding
    from open_r2.rescan_planner import GuidedRescanPlanner
    from open_r2.slicer import GuardAugmentedThinSlicer

    # 1. Track 4 includes substantive event-handler methods in *Filter / *Sanitizer classes
    repo = tmp_path / "v132_repo"
    (repo / "src/main/java/com/sec").mkdir(parents=True)
    body_lines = "\n".join(f'        if (tag.equals("t{i}")) {{ out.append(attr); }}' for i in range(20))
    (repo / "src/main/java/com/sec/MarkupEventFilter.java").write_text(
        f"""package com.sec;
public class MarkupEventFilter {{
    public String startElement(String tag, String attr) {{
        StringBuilder out = new StringBuilder();
{body_lines}
        return "<" + tag + " " + out.toString() + ">";
    }}
}}
""",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/sec/ConfigRunner.java").write_text(
        """package com.sec;
import java.io.IOException;
public class ConfigRunner {
    public void applyAndRun(String cmdArg) throws IOException {
        new ProcessBuilder("sh", "-c", cmdArg).start();
    }
}
""",
        encoding="utf-8",
    )
    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    slicer = GuardAugmentedThinSlicer(idx, sg)
    bundles, stats = slicer.harvest_slice_bundles([], max_bundles=12)
    assert stats["from_guards"] >= 1
    assert any(
        idx.production_methods[b.primary_method_id].simple_name == "startElement" and b.origin == "CODEQL_GUARD_SLICE"
        for b in bundles
    )

    # 2. GuidedRescanPlanner uses unresolved deep leads + uncovered themes (<=2 turns, low effort)
    runner_mid = next(m.method_id for m in idx.production_methods.values() if m.simple_name == "applyAndRun")
    filter_mid = next(m.method_id for m in idx.production_methods.values() if m.simple_name == "startElement")

    def mock_rescan(role: str, ctx: dict, _sys: str) -> str:
        assert role == "rescan_planner"
        if ctx.get("turn") == 1:
            assert ctx["unresolved_deep_focuses"][0]["method_id"] == filter_mid
            return json.dumps({
                "gap_analysis": "Need to inspect ProcessBuilder consumer.",
                "actions": [{"action": "search_code", "query": "ProcessBuilder"}],
                "rescan_seeds": [],
            })
        assert any("ConfigRunner.java" in h["file"] for h in ctx["tool_results"][0]["hits"])
        return json.dumps({
            "gap_analysis": "Found ProcessBuilder consumer.",
            "actions": [],
            "rescan_seeds": [{
                "method_id": runner_mid,
                "theme": "theme_b_exec_expr_code",
                "kind": "SINK",
                "priority": 10,
                "security_question": "Does cmdArg reach ProcessBuilder unsanitized?",
                "rescan_guidance": "Verify callers of applyAndRun and check shell escaping.",
            }],
        })

    rclient = BudgetedLLMClient(ledger_path=tmp_path / "rescan.jsonl", budget=RunBudget(max_requests=50), mock_responder=mock_rescan)
    assert rclient._effective_reasoning_effort("rescan_planner") == "low"
    planner = GuidedRescanPlanner(idx, sg, rclient, slicer=slicer)
    gap, rseeds = planner.plan(
        confirmed=[],
        all_candidates=[],
        explorer_events=[{"focus": filter_mid, "theme": "theme_c_web_markup_xss", "turn": 4, "submitted": 0, "disposition": "Unresolved branch"}],
        explored_methods={filter_mid},
        max_seeds=4,
    )
    assert "ProcessBuilder" in gap
    assert len(rseeds) == 1 and rseeds[0]["method_id"] == runner_mid and rseeds[0]["rescan_guidance"]

    # 3. consolidate_confirmed merges shared SINK-role Java file AND applies Multi-Surface Diversity!
    def mk_c(cid: str, title: str, nodes: list[dict], sev: str = "HIGH", expl: str = "DIRECT") -> CandidateFinding:
        return CandidateFinding(
            candidate_id=cid,
            title=title,
            mechanism_type="DATAFLOW",
            security_property=title,
            input_reason="untrusted",
            effect_reason=title,
            guard_analysis="none",
            conditions=["c"],
            uncertainties=[],
            ordered_nodes=nodes,
            evidence_refs=["src-1"],
            focus_method_id="m-1",
            critic_verdict="RETAIN",
            critic_status="CONFIRMED",
            critic_impact_tier="HIGH_IMPACT",
            critic_confidence="HIGH",
            critic_severity=sev,
            critic_exploitability=expl,
            triage_cluster=f"cl-{cid}",
        )

    # Two different entrypoints sharing ExecSink.java as SINK must merge into 1 cluster slot!
    c_rce1 = mk_c(
        "rce-1", "Remote code execution via EntryA",
        [
            {"repository_relative_path": "EntryA.java", "start_line": 10, "entity_id": "m-ea", "role": "SOURCE", "expression": "a"},
            {"repository_relative_path": "ExecSink.java", "start_line": 20, "entity_id": "m-es", "role": "SINK", "expression": "eval"},
            {"repository_relative_path": "Wrapper.java", "start_line": 30, "entity_id": "m-wr", "role": "SINK", "expression": "run"},
        ],
        sev="CRITICAL", expl="CONDITIONAL",
    )
    c_rce2 = mk_c(
        "rce-2", "Remote code execution via EntryB",
        [
            {"repository_relative_path": "EntryB.java", "start_line": 10, "entity_id": "m-eb", "role": "SOURCE", "expression": "b"},
            {"repository_relative_path": "ExecSink.java", "start_line": 20, "entity_id": "m-es", "role": "SINK", "expression": "eval"},
        ],
        sev="CRITICAL", expl="CONDITIONAL",
    )
    # Two filesystem traversal clusters + 1 distinct Stored XSS cluster -> Multi-Surface Diversity keeps XSS in top-3!
    c_fs1 = mk_c(
        "fs-1", "Arbitrary path traversal read A",
        [{"repository_relative_path": "FsA.java", "start_line": 1, "entity_id": "m-fa", "role": "SOURCE", "expression": "a"},
         {"repository_relative_path": "FsA.java", "start_line": 2, "entity_id": "m-fa2", "role": "SINK", "expression": "b"}],
        sev="CRITICAL", expl="DIRECT",
    )
    c_fs2 = mk_c(
        "fs-2", "Arbitrary path traversal read B",
        [{"repository_relative_path": "FsB.java", "start_line": 1, "entity_id": "m-fb", "role": "SOURCE", "expression": "a"},
         {"repository_relative_path": "FsB.java", "start_line": 2, "entity_id": "m-fb2", "role": "SINK", "expression": "b"}],
        sev="CRITICAL", expl="DIRECT",
    )
    c_fs3 = mk_c(
        "fs-3", "Arbitrary path traversal read C",
        [{"repository_relative_path": "FsC.java", "start_line": 1, "entity_id": "m-fc", "role": "SOURCE", "expression": "a"},
         {"repository_relative_path": "FsC.java", "start_line": 2, "entity_id": "m-fc2", "role": "SINK", "expression": "b"}],
        sev="CRITICAL", expl="DIRECT",
    )
    c_xss = mk_c(
        "xss-1", "Stored XSS in web log template",
        [{"repository_relative_path": "WebCtrl.java", "start_line": 1, "entity_id": "m-wc", "role": "SOURCE", "expression": "a"},
         {"repository_relative_path": "view.js", "start_line": 2, "resource_id": "res-1", "role": "SINK", "expression": "html"}],
        sev="HIGH", expl="CONDITIONAL",
    )
    # First check shared-sink merge: rce-1 & rce-2 share ExecSink.java -> 1 cluster + fs-1 + xss-1 = all 3 kept!
    pruned_m = AdversarialJudgeAgent.consolidate_confirmed(
        {"rce-1": c_rce1, "rce-2": c_rce2, "fs-1": c_fs1, "xss-1": c_xss},
        max_retained_clusters=3,
        max_paths_per_cluster=2,
    )
    assert c_xss.critic_verdict == "RETAIN" and "xss-1" not in pruned_m

    # Next check Multi-Surface Diversity: 3 CRITICAL filesystem clusters vs 1 HIGH Stored XSS -> top-3 keeps 2 fs + 1 xss!
    c_xss2 = mk_c(
        "xss-2", "Stored XSS in web template",
        [{"repository_relative_path": "WebCtrl2.java", "start_line": 1, "entity_id": "m-wc2", "role": "SOURCE", "expression": "a"},
         {"repository_relative_path": "view2.js", "start_line": 2, "resource_id": "res-2", "role": "SINK", "expression": "html"}],
        sev="HIGH", expl="CONDITIONAL",
    )
    c_fs1.critic_verdict = "RETAIN"
    c_fs2.critic_verdict = "RETAIN"
    c_fs3.critic_verdict = "RETAIN"
    pruned_d = AdversarialJudgeAgent.consolidate_confirmed(
        {"fs-1": c_fs1, "fs-2": c_fs2, "fs-3": c_fs3, "xss-2": c_xss2},
        max_retained_clusters=3,
        max_paths_per_cluster=2,
    )
    assert c_xss2.critic_verdict == "RETAIN" and "xss-2" not in pruned_d
    assert sum(1 for c in (c_fs1, c_fs2, c_fs3) if c.critic_verdict == "RETAIN") == 2


def test_v140_agent_first_field_bridge_turn1_preservation_and_judge_evp_guidance(tmp_path: Path) -> None:
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.rescan_planner import GuidedRescanPlanner
    from open_r2.slicer import GuardAugmentedThinSlicer

    repo = tmp_path / "v140_repo"
    (repo / "src/main/java/com/svc").mkdir(parents=True)
    (repo / "src/main/java/com/svc/ServerConfig.java").write_text(
        """package com.svc;
import java.nio.file.Files;
import java.nio.file.Paths;
public class ServerConfig {
    private String storePath = "/var/data/default.cfg";
    public void updateConfig(String newPath) {
        this.storePath = newPath;
    }
    public void persistState(byte[] payload) throws Exception {
        Files.write(Paths.get(this.storePath), payload);
    }
}
""",
        encoding="utf-8",
    )
    # Add many dummy handler classes to verify Agent-First slot math under static flood!
    for i in range(14):
        (repo / f"src/main/java/com/svc/Handler{i}.java").write_text(
            f"""package com.svc;
import java.io.File;
public class Handler{i} {{
    @RequestMapping("/h{i}")
    public String handle{i}(HttpServletRequest req) {{
        String v = req.getParameter("x");
        if (v == null) {{ v = ""; }}
        return v;
    }}
    public boolean isAllowed{i}(String p) {{
        if (p == null) return false;
        return !p.contains("..");
    }}
    public File open{i}(String p) {{
        return new File("/tmp", p);
    }}
}}
""",
            encoding="utf-8",
        )

    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    mut_m = next(m for m in idx.production_methods.values() if m.simple_name == "updateConfig")
    snk_m = next(m for m in idx.production_methods.values() if m.simple_name == "persistState")
    sg.codeql_field_bridges.append(
        {
            "sink_kind": "FILE_WRITE",
            "sink_file": snk_m.file,
            "sink_line": snk_m.start_line + 1,
            "sink_method_id": snk_m.method_id,
            "mutator_file": mut_m.file,
            "mutator_line": mut_m.start_line + 1,
            "mutator_method_id": mut_m.method_id,
            "detail": "ServerConfig.storePath => Files.write <- ServerConfig.updateConfig",
        }
    )
    opens = [m for m in idx.production_methods.values() if m.simple_name.startswith("open")]
    guards = [m for m in idx.production_methods.values() if m.simple_name.startswith("isAllowed")]
    for g in guards:
        sg.codeql_guards.add(g.method_id)
    sg.native_alerts = [
        {"alert_id": f"a-{i}", "rule": f"java/path-{i}", "sink_method_id": o.method_id, "sink_line": o.start_line + 1, "method_ids": [o.method_id]}
        for i, o in enumerate(opens)
    ]
    sg.dynamic_taint_paths = [
        {"sink_method_id": o.method_id, "sink_file": o.file, "sink_line": o.start_line + 1, "sink_callee": "path", "is_remote": True, "interprocedural": True}
        for o in opens
    ]
    agent_seeds = [
        {"method_id": m.method_id, "kind": "SOURCE", "theme": "theme_c_web_markup_xss", "priority": 9, "security_question": f"Audit {m.simple_name}"}
        for m in idx.production_methods.values()
        if m.simple_name.startswith("handle")
    ]

    slicer = GuardAugmentedThinSlicer(idx, sg)
    bundles, stats = slicer.harvest_slice_bundles(agent_seeds, max_bundles=20)
    # 1. Field-bridge bundle attaches BOTH sink AND mutator slices!
    fb_bundle = next(b for b in bundles if b.origin == "CODEQL_FIELD_BRIDGE:FILE_WRITE")
    assert snk_m.method_id in fb_bundle.all_method_ids()
    assert mut_m.method_id in fb_bundle.all_method_ids()
    # 2. Agent-First slot math: static tracks capped <= 10 before SeedScan, leaving >= 10 SeedScan slots!
    assert stats["from_sarif"] == 3
    assert stats["from_entrypoints"] == 2
    assert stats["from_guards"] == 2
    assert stats["from_mad_taint"] == 2
    assert stats["from_spec"] >= 10

    # 2b. Cross-surface consolidation NEVER lets a DIRECT SSRF evict a confirmed CONDITIONAL XSS!
    from open_r2.judge_agent import AdversarialJudgeAgent
    from open_r2.models import CandidateFinding
    ssrf_direct = CandidateFinding(
        candidate_id="c-ssrf",
        title="Public entity resolver fetches network URLs",
        mechanism_type="DATAFLOW",
        security_property="Outbound network SSRF",
        input_reason="systemId",
        effect_reason="SSRF URL openConnection",
        guard_analysis="bypassed",
        conditions=["c"],
        uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": "Policy.java", "start_line": 10, "entity_id": "m-p1", "role": "SOURCE", "expression": "a"},
            {"repository_relative_path": "Policy.java", "start_line": 20, "entity_id": "m-p2", "role": "SINK", "expression": "b"},
        ],
        evidence_refs=["src-1"],
        focus_method_id="m-p1",
        critic_verdict="RETAIN",
        critic_status="CONFIRMED",
        critic_impact_tier="HIGH_IMPACT",
        critic_confidence="HIGH",
        critic_severity="HIGH",
        critic_exploitability="DIRECT",
        triage_cluster="cl-ssrf",
    )
    xss_cond = CandidateFinding(
        candidate_id="c-xss",
        title="SAX sanitizer bypass emits style HTML markup",
        mechanism_type="DATAFLOW",
        security_property="HTML sanitizer XSS",
        input_reason="html",
        effect_reason="XSS markup injection",
        guard_analysis="bypassed",
        conditions=["c"],
        uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": "Sanitizer.java", "start_line": 10, "entity_id": "m-s1", "role": "SOURCE", "expression": "a"},
            {"repository_relative_path": "Sanitizer.java", "start_line": 20, "entity_id": "m-s2", "role": "SINK", "expression": "b"},
        ],
        evidence_refs=["src-2"],
        focus_method_id="m-s1",
        critic_verdict="RETAIN",
        critic_status="CONFIRMED",
        critic_impact_tier="HIGH_IMPACT",
        critic_confidence="MEDIUM",
        critic_severity="MEDIUM",
        critic_exploitability="CONDITIONAL",
        triage_cluster="cl-xss",
    )
    pruned_cs = AdversarialJudgeAgent.consolidate_confirmed(
        {"c-ssrf": ssrf_direct, "c-xss": xss_cond},
        max_retained_clusters=3,
        max_paths_per_cluster=2,
    )
    assert ssrf_direct.critic_verdict == "RETAIN"
    assert xss_cond.critic_verdict == "RETAIN"
    assert not pruned_cs

    # 2c. Within a shared-sink cluster, distinct source files (e.g. ModuleA vs ModuleB) beat 2 paths from ModuleA!
    p_a1 = CandidateFinding(
        candidate_id="c-a1", title="Config update via BrokerA", mechanism_type="DATAFLOW", security_property="cfg",
        input_reason="rpc", effect_reason="config write", guard_analysis="none", conditions=["c"], uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": "BrokerProc.java", "start_line": 10, "entity_id": "m-ba1", "role": "SOURCE", "expression": "a1"},
            {"repository_relative_path": "Config.java", "start_line": 50, "entity_id": "m-cfg", "role": "SINK", "expression": "save"},
        ],
        evidence_refs=["src-1"], focus_method_id="m-ba1", critic_verdict="RETAIN", critic_status="CONFIRMED",
        critic_impact_tier="HIGH_IMPACT", critic_confidence="HIGH", critic_severity="CRITICAL", critic_exploitability="DIRECT",
    )
    p_a2 = CandidateFinding(
        candidate_id="c-a2", title="Config update via BrokerA caller", mechanism_type="DATAFLOW", security_property="cfg",
        input_reason="rpc", effect_reason="config write", guard_analysis="none", conditions=["c"], uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": "BrokerProc.java", "start_line": 25, "entity_id": "m-ba2", "role": "SOURCE", "expression": "a2"},
            {"repository_relative_path": "Config.java", "start_line": 50, "entity_id": "m-cfg", "role": "SINK", "expression": "save"},
        ],
        evidence_refs=["src-1"], focus_method_id="m-ba2", critic_verdict="RETAIN", critic_status="CONFIRMED",
        critic_impact_tier="HIGH_IMPACT", critic_confidence="HIGH", critic_severity="CRITICAL", critic_exploitability="DIRECT",
    )
    p_b1 = CandidateFinding(
        candidate_id="c-b1", title="Config update via NameSrv", mechanism_type="DATAFLOW", security_property="cfg",
        input_reason="rpc", effect_reason="config write", guard_analysis="none", conditions=["c"], uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": "NameSrvProc.java", "start_line": 15, "entity_id": "m-ns1", "role": "SOURCE", "expression": "b1"},
            {"repository_relative_path": "Config.java", "start_line": 50, "entity_id": "m-cfg", "role": "SINK", "expression": "save"},
        ],
        evidence_refs=["src-2"], focus_method_id="m-ns1", critic_verdict="RETAIN", critic_status="CONFIRMED",
        critic_impact_tier="HIGH_IMPACT", critic_confidence="HIGH", critic_severity="CRITICAL", critic_exploitability="CONDITIONAL",
    )
    pruned_src = AdversarialJudgeAgent.consolidate_confirmed(
        {"c-a1": p_a1, "c-a2": p_a2, "c-b1": p_b1},
        max_retained_clusters=3,
        max_paths_per_cluster=2,
    )
    assert p_b1.critic_verdict == "RETAIN"
    assert (p_a1.critic_verdict == "RETAIN") != (p_a2.critic_verdict == "RETAIN")

    # 3. Turn-1 source preservation in llm_client: Turn 1 stays verbatim, only bulky older intermediate turn (>1400 chars) folds!
    seen_msgs: list[list[dict[str, str]]] = []

    def mock_chat(_role: str, ctx: dict, _sys: str) -> str:
        seen_msgs.append(ctx["_messages"])
        return json.dumps({"status": "DEAD_END"})

    c = BudgetedLLMClient(ledger_path=tmp_path / "fold.jsonl", budget=RunBudget(), mock_responder=mock_chat)
    turn1_src = "int a = 1;\n" * 100  # 1100 chars
    mid_src = "int b = 2;\n" * 200    # 2200 chars (> 1400 -> folded!)
    latest_src = "int c = 3;\n" * 200  # 2200 chars (latest -> kept verbatim!)
    msgs = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": json.dumps({"initial_source_windows": [{"evidence_id": "slc-1", "file": "A.java", "start_line": 1, "end_line": 100, "source": turn1_src}]})},
        {"role": "assistant", "content": "{}"},
        {"role": "user", "content": json.dumps({"tool_results": [{"window": {"evidence_id": "slc-2", "file": "B.java", "start_line": 1, "end_line": 200, "source": mid_src}}]})},
        {"role": "assistant", "content": "{}"},
        {"role": "user", "content": json.dumps({"tool_results": [{"window": {"evidence_id": "slc-3", "file": "C.java", "start_line": 1, "end_line": 200, "source": latest_src}}]})},
    ]
    c.call_messages_json("case_auditor", msgs)
    sent = seen_msgs[0]
    assert "int a = 1;" in sent[1]["content"] and "[folded" not in sent[1]["content"]
    assert "[folded previously read source: slc-2" in sent[3]["content"]
    assert "int c = 3;" in sent[5]["content"] and "[folded" not in sent[5]["content"]

    # 4. GuidedRescanPlanner receives judge_evp_rescan_guidance + codeql_field_bridges cleanly!
    captured_payload: dict[str, Any] = {}

    def mock_plan(_role: str, ctx: dict, _sys: str) -> str:
        captured_payload.update(ctx)
        return json.dumps({"gap_analysis": "Checked guidance", "actions": [], "rescan_seeds": []})

    pclient = BudgetedLLMClient(ledger_path=tmp_path / "plan.jsonl", budget=RunBudget(max_requests=40), mock_responder=mock_plan)
    planner = GuidedRescanPlanner(idx, sg, pclient, slicer=slicer)
    planner.plan(
        confirmed=[],
        all_candidates=[],
        explorer_events=[],
        explored_methods=set(),
        judge_guidance=[{"candidate_id": "cand-1", "verdict": "RETAIN", "title": "Config flaw", "guidance": "Inspect sibling config mutators."}],
        max_seeds=4,
    )
    assert captured_payload["judge_evp_rescan_guidance"][0]["guidance"] == "Inspect sibling config mutators."
    assert len(captured_payload["codeql_field_bridges"]) == 1


def test_v14_2_surface_bucketing_rce_priority_and_secondary_cap() -> None:
    from open_r2.judge_agent import AdversarialJudgeAgent
    from open_r2.models import CandidateFinding

    def _mk(
        cid: str,
        title: str,
        effect: str,
        files_mids: list[tuple[str, str]],
        *,
        sev: str = "CRITICAL",
        expl: str = "CONDITIONAL",
        conf: str = "HIGH",
        cluster: str = "",
    ) -> CandidateFinding:
        nodes = [
            {
                "repository_relative_path": fp,
                "start_line": 10 + i * 5,
                "entity_id": mid,
                "role": "SOURCE" if i == 0 else ("SINK" if i == len(files_mids) - 1 else "PROPAGATION"),
                "expression": f"step_{i}",
            }
            for i, (fp, mid) in enumerate(files_mids)
        ]
        return CandidateFinding(
            candidate_id=cid,
            title=title,
            mechanism_type="DATAFLOW",
            security_property="security boundary",
            input_reason="caller input",
            effect_reason=effect,
            guard_analysis="bypassed",
            conditions=["reachable"],
            uncertainties=[],
            ordered_nodes=nodes,
            evidence_refs=["src-1"],
            focus_method_id=files_mids[0][1],
            critic_verdict="RETAIN",
            critic_status="CONFIRMED",
            critic_impact_tier="HIGH_IMPACT",
            critic_confidence=conf,
            critic_severity=sev,
            critic_exploitability=expl,
            triage_cluster=cluster or cid,
        )

    # 1. Multi-class RCE pipeline (code_exec) outranks 1-2 file local file/properties readers (both bucketed as filesystem)
    #    and ECMAScript escaping helper buckets as markup_web (NOT stealing code_exec!).
    c_rce = _mk(
        "cand-b001",
        "Untrusted lookup keys can execute scripts through default interpolator",
        "Arbitrary script evaluation",
        [("Substitutor.java", "m-1"), ("Factory.java", "m-2"), ("Interpolator.java", "m-3"), ("ScriptEval.java", "m-4")],
        sev="CRITICAL",
        expl="CONDITIONAL",
    )
    c_file = _mk(
        "cand-f001",
        "Untrusted interpolation can read arbitrary local files through file lookup",
        "Reads arbitrary local files via interpolation expression",
        [("Substitutor.java", "m-1"), ("Interpolator.java", "m-3"), ("FileReaderA.java", "m-5")],
        sev="CRITICAL",
        expl="DIRECT",
    )
    c_prop = _mk(
        "cand-f002",
        "Properties lookup reads caller-selected local properties files",
        "Reads properties files",
        [("PropReaderB.java", "m-6"), ("Factory.java", "m-2")],
        sev="CRITICAL",
        expl="DIRECT",
    )
    c_esc = _mk(
        "cand-f003",
        "ECMAScript escaping leaves template-literal interpolation executable",
        "JavaScript context escaping bypass",
        [("EscapeUtil.java", "m-7"), ("Translator.java", "m-8")],
        sev="CRITICAL",
        expl="CONDITIONAL",
    )
    c_med = _mk(
        "cand-f004",
        "Upload handler accepts external redirect URL",
        "Open redirect",
        [("UploadServlet.java", "m-9"), ("UploadServlet.java", "m-10")],
        sev="MEDIUM",
        expl="CONDITIONAL",
    )

    pruned = AdversarialJudgeAgent.consolidate_confirmed(
        {c.candidate_id: c for c in [c_rce, c_file, c_prop, c_esc, c_med]},
        max_retained_clusters=3,
        max_paths_per_cluster=2,
    )
    assert c_rce.critic_verdict == "RETAIN"
    assert c_file.critic_verdict == "RETAIN"
    assert c_esc.critic_verdict == "RETAIN"
    assert c_prop.critic_verdict == "REJECT" and pruned["cand-f002"] == "TOP_K_CAP"
    assert c_med.critic_verdict == "REJECT" and pruned["cand-f004"] == "SUBORDINATE_CONDITIONAL_PRUNED"

    # 2. Secondary HIGH cluster caps Stage-4A clones (`parent_candidate_id` set) while preserving distinct Stage-2 entrypoints,
    #    and backend XML database injection ('unescaped ... XML injection') never steals `markup_web` from real XSS!
    p_prim = _mk(
        "cand-a1",
        "Prequoted shell argument permits command injection",
        "OS command execution",
        [("Cmd.java", "m-c1"), ("Shell.java", "m-c2"), ("Exec.java", "m-c3")],
        sev="CRITICAL",
        expl="DIRECT",
        cluster="cl-prim",
    )
    p_sec1 = _mk(
        "cand-s1",
        "XML writer permits HTML attribute injection",
        "HTML markup injection",
        [("XmlWriter.java", "m-x1"), ("XmlWriter.java", "m-x2")],
        sev="HIGH",
        expl="DIRECT",
        cluster="cl-sec",
    )
    p_sec2 = _mk(
        "cand-s2",
        "DOM writer delegates unvalidated attribute to XML writer",
        "HTML markup injection",
        [("DomWriter.java", "m-d1"), ("XmlWriter.java", "m-x2")],
        sev="HIGH",
        expl="DIRECT",
        cluster="cl-sec",
    )
    p_sec2.parent_candidate_id = "cand-s1"
    pruned2 = AdversarialJudgeAgent.consolidate_confirmed(
        {"cand-a1": p_prim, "cand-s1": p_sec1, "cand-s2": p_sec2},
        max_retained_clusters=3,
        max_paths_per_cluster=2,
    )
    assert p_prim.critic_verdict == "RETAIN"
    assert p_sec1.critic_verdict == "RETAIN"
    assert p_sec2.critic_verdict == "REJECT" and pruned2["cand-s2"] == "CLUSTER_PATH_CAP"

    c_fs = _mk(
        "cand-b5-fs",
        "Attachment fallback permits path traversal writes",
        "Writes files outside directory",
        [("ServletA.java", "m-f1"), ("ProviderA.java", "m-f2")],
        sev="CRITICAL",
        expl="DIRECT",
    )
    c_xml = _mk(
        "cand-b5-xml",
        "Unescaped modifier name permits group-database XML injection",
        "Backend XML group database injection",
        [("XmlGroupDb.java", "m-g1"), ("XmlGroupDb.java", "m-g2")],
        sev="HIGH",
        expl="CONDITIONAL",
        conf="HIGH",
    )
    c_xss = _mk(
        "cand-b5-xss",
        "Page prefix enables stored cross-site scripting",
        "Stored XSS HTML anchor injection",
        [("ReportPlugin.java", "m-r1"), ("ReportPlugin.java", "m-r2")],
        sev="HIGH",
        expl="CONDITIONAL",
        conf="MEDIUM",
    )
    AdversarialJudgeAgent.consolidate_confirmed(
        {"cand-b5-fs": c_fs, "cand-b5-xml": c_xml, "cand-b5-xss": c_xss},
        max_retained_clusters=3,
        max_paths_per_cluster=2,
    )
    assert c_fs.critic_verdict == "RETAIN"
    assert c_xml.critic_verdict == "RETAIN"
    assert c_xss.critic_verdict == "RETAIN"


def test_v14_3_deser_bucket_deep_chain_frontend_route_bridge_and_siblings(tmp_path: Path) -> None:
    from open_r2.judge_agent import AdversarialJudgeAgent
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.models import CandidateFinding

    def _mk(
        cid: str,
        title: str,
        effect: str,
        files_mids: list[tuple[str, str]],
        *,
        sev: str = "CRITICAL",
        expl: str = "CONDITIONAL",
        conf: str = "HIGH",
    ) -> CandidateFinding:
        nodes = [
            {
                "repository_relative_path": fp,
                "start_line": 10 + i * 5,
                "entity_id": mid,
                "role": "SOURCE" if i == 0 else ("SINK" if i == len(files_mids) - 1 else "PROPAGATION"),
                "expression": f"step_{i}",
            }
            for i, (fp, mid) in enumerate(files_mids)
        ]
        return CandidateFinding(
            candidate_id=cid,
            title=title,
            mechanism_type="DATAFLOW",
            security_property="security boundary",
            input_reason="caller input",
            effect_reason=effect,
            guard_analysis="bypassed",
            conditions=["reachable"],
            uncertainties=[],
            ordered_nodes=nodes,
            evidence_refs=["src-1"],
            focus_method_id=files_mids[0][1],
            critic_verdict="RETAIN",
            critic_status="CONFIRMED",
            critic_impact_tier="HIGH_IMPACT",
            critic_confidence=conf,
            critic_severity=sev,
            critic_exploitability=expl,
            triage_cluster=cid,
        )

    # 1. Deserialization ('code execution' in effect_reason) stays in network_db_auth so markup_web XSS is retained!
    c_fs = _mk("c-fs", "Attachment filename traversal escapes storage directory", "Writes outside storage directory", [("Att.java", "m-1"), ("Prov.java", "m-2")], sev="CRITICAL", expl="CONDITIONAL")
    c_deser = _mk("c-deser", "Public Base64 deserializer performs unrestricted Java object deserialization", "Gadget deserialization leads to arbitrary code execution", [("Db.java", "m-3"), ("Ser.java", "m-4")], sev="CRITICAL", expl="CONDITIONAL")
    c_xml = _mk("c-xml", "Stored XML injection can forge group records", "XML attribute injection in database", [("XmlDb.java", "m-5"), ("GrpMgr.java", "m-6")], sev="HIGH", expl="CONDITIONAL")
    c_xss = _mk("c-xss", "Unescaped handler page prefix can inject markup into returned HTML", "HTML markup injection XSS", [("Handler.java", "m-7"), ("Plugin.java", "m-8")], sev="HIGH", expl="CONDITIONAL", conf="MEDIUM")
    AdversarialJudgeAgent.consolidate_confirmed({"c-fs": c_fs, "c-deser": c_deser, "c-xml": c_xml, "c-xss": c_xss}, max_retained_clusters=3, max_paths_per_cluster=2)
    assert c_fs.critic_verdict == "RETAIN"
    assert c_deser.critic_verdict == "RETAIN"
    assert c_xss.critic_verdict == "RETAIN"
    assert c_xml.critic_verdict == "REJECT"

    # 2. Deep 3-file CRITICAL endpoint chain outranks shallow 2-file wrapper in same bucket!
    c_deep = _mk("c-deep", "Framework resource endpoint permits classpath resource traversal", "Reads classpath files outside resource root", [("Handler.java", "m-h"), ("Meta.java", "m-m"), ("Loader.java", "m-l")], sev="CRITICAL", expl="CONDITIONAL", conf="HIGH")
    c_wrap = _mk("c-wrap", "Public resource resolver permits webapp path traversal", "Reads webapp files", [("Res.java", "m-r"), ("ExtCtx.java", "m-e")], sev="CRITICAL", expl="DIRECT", conf="HIGH")
    c_ssrf = _mk("c-ssrf", "Template URI resolution permits server-side requests", "SSRF to internal URLs", [("Fac.java", "m-f"), ("Comp.java", "m-c")], sev="HIGH", expl="DIRECT", conf="HIGH")
    c_state = _mk("c-state", "State deserialization accepts unauthenticated bytes", "ObjectInputStream deserialization", [("State.java", "m-s1"), ("Stream.java", "m-s2")], sev="CRITICAL", expl="CONDITIONAL", conf="HIGH")
    AdversarialJudgeAgent.consolidate_confirmed({"c-deep": c_deep, "c-wrap": c_wrap, "c-ssrf": c_ssrf, "c-state": c_state}, max_retained_clusters=3, max_paths_per_cluster=2)
    assert c_deep.critic_verdict == "RETAIN"

    # 3. Frontend .js file with DOM sink (.append) + AJAX route links directly to @RequestMapping Controller in recon!
    repo = tmp_path / "mvc_repo"
    (repo / "src/main/java/com/web").mkdir(parents=True)
    (repo / "src/main/resources/static/js").mkdir(parents=True)
    (repo / "src/main/java/com/web/GroupAdminController.java").write_text(
        """package com.web;
@Controller
@RequestMapping("/groupadmin")
public class GroupAdminController {
    @RequestMapping("/pageList")
    public Object pageList(String title) {
        return title;
    }
}
""",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/web/SafeGuardApi.java").write_text(
        """package com.web;
public class SafeGuardApi {
    public String getValidHref(String url) {
        if (url == null) {
            return "";
        }
        return url.trim();
    }
    public String getValidDimension(String dim, String fallback) {
        if (dim == null || dim.isEmpty()) {
            return fallback;
        }
        return dim;
    }
}
""",
        encoding="utf-8",
    )
    (repo / "src/main/resources/static/js/groupadmin.list.js").write_text(
        """$.post(base_url + "/groupadmin/pageList", function(data) { $("#tb").append("<tr>" + data.title + "</tr>"); });\n""",
        encoding="utf-8",
    )
    idx = RepositoryIndex(repo)
    recon = idx.project_recon_summary()
    assert any("GroupAdminController.pageList" in m["name"] for m in recon["resource_linked_methods"])

    # 4. Compact guard-library sibling expansion runs cleanly without NameError and verifies same-class public guard sibling!
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    href_m = next(m for m in idx.production_methods.values() if m.simple_name == "getValidHref")
    dim_m = next(m for m in idx.production_methods.values() if m.simple_name == "getValidDimension")
    w_href = idx.read_method(href_m.method_id)
    p1 = CandidateFinding(
        candidate_id="cand-href", title="getValidHref permits entity scheme", mechanism_type="DATAFLOW",
        security_property="href guard", input_reason="url", effect_reason="XSS", guard_analysis="bypassed",
        conditions=["c"], uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": href_m.file, "start_line": href_m.start_line + 1, "entity_id": href_m.method_id, "role": "SOURCE", "expression": "url"},
            {"repository_relative_path": href_m.file, "start_line": href_m.end_line - 1, "entity_id": href_m.method_id, "role": "SINK", "expression": "return"},
        ],
        evidence_refs=[w_href.evidence_id], focus_method_id=href_m.method_id,
        critic_verdict="RETAIN", critic_status="CONFIRMED", critic_impact_tier="HIGH_IMPACT",
        critic_confidence="HIGH", critic_severity="HIGH", critic_exploitability="CONDITIONAL", triage_cluster="cl-href",
    )
    p2 = _mk("cand-other", "Other guard issue", "XSS", [("Other.java", "m-o1"), ("Other.java", "m-o2")], sev="HIGH", expl="CONDITIONAL")

    def mock_sib(role: str, ctx: dict, _sys: str) -> str:
        assert role == "sibling_expander"
        win = ctx["source_windows"][0]
        return json.dumps({
            "sibling_expansions": [{
                "candidate_id": "cand-href",
                "confirmed_siblings": [{
                    "sibling_id": dim_m.method_id,
                    "evidence_id": win["evidence_id"],
                    "source_line": dim_m.start_line + 1,
                    "sink_line": dim_m.start_line + 2,
                    "reason": "Returns unvalidated fallback string directly.",
                }],
            }]
        })

    jclient = BudgetedLLMClient(ledger_path=tmp_path / "sib.jsonl", budget=RunBudget(max_requests=20), mock_responder=mock_sib)
    judge = AdversarialJudgeAgent(idx, sg, jclient, RunBudget(max_requests=20))
    cdict = {"cand-href": p1, "cand-other": p2}
    res_sib = judge.expand_confirmed_siblings(cdict, max_paths_per_cluster=2)
    assert res_sib["sibling_paths"] == 1


def test_v15_0_trust_boundary_sarif_expr_view_bridge_and_facade_closure(tmp_path: Path) -> None:
    from open_r2.explorer_agent import _focal_node_expression
    from open_r2.judge_agent import AdversarialJudgeAgent
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.models import CandidateFinding, RunBudget
    from open_r2.repo_index import RepositoryIndex
    from open_r2.slicer import GuardAugmentedThinSlicer
    from open_r2.static_engine import StaticGraph

    # 1. Focal AST expression strips incidental inner .toString() on real SQL/RCE sinks while preserving true toString/println calls
    assert _focal_node_expression("ResultSet rs = stat.executeQuery(sql.toString());") == "stat.executeQuery(sql)"
    assert "toString" not in _focal_node_expression("Runtime.getRuntime().exec(cmdBuilder.toString());")
    assert "toString" in _focal_node_expression("return sb.toString();")
    assert "println" in _focal_node_expression("System.out.println(sql.toString());")

    # 2. Multi-endpoint SERVER_APPLICATION archetype + View/HTML-Component deterministic slicing + isolated utility gate
    app_repo = tmp_path / "server_app"
    (app_repo / "src/main/java/com/app/web").mkdir(parents=True)
    (app_repo / "src/main/java/com/app/util").mkdir(parents=True)
    (app_repo / "src/main/java/com/app/plugin").mkdir(parents=True)
    (app_repo / "src/main/resources/static/js").mkdir(parents=True)
    for i, name in enumerate(["TaskController", "GroupController", "LogController", "UserController"], 1):
        (app_repo / f"src/main/java/com/app/web/{name}.java").write_text(
            f"""package com.app.web;
@Controller
@RequestMapping("/mod{i}")
public class {name} {{
    @RequestMapping("/save")
    public String save(String payload) {{
        return payload;
    }}
}}
""",
            encoding="utf-8",
        )
    (app_repo / "src/main/java/com/app/util/SerializeTool.java").write_text(
        """package com.app.util;
import java.io.*;
public class SerializeTool {
    public static Object deserialize(byte[] data) throws Exception {
        return new ObjectInputStream(new ByteArrayInputStream(data)).readObject();
    }
}
""",
        encoding="utf-8",
    )
    (app_repo / "src/main/java/com/app/plugin/BadgePlugin.java").write_text(
        """package com.app.plugin;
public class BadgePlugin {
    public String execute(String label) {
        String html = "<div class=\\"badge\\">" + label + "</div>";
        return html;
    }
}
""",
        encoding="utf-8",
    )
    (app_repo / "src/main/resources/static/js/mod4.index.js").write_text(
        """$.post("/mod4/save", function(d) { $("#panel").append("<span>" + d + "</span>"); });\n""",
        encoding="utf-8",
    )
    idx_app = RepositoryIndex(app_repo)
    sg_app = StaticGraph(idx_app)
    sg_app.load_ast_call_fallback()
    assert idx_app.repo_archetype()["archetype"] == "SERVER_APPLICATION"

    slicer_app = GuardAugmentedThinSlicer(idx_app, sg_app)
    bundles, bstats = slicer_app.harvest_slice_bundles([], max_bundles=14)
    assert bstats["from_view_bridges"] >= 2
    bundle_names = {idx_app.production_methods[b.primary_method_id].qualified_name for b in bundles}
    assert any("UserController.save" in qn for qn in bundle_names)
    assert any("BadgePlugin.execute" in qn for qn in bundle_names)

    ser_m = next(m for m in idx_app.production_methods.values() if m.simple_name == "deserialize")
    ctrl_m = next(m for m in idx_app.production_methods.values() if "TaskController.save" in m.qualified_name)
    w_ser = idx_app.read_method(ser_m.method_id)
    w_ctrl = idx_app.read_method(ctrl_m.method_id)
    c_util = CandidateFinding(
        candidate_id="cand-util", title="Public deserialize helper", mechanism_type="DATAFLOW",
        security_property="deserialization", input_reason="bytes", effect_reason="ObjectInputStream RCE",
        guard_analysis="none", conditions=["c"], uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": ser_m.file, "start_line": ser_m.start_line, "entity_id": ser_m.method_id, "role": "SOURCE", "expression": "data"},
            {"repository_relative_path": ser_m.file, "start_line": ser_m.start_line + 1, "entity_id": ser_m.method_id, "role": "SINK", "expression": "readObject"},
        ],
        evidence_refs=[w_ser.evidence_id], focus_method_id=ser_m.method_id,
    )
    c_web = CandidateFinding(
        candidate_id="cand-web", title="Stored XSS via controller", mechanism_type="DATAFLOW",
        security_property="XSS", input_reason="HTTP param", effect_reason="DOM append XSS",
        guard_analysis="none", conditions=["c"], uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": ctrl_m.file, "start_line": ctrl_m.start_line + 1, "entity_id": ctrl_m.method_id, "role": "SOURCE", "expression": "payload"},
            {"repository_relative_path": "src/main/resources/static/js/mod1.index.js", "start_line": 1, "role": "SINK", "expression": "append"},
        ],
        evidence_refs=[w_ctrl.evidence_id], focus_method_id=ctrl_m.method_id,
    )

    def mock_judge_ok(_role: str, _ctx: dict, _sys: str) -> str:
        return json.dumps({
            "verdict": "CONFIRMED_VULN",
            "guard_verdict": "NO_GUARD",
            "impact_tier": "HIGH_IMPACT",
            "severity": "CRITICAL",
            "confidence": "HIGH",
            "exploitability": "DIRECT",
            "root_cause_group": "rc",
            "exploit_sketch": "Send malicious payload to trigger sink.",
            "reason": "Confirmed in mock.",
            "evidence_refs": [],
            "additional_steps": [],
            "actions": [],
        })

    jc_app = BudgetedLLMClient(ledger_path=tmp_path / "japp.jsonl", budget=RunBudget(max_requests=20), mock_responder=mock_judge_ok)
    judge_app = AdversarialJudgeAgent(idx_app, sg_app, jc_app, RunBudget(max_requests=20))
    judge_app.judge_all({"cand-util": c_util, "cand-web": c_web})
    assert c_util.critic_verdict == "REJECT"
    assert c_web.critic_verdict == "RETAIN"

    # 3. Transitive 2-hop public facade closure + raw evaluateExpressionGet contract filter on libraries
    lib_repo = tmp_path / "san_lib"
    (lib_repo / "src/main/java/org/lib").mkdir(parents=True)
    (lib_repo / "src/main/java/org/lib/Facade.java").write_text(
        """package org.lib;
public class Facade {
    public String scan(String taintedHtml) {
        return new DomScanner().scan(taintedHtml);
    }
}
""",
        encoding="utf-8",
    )
    (lib_repo / "src/main/java/org/lib/DomScanner.java").write_text(
        """package org.lib;
public class DomScanner {
    public String scan(String html) {
        return new StyleScanner().scanStyleSheet(html);
    }
}
""",
        encoding="utf-8",
    )
    (lib_repo / "src/main/java/org/lib/StyleScanner.java").write_text(
        """package org.lib;
public class StyleScanner {
    public String scanStyleSheet(String css) {
        return new StyleHandler().importSheet(css);
    }
}
""",
        encoding="utf-8",
    )
    (lib_repo / "src/main/java/org/lib/StyleHandler.java").write_text(
        """package org.lib;
import java.net.URL;
public class StyleHandler {
    public String importSheet(String uri) {
        try {
            return new URL(uri).openStream().toString();
        } catch (Exception e) {
            return "";
        }
    }
}
""",
        encoding="utf-8",
    )
    (lib_repo / "src/main/java/org/lib/ElApi.java").write_text(
        """package org.lib;
public class ElApi {
    public Object evaluateExpressionGet(Object ctx, String expr) {
        return expr;
    }
}
""",
        encoding="utf-8",
    )
    idx_lib = RepositoryIndex(lib_repo)
    sg_lib = StaticGraph(idx_lib)
    sg_lib.load_ast_call_fallback()
    assert idx_lib.repo_archetype()["archetype"] == "LIBRARY_OR_FRAMEWORK"

    style_m = next(m for m in idx_lib.production_methods.values() if m.simple_name == "scanStyleSheet")
    hnd_m = next(m for m in idx_lib.production_methods.values() if m.simple_name == "importSheet")
    el_m = next(m for m in idx_lib.production_methods.values() if m.simple_name == "evaluateExpressionGet")
    w_st = idx_lib.read_method(style_m.method_id)
    w_hn = idx_lib.read_method(hnd_m.method_id)
    w_el = idx_lib.read_method(el_m.method_id)

    c_el = CandidateFinding(
        candidate_id="cand-el", title="Public API evaluates EL expression", mechanism_type="DATAFLOW",
        security_property="EL eval", input_reason="expr", effect_reason="EL evaluation",
        guard_analysis="none", conditions=["c"], uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": el_m.file, "start_line": el_m.start_line, "entity_id": el_m.method_id, "role": "SOURCE", "expression": "expr"},
            {"repository_relative_path": el_m.file, "start_line": el_m.start_line + 1, "entity_id": el_m.method_id, "role": "SINK", "expression": "return expr"},
        ],
        evidence_refs=[w_el.evidence_id], focus_method_id=el_m.method_id,
    )
    c_css = CandidateFinding(
        candidate_id="cand-css", title="CSS import SSRF", mechanism_type="DATAFLOW",
        security_property="SSRF", input_reason="css", effect_reason="openStream",
        guard_analysis="bypassed", conditions=["c"], uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": style_m.file, "start_line": style_m.start_line + 1, "entity_id": style_m.method_id, "role": "SOURCE", "expression": "scanStyleSheet"},
            {"repository_relative_path": hnd_m.file, "start_line": hnd_m.start_line + 2, "entity_id": hnd_m.method_id, "role": "SINK", "expression": "openStream"},
        ],
        evidence_refs=[w_st.evidence_id, w_hn.evidence_id], focus_method_id=style_m.method_id,
    )

    def mock_lib(role: str, _ctx: dict, _sys: str) -> str:
        if role == "entry_expander":
            return json.dumps({"expansions": []})
        return mock_judge_ok(role, _ctx, _sys)

    jc_lib = BudgetedLLMClient(ledger_path=tmp_path / "jlib.jsonl", budget=RunBudget(max_requests=20), mock_responder=mock_lib)
    judge_lib = AdversarialJudgeAgent(idx_lib, sg_lib, jc_lib, RunBudget(max_requests=20))
    judge_lib.judge_all({"cand-el": c_el, "cand-css": c_css})
    assert c_el.critic_verdict == "REJECT"
    assert c_css.critic_verdict == "RETAIN"

    judge_lib.expand_confirmed_entry_and_wiring_paths({"cand-css": c_css}, max_paths_per_cluster=2)
    files_chain = [n["repository_relative_path"].rsplit("/", 1)[-1] for n in c_css.ordered_nodes]
    assert files_chain[:2] == ["Facade.java", "DomScanner.java"]

    # 4. v15.1: Distinct intermediate Plugin classes sharing (MarkupParser, PluginInvoker) BOTH survive consolidation!
    def _mk_plugin(cid: str, plugin_file: str, g_verdict: str) -> CandidateFinding:
        return CandidateFinding(
            candidate_id=cid, title=f"XSS via {plugin_file}", mechanism_type="DATAFLOW",
            security_property="XSS", input_reason="param", effect_reason="HTML markup XSS",
            guard_analysis="bypassed", conditions=["c"], uncertainties=[],
            ordered_nodes=[
                {"repository_relative_path": "Parser.java", "start_line": 10, "entity_id": "m-parser", "role": "SOURCE", "expression": "parse"},
                {"repository_relative_path": plugin_file, "start_line": 20, "entity_id": f"m-{cid}", "role": "PROPAGATION", "expression": "execute"},
                {"repository_relative_path": "Invoker.java", "start_line": 30, "entity_id": "m-inv", "role": "SINK", "expression": "invoke"},
            ],
            evidence_refs=["src-1"], focus_method_id=f"m-{cid}",
            critic_verdict="RETAIN", critic_status="CONFIRMED", critic_impact_tier="HIGH_IMPACT",
            critic_confidence="HIGH", critic_severity="HIGH", critic_exploitability="CONDITIONAL",
            guard_verdict=g_verdict, triage_cluster="cl-plugin",
        )

    c_fs_top = CandidateFinding(
        candidate_id="cand-fs-top", title="Path traversal in upload", mechanism_type="DATAFLOW",
        security_property="path", input_reason="name", effect_reason="writes outside storage directory",
        guard_analysis="none", conditions=["c"], uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": "UploadServlet.java", "start_line": 10, "entity_id": "m-u1", "role": "SOURCE", "expression": "req"},
            {"repository_relative_path": "Provider.java", "start_line": 40, "entity_id": "m-u2", "role": "SINK", "expression": "write"},
        ],
        evidence_refs=["src-1"], focus_method_id="m-u1",
        critic_verdict="RETAIN", critic_status="CONFIRMED", critic_impact_tier="HIGH_IMPACT",
        critic_confidence="HIGH", critic_severity="CRITICAL", critic_exploitability="CONDITIONAL",
        guard_verdict="NO_GUARD", triage_cluster="cl-fs",
    )
    c_plug_a = _mk_plugin("cand-plug-a", "CalendarPlugin.java", "NO_GUARD")
    c_plug_b = _mk_plugin("cand-plug-b", "ReportPlugin.java", "BYPASSED")
    AdversarialJudgeAgent.consolidate_confirmed(
        {"cand-fs-top": c_fs_top, "cand-plug-a": c_plug_a, "cand-plug-b": c_plug_b},
        max_retained_clusters=3,
        max_paths_per_cluster=2,
    )
    assert c_plug_b.critic_verdict == "RETAIN"
    assert c_plug_a.critic_verdict == "RETAIN"


def test_v16_0_ast_control_guard_slicing_state_bridge_and_portfolio_synthesis(tmp_path: Path) -> None:
    from open_r2.judge_agent import AdversarialJudgeAgent
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.models import CandidateFinding, RunBudget
    from open_r2.repo_index import RepositoryIndex
    from open_r2.static_engine import StaticGraph

    repo = tmp_path / "repo_v160"
    (repo / "src/main/java/com/app").mkdir(parents=True)
    (repo / "src/main/resources/static").mkdir(parents=True)
    # 1. Custom-named dominating guard (`vetoOpaquePath`) with ZERO English guard keywords in its name!
    (repo / "src/main/java/com/app/ResourceDispatcher.java").write_text(
        """package com.app;
public class ResourceDispatcher {
    public String serve(String name) {
        if (vetoOpaquePath(name)) {
            return null;
        }
        return loadRaw(name);
    }
    private boolean vetoOpaquePath(String name) {
        return name.endsWith(".class");
    }
    private String loadRaw(String name) {
        return "data:" + name;
    }
}
""",
        encoding="utf-8",
    )
    # 2. Same-controller Stored XSS state bridge (`addItem` -> `listItems` -> `items.js`)
    (repo / "src/main/java/com/app/ItemController.java").write_text(
        """package com.app;
public class ItemController {
    public void addItem(String title) {
        String saved = title;
    }
    public String listItems() {
        return "items";
    }
}
""",
        encoding="utf-8",
    )
    (repo / "src/main/resources/static/items.js").write_text(
        "document.getElementById('tbl').innerHTML = row.title;\n",
        encoding="utf-8",
    )
    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()

    serve_m = next(m for m in idx.production_methods.values() if m.simple_name == "serve")
    veto_m = next(m for m in idx.production_methods.values() if m.simple_name == "vetoOpaquePath")
    add_m = next(m for m in idx.production_methods.values() if m.simple_name == "addItem")
    list_m = next(m for m in idx.production_methods.values() if m.simple_name == "listItems")
    w_serve = idx.read_method(serve_m.method_id)

    def mock_synth(role: str, _ctx: dict, _sys: str) -> str:
        if role == "portfolio_synthesizer":
            return json.dumps(
                {
                    "portfolio_rationale": "Merge shared token guard RCE, keep Stored XSS and SSRF, drop startup XML and sample stub.",
                    "retained_clusters": [
                        {"cluster_id": "rpc_rce", "kept_candidate_ids": ["c-rce1"], "why_retained": "Primary unauthenticated RCE."},
                        {"cluster_id": "stored_xss", "kept_candidate_ids": ["c-xss"], "why_retained": "Independent Stored XSS."},
                        {"cluster_id": "http_ssrf", "kept_candidate_ids": ["c-ssrf"], "why_retained": "Independent HTTP SSRF."},
                    ],
                    "dropped_candidates": [
                        {"candidate_id": "c-kill", "reason": "DUPLICATE_ROOT_CAUSE"},
                        {"candidate_id": "c-sample", "reason": "SAMPLE_OR_SELF_ADMIN"},
                    ],
                }
            )
        return "{}"

    client = BudgetedLLMClient(ledger_path=tmp_path / "j160.jsonl", budget=RunBudget(), mock_responder=mock_synth)
    judge = AdversarialJudgeAgent(idx, sg, client, RunBudget())

    # A. Pure AST control-dependence resolves `vetoOpaquePath` with zero keyword reliance!
    dom_guards = judge.slicer.resolve_control_guard_callees(serve_m.method_id, {serve_m.start_line + 4})
    assert veto_m.method_id in dom_guards
    c_disp = CandidateFinding(
        candidate_id="cand-disp", title="Resource path traversal", mechanism_type="DATAFLOW",
        security_property="traversal", input_reason="name", effect_reason="discloses resource",
        guard_analysis="checks helper", conditions=["c"], uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": serve_m.file, "start_line": serve_m.start_line, "entity_id": serve_m.method_id, "role": "SOURCE", "expression": "serve"},
            {"repository_relative_path": serve_m.file, "start_line": serve_m.start_line + 4, "entity_id": serve_m.method_id, "role": "SINK", "expression": "loadRaw"},
        ],
        evidence_refs=[w_serve.evidence_id], focus_method_id=serve_m.method_id,
    )
    wins, _ = judge._preload_context_windows(c_disp)
    assert any(w.method_id == veto_m.method_id for w in wins.values())

    # B. Same-controller Stored XSS state bridge (`addItem -> listItems -> items.js`) gets CODEQL_GRAPH_CONNECTED!
    sv = sg.verify_candidate_static_support(
        [
            {"repository_relative_path": add_m.file, "start_line": add_m.start_line, "entity_id": add_m.method_id, "role": "SOURCE"},
            {"repository_relative_path": list_m.file, "start_line": list_m.start_line, "entity_id": list_m.method_id, "role": "PROPAGATION"},
            {"repository_relative_path": "src/main/resources/static/items.js", "start_line": 1, "role": "SINK"},
        ]
    )
    assert sv["status"] == "CODEQL_GRAPH_CONNECTED"

    # C. Holistic Stage-3B Portfolio Synthesizer merges duplicate root causes and prunes sample/config noise cleanly!
    def _mk(cid: str, title: str, eff: str, sev: str, src_f: str, gua_mid: str | None, snk_f: str, g_verd: str = "BYPASSED", sup: str = "CODEQL_TAINT_CONFIRMED") -> CandidateFinding:
        nodes = [{"repository_relative_path": src_f, "start_line": 10, "entity_id": f"m-src-{cid}", "role": "SOURCE", "expression": "req"}]
        if gua_mid:
            nodes.append({"repository_relative_path": "RpcServer.java", "start_line": 50, "entity_id": gua_mid, "role": "GUARD", "expression": "checkToken"})
        nodes.append({"repository_relative_path": snk_f, "start_line": 80, "entity_id": f"m-snk-{cid}", "role": "SINK", "expression": "sink"})
        return CandidateFinding(
            candidate_id=cid, title=title, mechanism_type="DATAFLOW",
            security_property="sec", input_reason="in", effect_reason=eff,
            guard_analysis="ga", conditions=["c"], uncertainties=[],
            ordered_nodes=nodes, evidence_refs=["e1"], focus_method_id=f"m-src-{cid}",
            critic_verdict="RETAIN", critic_status="CONFIRMED", critic_impact_tier="HIGH_IMPACT",
            critic_confidence="HIGH", critic_severity=sev, critic_exploitability="CONDITIONAL",
            guard_verdict=g_verd, static_support=sup, triage_cluster=f"cl-{cid}",
        )

    c_rce1 = _mk("c-rce1", "Groovy handler compilation", "groovy code execution", "CRITICAL", "RpcServer.java", "m-token-guard", "DynamicCompiler.java")
    c_kill = _mk("c-kill", "Unauthenticated job stop", "unauthorized action", "HIGH", "RpcServer.java", "m-token-guard", "TaskStopper.java")
    c_xss = _mk("c-xss", "Stored XSS in dashboard", "unescaped html markup xss", "HIGH", "DashController.java", None, "dash.js", "NO_GUARD")
    c_sample = _mk("c-sample", "Sample plugin XSS", "unescaped html xss", "HIGH", "SampleEchoPlugin.java", None, "common.js", "NO_GUARD")
    c_ssrf = _mk("c-ssrf", "Controller HTTP SSRF", "server-side request to url", "HIGH", "LogController.java", None, "HttpUtil.java", "NO_GUARD", "CODEQL_TAINT_CONFIRMED")

    pool = {c.candidate_id: c for c in (c_rce1, c_kill, c_xss, c_sample, c_ssrf)}
    res = judge.synthesize_portfolio(pool, project_summary="Distributed scheduler web app", max_retained_clusters=3, max_paths_per_cluster=2)
    assert res["mode"] == "agentic_portfolio_synthesis"
    assert c_rce1.critic_verdict == "RETAIN"
    assert c_xss.critic_verdict == "RETAIN"
    assert c_ssrf.critic_verdict == "RETAIN"
    assert c_kill.critic_verdict == "REJECT"
    assert c_sample.critic_verdict == "REJECT"

    # D. Commented-out `.toString()` or `.println()` in multi-line extracted snippets is stripped cleanly!
    from open_r2.explorer_agent import _focal_node_expression

    expr_with_comment = _focal_node_expression(
        "protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest msg) {\n"
        "    // byteBuf.toString(CharsetUtil.UTF_8);\n"
        "    String body = parse(msg);"
    )
    assert "toString" not in expr_with_comment
    expr_wrapped_eval = _focal_node_expression("return Objects.toString(scriptEngine.eval(script), null);")
    assert expr_wrapped_eval == "scriptEngine.eval(script)"
    assert _focal_node_expression("return obj.toString();") == "return obj.toString();"

    # E. Disjoint-CRITICAL Soundness Invariant preserves vertex-disjoint CRITICAL findings dropped as WEAKER_SECONDARY,
    #    while respecting shared-sink merges and RAW_CAPABILITY_API drops!
    def mock_synth_lib(role: str, _ctx: dict, _sys: str) -> str:
        if role == "portfolio_synthesizer":
            return json.dumps(
                {
                    "portfolio_rationale": "Retain primary subsystem.",
                    "retained_clusters": [
                        {"cluster_id": "subsys_a", "kept_candidate_ids": ["c-crit-a"], "why_retained": "Primary."}
                    ],
                    "dropped_candidates": [
                        {"candidate_id": "c-crit-b", "reason": "WEAKER_SECONDARY"},
                        {"candidate_id": "c-crit-same-sink", "reason": "DUPLICATE_ROOT_CAUSE"},
                        {"candidate_id": "c-crit-raw-api", "reason": "RAW_CAPABILITY_API"},
                    ],
                }
            )
        return "{}"

    client_lib2 = BudgetedLLMClient(ledger_path=tmp_path / "j164_disj.jsonl", budget=RunBudget(), mock_responder=mock_synth_lib)
    judge_lib2 = AdversarialJudgeAgent(idx, sg, client_lib2, RunBudget())
    c_crit_a = _mk("c-crit-a", "Subsystem A traversal", "reads arbitrary classpath resource", "CRITICAL", serve_m.file, None, "LoaderA.java", "BYPASSED")
    c_crit_a.ordered_nodes[0]["entity_id"] = serve_m.method_id
    c_crit_b = _mk("c-crit-b", "Subsystem B traversal", "reads arbitrary external resource", "CRITICAL", add_m.file, None, "LoaderB.java", "BYPASSED")
    c_crit_b.ordered_nodes[0]["entity_id"] = add_m.method_id
    c_crit_same = _mk("c-crit-same-sink", "Subsystem A alt caller", "reads arbitrary classpath resource", "CRITICAL", list_m.file, None, "LoaderA.java", "BYPASSED")
    c_crit_same.ordered_nodes[0]["entity_id"] = list_m.method_id
    c_crit_raw = _mk("c-crit-raw-api", "Raw builder capability", "executes caller command", "CRITICAL", "BuilderRaw.java", None, "RawExec.java", "NO_GUARD")
    pool_disj = {c.candidate_id: c for c in (c_crit_a, c_crit_b, c_crit_same, c_crit_raw)}
    judge_lib2.synthesize_portfolio(pool_disj, project_summary="Framework library", max_retained_clusters=3, max_paths_per_cluster=2)
    assert c_crit_a.critic_verdict == "RETAIN"
    assert c_crit_b.critic_verdict == "RETAIN"
    assert c_crit_same.critic_verdict == "REJECT"
    assert c_crit_raw.critic_verdict == "REJECT"

    # F. v16.5 Parent-Child Fate Coupling & Compiler Taint Dominance:
    #    1) Orphan caller-expansion clone (`parent_candidate_id`) is rejected when its parent is dropped;
    #    2) Wired CODEQL_TAINT_CONFIRMED root finding upgrades weaker SINGLE_METHOD_LOCAL / unwired slot!
    def mock_synth_v165(role: str, _ctx: dict, _sys: str) -> str:
        if role == "portfolio_synthesizer":
            return json.dumps(
                {
                    "portfolio_rationale": "Select local candidate.",
                    "retained_clusters": [
                        {"cluster_id": "local_rule", "kept_candidate_ids": ["c-local-only"], "why_retained": "Selected."},
                        {"cluster_id": "unwired_flt", "kept_candidate_ids": ["c-unwired", "c-orphan-clone"], "why_retained": "Selected."},
                    ],
                    "dropped_candidates": [
                        {"candidate_id": "c-taint-wired", "reason": "WEAKER_SECONDARY"},
                        {"candidate_id": "c-dropped-parent", "reason": "RAW_CAPABILITY_API"},
                    ],
                }
            )
        return "{}"

    # Build a >=35-method index on a temp repo so `is_wired_in_repo` checks real cross-class references!
    big_repo = tmp_path / "repo_v165_wiring"
    (big_repo / "src/main/java/com/lib").mkdir(parents=True)
    (big_repo / "src/main/java/com/lib/WiredValidator.java").write_text(
        "package com.lib;\npublic class WiredValidator {\n  public boolean checkDir(String p) { return p.startsWith(\"/tmp\"); }\n}\n",
        encoding="utf-8",
    )
    (big_repo / "src/main/java/com/lib/CallerHub.java").write_text(
        "package com.lib;\npublic class CallerHub {\n"
        + "  private final WiredValidator v = new WiredValidator();\n"
        + "".join(f"  public boolean m{i}(String x) {{ return v.checkDir(x); }}\n" for i in range(36))
        + "}\n",
        encoding="utf-8",
    )
    (big_repo / "src/main/java/com/lib/IsolatedWrapper.java").write_text(
        "package com.lib;\npublic class IsolatedWrapper {\n  public void doWrap(String p) {}\n}\n",
        encoding="utf-8",
    )
    idx_big = RepositoryIndex(big_repo)
    sg_big = StaticGraph(idx_big)
    sg_big.load_ast_call_fallback()
    wv_m = next(m for m in idx_big.production_methods.values() if m.simple_name == "checkDir")
    iw_m = next(m for m in idx_big.production_methods.values() if m.simple_name == "doWrap")
    m0_m = next(m for m in idx_big.production_methods.values() if m.simple_name == "m0")

    client_165 = BudgetedLLMClient(ledger_path=tmp_path / "j165.jsonl", budget=RunBudget(), mock_responder=mock_synth_v165)
    judge_165 = AdversarialJudgeAgent(idx_big, sg_big, client_165, RunBudget())

    c_taint = _mk("c-taint-wired", "Directory validator prefix bypass", "path traversal outside root", "HIGH", wv_m.file, None, wv_m.file, "BYPASSED", "CODEQL_TAINT_CONFIRMED")
    c_taint.ordered_nodes[0]["entity_id"] = wv_m.method_id
    c_taint.ordered_nodes[1]["entity_id"] = wv_m.method_id

    c_local = _mk("c-local-only", "Sanitizer href rule", "javascript href xss", "HIGH", m0_m.file, None, "OtherRule.java", "BYPASSED", "SINGLE_METHOD_LOCAL")
    c_local.ordered_nodes[0]["entity_id"] = m0_m.method_id

    c_unwired = _mk("c-unwired", "Dispatcher prefix check", "request path bypass", "HIGH", iw_m.file, None, iw_m.file, "BYPASSED", "CODEQL_TAINT_CONFIRMED")
    c_unwired.ordered_nodes[0]["entity_id"] = iw_m.method_id
    c_unwired.ordered_nodes[1]["entity_id"] = iw_m.method_id

    c_parent = _mk("c-dropped-parent", "Raw archive packer", "writes archive file", "CRITICAL", m0_m.file, None, "Packer.java", "NO_GUARD", "CODEQL_TAINT_CONFIRMED")
    c_parent.ordered_nodes[0]["entity_id"] = m0_m.method_id
    c_clone = _mk("c-orphan-clone", "Delegating archive packer", "writes archive file", "CRITICAL", iw_m.file, None, "Packer.java", "NO_GUARD", "CODEQL_TAINT_CONFIRMED")
    c_clone.parent_candidate_id = "c-dropped-parent"
    c_clone.ordered_nodes[0]["entity_id"] = iw_m.method_id

    pool_165 = {c.candidate_id: c for c in (c_taint, c_local, c_unwired, c_parent, c_clone)}
    judge_165.synthesize_portfolio(pool_165, project_summary="Security validation library", max_retained_clusters=3, max_paths_per_cluster=2)
    assert c_taint.critic_verdict == "RETAIN"
    assert c_clone.critic_verdict == "REJECT"

    # G. v16.6 Polymorphic/Descriptor Wiring, Broken-Chain Proof Gate & 4-Axis Pareto Dominance:
    poly_repo = tmp_path / "repo_v166_poly"
    (poly_repo / "src/main/java/com/plug").mkdir(parents=True)
    (poly_repo / "src/main/resources/META-INF/services").mkdir(parents=True)
    (poly_repo / "src/main/java/com/plug/ActionPlugin.java").write_text(
        "package com.plug;\npublic interface ActionPlugin { String execute(String arg); }\n",
        encoding="utf-8",
    )
    (poly_repo / "src/main/java/com/plug/FirstPlugin.java").write_text(
        "package com.plug;\npublic class FirstPlugin implements ActionPlugin { public String execute(String a) { return a; } }\n",
        encoding="utf-8",
    )
    (poly_repo / "src/main/java/com/plug/SecondPlugin.java").write_text(
        "package com.plug;\npublic class SecondPlugin implements ActionPlugin { public String execute(String a) { return \"<div>\" + a; } }\n",
        encoding="utf-8",
    )
    (poly_repo / "src/main/java/com/plug/BulkFiller.java").write_text(
        "package com.plug;\npublic class BulkFiller {\n"
        + "".join(f"  public int f{i}(int x) {{ return x + {i}; }}\n" for i in range(36))
        + "}\n",
        encoding="utf-8",
    )
    (poly_repo / "src/main/resources/META-INF/services/com.plug.ActionPlugin").write_text(
        "com.plug.SecondPlugin\n",
        encoding="utf-8",
    )
    idx_poly = RepositoryIndex(poly_repo)
    assert "com.plug.SecondPlugin" in idx_poly.descriptor_referenced_types
    sg_poly = StaticGraph(idx_poly)
    sg_poly.load_ast_call_fallback()
    sp_m = next(m for m in idx_poly.production_methods.values() if m.enclosing_type == "com.plug.SecondPlugin")
    f0_m = next(m for m in idx_poly.production_methods.values() if m.simple_name == "f0")
    f1_m = next(m for m in idx_poly.production_methods.values() if m.simple_name == "f1")

    # Broken multi-method non-CRITICAL non-DIRECT chain across unlinked classes abstains cleanly via static proof gate
    c_broken = _mk("c-broken", "Speculative hop chain", "ssrf request", "HIGH", sp_m.file, None, f0_m.file, "BYPASSED", "DISCONNECTED_MULTI_METHOD")
    c_broken.guard_verdict = "NO_GUARD"
    c_broken.ordered_nodes[0]["entity_id"] = sp_m.method_id
    c_broken.ordered_nodes[1]["entity_id"] = f0_m.method_id
    judge_poly = AdversarialJudgeAgent(idx_poly, sg_poly, client_165, RunBudget())
    res_broken = judge_poly.synthesize_portfolio({"c-broken": c_broken}, project_summary="Plugin host")
    assert res_broken["mode"] == "broken_chain_abstained"
    assert c_broken.critic_verdict == "REJECT"

    # Polymorphic plugin (`implements ActionPlugin` with >=2 impls + SPI descriptor) counts as wired and dominates local slot!
    def mock_synth_v166(role: str, _ctx: dict, _sys: str) -> str:
        if role == "portfolio_synthesizer":
            return json.dumps(
                {
                    "portfolio_rationale": "Select both same-bucket findings.",
                    "retained_clusters": [
                        {"cluster_id": "xss_poly", "kept_candidate_ids": ["c-poly"], "why_retained": "Taint confirmed."},
                        {"cluster_id": "xss_local", "kept_candidate_ids": ["c-local2"], "why_retained": "Secondary."},
                    ],
                    "dropped_candidates": [],
                }
            )
        return "{}"

    client_166 = BudgetedLLMClient(ledger_path=tmp_path / "j166.jsonl", budget=RunBudget(), mock_responder=mock_synth_v166)
    judge_166 = AdversarialJudgeAgent(idx_poly, sg_poly, client_166, RunBudget())
    c_poly = _mk("c-poly", "Plugin unescaped HTML", "unescaped html markup xss", "HIGH", sp_m.file, None, sp_m.file, "BYPASSED", "CODEQL_TAINT_CONFIRMED")
    c_poly.critic_exploitability = "DIRECT"
    c_poly.ordered_nodes[0]["entity_id"] = sp_m.method_id
    c_poly.ordered_nodes[1]["entity_id"] = sp_m.method_id
    c_local2 = _mk("c-local2", "Local helper markup", "unescaped html markup xss", "HIGH", f0_m.file, None, f0_m.file, "NO_GUARD", "SINGLE_METHOD_LOCAL")
    c_local2.critic_exploitability = "CONDITIONAL"
    c_local2.ordered_nodes[0]["entity_id"] = f0_m.method_id
    c_local2.ordered_nodes[1]["entity_id"] = f0_m.method_id
    judge_166.synthesize_portfolio({"c-poly": c_poly, "c-local2": c_local2}, project_summary="Plugin host", max_retained_clusters=2)
    assert c_poly.critic_verdict == "RETAIN"
    assert c_local2.critic_verdict == "REJECT"

    # H. v16.6 Step 2: `testsuite/` exclusion, AST XXE sink + backward caller inlining, & library BYPASSED > NO_GUARD dominance:
    xxe_repo = tmp_path / "repo_v166_xxe"
    (xxe_repo / "src/main/java/com/xml").mkdir(parents=True)
    (xxe_repo / "testsuite/src/main/java/com/xml").mkdir(parents=True)
    (xxe_repo / "testsuite/src/main/java/com/xml/PerfServlet.java").write_text(
        "package com.xml;\npublic class PerfServlet { public void doGet(String q) {} }\n",
        encoding="utf-8",
    )
    (xxe_repo / "src/main/java/com/xml/XmlDeserializer.java").write_text(
        """package com.xml;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
public class XmlDeserializer {
    public Object fromXML(String xml) throws Exception {
        return parseInternal(xml);
    }
    static Object parseInternal(String raw) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        return dbf.newDocumentBuilder().parse(new ByteArrayInputStream(raw.getBytes()));
    }
    public static String getVersion() throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        return dbf.toString();
    }
}
""",
        encoding="utf-8",
    )
    idx_xxe = RepositoryIndex(xxe_repo)
    assert all("PerfServlet" not in m.enclosing_type for m in idx_xxe.production_methods.values())
    sg_xxe = StaticGraph(idx_xxe)
    sg_xxe.load_ast_call_fallback()
    sg_xxe.propagate_surface_scores()
    xxe_sinks = [s for s in sg_xxe.codeql_sinks if s.get("sink_kind") == "XML_PARSER_XXE"]
    assert len(xxe_sinks) == 1
    assert "parseInternal" in idx_xxe.methods[xxe_sinks[0]["sink_method_id"]].simple_name
    from open_r2.slicer import GuardAugmentedThinSlicer

    sl_xxe = GuardAugmentedThinSlicer(idx_xxe, sg_xxe)
    bundles_xxe, _ = sl_xxe.harvest_slice_bundles([], max_bundles=6)
    assert any("fromXML" in w.source for b in bundles_xxe for w in b.all_windows())

    # Guard-bypassed PARTIALLY_CONNECTED candidate survives broken-chain gate
    c_byp_part = _mk("c-byp-part", "Filter normalizer bypass", "route filter bypass", "HIGH", sp_m.file, None, f0_m.file, "BYPASSED", "PARTIALLY_CONNECTED")
    c_byp_part.ordered_nodes[0]["entity_id"] = sp_m.method_id
    c_byp_part.ordered_nodes[1]["entity_id"] = f0_m.method_id
    sg_poly.add_edge(sp_m.method_id, f1_m.method_id, "AST_SUPPLEMENT_CALL", line=sp_m.start_line)
    c_byp_part.ordered_nodes.insert(1, {"repository_relative_path": f1_m.file, "start_line": f1_m.start_line, "entity_id": f1_m.method_id, "role": "PROPAGATION", "expression": "f1"})
    res_byp = judge_poly.synthesize_portfolio({"c-byp-part": c_byp_part}, project_summary="Filter host")
    assert c_byp_part.critic_verdict == "RETAIN"
    assert res_byp["retained_count"] == 1

    from open_r2.judge_agent import _candidate_surface_bucket

    c_trav_word = _mk("c-trav", "ClassLoader resource lookup permits traversal", "reads outside root", "CRITICAL", sp_m.file, None, f0_m.file)
    assert _candidate_surface_bucket(c_trav_word) == "filesystem"

    # I. v16.7 Submodule-Stratified Two-Level Thematic Scan Indexing on multi-module monoliths (>=1,000 methods, >=4 submodules):
    mono_repo = tmp_path / "repo_v167_multimod"
    # Giant module 'services' has 12 subpackages x 3 classes x 28 methods = 1,008 methods, all scoring high on theme_c
    for sp_idx in range(12):
        pkg_dir = mono_repo / f"services/src/main/java/com/ent/services/sub{sp_idx}"
        pkg_dir.mkdir(parents=True)
        for c_idx in range(3):
            methods_code = "".join(
                f"  public String renderView{m_idx}(javax.servlet.http.HttpServletRequest req) {{ return \"<div>\" + req.getParameter(\"p{m_idx}\"); }}\n"
                for m_idx in range(28)
            )
            (pkg_dir / f"Ctrl{c_idx}.java").write_text(
                f"package com.ent.services.sub{sp_idx};\npublic class Ctrl{c_idx} {{\n{methods_code}}}\n",
                encoding="utf-8",
            )
    # Three smaller sibling Maven submodules ('forms/common-themes', 'broker/saml', 'oauth/core') each have 1 critical handler
    for submod, pkg_sfx, cls_nm in (
        ("forms/common-themes", "themes", "LoginThemeRenderer"),
        ("broker/saml", "saml", "SamlRedirectServlet"),
        ("oauth/core", "oauth", "OAuthCallbackController"),
    ):
        sdir = mono_repo / f"{submod}/src/main/java/com/ent/{pkg_sfx}"
        sdir.mkdir(parents=True)
        (sdir / f"{cls_nm}.java").write_text(
            f"package com.ent.{pkg_sfx};\npublic class {cls_nm} {{\n"
            f"  public String renderHtml(String untrusted) {{ return \"<form action='\" + untrusted + \"'>\"; }}\n"
            f"}}\n",
            encoding="utf-8",
        )
    idx_mono = RepositoryIndex(mono_repo)
    assert len(idx_mono.production_methods) >= 1000
    packets_mono = idx_mono.thematic_recon_packets()
    tc = packets_mono["theme_c_web_markup_xss"]
    hotspots_mods = {h["submodule"] for h in tc["submodule_hotspots"]}
    assert {"services", "forms/common-themes", "broker/saml", "oauth/core"}.issubset(hotspots_mods)
    top24_files = [m["file"] for m in tc["top_methods"][:24]]
    assert any(f.startswith("forms/common-themes/") for f in top24_files)
    assert any(f.startswith("broker/saml/") for f in top24_files)
    assert any(f.startswith("oauth/core/") for f in top24_files)

    # J. v16.8 Reflective Class Instantiation Sink, Two-Stage Script-to-Exec Closure, Chained toString Cleanup & Server-App Disjoint-CRITICAL Dominance:
    from open_r2.explorer_agent import _focal_node_expression

    # 1. Chained .toString() cleanup on real method calls while preserving variable/genuine toString() & System.out.println
    assert _focal_node_expression('String v = map.get("k").toString();') == 'map.get("k")'
    assert _focal_node_expression("return sb.toString();") == "return sb.toString();"
    assert _focal_node_expression('System.out.println("debug");') == 'System.out.println("debug");'

    # 2. Reflective Class.forName(param) + newInstance() AST CODE_EVAL sink & Two-Stage Script-to-Exec Closure
    v168_repo = tmp_path / "repo_v168"
    (v168_repo / "src/main/java/com/dyn").mkdir(parents=True)
    (v168_repo / "src/main/java/com/dyn/StrategyLoader.java").write_text(
        """package com.dyn;
import java.io.PrintWriter;
public class StrategyLoader {
    public Object instantiateStrategy(String className) throws Exception {
        Class<?> clazz = Class.forName(className);
        return clazz.newInstance();
    }
    public Object safeDriver() throws Exception {
        return Class.forName("java.lang.String").newInstance();
    }
    public void runWithWrapper(String userArg, PrintWriter pw) throws Exception {
        writeWrapper(userArg, pw);
        launchCommand(userArg);
    }
    private void writeWrapper(String arg, PrintWriter pw) {
        pw.println("exec " + arg);
    }
    private void launchCommand(String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
    }
}
""",
        encoding="utf-8",
    )
    idx_168 = RepositoryIndex(v168_repo)
    sg_168 = StaticGraph(idx_168)
    sg_168.load_ast_call_fallback()
    sg_168.propagate_surface_scores()
    eval_sinks_168 = [s for s in sg_168.codeql_sinks if s.get("sink_kind") == "CODE_EVAL"]
    assert len(eval_sinks_168) == 1
    assert "instantiateStrategy" in idx_168.methods[eval_sinks_168[0]["sink_method_id"]].simple_name

    # Two-stage script staging (`pw.println`) automatically closes to `launchCommand` as SINK
    m_run = next(m for m in idx_168.production_methods.values() if m.simple_name == "runWithWrapper")
    m_wr = next(m for m in idx_168.production_methods.values() if m.simple_name == "writeWrapper")
    w_run = idx_168.read_method(m_run.method_id)
    w_wr = idx_168.read_method(m_wr.method_id)
    c_staged = _mk(
        "c-staged",
        "Unescaped arg in generated wrapper enables command execution",
        "os command execution via wrapper",
        "CRITICAL",
        m_run.file,
        None,
        m_wr.file,
        "BYPASSED",
        "CODEQL_TAINT_CONFIRMED",
    )
    c_staged.ordered_nodes = [
        {"repository_relative_path": m_run.file, "start_line": 12, "end_line": 12, "location_kind": "JAVA_METHOD", "role": "SOURCE", "expression": "writeWrapper(userArg, pw);", "evidence_id": w_run.evidence_id, "content_sha256": w_run.content_sha256, "entity_id": m_run.method_id},
        {"repository_relative_path": m_wr.file, "start_line": 16, "end_line": 16, "location_kind": "JAVA_METHOD", "role": "SINK", "expression": 'pw.println("exec " + arg);', "evidence_id": w_wr.evidence_id, "content_sha256": w_wr.content_sha256, "entity_id": m_wr.method_id},
    ]
    judge_168 = AdversarialJudgeAgent(idx_168, sg_168, client_166, RunBudget())
    added_168 = judge_168._close_paths_to_public_facade({"c-staged": c_staged})
    assert added_168 >= 1
    assert c_staged.ordered_nodes[-2]["role"] == "PROPAGATION"
    assert c_staged.ordered_nodes[-1]["role"] == "SINK"
    assert "launchCommand" in c_staged.ordered_nodes[-1]["expression"]


def test_v17_0_open_cwe_topology_proof_obligations_and_enclosing_closure(tmp_path: Path) -> None:
    from open_r2.judge_agent import AdversarialJudgeAgent
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.models import CandidateFinding
    from open_r2.proof_obligations import evaluate_proof_obligations
    from open_r2.slicer import GuardAugmentedThinSlicer
    from open_r2.surface_topology import coalesce_overlapping_bundles, run_parallel_topology_routing

    repo = tmp_path / "repo_v170"
    (repo / "mod-web/src/main/java/com/acme/web").mkdir(parents=True)
    (repo / "mod-cli/src/main/java/com/acme/cli").mkdir(parents=True)
    (repo / "mod-biz/src/main/java/com/acme/biz").mkdir(parents=True)

    # 1. Third-party HTML fragment cleaner (`org.extclean.DomCleaner`) + dual web handlers sharing a path helper
    (repo / "mod-web/src/main/java/com/acme/web/MarkupValidator.java").write_text(
        """package com.acme.web;
import org.extclean.DomCleaner;
public class MarkupValidator {
    private final DomCleaner cleaner = new DomCleaner();
    public boolean isCleanFragment(String html) {
        return cleaner.cleanFragment(html) != null;
    }
}
""",
        encoding="utf-8",
    )
    (repo / "mod-web/src/main/java/com/acme/web/PathUtil.java").write_text(
        """package com.acme.web;
import java.nio.file.Paths;
public class PathUtil {
    public static String normalizeSlashOnly(String p) {
        if (p.contains("../")) {
            return "";
        }
        return Paths.get("/srv/www", p).toString();
    }
}
""",
        encoding="utf-8",
    )
    (repo / "mod-web/src/main/java/com/acme/web/StaticRouteHandler.java").write_text(
        """package com.acme.web;
public class StaticRouteHandler {
    @RequestMapping("/static")
    public String serveStatic(String reqPath) {
        return PathUtil.normalizeSlashOnly(reqPath);
    }
}
""",
        encoding="utf-8",
    )
    (repo / "mod-web/src/main/java/com/acme/web/TemplateRouteHandler.java").write_text(
        """package com.acme.web;
public class TemplateRouteHandler {
    @RequestMapping("/tpl")
    public String serveTemplate(String tplPath) {
        return PathUtil.normalizeSlashOnly(tplPath);
    }
}
""",
        encoding="utf-8",
    )
    (repo / "mod-web/src/main/java/com/acme/web/RawFileController.java").write_text(
        """package com.acme.web;
import java.nio.file.Files;
import java.nio.file.Paths;
public class RawFileController {
    @RequestMapping("/raw")
    public byte[] readRaw(String name) throws Exception {
        return Files.readAllBytes(Paths.get(name));
    }
}
""",
        encoding="utf-8",
    )

    # 2. Anonymous inner callback inside an outer API method (`fetchRemote` -> `new Task() { execute() }`)
    (repo / "mod-cli/src/main/java/com/acme/cli/RemoteCliClient.java").write_text(
        """package com.acme.cli;
import org.extcli.ArgBuilder;
public class RemoteCliClient {
    public interface Callback {
        void execute() throws Exception;
    }
    public void fetchRemote(final String remoteRef) throws Exception {
        final ArgBuilder args = new ArgBuilder();
        Callback cb = new Callback() {
            @Override
            public void execute() throws Exception {
                args.addOptionOrRef(remoteRef);
                Runtime.getRuntime().exec(args.toString());
            }
        };
        cb.execute();
    }
}
""",
        encoding="utf-8",
    )

    # 3. Pure business tax-ID check-digit validator (`CNPJCheckValidator`) + pure POJO DTO (`UserDto`)
    (repo / "mod-biz/src/main/java/com/acme/biz/CNPJCheckValidator.java").write_text(
        """package com.acme.biz;
public class CNPJCheckValidator {
    public boolean isValidTaxDigits(String cnpj) {
        return cnpj != null && cnpj.length() == 14;
    }
}
""",
        encoding="utf-8",
    )
    (repo / "mod-biz/src/main/java/com/acme/biz/UserDto.java").write_text(
        """package com.acme.biz;
public class UserDto {
    private String name;
    public String getName() { return name; }
    public void setName(String n) { this.name = n; }
}
""",
        encoding="utf-8",
    )

    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    sg.propagate_surface_scores()

    m_markup = next(m for m in idx.production_methods.values() if m.simple_name == "isCleanFragment")
    m_fetch = next(m for m in idx.production_methods.values() if m.simple_name == "fetchRemote")
    m_exec_anon = next(m for m in idx.production_methods.values() if m.simple_name == "execute" and "$anon@" in m.enclosing_type)
    m_tax = next(m for m in idx.production_methods.values() if m.simple_name == "isValidTaxDigits")

    def mock_router(role: str, ctx: dict, _sys: str) -> str:
        if role == "topology_router":
            deps = ctx.get("external_dependency_calls") or []
            contracts = []
            for d in deps:
                if "DomCleaner" in d["signature"]:
                    contracts.append(
                        {
                            "dep_id": d["dep_id"],
                            "contract_role": "DUAL_NATURE_TRANSFORMER",
                            "effect_domain": "WEB_MARKUP_DOM",
                            "differential_hint": "Fragment wrapping may differ from browser HTML5 DOM.",
                        }
                    )
                elif "ArgBuilder" in d["signature"]:
                    contracts.append(
                        {
                            "dep_id": d["dep_id"],
                            "contract_role": "INTERPRETER_OR_IO_SINK",
                            "effect_domain": "PROCESS_ARGV",
                            "differential_hint": "Leading '-' causes POSIX CLI option injection.",
                        }
                    )
            return json.dumps(
                {
                    "chunk_summary": "Web markup validator, static/template handlers, and CLI client.",
                    "dependency_contracts": contracts,
                    "pure_business_format_classes": ["com.acme.biz.CNPJCheckValidator"],
                    "seeds": [
                        {
                            "method_id": m_markup.method_id,
                            "mechanism": "STATE_LOGIC",
                            "theme": "theme_c_web_markup_xss",
                            "kind": "GUARD",
                            "priority": 10,
                            "security_question": "Does DomCleaner fragment context permit <noscript> breakout?",
                        }
                    ],
                }
            )
        if role == "portfolio_synthesizer":
            return json.dumps(
                {
                    "portfolio_rationale": "Retain static, template, and raw filesystem paths.",
                    "retained_clusters": [
                        {"cluster_id": "slash_norm_static", "kept_candidate_ids": ["c-static"], "why_retained": "Bypassed helper."},
                        {"cluster_id": "slash_norm_tpl", "kept_candidate_ids": ["c-tpl"], "why_retained": "Shared bypassed helper."},
                        {"cluster_id": "raw_fs", "kept_candidate_ids": ["c-raw-noguard"], "why_retained": "Secondary."},
                    ],
                    "dropped_candidates": [],
                }
            )
        return "{}"

    client = BudgetedLLMClient(ledger_path=tmp_path / "v170.jsonl", budget=RunBudget(), mock_responder=mock_router)

    # A. Parallel Topology & Dual-Nature Dependency Contract Routing
    route_res = run_parallel_topology_routing(idx, sg, client, force_run=True)
    assert route_res["enabled"] is True
    assert route_res["stats"]["skipped_pure_dto_classes"] >= 1  # UserDto skipped
    assert "com.acme.biz.CNPJCheckValidator" in sg.demoted_business_types
    assert m_markup.method_id in sg.codeql_guards  # Dual-nature transformer injected
    assert any(s.get("detail", "").startswith("DEP_CONTRACT:") for s in sg.codeql_sinks)
    assert all(s["method_id"] != m_tax.method_id for s in route_res["seeds"])

    # B. Bundle Coalescing preserves unique windows while bounding width
    slicer = GuardAugmentedThinSlicer(idx, sg)
    raw_bundles, _ = slicer.harvest_slice_bundles(route_res["seeds"], max_bundles=6)
    coalesced = coalesce_overlapping_bundles(raw_bundles + raw_bundles[:2], target_max_width=len(raw_bundles))
    assert len(coalesced) <= len(raw_bundles)

    # C. Four-Obligation Counterexample Proof Gate (tax-ID checksum & passive ps argv rejected; real option injection kept)
    w_tax = idx.read_method(m_tax.method_id)
    c_tax = CandidateFinding(
        candidate_id="cand-tax",
        title="CNPJCheckValidator accepts malformed CNPJ check digit",
        mechanism_type="STATE_LOGIC",
        security_property="Tax ID check digit format",
        input_reason="Caller string",
        effect_reason="Invalid CNPJ tax ID passes validation",
        guard_analysis="Length-only check",
        conditions=[],
        uncertainties=[],
        ordered_nodes=[{"repository_relative_path": m_tax.file, "start_line": m_tax.start_line, "entity_id": m_tax.method_id, "role": "SOURCE", "expression": "isValidTaxDigits"}],
        evidence_refs=[w_tax.evidence_id],
        focus_method_id=m_tax.method_id,
    )
    ok_tax, err_tax, obs_tax = evaluate_proof_obligations(c_tax, {"verdict": "CONFIRMED_VULN"}, idx, sg)
    assert not ok_tax and obs_tax["P4_material_security_impact"] == "REFUTED" and "business-domain" in (err_tax or "")

    c_ps = CandidateFinding(
        candidate_id="cand-ps",
        title="Registry token exposed in process listing",
        mechanism_type="API_MISUSE",
        security_property="Local argument secrecy",
        input_reason="Token config",
        effect_reason="Password visible to local OS users in ps output and process arguments",
        guard_analysis="None",
        conditions=[],
        uncertainties=[],
        ordered_nodes=[{"repository_relative_path": m_fetch.file, "start_line": m_fetch.start_line, "entity_id": m_fetch.method_id, "role": "SINK", "expression": "exec"}],
        evidence_refs=[],
        focus_method_id=m_fetch.method_id,
    )
    ok_ps, _, obs_ps = evaluate_proof_obligations(c_ps, {"verdict": "CONFIRMED_VULN"}, idx, sg)
    assert not ok_ps and obs_ps["P4_material_security_impact"] == "REFUTED"

    ok_unproven, _, _ = evaluate_proof_obligations(
        c_ps,
        {"verdict": "CONFIRMED_VULN", "proof_obligations": {"P1_boundary_crossing": "VERIFIED", "P3_defense_failure_or_differential": "UNPROVEN"}},
        idx,
        sg,
    )
    assert not ok_unproven

    # D. Step D Anonymous Inner-Class Enclosing-Method Closure (`execute` inside `fetchRemote` closes to `fetchRemote`)
    w_anon = idx.read_method(m_exec_anon.method_id)
    c_anon = CandidateFinding(
        candidate_id="cand-anon",
        title="POSIX CLI option injection in remote fetch",
        mechanism_type="DATAFLOW",
        security_property="Arguments starting with '-' must not inject CLI flags",
        input_reason="remoteRef parameter",
        effect_reason="OS command/option execution",
        guard_analysis="No '--' separator",
        conditions=[],
        uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": m_exec_anon.file, "start_line": m_exec_anon.start_line + 2, "end_line": m_exec_anon.start_line + 2, "location_kind": "JAVA_METHOD", "role": "SOURCE", "expression": "args.addOptionOrRef(remoteRef);", "evidence_id": w_anon.evidence_id, "content_sha256": w_anon.content_sha256, "entity_id": m_exec_anon.method_id},
            {"repository_relative_path": m_exec_anon.file, "start_line": m_exec_anon.start_line + 3, "end_line": m_exec_anon.start_line + 3, "location_kind": "JAVA_METHOD", "role": "SINK", "expression": "Runtime.getRuntime().exec(args.toString());", "evidence_id": w_anon.evidence_id, "content_sha256": w_anon.content_sha256, "entity_id": m_exec_anon.method_id},
        ],
        evidence_refs=[w_anon.evidence_id],
        focus_method_id=m_exec_anon.method_id,
        critic_verdict="RETAIN",
        critic_status="CONFIRMED",
        critic_severity="CRITICAL",
        guard_verdict="BYPASSED",
    )
    judge = AdversarialJudgeAgent(idx, sg, client, RunBudget())
    added_enclosing = judge._close_paths_to_public_facade({"cand-anon": c_anon})
    assert added_enclosing >= 1
    first_node = c_anon.ordered_nodes[0]
    assert idx.method_at(first_node["repository_relative_path"], first_node["start_line"])[0].method_id == m_fetch.method_id

    # E. Shared-Helper Dual-Controller Preservation + Universal Same-Bucket BYPASSED > NO_GUARD Dominance
    m_static = next(m for m in idx.production_methods.values() if m.simple_name == "serveStatic")
    m_tpl = next(m for m in idx.production_methods.values() if m.simple_name == "serveTemplate")
    m_norm = next(m for m in idx.production_methods.values() if m.simple_name == "normalizeSlashOnly")
    m_raw = next(m for m in idx.production_methods.values() if m.simple_name == "readRaw")

    def _mk_fs(cid: str, src_m, snk_m, g_verd: str) -> CandidateFinding:
        return CandidateFinding(
            candidate_id=cid,
            title=f"Path traversal in {src_m.simple_name}",
            mechanism_type="DATAFLOW",
            security_property="Path confinement",
            input_reason="Request path",
            effect_reason="Reads arbitrary file path outside root",
            guard_analysis="Backslash bypasses slash check" if g_verd == "BYPASSED" else "No guard",
            conditions=["Windows runtime"],
            uncertainties=[],
            ordered_nodes=[
                {"repository_relative_path": src_m.file, "start_line": src_m.start_line, "entity_id": src_m.method_id, "role": "SOURCE", "expression": src_m.simple_name},
                {"repository_relative_path": snk_m.file, "start_line": snk_m.start_line, "entity_id": snk_m.method_id, "role": "SINK", "expression": snk_m.simple_name},
            ],
            evidence_refs=[],
            focus_method_id=src_m.method_id,
            critic_verdict="RETAIN",
            critic_status="CONFIRMED",
            critic_impact_tier="HIGH_IMPACT",
            critic_confidence="HIGH",
            critic_severity="CRITICAL",
            critic_exploitability="DIRECT",
            guard_verdict=g_verd,
            static_support="CODEQL_TAINT_CONFIRMED",
            exploit_sketch="Pass ..\\secret.txt",
        )

    c_static = _mk_fs("c-static", m_static, m_norm, "BYPASSED")
    c_tpl = _mk_fs("c-tpl", m_tpl, m_norm, "BYPASSED")
    c_raw_ng = _mk_fs("c-raw-noguard", m_raw, m_raw, "NO_GUARD")
    pool_fs = {"c-static": c_static, "c-tpl": c_tpl, "c-raw-noguard": c_raw_ng}
    judge.synthesize_portfolio(pool_fs, project_summary="Multi-handler web server", max_retained_clusters=3, max_paths_per_cluster=2)
    assert c_static.critic_verdict == "RETAIN"
    assert c_tpl.critic_verdict == "RETAIN"  # Dual remote handlers sharing bypassed helper BOTH preserved!
    assert c_raw_ng.critic_verdict == "REJECT"  # Same-bucket NO_GUARD dominated by BYPASSED cluster!

    # F. Control-Plane Static XML Descriptor Pruning & Confidence-Gap Cutoff (HIGH+NO_GUARD dropped behind BYPASSED+TAINT)
    def mock_gap_router(role: str, _ctx: dict, _sys: str) -> str:
        if role == "portfolio_synthesizer":
            return json.dumps(
                {
                    "portfolio_rationale": "Retain all.",
                    "retained_clusters": [
                        {"cluster_id": "main_bypass", "kept_candidate_ids": ["c-main-byp"], "why_retained": "Primary."},
                        {"cluster_id": "faces_xml", "kept_candidate_ids": ["c-faces-xml"], "why_retained": "Descriptor."},
                        {"cluster_id": "weak_ng", "kept_candidate_ids": ["c-weak-ng"], "why_retained": "Secondary."},
                    ],
                    "dropped_candidates": [],
                }
            )
        return "{}"

    client_gap = BudgetedLLMClient(ledger_path=tmp_path / "v172_gap.jsonl", budget=RunBudget(), mock_responder=mock_gap_router)
    judge_gap = AdversarialJudgeAgent(idx, sg, client_gap, RunBudget())
    c_main_byp = _mk_fs("c-main-byp", m_static, m_norm, "BYPASSED")
    c_faces_xml = CandidateFinding(
        candidate_id="c-faces-xml",
        title="Faces config XML parsing permits external entity resolution",
        mechanism_type="API_MISUSE",
        security_property="Disable DTD in faces-config.xml",
        input_reason="Application faces-config.xml descriptor",
        effect_reason="XXE external entity fetch",
        guard_analysis="Default SAX parser",
        conditions=[],
        uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": m_markup.file, "start_line": m_markup.start_line, "entity_id": m_markup.method_id, "role": "SOURCE", "expression": "parse"},
            {"repository_relative_path": m_markup.file, "start_line": m_markup.start_line + 1, "entity_id": m_markup.method_id, "role": "SINK", "expression": "cleanFragment"},
        ],
        evidence_refs=[],
        focus_method_id=m_markup.method_id,
        critic_verdict="RETAIN",
        critic_status="CONFIRMED",
        critic_impact_tier="HIGH_IMPACT",
        critic_confidence="HIGH",
        critic_severity="HIGH",
        critic_exploitability="DIRECT",
        guard_verdict="BYPASSED",
        static_support="CODEQL_TAINT_CONFIRMED",
        exploit_sketch="faces-config DOCTYPE",
    )
    c_weak_ng = CandidateFinding(
        candidate_id="c-weak-ng",
        title="Unescaped prefix enables reflected XSS",
        mechanism_type="DATAFLOW",
        security_property="HTML escaping",
        input_reason="Query param",
        effect_reason="Reflected HTML markup xss",
        guard_analysis="No guard",
        conditions=[],
        uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": m_raw.file, "start_line": m_raw.start_line, "entity_id": m_raw.method_id, "role": "SOURCE", "expression": "readRaw"},
            {"repository_relative_path": m_raw.file, "start_line": m_raw.start_line + 1, "entity_id": m_raw.method_id, "role": "SINK", "expression": "readAllBytes"},
        ],
        evidence_refs=[],
        focus_method_id=m_raw.method_id,
        critic_verdict="RETAIN",
        critic_status="CONFIRMED",
        critic_impact_tier="HIGH_IMPACT",
        critic_confidence="HIGH",
        critic_severity="HIGH",
        critic_exploitability="CONDITIONAL",
        guard_verdict="NO_GUARD",
        static_support="CODEQL_TAINT_CONFIRMED",
        exploit_sketch="<script>",
    )
    judge_gap.synthesize_portfolio(
        {"c-main-byp": c_main_byp, "c-faces-xml": c_faces_xml, "c-weak-ng": c_weak_ng},
        project_summary="Web framework",
        max_retained_clusters=3,
        max_paths_per_cluster=2,
    )
    assert c_main_byp.critic_verdict == "RETAIN"
    assert c_faces_xml.critic_verdict == "REJECT"
    assert c_weak_ng.critic_verdict == "REJECT"


def test_v18_2_five_layer_cohesion_and_decoupled_boundary_convergence(tmp_path: Path) -> None:
    """Verify 5-layer decoupling (zero legacy reverse imports) + qualitative DATA_PLANE vs CONTROL_PLANE gate."""
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.models import CandidateFinding, RunBudget
    from open_r2.portfolio_converger import PortfolioConverger
    from open_r2.repo_index import RepositoryIndex
    from open_r2.static_engine import StaticGraph

    active_mods = (
        "models.py", "proof_obligations.py", "repo_index.py", "static_engine.py", "slicer.py",
        "path_closure.py", "seed_scanner.py", "surface_topology.py", "case_auditor.py",
        "rescan_planner.py", "judge_agent.py", "portfolio_converger.py", "cwe_classifier.py", "pipeline.py",
    )
    for mod_name in active_mods:
        src_txt = (SRC / "open_r2" / mod_name).read_text(encoding="utf-8")
        assert "from .explorer_agent" not in src_txt, f"{mod_name} still imports explorer_agent"
        assert "from .critic_agent" not in src_txt, f"{mod_name} still imports critic_agent"

    repo = tmp_path / "decoupled_repo"
    (repo / "src/main/java/com/sdk").mkdir(parents=True)
    (repo / "src/main/java/com/sdk/ExecOps.java").write_text(
        "package com.sdk;\npublic class ExecOps { public void runCmd(String cmd) {} }\n", encoding="utf-8"
    )
    (repo / "src/main/java/com/sdk/YamlParser.java").write_text(
        "package com.sdk;\npublic class YamlParser { public Object unmarshal(String raw) { return raw; } }\n", encoding="utf-8"
    )
    (repo / "src/main/java/com/sdk/LocalProfile.java").write_text(
        "package com.sdk;\npublic class LocalProfile { public void loadConfig(String p) {} }\n", encoding="utf-8"
    )
    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    m_exec = next(m for m in idx.production_methods.values() if m.simple_name == "runCmd")
    m_yaml = next(m for m in idx.production_methods.values() if m.simple_name == "unmarshal")
    m_cfg = next(m for m in idx.production_methods.values() if m.simple_name == "loadConfig")

    def mock_synth(role: str, _ctx: dict, _sys: str) -> str:
        if role == "portfolio_synthesizer":
            return json.dumps(
                {
                    "portfolio_rationale": "Retain orthogonal Data-Plane RCE and deserialization; prune local static config.",
                    "retained_clusters": [
                        {"cluster_id": "cmd_exec", "kept_candidate_ids": ["c-exec"], "why_retained": "Remote/API command execution."},
                        {"cluster_id": "yaml_deser", "kept_candidate_ids": ["c-yaml"], "why_retained": "Unrestricted SnakeYAML deserialization."},
                    ],
                    "dropped_candidates": [
                        {"candidate_id": "c-local-cfg", "reason": "TRUSTED_STATIC_CONFIG"},
                    ],
                }
            )
        return "{}"

    client = BudgetedLLMClient(ledger_path=tmp_path / "v182.jsonl", budget=RunBudget(), mock_responder=mock_synth)
    conv = PortfolioConverger(idx, sg, client)

    def _mk_c(cid: str, title: str, eff: str, m_obj: object, sev: str = "HIGH") -> CandidateFinding:
        rec = m_obj
        return CandidateFinding(
            candidate_id=cid,
            title=title,
            mechanism_type="API_MISUSE",
            security_property="Untrusted input safety",
            input_reason="Public SDK caller input",
            effect_reason=eff,
            guard_analysis="No allowlist",
            conditions=[],
            uncertainties=[],
            ordered_nodes=[
                {"repository_relative_path": rec.file, "start_line": rec.start_line, "entity_id": rec.method_id, "role": "SOURCE", "expression": rec.simple_name},
                {"repository_relative_path": rec.file, "start_line": rec.start_line, "entity_id": rec.method_id, "role": "SINK", "expression": rec.simple_name},
            ],
            evidence_refs=[],
            focus_method_id=rec.method_id,
            critic_verdict="RETAIN",
            critic_status="CONFIRMED",
            critic_impact_tier="HIGH_IMPACT",
            critic_confidence="HIGH",
            critic_severity=sev,
            critic_exploitability="DIRECT",
            guard_verdict="NO_GUARD",
            static_support="CODEQL_GRAPH_CONNECTED",
        )

    c_exec = _mk_c("c-exec", "Shell command injection in ExecOps", "OS command execution", m_exec, "CRITICAL")
    c_yaml = _mk_c("c-yaml", "Unrestricted SnakeYAML object deserialization", "Arbitrary gadget deserialization", m_yaml, "HIGH")
    c_cfg = _mk_c("c-local-cfg", "Local profile command helper", "OS command execution from local config file", m_cfg, "CRITICAL")

    conv.synthesize_portfolio(
        {"c-exec": c_exec, "c-yaml": c_yaml, "c-local-cfg": c_cfg},
        project_summary="Cloud client SDK",
        max_retained_clusters=3,
        max_paths_per_cluster=2,
    )
    assert c_exec.critic_verdict == "RETAIN"
    assert c_yaml.critic_verdict == "RETAIN"
    assert c_cfg.critic_verdict == "REJECT"

    # Also verify keyword-only `build_slice_bundle(method_id=...)` used by Stage-1B additive topology harvest
    from open_r2.slicer import GuardAugmentedThinSlicer

    sl_chk = GuardAugmentedThinSlicer(idx, sg)
    tb = sl_chk.build_slice_bundle(
        method_id=m_yaml.method_id,
        criterion_line=m_yaml.start_line,
        origin="TOPOLOGY_ROUTER:SINK",
        theme="theme_d_deser_xml_sql_net_auth",
        security_question="Verify YAML unmarshal contract.",
        priority=9.2,
        direction="both",
    )
    assert tb.primary_method_id == m_yaml.method_id


def test_v18_4_priority_judge_turns_orthogonal_breadth_and_wave_barrier(tmp_path: Path) -> None:
    """Verify (1) top-ranked Judge candidates are not starved to 2 turns by `// remaining_candidates`,
    (2) uncovered orthogonal DATA_PLANE buckets survive WEAKER_SECONDARY with breadth-first canonical emission,
    and (3) StatefulCaseAuditor wave-barrier memory commits deterministically."""
    from open_r2.case_auditor import StatefulCaseAuditor
    from open_r2.judge_agent import AdversarialJudgeAgent
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.memory import AgentMemory
    from open_r2.models import CandidateFinding, ProjectSpec, RunBudget
    from open_r2.portfolio_converger import PortfolioConverger
    from open_r2.repo_index import RepositoryIndex
    from open_r2.static_engine import StaticGraph

    repo = tmp_path / "stab_repo"
    (repo / "src/main/java/com/app").mkdir(parents=True)
    (repo / "src/main/java/com/app/ExecSrv.java").write_text(
        "package com.app;\nimport org.springframework.web.bind.annotation.PostMapping;\npublic class ExecSrv {\n"
        "  @PostMapping(\"/run1\") public void run1(String s) {}\n"
        "  @PostMapping(\"/run2\") public void run2(String s) {}\n"
        "  public void sinkExec(String s) {}\n}\n",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/app/SsrfCtrl.java").write_text(
        "package com.app;\nimport org.springframework.web.bind.annotation.PostMapping;\npublic class SsrfCtrl {\n"
        "  @PostMapping(\"/log\") public void logCat(String addr) { fetch(addr); }\n"
        "  public void fetch(String u) {}\n}\n",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/app/UserCtrl.java").write_text(
        "package com.app;\nimport org.springframework.web.bind.annotation.PostMapping;\npublic class UserCtrl {\n"
        "  @PostMapping(\"/add\") public String addUser(String name) { return render(name); }\n"
        "  public String render(String n) { return \"<div>\" + n; }\n}\n",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/app/AuthCtrl.java").write_text(
        "package com.app;\nimport org.springframework.web.bind.annotation.PostMapping;\npublic class AuthCtrl {\n"
        "  @PostMapping(\"/cb\") public void callback(String b) {}\n"
        "  public void triggerUnlinked(String b) {}\n}\n",
        encoding="utf-8",
    )
    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    by_n = {m.simple_name: m for m in idx.production_methods.values()}
    sg.add_edge(by_n["run1"].method_id, by_n["sinkExec"].method_id, "CALL", line=by_n["run1"].start_line)
    sg.add_edge(by_n["run2"].method_id, by_n["sinkExec"].method_id, "CALL", line=by_n["run2"].start_line)

    # 1. Priority-First Judge Turn Allocation: even with remaining_candidates=15 and tight rem_reqs=12, rank_idx=0 gets full max_judge_turns=5!
    seen_max_turns: list[int] = []

    def mock_j(role: str, ctx: dict, _sys: str) -> str:
        if role == "judge":
            first_u = json.loads(ctx["_messages"][1]["content"])
            seen_max_turns.append(int(first_u["max_turns"]))
            return json.dumps(
                {
                    "verdict": "CONFIRMED_VULN",
                    "guard_verdict": "BYPASSED",
                    "impact_tier": "HIGH_IMPACT",
                    "severity": "CRITICAL",
                    "confidence": "HIGH",
                    "exploitability": "DIRECT",
                    "exploit_sketch": "Pass ../WEB-INF/web.xml",
                    "proof_obligations": {
                        "P1_boundary_crossing": "VERIFIED",
                        "P2_execution_feasibility": "VERIFIED",
                        "P3_defense_failure_or_differential": "VERIFIED",
                        "P4_material_security_impact": "VERIFIED",
                    },
                    "reason": "Verified.",
                    "actions": [],
                }
            )
        if role == "portfolio_synthesizer":
            return json.dumps(
                {
                    "portfolio_rationale": "Synthesize.",
                    "retained_clusters": [
                        {"cluster_id": "rce", "kept_candidate_ids": ["c-rce1", "c-rce2"], "why_retained": "RCE."},
                        {"cluster_id": "auth", "kept_candidate_ids": ["c-auth-part"], "why_retained": "Auth."},
                        {"cluster_id": "ssrf", "kept_candidate_ids": ["c-ssrf"], "why_retained": "SSRF."},
                    ],
                    "dropped_candidates": [
                        {"candidate_id": "c-user-xss", "reason": "WEAKER_SECONDARY"},
                    ],
                }
            )
        return "{}"

    bud = RunBudget(max_requests=14, max_judge_turns=5, reserve_classify_requests=1)
    cli = BudgetedLLMClient(ledger_path=tmp_path / "v184.jsonl", budget=bud, mock_responder=mock_j)
    jg = AdversarialJudgeAgent(idx, sg, cli, bud)

    def _mk(cid: str, title: str, eff: str, m_s: object, m_k: object, sev: str, gv: str, sup: str) -> CandidateFinding:
        return CandidateFinding(
            candidate_id=cid, title=title, mechanism_type="DATAFLOW", security_property="sec",
            input_reason="http", effect_reason=eff, guard_analysis="g", conditions=[], uncertainties=[],
            ordered_nodes=[
                {"repository_relative_path": m_s.file, "start_line": m_s.start_line, "entity_id": m_s.method_id, "role": "SOURCE", "expression": m_s.simple_name},
                {"repository_relative_path": m_k.file, "start_line": m_k.start_line, "entity_id": m_k.method_id, "role": "SINK", "expression": m_k.simple_name},
            ],
            evidence_refs=[], focus_method_id=m_s.method_id, critic_verdict="RETAIN", critic_status="CONFIRMED",
            critic_impact_tier="HIGH_IMPACT", critic_confidence="HIGH", critic_severity=sev,
            critic_exploitability="CONDITIONAL", guard_verdict=gv, static_support=sup, exploit_sketch="payload-123456",
        )

    c_top = _mk("c-top", "Resource traversal", "reads classpath file", by_n["run1"], by_n["sinkExec"], "CRITICAL", "BYPASSED", "CODEQL_TAINT_CONFIRMED")
    jg._judge_single(c_top, reserve_requests=2, remaining_candidates=15, rank_idx=0)
    assert seen_max_turns[0] == 5

    # 2. Orthogonal 1.0-continuous `markup_web` (`c_xss`) beats partial `auth_policy` AND survives `WEAKER_SECONDARY`!
    c_rce1 = _mk("c-rce1", "Groovy script execution", "groovy code execution", by_n["run1"], by_n["sinkExec"], "CRITICAL", "BYPASSED", "CODEQL_TAINT_CONFIRMED")
    c_rce2 = _mk("c-rce2", "Second groovy entry", "groovy code execution", by_n["run2"], by_n["sinkExec"], "CRITICAL", "BYPASSED", "CODEQL_TAINT_CONFIRMED")
    c_ssrf = _mk("c-ssrf", "Executor SSRF", "server-side request to url", by_n["logCat"], by_n["fetch"], "HIGH", "NO_GUARD", "CODEQL_TAINT_CONFIRMED")
    c_xss = _mk("c-user-xss", "Stored XSS in user list", "html markup xss", by_n["addUser"], by_n["render"], "HIGH", "NO_GUARD", "CODEQL_GRAPH_CONNECTED")
    c_auth_p = _mk("c-auth-part", "Callback auth forge", "unauthorized token action", by_n["callback"], by_n["triggerUnlinked"], "HIGH", "BYPASSED", "PARTIALLY_CONNECTED")
    conv = PortfolioConverger(idx, sg, cli)
    conv.synthesize_portfolio(
        {c.candidate_id: c for c in (c_rce1, c_rce2, c_ssrf, c_xss, c_auth_p)},
        project_summary="Server web app",
        max_retained_clusters=3,
        max_paths_per_cluster=2,
    )
    # All 4 orthogonal server surfaces get 1 canonical path each (4 total paths) instead of duplicating `rce`!
    assert (c_rce1.critic_verdict == "RETAIN") ^ (c_rce2.critic_verdict == "RETAIN")
    assert c_ssrf.critic_verdict == "RETAIN"
    assert c_xss.critic_verdict == "RETAIN"
    assert c_auth_p.critic_verdict == "RETAIN"

    # 3. Wave-barrier memory flush commits in deterministic caller-specified order
    mem = AgentMemory()
    aud = StatefulCaseAuditor(idx, sg, cli, mem, RunBudget(), ProjectSpec())
    m1_id, m2_id = by_n["run1"].method_id, by_n["run2"].method_id
    aud._staged_memory[m2_id] = {"summaries": [(m2_id, "second")], "guards": [], "outcome": (m2_id, "done2", 0)}
    aud._staged_memory[m1_id] = {"summaries": [(m1_id, "first")], "guards": [], "outcome": (m1_id, "done1", 1)}
    aud.flush_wave_memory([m1_id, m2_id])
    assert [o["method_id"] for o in mem.focus_outcomes] == [m1_id, m2_id]


def test_v18_5_word_boundary_buckets_tls_demotion_and_same_file_distinct_methods(tmp_path: Path) -> None:
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.models import CandidateFinding
    from open_r2.proof_obligations import candidate_surface_bucket, classify_boundary_plane
    from open_r2.portfolio_converger import PortfolioConverger

    repo = tmp_path / "lib_repo"
    (repo / "src/main/java/com/sec").mkdir(parents=True)
    # Pad methods so n_prod_methods >= 80? No: even with n_prod_methods < 80, eff_cluster_cap=1 still emits up to 2 kept_ids inside that 1 cluster!
    (repo / "src/main/java/com/sec/Val.java").write_text(
        "package com.sec;\npublic class Val {\n"
        "  public String validHref(String u) { return u; }\n"
        "  public String validJs(String j) { return j; }\n"
        "  public void openUrl(String u) {}\n"
        "}\n",
        encoding="utf-8",
    )
    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    by_n = {m.simple_name: m for m in idx.production_methods.values()}

    # 1. Word-boundary SQL check: `SQLite resource URL enables server-side URL access` is `network_ssrf`, NOT `db_query_xml`!
    c_url = CandidateFinding(
        candidate_id="c-url", title="Caller-controlled SQLite resource URL enables server-side URL access",
        mechanism_type="DATAFLOW", security_property="ssrf", input_reason="url", effect_reason="server-side URL access",
        guard_analysis="none", conditions=[], uncertainties=[], ordered_nodes=[], evidence_refs=[], focus_method_id="",
    )
    assert candidate_surface_bucket(c_url) == "network_ssrf"

    # 2. Passive client TLS TrustManager is demoted to CONTROL_PLANE
    c_tls = CandidateFinding(
        candidate_id="c-tls", title="TLS trust manager accepts single-certificate server chains",
        mechanism_type="API_MISUSE", security_property="tls", input_reason="cert", effect_reason="X509TrustManager skips checkServerTrusted",
        guard_analysis="none", conditions=[], uncertainties=[],
        ordered_nodes=[{"role": "SOURCE"}, {"role": "SINK"}], evidence_refs=[], focus_method_id="",
    )
    assert classify_boundary_plane(c_tls, {}) == "CONTROL_PLANE"

    # 3. Two distinct public `BYPASSED` methods in the same class (`Val.java`) both survive as paired `kept_ids`
    def _mk_v(cid: str, m: object) -> CandidateFinding:
        return CandidateFinding(
            candidate_id=cid, title=f"Bypass in {m.simple_name}", mechanism_type="DATAFLOW", security_property="xss",
            input_reason="pub", effect_reason="html href xss", guard_analysis="bypassed", conditions=[], uncertainties=[],
            ordered_nodes=[
                {"repository_relative_path": m.file, "start_line": m.start_line, "entity_id": m.method_id, "role": "SOURCE", "expression": m.simple_name},
                {"repository_relative_path": m.file, "start_line": m.end_line, "entity_id": m.method_id, "role": "SINK", "expression": m.simple_name},
            ],
            evidence_refs=[], focus_method_id=m.method_id, critic_verdict="RETAIN", critic_status="CONFIRMED",
            critic_impact_tier="HIGH_IMPACT", critic_confidence="HIGH", critic_severity="HIGH",
            critic_exploitability="DIRECT", guard_verdict="BYPASSED", static_support="CODEQL_TAINT_CONFIRMED", exploit_sketch="javascript:alert(1)",
        )

    c1 = _mk_v("c-href", by_n["validHref"])
    c2 = _mk_v("c-js", by_n["validJs"])

    def mock_p(role: str, _ctx: dict, _sys: str) -> str:
        if role == "portfolio_synthesizer":
            return json.dumps({
                "portfolio_rationale": "Keep js.",
                "retained_clusters": [{"cluster_id": "val_xss", "kept_candidate_ids": ["c-js"], "why_retained": "Primary."}],
                "dropped_candidates": [{"candidate_id": "c-href", "reason": "QUALITATIVE_SECONDARY_OR_EQUIVALENCE"}],
            })
        return "{}"

    cli = BudgetedLLMClient(ledger_path=tmp_path / "v185.jsonl", budget=RunBudget(), mock_responder=mock_p)
    PortfolioConverger(idx, sg, cli).synthesize_portfolio({c1.candidate_id: c1, c2.candidate_id: c2}, max_retained_clusters=2, max_paths_per_cluster=2)
    assert c1.critic_verdict == "RETAIN" and c2.critic_verdict == "RETAIN"


def test_v18_7_need_tools_verified_obligations_rpc_symmetry_and_redirect_sink_merge(tmp_path: Path) -> None:
    """Verify (1) NEED_TOOLS with explicit P1-P4=VERIFIED normalizes UNVERIFIED guard,
    (2) *RequestProcessor RPC handlers are treated as wired remote entrypoints,
    (3) Step C2 grounds direct in-repo sanitizer callees, and (4) shared-sink-hop redirects merge."""
    from open_r2.judge_agent import AdversarialJudgeAgent
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.models import CandidateFinding, RunBudget
    from open_r2.path_closure import PathClosureEngine
    from open_r2.portfolio_converger import PortfolioConverger
    from open_r2.proof_obligations import candidate_surface_bucket, classify_boundary_plane
    from open_r2.repo_index import RepositoryIndex
    from open_r2.static_engine import StaticGraph

    repo = tmp_path / "rpc_repo"
    (repo / "src/main/java/com/srv").mkdir(parents=True)
    for i in range(4):
        (repo / f"src/main/java/com/srv/Proc{i}RequestProcessor.java").write_text(
            f"package com.srv;\npublic class Proc{i}RequestProcessor {{\n"
            f"  public void updateCfg{i}(String body) {{ cleanAttributes(body, body); }}\n"
            f"  private String cleanAttributes(String k, String v) {{ if (v == null) return \"\"; return v; }}\n"
            f"}}\n",
            encoding="utf-8",
        )
    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    m_upd = next(m for m in idx.production_methods.values() if m.simple_name == "updateCfg0")
    m_cln = next(m for m in idx.production_methods.values() if m.simple_name == "cleanAttributes" and m.file == m_upd.file)

    # 1. Static descriptor camelCase demotion & redirect surface bucketing
    c_fc = CandidateFinding(
        candidate_id="c-fc", title="Unhardened SAX parsing of URL", mechanism_type="DATAFLOW",
        security_property="xxe", input_reason="getFacesConfigVersion(URL)", effect_reason="xxe ssrf",
        guard_analysis="none", conditions=[], uncertainties=[],
        ordered_nodes=[{"role": "SOURCE", "expression": "getFacesConfigVersion(URL)"}, {"role": "SINK"}],
        evidence_refs=[], focus_method_id="",
    )
    assert classify_boundary_plane(c_fc, {}) == "CONTROL_PLANE"
    c_red = CandidateFinding(
        candidate_id="c-red", title="Saved request URI allows external network-path redirect",
        mechanism_type="DATAFLOW", security_property="redirect", input_reason="uri", effect_reason="redirect",
        guard_analysis="bypassed", conditions=[], uncertainties=[], ordered_nodes=[], evidence_refs=[], focus_method_id="",
    )
    assert candidate_surface_bucket(c_red) == "network_ssrf"

    # 2. Judge NEED_TOOLS at final turn with all P1..P4=VERIFIED promotes cleanly
    w_upd = idx.read_method(m_upd.method_id)
    c_nt = CandidateFinding(
        candidate_id="c-nt", title="Driver URL resource fetch", mechanism_type="DATAFLOW",
        security_property="ssrf", input_reason="url", effect_reason="server-side URL access",
        guard_analysis="prefix check only", conditions=[], uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": m_upd.file, "start_line": m_upd.start_line, "entity_id": m_upd.method_id, "role": "SOURCE", "expression": "updateCfg0"},
            {"repository_relative_path": m_upd.file, "start_line": m_upd.start_line, "entity_id": m_upd.method_id, "role": "SINK", "expression": "cleanAttributes(body, body)"},
        ],
        evidence_refs=[w_upd.evidence_id], focus_method_id=m_upd.method_id, exploit_sketch="jdbc:sub::resource:http://127.0.0.1/",
    )

    def mock_nt(role: str, _ctx: dict, _sys: str) -> str:
        if role == "judge":
            return json.dumps({
                "verdict": "NEED_TOOLS",
                "guard_verdict": "UNVERIFIED",
                "impact_tier": "HIGH_IMPACT",
                "severity": "HIGH",
                "confidence": "MEDIUM",
                "exploitability": "CONDITIONAL",
                "exploit_sketch": "jdbc:sub::resource:http://127.0.0.1/",
                "proof_obligations": {
                    "P1_boundary_crossing": "VERIFIED",
                    "P2_execution_feasibility": "VERIFIED",
                    "P3_defense_failure_or_differential": "VERIFIED",
                    "P4_material_security_impact": "VERIFIED",
                },
                "reason": "Public driver opens URLConnection without host restriction.",
                "actions": [{"action": "search_code", "query": "extract"}],
            })
        if role == "portfolio_synthesizer":
            return json.dumps({
                "portfolio_rationale": "Retain RPC surfaces.",
                "retained_clusters": [
                    {"cluster_id": "primary_fs", "kept_candidate_ids": ["c-fs"]},
                    {"cluster_id": "rpc_cfg", "kept_candidate_ids": ["c-nt"]},
                ],
                "dropped_candidates": [],
            })
        return "{}"

    bud = RunBudget(max_requests=4, max_judge_turns=1, reserve_classify_requests=1)
    cli = BudgetedLLMClient(ledger_path=tmp_path / "v187.jsonl", budget=bud, mock_responder=mock_nt)
    jg = AdversarialJudgeAgent(idx, sg, cli, bud)
    jg._judge_single(c_nt, reserve_requests=1, remaining_candidates=1, rank_idx=0)
    assert c_nt.critic_status == "CONFIRMED" and c_nt.guard_verdict == "NO_GUARD"

    # 3. Step C2 grounds direct in-repo sanitizer callee (`cleanAttributes`) & RPC RequestProcessor stays wired on SERVER_APPLICATION
    PathClosureEngine(idx, sg, cli, RunBudget()).close_paths_to_public_facade({"c-nt": c_nt})
    assert any(n.get("entity_id") == m_cln.method_id and n.get("role") == "GUARD" for n in c_nt.ordered_nodes)

    m_p1 = next(m for m in idx.production_methods.values() if m.simple_name == "updateCfg1")
    c_fs = CandidateFinding(
        candidate_id="c-fs", title="Path traversal in config file write", mechanism_type="DATAFLOW",
        security_property="path", input_reason="rpc", effect_reason="arbitrary file overwrite",
        guard_analysis="startsWith bypass", conditions=[], uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": m_p1.file, "start_line": m_p1.start_line, "entity_id": m_p1.method_id, "role": "SOURCE", "expression": "updateCfg1"},
            {"repository_relative_path": m_p1.file, "start_line": m_p1.start_line, "entity_id": m_p1.method_id, "role": "SINK", "expression": "updateCfg1"},
        ],
        evidence_refs=[], focus_method_id=m_p1.method_id, critic_verdict="RETAIN", critic_status="CONFIRMED",
        critic_impact_tier="HIGH_IMPACT", critic_confidence="HIGH", critic_severity="HIGH",
        critic_exploitability="CONDITIONAL", guard_verdict="BYPASSED", static_support="CODEQL_GRAPH_CONNECTED",
        exploit_sketch="../conf/acl.yml",
    )
    cli2 = BudgetedLLMClient(ledger_path=tmp_path / "v187_p.jsonl", budget=RunBudget(), mock_responder=mock_nt)
    PortfolioConverger(idx, sg, cli2).synthesize_portfolio({"c-fs": c_fs, "c-nt": c_nt}, max_retained_clusters=3, max_paths_per_cluster=2)
    assert c_fs.critic_verdict == "RETAIN" and c_nt.critic_verdict == "RETAIN"


def test_v19_0_in_judge_falsification_evidence_subgraph_closure_and_setup_plane(tmp_path: Path) -> None:
    """Verify v19.0 mechanisms:
    1. In-Judge Mandatory Falsification Loop intercepts premature FALSE_POSITIVE+UNPROVEN and loads missing callee.
    2. Step 0 Neuro-Symbolic Evidence-Subgraph Closure attaches already-read upstream @RequestMapping controller.
    3. General Control-Plane demotion separates Policy/Mapping setup loaders from XMLDecoder Data-Plane decoders.
    """
    from open_r2.judge_agent import AdversarialJudgeAgent
    from open_r2.llm_client import BudgetedLLMClient
    from open_r2.models import CandidateFinding, RunBudget
    from open_r2.path_closure import PathClosureEngine
    from open_r2.proof_obligations import classify_boundary_plane
    from open_r2.repo_index import RepositoryIndex
    from open_r2.static_engine import StaticGraph

    repo = tmp_path / "v19_repo"
    (repo / "src/main/java/com/web").mkdir(parents=True)
    (repo / "src/main/java/com/web/EnvController.java").write_text(
        "package com.web;\nimport org.springframework.web.bind.annotation.GetMapping;\n"
        "public class EnvController {\n"
        "  private final NativeRepo repo = new NativeRepo();\n"
        "  @GetMapping(\"/cfg\") public String getEnv(String label) { return repo.findOne(label); }\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/web/NativeRepo.java").write_text(
        "package com.web;\nimport java.nio.file.Paths;\n"
        "public class NativeRepo {\n"
        "  public String findOne(String label) { return StyleHelper.scanSheet(Paths.get(\"/base\", label).toString()); }\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/web/StyleHelper.java").write_text(
        "package com.web;\npublic class StyleHelper {\n"
        "  public static String scanSheet(String raw) { return raw; }\n"
        "}\n",
        encoding="utf-8",
    )
    idx = RepositoryIndex(repo)
    sg = StaticGraph(idx)
    sg.load_ast_call_fallback()
    by_n = {m.simple_name: m for m in idx.production_methods.values()}
    sg.add_edge(by_n["getEnv"].method_id, by_n["findOne"].method_id, "CALL", line=by_n["getEnv"].start_line)
    sg.add_edge(by_n["findOne"].method_id, by_n["scanSheet"].method_id, "CALL", line=by_n["findOne"].start_line)

    w_ctrl = idx.read_method(by_n["getEnv"].method_id)
    w_repo = idx.read_method(by_n["findOne"].method_id)

    cand = CandidateFinding(
        candidate_id="c-n12-like",
        title="Path traversal via caller-controlled label",
        mechanism_type="DATAFLOW",
        security_property="Path containment",
        input_reason="HTTP label forwarded to findOne",
        effect_reason="Reads outside base directory",
        guard_analysis="StyleHelper.scanSheet does not block ..",
        conditions=[],
        uncertainties=[],
        ordered_nodes=[
            {"repository_relative_path": w_repo.file, "start_line": by_n["findOne"].start_line, "end_line": by_n["findOne"].start_line, "location_kind": "JAVA_METHOD", "role": "SOURCE", "expression": "findOne", "evidence_id": w_repo.evidence_id, "content_sha256": w_repo.content_sha256, "entity_id": by_n["findOne"].method_id},
            {"repository_relative_path": w_repo.file, "start_line": by_n["findOne"].start_line, "end_line": by_n["findOne"].start_line, "location_kind": "JAVA_METHOD", "role": "SINK", "expression": "Paths.get(\"/base\", label)", "evidence_id": w_repo.evidence_id, "content_sha256": w_repo.content_sha256, "entity_id": by_n["findOne"].method_id},
        ],
        evidence_refs=[w_repo.evidence_id],
        focus_method_id=by_n["findOne"].method_id,
        exploit_sketch="Pass label=..(_)..(_)etc(_)passwd",
    )

    turns_called: list[int] = []

    def mock_v19(role: str, ctx: dict, _sys: str) -> str:
        assert role == "judge"
        t = int(ctx.get("turn") or 1)
        turns_called.append(t)
        if t == 1:
            # Premature lazy FALSE_POSITIVE + UNPROVEN citing StyleHelper.scanSheet!
            return json.dumps({
                "verdict": "FALSE_POSITIVE",
                "guard_verdict": "UNVERIFIED",
                "impact_tier": "HIGH_IMPACT",
                "severity": "HIGH",
                "confidence": "MEDIUM",
                "exploitability": "CONDITIONAL",
                "proof_obligations": {
                    "P1_boundary_crossing": "VERIFIED",
                    "P2_execution_feasibility": "VERIFIED",
                    "P3_defense_failure_or_differential": "UNPROVEN",
                    "P4_material_security_impact": "UNPROVEN",
                },
                "reason": "The evidence does not show StyleHelper.scanSheet behavior on traversal input.",
                "actions": [],
            })
        assert "MANDATORY FALSIFICATION CHECK" in ctx.get("instruction", "")
        assert any("scanSheet" in json.dumps(tr) for tr in ctx.get("tool_results", []))
        return json.dumps({
            "verdict": "CONFIRMED_VULN",
            "guard_verdict": "NO_GUARD",
            "impact_tier": "HIGH_IMPACT",
            "severity": "CRITICAL",
            "confidence": "HIGH",
            "exploitability": "DIRECT",
            "exploit_sketch": "label=..(_)..(_)etc(_)passwd escapes /base",
            "proof_obligations": {
                "P1_boundary_crossing": "VERIFIED",
                "P2_execution_feasibility": "VERIFIED",
                "P3_defense_failure_or_differential": "VERIFIED",
                "P4_material_security_impact": "VERIFIED",
            },
            "reason": "StyleHelper.scanSheet returns input unchanged; traversal confirmed.",
            "actions": [],
        })

    bud = RunBudget(max_requests=10, max_judge_turns=4, reserve_classify_requests=1)
    cli = BudgetedLLMClient(ledger_path=tmp_path / "v19.jsonl", budget=bud, mock_responder=mock_v19)
    focus_ev = {by_n["findOne"].method_id: [w_ctrl.evidence_id, w_repo.evidence_id]}
    jg = AdversarialJudgeAgent(idx, sg, cli, bud, focus_evidence=focus_ev)
    jg._judge_single(cand, reserve_requests=1, remaining_candidates=1, rank_idx=0)
    assert turns_called == [1, 2]
    assert cand.critic_status == "CONFIRMED" and cand.critic_verdict == "RETAIN"

    # Step 0 Evidence-Subgraph Closure automatically prepends the already-read upstream EnvController.getEnv!
    PathClosureEngine(idx, sg, cli, bud, focus_evidence=focus_ev).close_paths_to_public_facade({cand.candidate_id: cand})
    assert cand.ordered_nodes[0]["entity_id"] == by_n["getEnv"].method_id
    assert cand.ordered_nodes[0]["role"] == "SOURCE"

    # General Control-Plane vs Data-Plane classification
    c_pol = CandidateFinding(
        candidate_id="c-pol", title="Policy URL include fetch", mechanism_type="DATAFLOW",
        security_property="ssrf", input_reason="Policy.getInstance(URL)", effect_reason="remote url fetch via include",
        guard_analysis="baseUrl only", conditions=[], uncertainties=[],
        ordered_nodes=[{"repository_relative_path": "src/org/Policy.java", "role": "SOURCE", "expression": "Policy.getInstance(URL)"}, {"role": "SINK"}],
        evidence_refs=[], focus_method_id="",
    )
    assert classify_boundary_plane(c_pol, {"entry_reachability_kind": "PUBLIC_API_METHOD", "surface_bucket": "network_ssrf"}) == "CONTROL_PLANE"

    c_xmldec = CandidateFinding(
        candidate_id="c-xmldec", title="XmlDataCoder decode invokes XMLDecoder", mechanism_type="DATAFLOW",
        security_property="deserialization", input_reason="DataCoder.decode(InputStream)", effect_reason="XMLDecoder readObject code execution",
        guard_analysis="none", conditions=[], uncertainties=[],
        ordered_nodes=[{"repository_relative_path": "src/XmlDataCoder.java", "role": "SOURCE", "expression": "decode(InputStream)"}, {"role": "SINK"}],
        evidence_refs=[], focus_method_id="",
    )
    assert classify_boundary_plane(c_xmldec, {"entry_reachability_kind": "PUBLIC_API_METHOD", "surface_bucket": "db_query_xml"}) == "DATA_PLANE"






























