"""Unified static analysis engine: CodeQL streaming graph, dynamic taint, and Joern fallback."""
from __future__ import annotations

from collections import defaultdict
import csv
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any

from .models import MethodRecord, sha256_file
from .repo_index import RepositoryIndex

BACKGROUND_FANOUT = 8
NAV_KINDS = {"CODEQL_CALL", "CODEQL_DIRECT_CALL", "CODEQL_VIRTUAL_DISPATCH", "CODEQL_FIELD_STATE", "CODEQL_RETURN_SITE"}
SLICE_KINDS = {"CODEQL_LOCAL_FLOW", "CODEQL_CONSTANT_ARGUMENT"}


LOW_IMPACT_SARIF_RULES = {
    "java/log-injection",
    "java/sensitive-log",
    "java/weak-cryptographic-algorithm",
    "java/potentially-weak-cryptographic-algorithm",
    "java/csrf-unprotected-request-type",
    "java/spring-disabled-csrf-protection",
    "java/error-message-exposure",
    "java/stack-trace-exposure",
    "java/insecure-cookie",
    "java/sensitive-cookie-not-httponly",
    "java/cleartext-storage-in-cookie",
    "java/missing-x-frame-options",
    "java/hardcoded-credential-api-call",
    "java/hardcoded-credential-comparison",
    "java/weak-random",
    "java/insecure-randomness",
    "java/predictable-seed",
    "java/toctou-race-condition",
    "java/polynomial-redos",
    "java/redos",
    "java/output-resource-leak",
    "java/input-resource-leak",
    "java/unreleased-lock",
    "java/comparison-with-wider-type",
    "java/implicit-cast-in-compound-assignment",
    "java/tainted-arithmetic",
    "java/uncontrolled-arithmetic",
    "java/numeric-cast-tainted",
    "java/integer-multiplication-cast-to-long",
    "java/trust-boundary-violation",
    "java/local-temp-file-or-directory-information-disclosure",
    "java/missing-catch-of-number-format-exception",
}
LOW_IMPACT_SARIF_SUBSTRINGS = (
    "unreleased-lock",
    "comparison-with-wider",
    "implicit-cast",
    "tainted-arithmetic",
    "uncontrolled-arithmetic",
    "sensitive-cookie",
    "insecure-random",
    "weak-random",
    "redos",
    "resource-leak",
    "log-injection",
    "stack-trace",
    "missing-catch",
    "trust-boundary-violation",
)


def _is_low_impact_sarif_rule(rule_id: str) -> bool:
    low = rule_id.strip().casefold()
    return low in LOW_IMPACT_SARIF_RULES or any(sub in low for sub in LOW_IMPACT_SARIF_SUBSTRINGS)


class StaticGraph:
    """Unified method-level static navigation and relation graph."""

    def __init__(self, index: RepositoryIndex) -> None:
        self.index = index
        self.outgoing: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
        self.incoming: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
        self.field_siblings: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
        self.local_flow_fwd: dict[str, dict[int, set[int]]] = defaultdict(lambda: defaultdict(set))
        self.local_flow_bwd: dict[str, dict[int, set[int]]] = defaultdict(lambda: defaultdict(set))
        self.constant_arg_lines: dict[str, set[int]] = defaultdict(set)
        self.native_alerts: list[dict[str, Any]] = []
        self.dynamic_taint_paths: list[dict[str, Any]] = []
        self._all_taint_paths: list[dict[str, Any]] = []
        self.overrides: dict[str, list[str]] = defaultdict(list)
        self.remote_entries: set[str] = set()
        self.codeql_guards: set[str] = set()
        self.codeql_sinks: list[dict[str, Any]] = []
        self.codeql_field_bridges: list[dict[str, Any]] = []
        self.codeql_filter_methods: set[str] = set()
        self.demoted_business_types: set[str] = set()
        self._codeql_ctx: dict[str, Any] = {}
        self._targeted_taint_cache: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self._targeted_taint_runs: int = 0
        self.backend: str = "AST_ONLY"
        self.stats: dict[str, Any] = {
            "graph_rows": 0,
            "mapped_edges": 0,
            "local_flow_edges": 0,
            "constant_arg_sites": 0,
            "background_pruned": 0,
            "native_alerts": 0,
            "dynamic_taint_paths": 0,
            "dynamic_taint_remote": 0,
            "codeql_overrides": 0,
            "codeql_remote_entries": 0,
            "codeql_guards": 0,
            "codeql_sinks": 0,
            "codeql_field_bridges": 0,
            "codeql_filter_methods": 0,
            "targeted_taint_queries": 0,
        }

    def add_edge(self, src_id: str, dst_id: str, kind: str, *, line: int = 0, detail: str = "") -> None:
        if src_id == dst_id or src_id not in self.index.methods or dst_id not in self.index.methods:
            return
        if kind == "CODEQL_FIELD_STATE":
            self.field_siblings[src_id].setdefault(dst_id, {"kind": kind, "line": line, "detail": detail})
            self.field_siblings[dst_id].setdefault(src_id, {"kind": kind, "line": line, "detail": detail})
            return
        self.outgoing[src_id].setdefault(dst_id, {"kind": kind, "line": line, "detail": detail})
        self.incoming[dst_id].setdefault(src_id, {"kind": kind, "line": line, "detail": detail})

    def load_codeql_graph_csv(self, csv_path: Path) -> None:
        """Stream RepositorySiteGraph CSV of ANY size without OOM or 16 MiB cap."""
        if not csv_path.is_file():
            raise FileNotFoundError(f"CodeQL graph CSV not found: {csv_path}")
        self.stats["graph_csv_sha256"] = sha256_file(csv_path)
        self.stats["graph_csv_bytes"] = csv_path.stat().st_size

        raw_edges: list[tuple[str, str, str, int, str, tuple[str, int, int]]] = []
        dispatch_fanout: dict[tuple[str, int, int], set[tuple[str, int, int]]] = defaultdict(set)
        field_fanout: dict[str, set[tuple[str, str]]] = defaultdict(set)

        with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
            reader = csv.reader(f)
            header = next(reader, None)
            if not header or len(header) not in (7, 8):
                raise ValueError(f"Unsupported CodeQL graph header width: {len(header) if header else 0}")
            width = len(header)
            for row in reader:
                self.stats["graph_rows"] += 1
                if len(row) != width:
                    continue
                kind = row[0]
                if kind not in NAV_KINDS and kind not in SLICE_KINDS:
                    continue
                lpath = row[1].replace("\\", "/").lstrip("/")
                rpath = row[4].replace("\\", "/").lstrip("/")
                try:
                    lline, lcol = int(row[2]), int(row[3])
                    rline, rcol = int(row[5]), int(row[6])
                except ValueError:
                    continue
                detail = row[7] if width == 8 else ""
                if lpath not in self.index.by_file or rpath not in self.index.by_file:
                    continue
                left_hits = self.index.method_at(lpath, lline)
                if len(left_hits) != 1 or left_hits[0].is_test:
                    continue
                src_m = left_hits[0]
                if kind == "CODEQL_LOCAL_FLOW":
                    if lpath == rpath and lline != rline and src_m.start_line <= rline <= src_m.end_line:
                        self.local_flow_fwd[src_m.method_id][lline].add(rline)
                        self.local_flow_bwd[src_m.method_id][rline].add(lline)
                        self.stats["local_flow_edges"] += 1
                    continue
                if kind == "CODEQL_CONSTANT_ARGUMENT":
                    self.constant_arg_lines[src_m.method_id].add(rline)
                    self.stats["constant_arg_sites"] += 1
                    continue
                right_hits = self.index.method_at(rpath, rline)
                if len(right_hits) != 1:
                    continue
                dst_m = right_hits[0]
                if src_m.method_id == dst_m.method_id:
                    continue
                if kind == "CODEQL_RETURN_SITE":
                    # Return flows from callee (src_m) back to caller (dst_m); store call-graph edge caller -> callee
                    self.add_edge(dst_m.method_id, src_m.method_id, kind, line=rline, detail=detail)
                    continue
                site = (lpath, lline, lcol)
                if kind == "CODEQL_VIRTUAL_DISPATCH":
                    dispatch_fanout[site].add((rpath, rline, rcol))
                elif kind == "CODEQL_FIELD_STATE":
                    field_fanout[detail or f"{lpath}:{lline}"].add((src_m.method_id, dst_m.method_id))
                raw_edges.append((kind, src_m.method_id, dst_m.method_id, lline, detail, site))

        mapped = 0
        pruned = 0
        for kind, src_id, dst_id, lline, detail, site in raw_edges:
            if kind == "CODEQL_VIRTUAL_DISPATCH" and len(dispatch_fanout[site]) > BACKGROUND_FANOUT:
                pruned += 1
                continue
            if kind == "CODEQL_FIELD_STATE" and len(field_fanout[detail or f"{site[0]}:{site[1]}"]) > BACKGROUND_FANOUT:
                pruned += 1
                continue
            self.add_edge(src_id, dst_id, kind, line=lline, detail=detail)
            mapped += 1

        self.stats["mapped_edges"] = mapped
        self.stats["background_pruned"] = pruned
        self.backend = "CODEQL_GRAPH"

    def load_ast_call_fallback(self) -> None:
        """Build intra-repository AST call edges (same-class, same-package, receiver-hinted, and low-fanout global)."""
        by_simple: dict[str, list[MethodRecord]] = defaultdict(list)
        by_class_name: dict[tuple[str, str], list[MethodRecord]] = defaultdict(list)
        by_pkg_name: dict[tuple[str, str], list[MethodRecord]] = defaultdict(list)
        for m in self.index.production_methods.values():
            by_simple[m.simple_name].append(m)
            by_class_name[(m.enclosing_type, m.simple_name)].append(m)
            pkg = m.enclosing_type.rsplit(".", 1)[0] if "." in m.enclosing_type else ""
            by_pkg_name[(pkg, m.simple_name)].append(m)

        added = 0
        for src in self.index.production_methods.values():
            src_pkg = src.enclosing_type.rsplit(".", 1)[0] if "." in src.enclosing_type else ""
            for call in src.calls:
                cname = call["name"]
                recv = (call.get("receiver") or "").strip()
                targets: list[MethodRecord] = []
                # 1. Same-class direct or `this.` calls (highest precision)
                if not recv or recv in {"this", "super"}:
                    same_cls = by_class_name.get((src.enclosing_type, cname), [])
                    if 0 < len(same_cls) <= 4:
                        targets = same_cls
                # 2. Receiver type/name hint match
                if not targets and recv:
                    recv_tail = recv.rsplit(".", 1)[-1].casefold()
                    hinted = [
                        m for m in by_simple.get(cname, [])
                        if recv_tail and recv_tail in m.enclosing_type.rsplit(".", 1)[-1].casefold()
                    ]
                    if 0 < len(hinted) <= 4:
                        targets = hinted
                # 3. Same-package low-fanout match
                if not targets:
                    same_pkg = by_pkg_name.get((src_pkg, cname), [])
                    if 0 < len(same_pkg) <= 3:
                        targets = same_pkg
                # 4. Global low-fanout match
                if not targets:
                    glob = by_simple.get(cname, [])
                    if 0 < len(glob) <= 4:
                        targets = glob
                for dst in targets:
                    if dst.method_id != src.method_id:
                        self.add_edge(src.method_id, dst.method_id, "AST_CALL", line=call["line"])
                        added += 1
        self.stats["ast_fallback_edges"] = added

    def supplement_ast_calls(self) -> int:
        """Supplement a loaded CodeQL graph with missing high-precision same-class / receiver-hinted AST edges.

        Never overwrites existing CodeQL edges; bridges missing call edges on sparse or partial builds.
        """
        by_class_name: dict[tuple[str, str], list[MethodRecord]] = defaultdict(list)
        by_simple: dict[str, list[MethodRecord]] = defaultdict(list)
        for m in self.index.production_methods.values():
            by_class_name[(m.enclosing_type, m.simple_name)].append(m)
            by_simple[m.simple_name].append(m)

        added = 0
        for src in self.index.production_methods.values():
            existing_out = self.outgoing.get(src.method_id, {})
            for call in src.calls:
                cname = call["name"]
                recv = (call.get("receiver") or "").strip()
                targets: list[MethodRecord] = []
                if not recv or recv in {"this", "super"}:
                    same_cls = by_class_name.get((src.enclosing_type, cname), [])
                    if 0 < len(same_cls) <= 3:
                        targets = same_cls
                elif recv:
                    recv_tail = recv.rsplit(".", 1)[-1].casefold()
                    if len(recv_tail) >= 3:
                        hinted = [
                            m for m in by_simple.get(cname, [])
                            if recv_tail in m.enclosing_type.rsplit(".", 1)[-1].casefold()
                        ]
                        if 0 < len(hinted) <= 2:
                            targets = hinted
                for dst in targets:
                    if dst.method_id != src.method_id and dst.method_id not in existing_out:
                        self.add_edge(src.method_id, dst.method_id, "AST_SUPPLEMENT_CALL", line=call["line"])
                        added += 1
        self.stats["ast_supplement_edges"] = added
        return added

    def _detect_ast_xxe_and_eval_sinks(self) -> None:
        """Deterministic AST-backed sink discovery for unhardened XML parsers (XXE) and unrestricted SpEL contexts."""
        xml_factory_re = re.compile(
            r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SAXBuilder|SAXReader|XMLReaderFactory)\b"
        )
        xml_harden_re = re.compile(
            r"(?:disallow-doctype-decl|external-general-entities|SUPPORT_DTD|ACCESS_EXTERNAL_DTD)",
            re.I,
        )
        xml_input_re = re.compile(r"\b(?:newInputStream|getResource|FileInputStream|openStream|\.parse\s*\(|evaluate\s*\()")
        spel_std_re = re.compile(r"\bnew\s+StandardEvaluationContext\s*\(")
        refl_load_nonconst_re = re.compile(
            r"\b(?:Class\.forName|ClassUtils\.forName|loadClass|Beans\.instantiate)\s*\(\s*(?![\"'])"
        )
        refl_inst_re = re.compile(r"\b(?:newInstance|Beans\.instantiate)\s*\(")
        existing_sinks = {(s.get("sink_kind"), s.get("sink_method_id")) for s in self.codeql_sinks}
        file_hardened_cache: dict[str, bool] = {}

        def _is_file_hardened(rel_file: str) -> bool:
            if rel_file not in file_hardened_cache:
                txt = "\n".join(self.index.file_lines.get(rel_file, ()))
                file_hardened_cache[rel_file] = bool(xml_harden_re.search(txt))
            return file_hardened_cache[rel_file]

        added_xxe = 0
        added_eval = 0
        for mid, rec in self.index.production_methods.items():
            flines = self.index.file_lines.get(rec.file, ())
            if not flines or rec.start_line < 1 or rec.end_line > len(flines):
                continue
            body_lines = flines[rec.start_line - 1 : rec.end_line]
            body_txt = "\n".join(body_lines)

            if xml_factory_re.search(body_txt) and not _is_file_hardened(rec.file):
                has_param_input = (
                    bool(rec.parameters)
                    or bool(xml_input_re.search(body_txt))
                    or any(
                        bool(self.index.production_methods[c].parameters)
                        for c in self.incoming.get(mid, ())
                        if c in self.index.production_methods
                    )
                )
                if has_param_input and ("XML_PARSER_XXE", mid) not in existing_sinks:
                    hit_ln = rec.start_line
                    for idx_l, row_l in enumerate(body_lines, rec.start_line):
                        if xml_factory_re.search(row_l):
                            hit_ln = idx_l
                            break
                    existing_sinks.add(("XML_PARSER_XXE", mid))
                    rec.surface_score = round(rec.surface_score + 8.0, 2)
                    self.codeql_sinks.append(
                        {
                            "sink_kind": "XML_PARSER_XXE",
                            "sink_method_id": mid,
                            "sink_file": rec.file,
                            "sink_line": hit_ln,
                            "detail": "Unhardened XML parser factory reachable from parameterized input",
                        }
                    )
                    added_xxe += 1

            if spel_std_re.search(body_txt) and ("CODE_EVAL", mid) not in existing_sinks:
                hit_ln = rec.start_line
                for idx_l, row_l in enumerate(body_lines, rec.start_line):
                    if spel_std_re.search(row_l):
                        hit_ln = idx_l
                        break
                existing_sinks.add(("CODE_EVAL", mid))
                rec.surface_score = round(rec.surface_score + 6.0, 2)
                self.codeql_sinks.append(
                    {
                        "sink_kind": "CODE_EVAL",
                        "sink_method_id": mid,
                        "sink_file": rec.file,
                        "sink_line": hit_ln,
                        "detail": "Unrestricted SpEL StandardEvaluationContext instantiation",
                    }
                )
                added_eval += 1
            elif (
                rec.parameters
                and refl_load_nonconst_re.search(body_txt)
                and (
                    refl_inst_re.search(body_txt)
                    or any(
                        refl_inst_re.search(
                            "\n".join(
                                self.index.file_lines.get(self.index.production_methods[nb].file, ())[
                                    self.index.production_methods[nb].start_line - 1 : self.index.production_methods[nb].end_line
                                ]
                            )
                        )
                        for nb in (*self.incoming.get(mid, ()), *self.outgoing.get(mid, ()))
                        if nb in self.index.production_methods
                    )
                )
                and ("CODE_EVAL", mid) not in existing_sinks
            ):
                hit_ln = rec.start_line
                for idx_l, row_l in enumerate(body_lines, rec.start_line):
                    if refl_load_nonconst_re.search(row_l) or refl_inst_re.search(row_l):
                        hit_ln = idx_l
                        break
                existing_sinks.add(("CODE_EVAL", mid))
                rec.surface_score = round(rec.surface_score + 8.0, 2)
                self.codeql_sinks.append(
                    {
                        "sink_kind": "CODE_EVAL",
                        "sink_method_id": mid,
                        "sink_file": rec.file,
                        "sink_line": hit_ln,
                        "detail": "Dynamic class loading and reflective object instantiation from parameter",
                    }
                )
                added_eval += 1

        if added_xxe or added_eval:
            self.stats["ast_xxe_sinks"] = added_xxe
            self.stats["ast_eval_sinks"] = added_eval

    def propagate_surface_scores(self) -> None:
        """1-hop static call-graph risk propagation (boosts entry-to-sink callers & guarded callees)."""
        self._detect_ast_xxe_and_eval_sinks()
        base_scores = {mid: m.surface_score for mid, m in self.index.production_methods.items()}
        boosted = 0
        for mid, rec in self.index.production_methods.items():
            callee_scores = [base_scores[cid] for cid in self.outgoing.get(mid, {}) if cid in base_scores]
            caller_scores = [base_scores[cid] for cid in self.incoming.get(mid, {}) if cid in base_scores]
            bonus = 0.0
            if callee_scores:
                # Callers invoking high-risk sinks/guards inherit bounded risk
                bonus += min(6.0, max(callee_scores) * 0.25)
            if caller_scores and base_scores[mid] >= 4.0:
                # Security-relevant helpers/guards called from high-surface entry points inherit bounded risk
                bonus += min(4.0, max(caller_scores) * 0.15)
            if bonus >= 0.5:
                rec.surface_score = round(base_scores[mid] + bonus, 2)
                boosted += 1
        self.stats["graph_propagated_methods"] = boosted

    def load_native_alerts(self, report_path: Path | None) -> None:
        """Map CodeQL native alerts (canonical JSON OR SARIF 2.1.0) onto production methods as recall priors."""
        if report_path is None or not report_path.is_file():
            return
        self.stats["native_report_sha256"] = sha256_file(report_path)
        data = json.loads(report_path.read_text(encoding="utf-8"))
        mapped_alerts: list[dict[str, Any]] = []

        # Branch A: Standard SARIF 2.1.0 (e.g., codeql database analyze ... java-security-extended.qls)
        if isinstance(data.get("runs"), list):
            idx = 0
            seen_rule_mid: set[tuple[str, str]] = set()
            existing_keys = {(a.get("rule", ""), tuple(a.get("method_ids") or [])) for a in self.native_alerts}
            for run in data.get("runs") or []:
                for res in (run.get("results") or []):
                    rule_id = str(res.get("ruleId", "")).strip()
                    if _is_low_impact_sarif_rule(rule_id):
                        continue
                    idx += 1
                    aid = f"sarif-{idx:04d}"
                    method_ids: list[str] = []
                    sink_line: int | None = None
                    for loc in (res.get("locations") or []):
                        pl = (loc.get("physicalLocation") or {})
                        fpath = str((pl.get("artifactLocation") or {}).get("uri", "")).replace("\\", "/").lstrip("/")
                        ln = (pl.get("region") or {}).get("startLine")
                        if fpath and isinstance(ln, int):
                            for m in self.index.method_at(fpath, ln):
                                if not m.is_test and m.method_id not in method_ids:
                                    method_ids.append(m.method_id)
                                    if sink_line is None:
                                        sink_line = int(ln)
                    flow_mids: list[str] = []
                    flow_hops: list[dict[str, Any]] = []
                    for cf in (res.get("codeFlows") or [])[:1]:
                        for tf in (cf.get("threadFlows") or [])[:1]:
                            for tfl in (tf.get("locations") or []):
                                pl = ((tfl.get("location") or {}).get("physicalLocation") or {})
                                fpath = str((pl.get("artifactLocation") or {}).get("uri", "")).replace("\\", "/").lstrip("/")
                                ln = (pl.get("region") or {}).get("startLine")
                                if fpath and isinstance(ln, int):
                                    for m in self.index.method_at(fpath, ln):
                                        if not m.is_test and m.method_id not in flow_mids:
                                            flow_mids.append(m.method_id)
                                            flow_hops.append({"method_id": m.method_id, "line": int(ln)})
                    for fm in flow_mids:
                        if fm not in method_ids:
                            method_ids.append(fm)
                    if method_ids:
                        primary_mid = method_ids[0]
                        if (rule_id, primary_mid) in seen_rule_mid:
                            continue
                        seen_rule_mid.add((rule_id, primary_mid))
                        if (rule_id, tuple(method_ids)) in existing_keys:
                            continue
                        existing_keys.add((rule_id, tuple(method_ids)))
                        for mid in method_ids:
                            rec = self.index.methods[mid]
                            if aid not in rec.native_alert_ids:
                                rec.native_alert_ids.append(aid)
                                rec.surface_score = round(rec.surface_score + 6.0, 2)
                        mapped_alerts.append(
                            {
                                "alert_id": aid,
                                "rule": rule_id,
                                "description": str((res.get("message") or {}).get("text", ""))[:240],
                                "method_ids": method_ids,
                                "source_method_id": flow_mids[0] if flow_mids else None,
                                "sink_method_id": primary_mid,
                                "sink_line": sink_line,
                                "flow_hops": flow_hops,
                            }
                        )
            self.native_alerts.extend(mapped_alerts)
            self.stats["native_alerts"] = len(self.native_alerts)
            return

        # Branch B: Canonical JSON report
        vulns = data.get("vulnerabilities", [])
        for idx, v in enumerate(vulns):
            aid = f"native-{idx + 1:03d}"
            method_ids: list[str] = []
            for af in v.get("affected_files", []):
                fpath = str(af.get("file_path", "")).replace("\\", "/").lstrip("/")
                for ln in af.get("line_numbers", []):
                    for m in self.index.method_at(fpath, int(ln)):
                        if not m.is_test and m.method_id not in method_ids:
                            method_ids.append(m.method_id)
            for flow in v.get("tainted_data_flow", []):
                for step in flow:
                    fpath = str(step.get("file_path", "")).replace("\\", "/").lstrip("/")
                    ln = step.get("line_number")
                    if fpath and isinstance(ln, int):
                        for m in self.index.method_at(fpath, ln):
                            if not m.is_test and m.method_id not in method_ids:
                                method_ids.append(m.method_id)
            if method_ids:
                for mid in method_ids:
                    rec = self.index.methods[mid]
                    if aid not in rec.native_alert_ids:
                        rec.native_alert_ids.append(aid)
                        rec.surface_score = round(rec.surface_score + 6.0, 2)
                mapped_alerts.append(
                    {
                        "alert_id": aid,
                        "rule": v.get("category") or v.get("short_description") or "",
                        "description": str(v.get("description", ""))[:240],
                        "method_ids": method_ids,
                    }
                )
        self.native_alerts = mapped_alerts
        self.stats["native_alerts"] = len(mapped_alerts)

    def run_codeql_security_suite(
        self,
        *,
        codeql_bin: Path,
        db_path: Path,
        compilation_cache: Path | None = None,
        sarif_cache_dir: Path | None = None,
        threads: int = 2,
        timeout_s: int = 180,
    ) -> int:
        """Run official CWE-agnostic CodeQL `java-security-extended.qls` suite (cached per DB) and load high-impact SARIF alerts."""
        if not codeql_bin.is_file() or not db_path.is_dir():
            return 0
        # Deterministic per-DB cache key so repeated experiments on the same immutable DB take 0.05s
        db_key_src = str(db_path.resolve())
        yml = db_path / "codeql-database.yml"
        if yml.is_file():
            db_key_src += "|" + sha256_file(yml)
        cache_key = hashlib.sha256(db_key_src.encode("utf-8")).hexdigest()[:16]
        cache_root = sarif_cache_dir or ((compilation_cache / "sarif-cache") if compilation_cache else Path(tempfile.gettempdir()) / "open_r2_sarif_cache")
        cache_root.mkdir(parents=True, exist_ok=True)
        sarif_path = cache_root / f"java-sec-ext-{cache_key}.sarif"

        before = len(self.native_alerts)
        if not sarif_path.is_file() or sarif_path.stat().st_size < 32:
            tmp_sarif = cache_root / f"java-sec-ext-{cache_key}.{hashlib.sha256(str(id(self)).encode()).hexdigest()[:6]}.tmp"
            cmd = [
                str(codeql_bin),
                "database",
                "analyze",
                str(db_path),
                "codeql/java-queries:codeql-suites/java-security-extended.qls",
                "--format=sarif-latest",
                f"--output={tmp_sarif}",
                f"--threads={max(1, threads)}",
                "--ram=6144",
                "--rerun",
            ]
            if compilation_cache:
                compilation_cache.mkdir(parents=True, exist_ok=True)
                cmd.extend(["--compilation-cache", str(compilation_cache)])
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
                if proc.returncode == 0 and tmp_sarif.is_file() and tmp_sarif.stat().st_size >= 32:
                    tmp_sarif.replace(sarif_path)
                else:
                    self.stats["security_suite_error"] = (proc.stderr or proc.stdout)[-300:]
                    if tmp_sarif.exists():
                        tmp_sarif.unlink(missing_ok=True)
                    return 0
            except (subprocess.TimeoutExpired, OSError) as exc:
                self.stats["security_suite_error"] = str(exc)[:300]
                if tmp_sarif.exists():
                    tmp_sarif.unlink(missing_ok=True)
                return 0

        try:
            self.load_native_alerts(sarif_path)
            added = len(self.native_alerts) - before
            self.stats["codeql_suite_alerts"] = added
            return added
        except Exception as exc:
            self.stats["security_suite_error"] = str(exc)[:300]
            return 0

    def _run_cached_codeql_query_csv(
        self,
        *,
        tag: str,
        codeql_bin: Path,
        db_path: Path,
        query_path: Path,
        compilation_cache: Path | None,
        timeout_s: int,
        threads: int,
        err_key: str,
    ) -> Path | None:
        """Run a CodeQL query and decode to CSV with deterministic per-(DB, query-hash) disk caching."""
        db_key_src = f"{db_path.resolve()}|{query_path.name}|{sha256_file(query_path)}"
        yml = db_path / "codeql-database.yml"
        if yml.is_file():
            db_key_src += "|" + sha256_file(yml)
        cache_key = hashlib.sha256(db_key_src.encode("utf-8")).hexdigest()[:16]
        cache_root = (
            (compilation_cache / "query-csv-cache")
            if compilation_cache
            else Path(tempfile.gettempdir()) / "open_r2_query_csv_cache"
        )
        cache_root.mkdir(parents=True, exist_ok=True)
        cached_csv = cache_root / f"{tag}-{cache_key}.csv"
        if cached_csv.is_file() and cached_csv.stat().st_size > 0:
            return cached_csv

        with tempfile.TemporaryDirectory(prefix=f"open_r2_{tag}_") as tmp:
            tmp_dir = Path(tmp)
            bqrs_file = tmp_dir / "out.bqrs"
            tmp_csv = cache_root / f"{tag}-{cache_key}.{hashlib.sha256(str(id(self)).encode()).hexdigest()[:6]}.tmp"
            cmd_run = [
                str(codeql_bin),
                "query",
                "run",
                "--database",
                str(db_path),
                "--output",
                str(bqrs_file),
                "--threads",
                str(max(1, threads)),
            ]
            if compilation_cache:
                compilation_cache.mkdir(parents=True, exist_ok=True)
                cmd_run.extend(["--compilation-cache", str(compilation_cache)])
            cmd_run.append(str(query_path))
            try:
                proc = subprocess.run(cmd_run, capture_output=True, text=True, timeout=timeout_s)
                if proc.returncode != 0 or not bqrs_file.is_file():
                    self.stats[err_key] = (proc.stderr or proc.stdout)[-400:]
                    return None
                proc2 = subprocess.run(
                    [str(codeql_bin), "bqrs", "decode", "--format=csv", "--output", str(tmp_csv), str(bqrs_file)],
                    capture_output=True,
                    text=True,
                    timeout=45,
                )
                if proc2.returncode != 0 or not tmp_csv.is_file():
                    tmp_csv.unlink(missing_ok=True)
                    return None
                tmp_csv.replace(cached_csv)
                return cached_csv
            except (subprocess.TimeoutExpired, OSError) as exc:
                self.stats[err_key] = str(exc)[:300]
                tmp_csv.unlink(missing_ok=True)
                return None

    def run_universal_codeql_taint(
        self,
        *,
        codeql_bin: Path,
        db_path: Path,
        query_path: Path,
        compilation_cache: Path | None = None,
        timeout_s: int = 240,
        threads: int = 2,
    ) -> list[dict[str, Any]]:
        """Run precompiled CWE-agnostic MaD-powered UniversalJavaTaint.ql on finalized CodeQL DB (cached per DB+query)."""
        if not codeql_bin.is_file() or not db_path.is_dir() or not query_path.is_file():
            return []
        self._codeql_ctx = {
            "codeql_bin": codeql_bin,
            "db_path": db_path,
            "compilation_cache": compilation_cache,
            "threads": threads,
        }
        csv_file = self._run_cached_codeql_query_csv(
            tag="uql",
            codeql_bin=codeql_bin,
            db_path=db_path,
            query_path=query_path,
            compilation_cache=compilation_cache,
            timeout_s=timeout_s,
            threads=threads,
            err_key="universal_taint_error",
        )
        if csv_file is None:
            return []

        if True:
            interproc: list[dict[str, Any]] = []
            intraproc: list[dict[str, Any]] = []
            seen_pairs: set[tuple[str | None, str, str]] = set()
            remote_count = 0
            with csv_file.open("r", encoding="utf-8-sig", newline="") as f:
                reader = csv.reader(f)
                next(reader, None)
                for row in reader:
                    if len(row) < 6:
                        continue
                    sp, sl_s, tp, tl_s, cname, expr = row[0], row[1], row[2], row[3], row[4], row[5]
                    src_kind = row[6].strip().upper() if len(row) >= 7 and row[6].strip() else "PUBLIC_API"
                    try:
                        sl, tl = int(sl_s), int(tl_s)
                    except ValueError:
                        continue
                    sp = sp.replace("\\", "/").lstrip("/")
                    tp = tp.replace("\\", "/").lstrip("/")
                    src_m = self.index.method_at(sp, sl)
                    snk_m = self.index.method_at(tp, tl)
                    if not snk_m or snk_m[0].is_test:
                        continue
                    src_id = src_m[0].method_id if (src_m and not src_m[0].is_test) else None
                    snk_id = snk_m[0].method_id
                    pair_key = (src_id, snk_id, cname)
                    if pair_key in seen_pairs:
                        continue
                    seen_pairs.add(pair_key)
                    is_remote = src_kind == "REMOTE"
                    if is_remote:
                        remote_count += 1
                    rec = {
                        "source_file": sp,
                        "source_line": sl,
                        "source_method_id": src_id,
                        "source_method_name": src_m[0].qualified_name if src_id else None,
                        "source_kind": src_kind,
                        "is_remote": is_remote,
                        "sink_file": tp,
                        "sink_line": tl,
                        "sink_method_id": snk_id,
                        "sink_method_name": snk_m[0].qualified_name,
                        "sink_callee": cname,
                        "sink_expr": expr[:160],
                        "interprocedural": bool(src_id and src_id != snk_id),
                    }
                    if rec["interprocedural"]:
                        interproc.append(rec)
                    else:
                        intraproc.append(rec)
            # Preserve REMOTE flows unconditionally before PUBLIC_API flows so public helpers never truncate remote taint!
            remote_flows = sorted(
                [r for r in (interproc + intraproc) if r["is_remote"]],
                key=lambda r: (0 if r["interprocedural"] else 1, r["sink_file"], r["sink_line"]),
            )
            pub_inter = sorted([r for r in interproc if not r["is_remote"]], key=lambda r: (r["sink_file"], r["sink_line"]))
            pub_intra = sorted([r for r in intraproc if not r["is_remote"]], key=lambda r: (r["sink_file"], r["sink_line"]))
            all_flows = (remote_flows[:1500] + pub_inter + pub_intra)[:3000]
            self._all_taint_paths = all_flows

            def _map_domain(lbl: str) -> str:
                low = lbl.casefold()
                if any(k in low for k in ("code", "bean-validation", "groovy", "jexl", "mvel", "ognl", "template", "script", "reflect")):
                    return "code"
                if "command" in low or low.startswith("cmd:"):
                    return "cmd"
                if "deser" in low:
                    return "deser"
                if "jndi" in low or "ldap" in low:
                    return "jndi"
                if "sql" in low:
                    return "sql"
                if "xxe" in low or "xpath" in low or "xslt" in low or low.startswith("xml:"):
                    return "xml"
                if "request-forgery" in low or low.startswith("net:"):
                    return "net"
                if any(k in low for k in ("html", "js-injection", "url-", "web:")):
                    return "web"
                if "path" in low or "file" in low or low.startswith("fs:"):
                    return "fs"
                return "other"

            domain_order = ("code", "cmd", "deser", "jndi", "sql", "xml", "net", "web", "fs", "other")
            buckets: dict[str, list[dict[str, Any]]] = {d: [] for d in domain_order}
            for item in all_flows:
                dom = _map_domain(str(item.get("sink_callee", "")))
                buckets[dom].append(item)

            def _flow_rank(item: dict[str, Any]) -> tuple[int, int, int, int, str, int]:
                sf = item.get("source_file", "").lower()
                tf = item.get("sink_file", "").lower()
                is_build_tool = int(
                    any(tok in sf or tok in tf for tok in ("/ant/", "task.java", "mojo.java", "/cli/", "main.java", "/example/", "/samples/"))
                )
                # Gently deprioritize non-remote startup/config XML & URL loaders behind runtime data flows
                dom = _map_domain(str(item.get("sink_callee", "")))
                is_config_loader = int(
                    not item.get("is_remote")
                    and dom in {"xml", "net"}
                    and any(tok in tf for tok in ("config", "policy", "schema", "bootstrap", "metadata", "descriptor"))
                )
                return (
                    0 if item.get("is_remote") else 1,
                    is_config_loader,
                    0 if item.get("interprocedural") else 1,
                    is_build_tool,
                    tf,
                    int(item.get("sink_line", 0)),
                )

            for dom in domain_order:
                buckets[dom].sort(key=_flow_rank)

            results: list[dict[str, Any]] = []
            per_dom_file: dict[tuple[str, str], int] = defaultdict(int)
            ptrs = {d: 0 for d in domain_order}
            while len(results) < 100:
                progressed = False
                for dom in domain_order:
                    b = buckets[dom]
                    while ptrs[dom] < len(b):
                        cand = b[ptrs[dom]]
                        ptrs[dom] += 1
                        key = (dom, cand["sink_file"])
                        if per_dom_file[key] >= 3:
                            continue
                        per_dom_file[key] += 1
                        results.append(cand)
                        progressed = True
                        break
                    if len(results) >= 100:
                        break
                if not progressed:
                    break

            self.dynamic_taint_paths = results
            self.stats["dynamic_taint_paths"] = len(results)
            self.stats["dynamic_taint_total"] = len(all_flows)
            self.stats["dynamic_taint_interprocedural"] = len(interproc)
            self.stats["dynamic_taint_remote"] = remote_count
            boosted_ids: set[str] = set()
            for item in results:
                extra = 3.0 if item.get("is_remote") else 0.0
                for mid, bonus in ((item["sink_method_id"], 6.0 + extra), (item["source_method_id"], 4.0 + extra)):
                    if mid and mid in self.index.methods and mid not in boosted_ids:
                        boosted_ids.add(mid)
                        self.index.methods[mid].surface_score = round(self.index.methods[mid].surface_score + bonus, 2)
            return results

    def run_codeql_structure_query(
        self,
        *,
        codeql_bin: Path,
        db_path: Path,
        query_path: Path,
        compilation_cache: Path | None = None,
        timeout_s: int = 180,
        threads: int = 2,
    ) -> dict[str, int]:
        """Run CodeQLOverridesAndGuards.ql for exact type-resolved overrides, remote entries, and guards (cached)."""
        if not codeql_bin.is_file() or not db_path.is_dir() or not query_path.is_file():
            return {"overrides": 0, "remote_entries": 0, "guards": 0}
        csv_file = self._run_cached_codeql_query_csv(
            tag="struct",
            codeql_bin=codeql_bin,
            db_path=db_path,
            query_path=query_path,
            compilation_cache=compilation_cache,
            timeout_s=timeout_s,
            threads=threads,
            err_key="structure_query_error",
        )
        if csv_file is None:
            return {"overrides": 0, "remote_entries": 0, "guards": 0}

        if True:
            ov_count = 0
            with csv_file.open("r", encoding="utf-8-sig", newline="") as f:
                reader = csv.reader(f)
                next(reader, None)
                for row in reader:
                    if len(row) < 6:
                        continue
                    fkind, f1, l1_s, f2, l2_s = row[0].strip(), row[1].replace("\\", "/").lstrip("/"), row[2], row[3].replace("\\", "/").lstrip("/"), row[4]
                    try:
                        l1, l2 = int(l1_s), int(l2_s)
                    except ValueError:
                        continue
                    m1 = self.index.method_at(f1, l1)
                    if not m1 or m1[0].is_test:
                        continue
                    id1 = m1[0].method_id
                    if fkind == "OVERRIDE":
                        m2 = self.index.method_at(f2, l2)
                        if m2 and not m2[0].is_test and m2[0].method_id != id1:
                            id2 = m2[0].method_id
                            if id2 not in self.overrides[id1]:
                                self.overrides[id1].append(id2)
                                ov_count += 1
                    elif fkind == "REMOTE_ENTRY":
                        if id1 not in self.remote_entries:
                            self.remote_entries.add(id1)
                            self.index.methods[id1].surface_score = round(self.index.methods[id1].surface_score + 5.0, 2)
                    elif fkind == "GUARD":
                        if id1 not in self.codeql_guards:
                            self.codeql_guards.add(id1)
                            self.index.methods[id1].surface_score = round(self.index.methods[id1].surface_score + 3.0, 2)

            self.stats["codeql_overrides"] = ov_count
            self.stats["codeql_remote_entries"] = len(self.remote_entries)
            self.stats["codeql_guards"] = len(self.codeql_guards)
            return {"overrides": ov_count, "remote_entries": len(self.remote_entries), "guards": len(self.codeql_guards)}

    def run_codeql_sink_bridge_query(
        self,
        *,
        codeql_bin: Path,
        db_path: Path,
        query_path: Path,
        compilation_cache: Path | None = None,
        timeout_s: int = 240,
        threads: int = 2,
    ) -> dict[str, int]:
        """Run UniversalSinkAndFieldBridge.ql for compiler-verified sinks, field-config bridges & security filters (cached)."""
        if not codeql_bin.is_file() or not db_path.is_dir() or not query_path.is_file():
            return {"sinks": 0, "field_bridges": 0, "filters": 0}
        csv_file = self._run_cached_codeql_query_csv(
            tag="sb",
            codeql_bin=codeql_bin,
            db_path=db_path,
            query_path=query_path,
            compilation_cache=compilation_cache,
            timeout_s=timeout_s,
            threads=threads,
            err_key="sink_bridge_error",
        )
        if csv_file is None:
            return {"sinks": 0, "field_bridges": 0, "filters": 0}

        if True:
            seen_sinks: set[tuple[str, str, int]] = set()
            seen_bridges: set[tuple[str, str, str]] = set()
            sink_bonus = {
                "CMD_EXEC": 6.0,
                "CODE_EVAL": 6.0,
                "RESOURCE_PATH": 4.0,
                "DESER_SINK": 2.5,
                "WEB_HTML_SINK": 2.5,
            }
            boosted_s: set[str] = set()
            with csv_file.open("r", encoding="utf-8-sig", newline="") as f:
                reader = csv.reader(f)
                next(reader, None)
                for row in reader:
                    if len(row) < 6:
                        continue
                    fkind = row[0].strip()
                    f1 = row[1].replace("\\", "/").lstrip("/")
                    f2 = row[3].replace("\\", "/").lstrip("/")
                    detail = row[5].strip()
                    try:
                        l1, l2 = int(row[2]), int(row[4])
                    except ValueError:
                        continue
                    m1 = self.index.method_at(f1, l1)
                    if not m1 or m1[0].is_test:
                        continue
                    id1 = m1[0].method_id
                    if fkind.startswith("SINK:"):
                        sk = fkind.split(":", 1)[1]
                        skey = (sk, id1, l1)
                        if skey in seen_sinks:
                            continue
                        seen_sinks.add(skey)
                        self.codeql_sinks.append(
                            {
                                "sink_kind": sk,
                                "sink_file": f1,
                                "sink_line": l1,
                                "sink_method_id": id1,
                                "sink_method_name": m1[0].qualified_name,
                                "detail": detail[:180],
                            }
                        )
                        if id1 not in boosted_s:
                            boosted_s.add(id1)
                            self.index.methods[id1].surface_score = round(
                                self.index.methods[id1].surface_score + sink_bonus.get(sk, 2.0), 2
                            )
                    elif fkind.startswith("FIELD_BRIDGE:"):
                        sk = fkind.split(":", 1)[1]
                        m2 = self.index.method_at(f2, l2)
                        if not m2 or m2[0].is_test or m2[0].method_id == id1:
                            continue
                        id2 = m2[0].method_id
                        bkey = (sk, id1, id2)
                        if bkey in seen_bridges:
                            continue
                        seen_bridges.add(bkey)
                        self.codeql_field_bridges.append(
                            {
                                "sink_kind": sk,
                                "sink_file": f1,
                                "sink_line": l1,
                                "sink_method_id": id1,
                                "sink_method_name": m1[0].qualified_name,
                                "mutator_file": f2,
                                "mutator_line": l2,
                                "mutator_method_id": id2,
                                "mutator_method_name": m2[0].qualified_name,
                                "detail": detail[:200],
                            }
                        )
                        # Wire field-config bridge into BOTH call-graph navigation and field_siblings!
                        self.add_edge(id2, id1, "CODEQL_FIELD_BRIDGE", line=l2, detail=detail[:120])
                        self.add_edge(id2, id1, "CODEQL_FIELD_STATE", line=l2, detail=detail[:120])
                        self.index.methods[id1].surface_score = round(self.index.methods[id1].surface_score + 5.0, 2)
                        self.index.methods[id2].surface_score = round(self.index.methods[id2].surface_score + 4.0, 2)
                    elif fkind == "FILTER_SANITIZER":
                        self.codeql_filter_methods.add(id1)
                        if id1 not in self.codeql_guards:
                            self.codeql_guards.add(id1)
                            self.index.methods[id1].surface_score = round(self.index.methods[id1].surface_score + 3.5, 2)

            self.stats["codeql_sinks"] = len(self.codeql_sinks)
            self.stats["codeql_field_bridges"] = len(self.codeql_field_bridges)
            self.stats["codeql_filter_methods"] = len(self.codeql_filter_methods)
            self.stats["codeql_guards"] = len(self.codeql_guards)
            return {
                "sinks": len(self.codeql_sinks),
                "field_bridges": len(self.codeql_field_bridges),
                "filters": len(self.codeql_filter_methods),
            }

    def resolve_implementations(self, method_id: str, limit: int = 8) -> list[MethodRecord]:
        """Resolve an interface/abstract/base method to concrete production implementations.

        Unions exact CodeQL overrides WITH transitive AST simple-name subclass matching (up to 3 inheritance
        hops) so cross-module / Maven-shaded abstract base classes (e.g., shared -> shared_impl) always resolve!
        """
        rec = self.index.methods.get(method_id)
        if not rec:
            # Allow passing a qualified/simple method query string directly
            hits = self.index.resolve_method(str(method_id or ""))
            if not hits:
                return []
            rec = hits[0]
            method_id = rec.method_id

        impls: list[MethodRecord] = []
        seen: set[str] = {method_id}
        # 1. Exact CodeQL type-resolved overrides
        for oid in self.overrides.get(method_id, []):
            if oid not in seen and oid in self.index.production_methods:
                seen.add(oid)
                impls.append(self.index.production_methods[oid])

        # 2. Transitive AST simple-name subclass/interface matching (bridges cross-module & Maven-shaded packages!)
        base_simple = rec.enclosing_type.rsplit(".", 1)[-1]
        if base_simple:
            # Build simple-name -> direct simple-name parents map once
            simple_parents: dict[str, set[str]] = {}
            for tname, plist in self.index.type_parents.items():
                ts = tname.rsplit(".", 1)[-1]
                for p in plist:
                    ps = p.split("<", 1)[0].rsplit(".", 1)[-1].strip()
                    if ps:
                        simple_parents.setdefault(ts, set()).add(ps)

            def _inherits_base(type_name: str) -> bool:
                cur = {type_name.rsplit(".", 1)[-1]}
                vis = set(cur)
                for _ in range(3):
                    nxt: set[str] = set()
                    for tn in cur:
                        for p in simple_parents.get(tn, ()):
                            if p == base_simple:
                                return True
                            if p not in vis:
                                vis.add(p)
                                nxt.add(p)
                    if not nxt:
                        break
                    cur = nxt
                return False

            for m in self.index.production_methods.values():
                if m.method_id in seen or m.simple_name != rec.simple_name:
                    continue
                if "abstract" in m.modifiers or (m.end_line - m.start_line) < 2:
                    continue
                if _inherits_base(m.enclosing_type) or (
                    base_simple in m.enclosing_type and m.enclosing_type.rsplit(".", 1)[-1] != base_simple
                ):
                    seen.add(m.method_id)
                    impls.append(m)

        impls.sort(key=lambda m: (-m.surface_score, m.file, m.start_line))
        return impls[:limit]

    def run_targeted_codeql_taint(
        self,
        method_id: str,
        *,
        direction: str = "to_sink",
        max_results: int = 10,
        timeout_s: int = 60,
    ) -> dict[str, Any]:
        """Instant multi-hop CodeQL Taint + CallGraph + Override path tracer (0 recompilation latency).

        Combines:
        1. CodeQL MaD Global Taint flows (`_all_taint_paths`),
        2. CodeQL exact `overrides` + `remote_entries` + `codeql_guards`, and
        3. CodeQL RepositorySiteGraph / AST interprocedural call graph (up to 4 hops)
        to return concrete upstream entry->target (`to_sink`) or target->sink (`from_source`) chains.
        """
        _ = timeout_s
        rec = self.index.production_methods.get(method_id)
        if not rec:
            return {"status": "error", "error": f"Unknown production method_id: {method_id}"}

        dir_norm = "from_source" if str(direction).lower() == "from_source" else "to_sink"
        ckey = (method_id, dir_norm)
        if ckey in self._targeted_taint_cache:
            return {"status": "ok", "cached": True, "direction": dir_norm, "flows": self._targeted_taint_cache[ckey]}

        self._targeted_taint_runs += 1
        self.stats["targeted_taint_queries"] = self._targeted_taint_runs

        flows: list[dict[str, Any]] = []
        seen_endpoints: set[tuple[str | None, str | None]] = set()
        taint_pool = self._all_taint_paths or self.dynamic_taint_paths

        # 1. Exact matches in CodeQL MaD Global Taint results
        for t in taint_pool:
            if dir_norm == "to_sink" and t.get("sink_method_id") == method_id:
                key = (t.get("source_method_id"), method_id)
                if key not in seen_endpoints:
                    seen_endpoints.add(key)
                    flows.append(
                        {
                            "kind": "CODEQL_MAD_TAINT",
                            "source_kind": t.get("source_kind", "PUBLIC_API"),
                            "source_file": t["source_file"],
                            "source_line": t["source_line"],
                            "source_method_id": t.get("source_method_id"),
                            "source_method_name": t.get("source_method_name"),
                            "sink_file": t["sink_file"],
                            "sink_line": t["sink_line"],
                            "sink_method_id": method_id,
                            "sink_method_name": rec.qualified_name,
                            "sink_callee": t.get("sink_callee", ""),
                            "hops": [t.get("source_method_name") or t["source_file"], rec.qualified_name],
                        }
                    )
            elif dir_norm == "from_source" and t.get("source_method_id") == method_id:
                key = (method_id, t.get("sink_method_id"))
                if key not in seen_endpoints:
                    seen_endpoints.add(key)
                    flows.append(
                        {
                            "kind": "CODEQL_MAD_TAINT",
                            "source_kind": t.get("source_kind", "PUBLIC_API"),
                            "source_file": t["source_file"],
                            "source_line": t["source_line"],
                            "source_method_id": method_id,
                            "source_method_name": rec.qualified_name,
                            "sink_file": t["sink_file"],
                            "sink_line": t["sink_line"],
                            "sink_method_id": t.get("sink_method_id"),
                            "sink_method_name": t.get("sink_method_name"),
                            "sink_callee": t.get("sink_callee", ""),
                            "hops": [rec.qualified_name, t.get("sink_method_name") or t["sink_file"]],
                        }
                    )

        # 1b. Exact matches in CodeQL Field-Config Bridges (connects config/field mutators <-> high-consequence sinks!)
        for fb in self.codeql_field_bridges:
            if dir_norm == "to_sink" and fb.get("sink_method_id") == method_id:
                key = (fb.get("mutator_method_id"), method_id)
                if key not in seen_endpoints:
                    seen_endpoints.add(key)
                    flows.append(
                        {
                            "kind": "CODEQL_FIELD_BRIDGE",
                            "source_kind": "CONFIG_FIELD_MUTATOR",
                            "source_file": fb["mutator_file"],
                            "source_line": fb["mutator_line"],
                            "source_method_id": fb["mutator_method_id"],
                            "source_method_name": fb["mutator_method_name"],
                            "sink_file": fb["sink_file"],
                            "sink_line": fb["sink_line"],
                            "sink_method_id": method_id,
                            "sink_method_name": rec.qualified_name,
                            "sink_callee": fb.get("sink_kind", ""),
                            "detail": fb.get("detail", ""),
                            "hops": [fb["mutator_method_name"], rec.qualified_name],
                        }
                    )
            elif dir_norm == "from_source" and fb.get("mutator_method_id") == method_id:
                key = (method_id, fb.get("sink_method_id"))
                if key not in seen_endpoints:
                    seen_endpoints.add(key)
                    flows.append(
                        {
                            "kind": "CODEQL_FIELD_BRIDGE",
                            "source_kind": "CONFIG_FIELD_MUTATOR",
                            "source_file": fb["mutator_file"],
                            "source_line": fb["mutator_line"],
                            "source_method_id": method_id,
                            "source_method_name": rec.qualified_name,
                            "sink_file": fb["sink_file"],
                            "sink_line": fb["sink_line"],
                            "sink_method_id": fb["sink_method_id"],
                            "sink_method_name": fb["sink_method_name"],
                            "sink_callee": fb.get("sink_kind", ""),
                            "detail": fb.get("detail", ""),
                            "hops": [rec.qualified_name, fb["sink_method_name"]],
                        }
                    )

        # Build reverse override map so upstream tracing climbs from impl -> interface -> interface callers
        rev_overrides: dict[str, list[str]] = defaultdict(list)
        for base_id, impl_ids in self.overrides.items():
            for iid in impl_ids:
                rev_overrides[iid].append(base_id)

        taint_sink_ids = {t["sink_method_id"] for t in taint_pool if t.get("sink_method_id")}

        # 2. Multi-hop BFS (up to 4 hops) over CodeQL call graph + overrides
        frontier: list[tuple[str, list[str]]] = [(method_id, [method_id])]
        visited: set[str] = {method_id}
        graph_chains: list[tuple[float, dict[str, Any]]] = []

        for _depth in range(4):
            nxt_frontier: list[tuple[str, list[str]]] = []
            for cur, path in frontier:
                if dir_norm == "to_sink":
                    nbrs = list(self.incoming.get(cur, {}).keys()) + rev_overrides.get(cur, [])
                else:
                    nbrs = list(self.outgoing.get(cur, {}).keys()) + self.overrides.get(cur, [])
                for nb in nbrs:
                    if nb in visited or nb not in self.index.production_methods:
                        continue
                    visited.add(nb)
                    new_path = ([nb] + path) if dir_norm == "to_sink" else (path + [nb])
                    nrec = self.index.production_methods[nb]
                    nxt_frontier.append((nb, new_path))

                    is_goal = False
                    score = nrec.surface_score
                    if dir_norm == "to_sink":
                        if nb in self.remote_entries:
                            is_goal = True
                            score += 20.0
                        elif "public" in nrec.modifiers and (nrec.annotations or nrec.surface_score >= 5.0 or not self.incoming.get(nb)):
                            is_goal = True
                            score += 5.0
                    else:
                        if nb in taint_sink_ids:
                            is_goal = True
                            score += 20.0
                        elif nrec.surface_score >= 6.0 or nb in self.codeql_guards:
                            is_goal = True
                            score += 6.0

                    if is_goal:
                        src_m = self.index.production_methods[new_path[0]]
                        snk_m = self.index.production_methods[new_path[-1]]
                        key = (src_m.method_id, snk_m.method_id)
                        if key not in seen_endpoints:
                            seen_endpoints.add(key)
                            guards_on_path = [
                                self.index.production_methods[pm].qualified_name
                                for pm in new_path
                                if pm in self.codeql_guards
                            ]
                            graph_chains.append(
                                (
                                    score - 0.5 * len(new_path),
                                    {
                                        "kind": "CODEQL_GRAPH_CHAIN",
                                        "source_kind": "REMOTE" if src_m.method_id in self.remote_entries else "PUBLIC_API",
                                        "source_file": src_m.file,
                                        "source_line": src_m.start_line,
                                        "source_method_id": src_m.method_id,
                                        "source_method_name": src_m.qualified_name,
                                        "sink_file": snk_m.file,
                                        "sink_line": snk_m.start_line,
                                        "sink_method_id": snk_m.method_id,
                                        "sink_method_name": snk_m.qualified_name,
                                        "hop_count": len(new_path),
                                        "hops": [
                                            {
                                                "method_id": pm,
                                                "name": self.index.production_methods[pm].qualified_name,
                                                "file": self.index.production_methods[pm].file,
                                                "line": self.index.production_methods[pm].start_line,
                                                "is_guard": pm in self.codeql_guards,
                                            }
                                            for pm in new_path
                                        ],
                                        "guards_on_path": guards_on_path,
                                    },
                                )
                            )
            frontier = nxt_frontier[:40]
            if not frontier:
                break

        graph_chains.sort(key=lambda x: -x[0])
        for _sc, row in graph_chains:
            if len(flows) >= max_results:
                break
            flows.append(row)

        flows = flows[:max_results]
        self._targeted_taint_cache[ckey] = flows
        return {"status": "ok", "cached": False, "direction": dir_norm, "flows": flows}

    def verify_candidate_static_support(self, ordered_nodes: list[dict[str, Any]]) -> dict[str, Any]:
        """Objective deterministic CodeQL reachability & taint support check for Stage 3 Critic/Triage."""
        method_seq: list[str] = []
        for n in ordered_nodes:
            eid = n.get("entity_id")
            if isinstance(eid, str) and eid in self.index.methods:
                if not method_seq or method_seq[-1] != eid:
                    method_seq.append(eid)
        method_set = set(method_seq)
        taint_pool = self._all_taint_paths or self.dynamic_taint_paths
        taint_methods = {
            mid
            for item in taint_pool
            for mid in (item.get("source_method_id"), item.get("sink_method_id"))
            if mid
        }
        taint_sinks = {item.get("sink_method_id") for item in taint_pool if item.get("sink_method_id")}
        native_methods = {mid for a in self.native_alerts for mid in (a.get("method_ids") or [])}

        # Check exact taint pair match or sink match
        exact_taint_pair = any(
            item.get("sink_method_id") in method_set
            and (item.get("source_method_id") in method_set or not item.get("source_method_id"))
            for item in taint_pool
        )
        taint_sink_hit = bool(method_set & taint_sinks)
        native_hit = bool(method_set & native_methods)

        # Check 1-to-2 hop static graph connectivity OR shared controller/service state bridge (e.g. Stored XSS add -> list)
        has_view_resource = any(
            not str(n.get("repository_relative_path", "")).endswith(".java")
            and str(n.get("repository_relative_path", "")).casefold().endswith((".js", ".ftl", ".jsp", ".jspx", ".html", ".htm", ".xhtml", ".vm"))
            for n in ordered_nodes
        )

        def connected_2hop(a: str, b: str) -> bool:
            if a == b:
                return True
            n1 = set(self.outgoing.get(a, ())) | set(self.incoming.get(a, ())) | set(self.field_siblings.get(a, ()))
            if b in n1:
                return True
            for mid in n1:
                n2 = set(self.outgoing.get(mid, ())) | set(self.incoming.get(mid, ())) | set(self.field_siblings.get(mid, ()))
                if b in n2:
                    return True
            rec_a = self.index.methods.get(a)
            rec_b = self.index.methods.get(b)
            if rec_a and rec_b:
                # Persistent state / MVC controller-service bridge (e.g., POST write endpoint -> GET list endpoint -> template/JS)
                if rec_a.enclosing_type and rec_a.enclosing_type == rec_b.enclosing_type:
                    return True
                pkg_a = rec_a.enclosing_type.rsplit(".", 2)[0] if "." in rec_a.enclosing_type else rec_a.enclosing_type
                pkg_b = rec_b.enclosing_type.rsplit(".", 2)[0] if "." in rec_b.enclosing_type else rec_b.enclosing_type
                if has_view_resource and pkg_a and pkg_a == pkg_b:
                    return True
            return False

        pairs_total = max(0, len(method_seq) - 1)
        pairs_connected = sum(connected_2hop(method_seq[i], method_seq[i + 1]) for i in range(pairs_total))

        if exact_taint_pair or taint_sink_hit or native_hit:
            status = "CODEQL_TAINT_CONFIRMED"
        elif pairs_total == 0:
            status = "SINGLE_METHOD_LOCAL"
        elif pairs_connected == pairs_total:
            status = "CODEQL_GRAPH_CONNECTED"
        elif pairs_connected > 0:
            status = "PARTIALLY_CONNECTED"
        else:
            status = "DISCONNECTED_MULTI_METHOD"

        return {
            "status": status,
            "distinct_methods": len(method_set),
            "connected_hops": f"{pairs_connected}/{pairs_total}",
            "taint_sink_hit": taint_sink_hit,
            "exact_taint_pair": exact_taint_pair,
            "native_alert_hit": native_hit,
            "taint_overlap": bool(method_set & taint_methods),
        }

    def run_dynamic_codeql_taint(
        self,
        *,
        codeql_bin: Path,
        db_path: Path,
        template_dir: Path,
        sink_names: list[str],
        source_names: list[str],
        timeout_s: int = 90,
    ) -> list[dict[str, Any]]:
        """IRIS-style dynamic CodeQL taint query using Spec Agent's inferred sources/sinks."""
        if not codeql_bin.is_file() or not db_path.is_dir():
            return []
        safe_sinks = sorted({s for s in sink_names if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", s)})[:30]
        safe_sources = sorted({s for s in source_names if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", s)})[:30]
        if not safe_sinks:
            return []

        sink_pred = " or ".join(f'c.getCallee().hasName("{s}")' for s in safe_sinks)
        src_pred = (
            " or ".join(f'c.getCallee().hasName("{s}")' for s in safe_sources)
            if safe_sources
            else "false"
        )
        ql_source = f"""/**
 * @name Open-R2 Dynamic Spec Taint Query
 * @kind problem
 * @id open-r2/dynamic-spec-taint
 */
import java
import semmle.code.java.dataflow.TaintTracking

module DynamicConfig implements DataFlow::ConfigSig {{
  predicate isSource(DataFlow::Node source) {{
    exists(Parameter p |
      p.getCallable().isPublic() and
      source.asParameter() = p
    )
    or
    exists(Call c | ({src_pred}) and source.asExpr() = c)
  }}

  predicate isSink(DataFlow::Node sink) {{
    exists(Call c | ({sink_pred}) and sink.asExpr() = c.getAnArgument())
  }}
}}

module DynamicFlow = TaintTracking::Global<DynamicConfig>;

from DataFlow::Node src, DataFlow::Node snk
where DynamicFlow::flow(src, snk)
select
  src.getLocation().getFile().getRelativePath(),
  src.getLocation().getStartLine(),
  snk.getLocation().getFile().getRelativePath(),
  snk.getLocation().getStartLine(),
  snk.toString()
"""
        with tempfile.TemporaryDirectory(prefix="open_r2_dynql_") as tmp:
            tmp_dir = Path(tmp)
            ql_pack = tmp_dir / "pack"
            ql_pack.mkdir()
            shutil.copy2(template_dir / "qlpack.yml", ql_pack / "qlpack.yml")
            ql_file = ql_pack / "DynamicTaint.ql"
            ql_file.write_text(ql_source, encoding="utf-8")
            bqrs_file = tmp_dir / "out.bqrs"
            csv_file = tmp_dir / "out.csv"

            # Copy database metadata lightly or run directly with --ram and read-only DB
            cmd_run = [
                str(codeql_bin),
                "query",
                "run",
                "--database",
                str(db_path),
                "--output",
                str(bqrs_file),
                "--threads",
                "4",
                str(ql_file),
            ]
            try:
                proc = subprocess.run(cmd_run, capture_output=True, text=True, timeout=timeout_s)
                if proc.returncode != 0 or not bqrs_file.is_file():
                    self.stats["dynamic_taint_error"] = (proc.stderr or proc.stdout)[:400]
                    return []
                cmd_decode = [
                    str(codeql_bin),
                    "bqrs",
                    "decode",
                    "--format=csv",
                    "--output",
                    str(csv_file),
                    str(bqrs_file),
                ]
                proc2 = subprocess.run(cmd_decode, capture_output=True, text=True, timeout=30)
                if proc2.returncode != 0 or not csv_file.is_file():
                    return []
            except (subprocess.TimeoutExpired, OSError) as exc:
                self.stats["dynamic_taint_error"] = str(exc)[:300]
                return []

            results: list[dict[str, Any]] = []
            seen: set[tuple[str, int, str, int]] = set()
            with csv_file.open("r", encoding="utf-8-sig", newline="") as f:
                reader = csv.reader(f)
                next(reader, None)
                for row in reader:
                    if len(row) < 5:
                        continue
                    sp, sl, tp, tl, expr = row[0], int(row[1]), row[2], int(row[3]), row[4]
                    sp = sp.replace("\\", "/").lstrip("/")
                    tp = tp.replace("\\", "/").lstrip("/")
                    key = (sp, sl, tp, tl)
                    if key in seen:
                        continue
                    seen.add(key)
                    src_m = self.index.method_at(sp, sl)
                    snk_m = self.index.method_at(tp, tl)
                    if not snk_m or snk_m[0].is_test:
                        continue
                    results.append(
                        {
                            "source_file": sp,
                            "source_line": sl,
                            "source_method_id": src_m[0].method_id if src_m else None,
                            "sink_file": tp,
                            "sink_line": tl,
                            "sink_method_id": snk_m[0].method_id,
                            "sink_expr": expr[:160],
                        }
                    )
                    if len(results) >= 40:
                        break
            self.dynamic_taint_paths = results
            self.stats["dynamic_taint_paths"] = len(results)
            for item in results:
                mid = item["sink_method_id"]
                if mid in self.index.methods:
                    self.index.methods[mid].surface_score = round(self.index.methods[mid].surface_score + 8.0, 2)
            return results

    def run_joern_fallback(self, joern_cli_dir: Path, timeout_s: int = 120) -> bool:
        """Fallback CPG builder using Joern v4 when CodeQL DB/graph is unavailable."""
        joern_parse = joern_cli_dir / "joern-parse"
        joern_bin = joern_cli_dir / "joern"
        if not joern_parse.is_file() or not joern_bin.is_file():
            self.stats["joern_fallback"] = "UNAVAILABLE"
            return False

        with tempfile.TemporaryDirectory(prefix="open_r2_joern_") as tmp:
            tmp_dir = Path(tmp)
            cpg_bin = tmp_dir / "cpg.bin"
            out_json = tmp_dir / "edges.json"
            scala_script = tmp_dir / "export_calls.sc"
            scala_script.write_text(
                f"""
@main def exec(cpgFile: String, outFile: String) = {{
  importCpg(cpgFile)
  val rows = cpg.call.flatMap {{ c =>
    val caller = c.method
    val file1 = caller.filename
    val line1 = c.lineNumber.getOrElse(-1)
    c.callee.l.map {{ callee =>
      val file2 = callee.filename
      val line2 = callee.lineNumber.getOrElse(-1)
      s"\\"$file1\\",\\"$line1\\",\\"$file2\\",\\"$line2\\",\\"${{c.name}}\\""
    }}
  }}.l.distinct
  java.nio.file.Files.writeString(java.nio.file.Paths.get(outFile), rows.mkString("\\n"))
}}
""",
                encoding="utf-8",
            )
            try:
                p1 = subprocess.run(
                    [str(joern_parse), str(self.index.root), "--language", "JAVASRC", "--output", str(cpg_bin)],
                    capture_output=True,
                    text=True,
                    timeout=timeout_s,
                )
                if p1.returncode != 0 or not cpg_bin.is_file():
                    self.stats["joern_fallback"] = f"PARSE_FAILED:{p1.returncode}"
                    return False
                p2 = subprocess.run(
                    [str(joern_bin), "--script", str(scala_script), "--param", f"cpgFile={cpg_bin}", "--param", f"outFile={out_json}"],
                    capture_output=True,
                    text=True,
                    timeout=timeout_s,
                )
                if p2.returncode != 0 or not out_json.is_file():
                    self.stats["joern_fallback"] = f"QUERY_FAILED:{p2.returncode}"
                    return False
            except (subprocess.TimeoutExpired, OSError) as exc:
                self.stats["joern_fallback"] = f"ERROR:{type(exc).__name__}"
                return False

            added = 0
            for row in csv.reader(out_json.read_text(encoding="utf-8").splitlines()):
                if len(row) < 5:
                    continue
                f1, l1, f2, l2, name = row[0], int(row[1]), row[2], int(row[3]), row[4]
                f1 = f1.replace("\\", "/").lstrip("/")
                f2 = f2.replace("\\", "/").lstrip("/")
                m1 = self.index.method_at(f1, l1)
                m2 = self.index.method_at(f2, l2)
                if len(m1) == 1 and len(m2) == 1:
                    self.add_edge(m1[0].method_id, m2[0].method_id, "JOERN_CALL", line=l1, detail=name)
                    added += 1
            self.backend = "JOERN_CPG"
            self.stats["joern_edges"] = added
            self.stats["joern_fallback"] = "OK"
            return added > 0

    def neighbors(self, method_id: str, direction: str = "both", limit: int = 16) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        if direction in ("in", "both"):
            for caller_id, meta in self.incoming.get(method_id, {}).items():
                if caller_id in self.index.production_methods and ("caller", caller_id) not in seen:
                    seen.add(("caller", caller_id))
                    m = self.index.production_methods[caller_id]
                    rows.append({**m.brief(), "relation": "CALLER", "edge_kind": meta["kind"], "edge_line": meta["line"]})
        if direction in ("out", "both"):
            for callee_id, meta in self.outgoing.get(method_id, {}).items():
                if callee_id in self.index.production_methods and ("callee", callee_id) not in seen:
                    seen.add(("callee", callee_id))
                    m = self.index.production_methods[callee_id]
                    rows.append({**m.brief(), "relation": "CALLEE", "edge_kind": meta["kind"], "edge_line": meta["line"]})
        if direction in ("field", "both"):
            for sib_id, meta in self.field_siblings.get(method_id, {}).items():
                if sib_id in self.index.production_methods and ("field", sib_id) not in seen:
                    seen.add(("field", sib_id))
                    m = self.index.production_methods[sib_id]
                    rows.append({**m.brief(), "relation": "SHARED_FIELD", "edge_kind": meta["kind"], "edge_line": meta["line"]})
        rows.sort(key=lambda r: (-r["surface_score"], r["relation"], r["file"], r["start_line"]))
        return rows[:limit]

    def find_upstream_callers(
        self,
        method_ids: list[str],
        *,
        exclude_ids: set[str] | None = None,
        limit: int = 6,
    ) -> list[dict[str, Any]]:
        """Find direct production callers of given methods, preferring public/framework/factory entrypoints."""
        excluded = set(exclude_ids or ()) | set(method_ids)
        cands: dict[str, dict[str, Any]] = {}
        entry_tokens = (
            "controller", "servlet", "endpoint", "resource", "handler", "filter",
            "factory", "default", "create", "init", "execute", "process", "service",
            "resolve", "parse", "render", "decode", "deserialize", "command",
        )
        for target_mid in method_ids:
            for caller_id, meta in self.incoming.get(target_mid, {}).items():
                if caller_id in excluded or caller_id not in self.index.production_methods:
                    continue
                rec = self.index.production_methods[caller_id]
                if rec.simple_name in {"toString", "hashCode", "equals", "compareTo"}:
                    continue
                low_name = rec.qualified_name.casefold()
                priority = rec.surface_score
                if "public" in rec.modifiers:
                    priority += 4.0
                if rec.annotations:
                    priority += 5.0
                if rec.kind == "CONSTRUCTOR" or any(tok in low_name for tok in entry_tokens):
                    priority += 3.5
                if meta.get("kind") in {"CODEQL_DIRECT_CALL", "CODEQL_CALL"}:
                    priority += 2.5
                prev = cands.get(caller_id)
                if prev is None or priority > prev["priority"]:
                    cands[caller_id] = {
                        "caller_id": caller_id,
                        "callee_id": target_mid,
                        "call_line": int(meta.get("line") or rec.start_line),
                        "edge_kind": meta.get("kind", "CALL"),
                        "priority": round(priority, 2),
                        "brief": rec.brief(),
                    }
        ordered = sorted(
            cands.values(),
            key=lambda x: (-x["priority"], x["brief"]["file"], x["brief"]["start_line"]),
        )
        return ordered[:limit]

    def find_upstream_callers_and_wirings(
        self,
        method_ids: list[str],
        *,
        exclude_ids: set[str] | None = None,
        limit: int = 6,
    ) -> list[dict[str, Any]]:
        """Combine direct static-graph callers WITH type/factory/registry wirings (closes virtual-dispatch gaps)."""
        direct = self.find_upstream_callers(method_ids, exclude_ids=exclude_ids, limit=limit)
        seen_ids = {r["caller_id"] for r in direct} | set(exclude_ids or ()) | set(method_ids)
        combined = list(direct)
        if len(combined) >= limit:
            return combined[:limit]

        # Supplement via AST type references (e.g., enum/factory registries instantiating concrete lookup implementations)
        seen_types: set[str] = set()
        for mid in method_ids:
            rec = self.index.methods.get(mid)
            if not rec or not rec.enclosing_type or rec.enclosing_type in seen_types:
                continue
            seen_types.add(rec.enclosing_type)
            refs = self.index.find_type_references(rec.enclosing_type, exclude_file=rec.file, max_hits=8)
            for ref in refs:
                ref_mid = ref.get("method_id")
                call_ln = int(ref["line"])
                if not ref_mid:
                    # Enum constants or static field initializers live outside methods; anchor to the class's primary method/ctor
                    file_methods = [m for m in self.index.by_file.get(ref["file"], []) if not m.is_test]
                    if file_methods:
                        file_methods.sort(key=lambda m: (0 if m.kind == "CONSTRUCTOR" else 1, -m.surface_score, m.start_line))
                        ref_mid = file_methods[0].method_id
                        call_ln = file_methods[0].start_line
                if not ref_mid or ref_mid in seen_ids or ref_mid not in self.index.production_methods:
                    continue
                seen_ids.add(ref_mid)
                mrec = self.index.production_methods[ref_mid]
                combined.append(
                    {
                        "caller_id": ref_mid,
                        "callee_id": mid,
                        "call_line": call_ln,
                        "edge_kind": "TYPE_FACTORY_WIRING",
                        "priority": round(float(ref["priority"]), 2),
                        "brief": mrec.brief(),
                    }
                )
                if len(combined) >= limit:
                    break
            if len(combined) >= limit:
                break
        return combined[:limit]
