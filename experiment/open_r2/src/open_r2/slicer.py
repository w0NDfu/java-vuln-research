"""Guard-Augmented Thin Slicing (GATS) Engine for Open-R2 v9.0.

Combines:
- LLMxCPG (USENIX Security 2025) & Thin Slicing (PLDI 2007): compact value-producer dataflow slicing
  powered by CodeQL `CODEQL_LOCAL_FLOW` + Tree-sitter Java AST def-use fallback (65-90% size reduction).
- Dominating Control-Guard Augmentation: preserves enclosing `if/switch/while/catch` guard predicates
  and early-exit `throw/return` checks, AND automatically inlines compact slices of invoked in-repo
  guard/validator/sanitizer helpers.
- Argus Re^3 / Interprocedural Chopping: traces 1-2 hops upstream (direct callers, `CODEQL_RETURN_SITE`,
  `TYPE_FACTORY_WIRING`) and 1 hop downstream into CodeQL `OVERRIDE` concrete implementations.
- Deterministic Constant-Argument Pruning: drops pure constant-only sinks at 0 LLM cost.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import re
import threading
from typing import Any

from .models import MethodRecord, SourceWindow, sha256_obj
from .repo_index import RepositoryIndex, strip_cve_ids
from .static_engine import StaticGraph

_JAVA_KEYWORDS = frozenset(
    {
        "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char", "class",
        "const", "continue", "default", "do", "double", "else", "enum", "extends", "false",
        "final", "finally", "float", "for", "goto", "if", "implements", "import", "instanceof",
        "int", "interface", "long", "native", "new", "null", "package", "private", "protected",
        "public", "return", "short", "static", "strictfp", "super", "switch", "synchronized",
        "this", "throw", "throws", "transient", "true", "try", "var", "void", "volatile", "while",
        "String", "Object", "Integer", "Long", "Boolean", "List", "Map", "Set", "Exception",
        "IOException", "RuntimeException", "Override", "SuppressWarnings", "System", "Math",
        "Collections", "Arrays", "Objects", "Optional", "Class", "Thread", "Logger", "LOG", "log",
    }
)

_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{1,48})\b")
_ASSIGN_RE = re.compile(
    r"(?:^|[;{(])\s*(?:final\s+)?(?:[A-Za-z0-9_<>,\[\].?]+\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|\+=|-=|\*=|/=)(?!=)"
)
_GUARD_TOKENS = (
    "guard", "check", "valid", "sanit", "clean", "escap", "quot", "resolv", "allow",
    "filter", "normal", "canon", "verify", "permit", "auth", "policy", "safe", "contain",
    "decode", "encode", "parse", "match", "restrict", "deny", "block",
)
_CONTROL_NODE_TYPES = frozenset(
    {
        "if_statement",
        "switch_expression",
        "switch_statement",
        "while_statement",
        "for_statement",
        "enhanced_for_statement",
        "do_statement",
        "catch_clause",
        "ternary_expression",
    }
)


@dataclass
class SliceResult:
    window: SourceWindow
    method_id: str
    criterion_lines: list[int]
    raw_lines: int
    sliced_lines: int
    guard_lines: list[int] = field(default_factory=list)
    called_guard_ids: list[str] = field(default_factory=list)
    called_interface_ids: list[str] = field(default_factory=list)

    @property
    def compression_ratio(self) -> float:
        if self.raw_lines <= 0:
            return 0.0
        return round(1.0 - (self.sliced_lines / self.raw_lines), 3)


@dataclass
class SecuritySliceBundle:
    bundle_id: str
    primary_method_id: str
    criterion_line: int
    origin: str
    theme: str
    security_question: str
    priority: float
    primary_slice: SliceResult
    guard_slices: list[SliceResult] = field(default_factory=list)
    upstream_slices: list[SliceResult] = field(default_factory=list)
    impl_slices: list[SliceResult] = field(default_factory=list)

    def all_windows(self) -> list[SourceWindow]:
        wins: list[SourceWindow] = [self.primary_slice.window]
        seen = {self.primary_slice.window.evidence_id}
        for sr in (*self.guard_slices, *self.upstream_slices, *self.impl_slices):
            if sr.window.evidence_id not in seen:
                seen.add(sr.window.evidence_id)
                wins.append(sr.window)
        return wins

    def all_method_ids(self) -> set[str]:
        mids = {self.primary_method_id}
        for sr in (*self.guard_slices, *self.upstream_slices, *self.impl_slices):
            mids.add(sr.method_id)
        return mids

    def total_raw_lines(self) -> int:
        return sum(sr.raw_lines for sr in (self.primary_slice, *self.guard_slices, *self.upstream_slices, *self.impl_slices))

    def total_sliced_lines(self) -> int:
        return sum(sr.sliced_lines for sr in (self.primary_slice, *self.guard_slices, *self.upstream_slices, *self.impl_slices))

    def to_prompt_dict(self) -> dict[str, Any]:
        return {
            "bundle_id": self.bundle_id,
            "origin": self.origin,
            "theme": self.theme,
            "criterion_line": self.criterion_line,
            "security_question": self.security_question,
            "compression": {
                "raw_lines": self.total_raw_lines(),
                "sliced_lines": self.total_sliced_lines(),
                "saved_pct": round(100.0 * (1.0 - self.total_sliced_lines() / max(1, self.total_raw_lines())), 1),
            },
            "primary_evidence_id": self.primary_slice.window.evidence_id,
            "inlined_guard_evidence_ids": [sr.window.evidence_id for sr in self.guard_slices],
            "upstream_entry_evidence_ids": [sr.window.evidence_id for sr in self.upstream_slices],
            "concrete_impl_evidence_ids": [sr.window.evidence_id for sr in self.impl_slices],
        }


class GuardAugmentedThinSlicer:
    """Deterministic CodeQL + AST Guard-Augmented Thin Slicing (GATS) engine."""

    def __init__(self, index: RepositoryIndex, graph: StaticGraph) -> None:
        self.index = index
        self.graph = graph
        self._lock = threading.RLock()
        self._ast_cache: dict[str, Any] = {}
        self._slice_cache: dict[tuple[str, tuple[int, ...], int, str], SliceResult] = {}

    def _parse_file_tree(self, rel_path: str) -> Any | None:
        with self._lock:
            if rel_path in self._ast_cache:
                return self._ast_cache[rel_path]
        lines = self.index.file_lines.get(rel_path)
        if not lines:
            return None
        src_bytes = "\n".join(lines).encode("utf-8", errors="replace")
        parser = self.index.get_parser() if hasattr(self.index, "get_parser") else self.index.parser
        tree = parser.parse(src_bytes)
        with self._lock:
            self._ast_cache[rel_path] = tree
        return tree

    @staticmethod
    def _line_idents(text: str) -> set[str]:
        # Strip string literals & line comments before extracting variable identifiers
        cleaned = re.sub(r"//.*$", "", text)
        cleaned = re.sub(r'"(?:\\.|[^"\\])*"', '""', cleaned)
        cleaned = re.sub(r"'(?:\\.|[^'\\])*'", "''", cleaned)
        return {m for m in _IDENT_RE.findall(cleaned) if m not in _JAVA_KEYWORDS and not m.isupper()}

    @staticmethod
    def _line_assigned_vars(text: str) -> set[str]:
        cleaned = re.sub(r"//.*$", "", text)
        cleaned = re.sub(r'"(?:\\.|[^"\\])*"', '""', cleaned)
        return {m for m in _ASSIGN_RE.findall(cleaned) if m not in _JAVA_KEYWORDS}

    def is_constant_only_sink(self, method_id: str, line: int) -> bool:
        """Deterministically prune dead sinks whose arguments are exclusively compile-time constants."""
        rec = self.index.production_methods.get(method_id)
        if not rec:
            return False
        # Never prune security guards / validators themselves (a guard with constant regex/prefix IS the logic!)
        if method_id in self.graph.codeql_guards or "security_guard_boundary" in rec.surface_tags:
            return False
        calls_on_line = [c for c in rec.calls if int(c.get("line", -1)) == line]
        if not calls_on_line:
            return False
        # If every call on this line has 0 dynamic args and no dynamic receiver, it's a pure constant call
        if all(int(c.get("dynamic_args", 0)) == 0 and not c.get("receiver") for c in calls_on_line):
            return True
        if line in self.graph.constant_arg_lines.get(method_id, set()):
            if all(int(c.get("dynamic_args", 0)) == 0 for c in calls_on_line):
                return True
        return False

    def _collect_control_guards(self, rec: MethodRecord, target_lines: set[int]) -> set[int]:
        """Find all enclosing control-dependence headers AND preceding early-exit guard statements."""
        tree = self._parse_file_tree(rec.file)
        if tree is None:
            return set()
        file_lines = self.index.file_lines.get(rec.file, [])
        guard_lines: set[int] = set()

        def walk(node: Any) -> None:
            s_ln = node.start_point[0] + 1
            e_ln = node.end_point[0] + 1
            if e_ln < rec.start_line or s_ln > rec.end_line:
                return
            if node.type in _CONTROL_NODE_TYPES:
                # Does this control structure enclose any sliced line?
                if any(s_ln <= tl <= e_ln for tl in target_lines):
                    cond = node.child_by_field_name("condition")
                    if cond is not None:
                        for ln in range(cond.start_point[0] + 1, min(cond.end_point[0] + 1, cond.start_point[0] + 4) + 1):
                            guard_lines.add(ln)
                    else:
                        guard_lines.add(s_ln)
                # Or is this an early-exit guard (`if (...) { throw/return; }`) preceding a sliced line inside the same method?
                elif node.type == "if_statement" and any(e_ln < tl for tl in target_lines):
                    body_txt = "\n".join(file_lines[s_ln - 1 : min(e_ln, s_ln + 6)])
                    if ("return" in body_txt or "throw" in body_txt) and (e_ln - s_ln) <= 7:
                        for ln in range(s_ln, min(e_ln, s_ln + 5) + 1):
                            guard_lines.add(ln)
            for ch in node.named_children:
                walk(ch)

        walk(tree.root_node)
        return guard_lines

    def _collect_switch_dispatch_lines(self, rec: MethodRecord, max_cases: int = 12) -> set[int]:
        """For multi-branch request/command switch dispatchers, surface high-signal case labels & handler calls."""
        tree = self._parse_file_tree(rec.file)
        if tree is None:
            return set()
        file_lines = self.index.file_lines.get(rec.file, [])
        picked: list[tuple[int, set[int]]] = []
        high_signal_tokens = (
            "config", "update", "write", "exec", "eval", "delete", "remove", "upload",
            "download", "file", "path", "resource", "plugin", "script", "query", "sql",
            "render", "parse", "load", "invoke", "process", "handle", "admin", "auth",
        )

        def walk(node: Any) -> None:
            s_ln = node.start_point[0] + 1
            e_ln = node.end_point[0] + 1
            if e_ln < rec.start_line or s_ln > rec.end_line:
                return
            if node.type == "switch_block_statement_group":
                block_txt = "\n".join(file_lines[s_ln - 1 : min(e_ln, s_ln + 5)]).casefold()
                score = sum(2 for tok in high_signal_tokens if tok in block_txt)
                if "return " in block_txt:
                    score += 1
                if score >= 2:
                    group_lines = {s_ln}
                    for ln in range(s_ln + 1, min(e_ln, s_ln + 3) + 1):
                        if 1 <= ln <= len(file_lines) and "(" in file_lines[ln - 1]:
                            group_lines.add(ln)
                            break
                    picked.append((score, group_lines))
                return
            for ch in node.named_children:
                walk(ch)

        walk(tree.root_node)
        if len(picked) < 2:
            return set()
        picked.sort(key=lambda x: (-x[0], min(x[1])))
        out: set[int] = set()
        for _sc, lns in picked[:max_cases]:
            out |= lns
        return out

    def _signature_lines(self, rec: MethodRecord) -> set[int]:
        lines = self.index.file_lines.get(rec.file, [])
        sig: set[int] = set()
        for ln in range(rec.start_line, min(rec.end_line, rec.start_line + 5) + 1):
            sig.add(ln)
            if 1 <= ln <= len(lines) and "{" in lines[ln - 1]:
                break
        return sig

    def _find_best_criterion_lines(self, rec: MethodRecord, hint_line: int | None = None) -> list[int]:
        if hint_line is not None and rec.start_line <= hint_line <= rec.end_line:
            return [hint_line]
        # Pick highest-signal call lines inside the method (dynamic args or guard/sensitive calls)
        scored: list[tuple[int, int]] = []
        for c in rec.calls:
            ln = int(c.get("line", 0))
            if not (rec.start_line <= ln <= rec.end_line):
                continue
            cname = str(c.get("name", "")).casefold()
            sc = int(c.get("dynamic_args", 0)) * 2
            if any(t in cname for t in _GUARD_TOKENS):
                sc += 5
            if any(t in cname for t in ("exec", "eval", "query", "parse", "read", "write", "open", "resolve", "lookup", "decode", "extract", "print", "send", "redirect", "invoke", "forname", "load", "template", "interpolat")):
                sc += 6
            scored.append((sc, ln))
        scored.sort(reverse=True)
        picked: list[int] = []
        for _sc, ln in scored:
            if ln not in picked:
                picked.append(ln)
            if len(picked) >= 3:
                break
        return picked or [min(rec.end_line, rec.start_line + 1)]

    def _find_forward_entry_lines(self, rec: MethodRecord) -> list[int]:
        """Select parameter-use, request-read, and primary output/sink lines for forward entrypoint slicing."""
        all_lines = self.index.file_lines.get(rec.file, [])
        param_idents: set[str] = set()
        for p in rec.parameters:
            toks = p.strip().split()
            if toks:
                pid = re.sub(r"[^A-Za-z0-9_]", "", toks[-1])
                if pid and pid not in _JAVA_KEYWORDS:
                    param_idents.add(pid)
        picked: list[int] = []
        # 1. First lines that read parameters or request inputs
        for ln in range(rec.start_line, rec.end_line + 1):
            if not (1 <= ln <= len(all_lines)):
                continue
            txt = all_lines[ln - 1]
            low = txt.casefold()
            if any(k in low for k in ("getparameter", "getheader", "getcookie", "getrequest", "getpathinfo", "getquerystring", "decode", "read", "getbody")):
                picked.append(ln)
            elif param_idents and (self._line_idents(txt) & param_idents) and ln > rec.start_line:
                picked.append(ln)
            if len(picked) >= 3:
                break
        # 2. Also include the top sensitive call / return line so forward + backward meet in the middle
        for ln in self._find_best_criterion_lines(rec)[:2]:
            if ln not in picked:
                picked.append(ln)
        return sorted(set(picked)) or [min(rec.end_line, rec.start_line + 1)]

    def slice_method(
        self,
        method_id: str,
        criterion_lines: list[int] | None = None,
        *,
        max_lines: int = 80,
        direction: str = "both",
        preserve_full_under: int = 80,
    ) -> SliceResult:
        """Compute a verified, evidence-grounded Guard-Augmented Thin Slice of one production method."""
        rec = self.index.methods.get(method_id)
        if not rec:
            raise ValueError(f"Unknown method_id for slicing: {method_id}")
        dir_norm = direction if direction in {"both", "forward", "backward"} else "both"
        crits = sorted({ln for ln in (criterion_lines or []) if rec.start_line <= ln <= rec.end_line})
        if not crits:
            crits = self._find_forward_entry_lines(rec) if dir_norm == "forward" else self._find_best_criterion_lines(rec)
        ckey = (method_id, tuple(crits), max_lines, dir_norm, preserve_full_under)
        with self._lock:
            if ckey in self._slice_cache:
                return self._slice_cache[ckey]

        all_lines = self.index.file_lines[rec.file]
        raw_len = rec.end_line - rec.start_line + 1

        # Deliver compact (or core guard/filter/sink) methods verbatim so bypass branches are never cut out!
        if raw_len <= preserve_full_under:
            win = self.index.read_method(method_id, rec.start_line, rec.end_line)
            dom_guard_lines = self._collect_control_guards(rec, set(crits))
            called_guards, called_ifaces = self._identify_called_guards_and_ifaces(
                rec,
                set(range(rec.start_line, rec.end_line + 1)),
                dom_guard_lines=dom_guard_lines,
            )
            res = SliceResult(
                window=win,
                method_id=method_id,
                criterion_lines=crits,
                raw_lines=raw_len,
                sliced_lines=raw_len,
                guard_lines=sorted(dom_guard_lines),
                called_guard_ids=called_guards,
                called_interface_ids=called_ifaces,
            )
            with self._lock:
                self._slice_cache[ckey] = res
            return res

        sig_lines = self._signature_lines(rec)
        data_lines: set[int] = set(crits)

        # 1. CodeQL exact statement-level LOCAL_FLOW BFS (directional or bidirectional)
        fwd_map = self.graph.local_flow_fwd.get(method_id, {})
        bwd_map = self.graph.local_flow_bwd.get(method_id, {})
        if fwd_map or bwd_map:
            q: deque[tuple[int, int]] = deque((ln, 0) for ln in crits)
            vis = set(crits)
            while q:
                cur, d = q.popleft()
                if d >= 5:
                    continue
                if dir_norm == "forward":
                    step_next = fwd_map.get(cur, set())
                elif dir_norm == "backward":
                    step_next = bwd_map.get(cur, set())
                else:
                    step_next = bwd_map.get(cur, set()) | fwd_map.get(cur, set())
                for nxt in step_next:
                    if nxt not in vis and rec.start_line <= nxt <= rec.end_line:
                        vis.add(nxt)
                        data_lines.add(nxt)
                        q.append((nxt, d + 1))

        # 2. Tree-sitter / lexical intra-procedural Thin Def-Use propagation (3 passes)
        param_idents: set[str] = set()
        for p in rec.parameters:
            toks = p.strip().split()
            if toks:
                pid = re.sub(r"[^A-Za-z0-9_]", "", toks[-1])
                if pid and pid not in _JAVA_KEYWORDS:
                    param_idents.add(pid)

        def_lines_by_var: dict[str, list[int]] = {}
        use_lines_by_var: dict[str, list[int]] = {}
        for ln in range(rec.start_line, rec.end_line + 1):
            txt = all_lines[ln - 1]
            for v in self._line_assigned_vars(txt):
                def_lines_by_var.setdefault(v, []).append(ln)
            for v in self._line_idents(txt):
                use_lines_by_var.setdefault(v, []).append(ln)

        tracked_vars: set[str] = set()
        for ln in data_lines:
            tracked_vars |= self._line_idents(all_lines[ln - 1])
        tracked_vars |= param_idents

        for _ in range(3):
            added: set[int] = set()
            # Backward: include definitions/mutations of tracked variables that appear BEFORE a sliced line
            max_data_ln = max(data_lines)
            for v in list(tracked_vars):
                for dln in def_lines_by_var.get(v, ()):
                    if dln <= max_data_ln and dln not in data_lines:
                        added.add(dln)
                # Also include in-place mutations like `sb.append(v)` or `list.add(v)`
                for uln in use_lines_by_var.get(v, ()):
                    if uln not in data_lines and uln <= max_data_ln:
                        t = all_lines[uln - 1]
                        if any(op in t for op in (".append(", ".put(", ".add(", ".set(", ".replace(", ".normalize(", ".resolve(", "return ")):
                            added.add(uln)
            # Forward: if a sliced line assigns a variable (or in forward mode, for formal parameters), include downstream uses
            if dir_norm == "forward":
                for pv in param_idents:
                    for uln in use_lines_by_var.get(pv, ()):
                        if uln not in data_lines:
                            added.add(uln)
            for sln in list(data_lines):
                for av in self._line_assigned_vars(all_lines[sln - 1]):
                    for uln in use_lines_by_var.get(av, ()):
                        if uln >= sln and uln not in data_lines:
                            added.add(uln)
            if not added:
                break
            data_lines |= added
            for ln in added:
                tracked_vars |= self._line_idents(all_lines[ln - 1])

        # 3. Dominating Control-Guard Augmentation
        guard_lines = self._collect_control_guards(rec, data_lines)
        # Also include backward definitions of variables tested inside guard conditions (1 pass)
        guard_vars: set[str] = set()
        for gln in guard_lines:
            guard_vars |= self._line_idents(all_lines[gln - 1])
        for gv in guard_vars:
            for dln in def_lines_by_var.get(gv, ()):
                if dln <= max(guard_lines, default=rec.end_line):
                    data_lines.add(dln)

        # Always keep return statements touching tracked vars
        for ln in range(rec.start_line, rec.end_line + 1):
            t = all_lines[ln - 1].strip()
            if t.startswith("return ") and (self._line_idents(t) & tracked_vars):
                data_lines.add(ln)

        # 3b. Switch-dispatcher branch visibility: surface sibling high-signal switch case handlers
        switch_lines = self._collect_switch_dispatch_lines(rec) if dir_norm in {"forward", "both"} else set()
        eff_max_lines = max(max_lines, 52) if switch_lines else max_lines

        # 4. Priority-preserving cap to `eff_max_lines`
        kept_set = sig_lines | data_lines | guard_lines | switch_lines
        if len(kept_set) > eff_max_lines:
            must_keep = sig_lines | set(crits)
            rem = max(0, eff_max_lines - len(must_keep))
            # Prefer guard_lines first, then switch-dispatch lines, then lines closest to criterion lines
            others = sorted(
                kept_set - must_keep,
                key=lambda ln: (
                    0 if ln in guard_lines else (1 if ln in switch_lines else 2),
                    min(abs(ln - c) for c in crits),
                    ln,
                ),
            )
            kept_set = must_keep | set(others[:rem])

        kept_sorted = sorted(kept_set)
        rendered: list[str] = []
        raw_numbered_for_hash: list[str] = []
        prev_ln: int | None = None
        for ln in kept_sorted:
            if prev_ln is not None and ln > prev_ln + 1:
                omitted = ln - prev_ln - 1
                rendered.append(f"      // ... ({omitted} non-dependent lines omitted) ...")
            row_str = f"{ln:>5} | {all_lines[ln - 1]}"
            rendered.append(row_str)
            raw_numbered_for_hash.append(row_str)
            prev_ln = ln

        key = ("GATS_SLICE", rec.file, method_id, tuple(kept_sorted))
        eid = "slc-" + sha256_obj(key)[:12]
        with self.index._lock:
            if eid in self.index.evidence:
                win = self.index.evidence[eid]
            else:
                win = SourceWindow(
                    evidence_id=eid,
                    kind="JAVA_METHOD",
                    file=rec.file,
                    start_line=kept_sorted[0],
                    end_line=kept_sorted[-1],
                    source=strip_cve_ids("\n".join(rendered)),
                    content_sha256=sha256_obj(raw_numbered_for_hash),
                    method_id=method_id,
                    file_sha256=self.index.file_hashes.get(rec.file),
                )
                self.index.evidence[eid] = win

        called_guards, called_ifaces = self._identify_called_guards_and_ifaces(
            rec,
            kept_set,
            dom_guard_lines=guard_lines,
        )
        res = SliceResult(
            window=win,
            method_id=method_id,
            criterion_lines=crits,
            raw_lines=raw_len,
            sliced_lines=len(kept_sorted),
            guard_lines=sorted(guard_lines & kept_set),
            called_guard_ids=called_guards,
            called_interface_ids=called_ifaces,
        )
        with self._lock:
            self._slice_cache[ckey] = res
        return res

    def resolve_control_guard_callees(
        self,
        method_id: str,
        target_lines: set[int] | list[int] | None = None,
        *,
        limit: int = 5,
    ) -> list[str]:
        """Pure compiler/AST control-dependence guard resolution (0 keyword guessing).

        Finds all enclosing/early-exit control-guard lines governing `target_lines` via Tree-sitter AST,
        and resolves every in-repo method (plus concrete implementations of abstract/interface guards)
        invoked inside those dominating conditions.
        """
        rec = self.index.production_methods.get(method_id)
        if not rec:
            return []
        tset = {int(ln) for ln in (target_lines or []) if rec.start_line <= int(ln) <= rec.end_line}
        if not tset:
            tset = set(self._find_best_criterion_lines(rec))
        dom_lines = self._collect_control_guards(rec, tset)
        if not dom_lines:
            return []

        ranked: list[tuple[float, str]] = []
        seen: set[str] = {method_id}

        def _add_target(h_mid: str, boost: float) -> None:
            if h_mid in seen or h_mid not in self.index.production_methods:
                return
            hrec = self.index.production_methods[h_mid]
            seen.add(h_mid)
            if "abstract" in hrec.modifiers or (hrec.end_line - hrec.start_line) < 2:
                for impl in self.graph.resolve_implementations(h_mid, limit=2):
                    if impl.method_id not in seen and impl.method_id in self.index.production_methods:
                        seen.add(impl.method_id)
                        ranked.append((impl.surface_score + boost + 0.5, impl.method_id))
            else:
                ranked.append((hrec.surface_score + boost, h_mid))

        for callee_id, meta in self.graph.outgoing.get(method_id, {}).items():
            call_ln = int(meta.get("line") or 0)
            if call_ln in dom_lines:
                _add_target(callee_id, 16.0)

        for call in rec.calls:
            cln = int(call.get("line") or -1)
            cname = str(call.get("name") or "")
            if cln in dom_lines and cname:
                for h in self.index.resolve_method(cname, file=rec.file)[:2]:
                    if not h.is_test:
                        _add_target(h.method_id, 15.0)

        ranked.sort(reverse=True)
        return [mid for _, mid in ranked[: max(1, limit)]]

    def _identify_called_guards_and_ifaces(
        self,
        rec: MethodRecord,
        kept_lines: set[int],
        *,
        dom_guard_lines: set[int] | None = None,
    ) -> tuple[list[str], list[str]]:
        """Find dominating AST control-guard callees, semantic guard callees, and interface callees."""
        guards: list[tuple[float, str]] = []
        ifaces: list[tuple[float, str]] = []
        seen_g: set[str] = set()
        seen_i: set[str] = set()
        dom_set = dom_guard_lines or set()

        # 0. Pure AST Control-Dependence Guard Callees (any method called inside a dominating if/switch/early-exit guard!)
        if dom_set:
            for gmid in self.resolve_control_guard_callees(rec.method_id, kept_lines, limit=4):
                if gmid not in seen_g and gmid in self.index.production_methods:
                    seen_g.add(gmid)
                    guards.append((self.index.production_methods[gmid].surface_score + 18.0, gmid))

        # 1. Check CodeQL/AST outgoing edges whose call site lies on a sliced line (or any guard-like callee)
        for callee_id, meta in self.graph.outgoing.get(rec.method_id, {}).items():
            if callee_id not in self.index.production_methods or callee_id == rec.method_id:
                continue
            crec = self.index.production_methods[callee_id]
            call_ln = int(meta.get("line") or 0)
            on_slice = (call_ln in kept_lines) or (call_ln == 0)
            on_dom = call_ln in dom_set
            low_name = crec.qualified_name.casefold()
            is_guard = (
                on_dom
                or callee_id in self.graph.codeql_guards
                or "security_guard_boundary" in crec.surface_tags
                or any(tok in low_name for tok in _GUARD_TOKENS)
            )
            if is_guard and callee_id not in seen_g:
                seen_g.add(callee_id)
                prio = (
                    crec.surface_score
                    + (16.0 if on_dom else (8.0 if on_slice else 2.0))
                    + (5.0 if callee_id in self.graph.codeql_guards else 0.0)
                )
                guards.append((prio, callee_id))
            if on_slice and ("abstract" in crec.modifiers or (crec.end_line - crec.start_line) < 2):
                if callee_id not in seen_i:
                    seen_i.add(callee_id)
                    ifaces.append((crec.surface_score, callee_id))

        # Also resolve call names on sliced lines directly via index when graph missed intra-class/helper calls
        sliced_call_names = {
            c["name"] for c in rec.calls if int(c.get("line", -1)) in kept_lines and any(t in c["name"].casefold() for t in _GUARD_TOKENS)
        }
        for cname in sorted(sliced_call_names):
            hits = self.index.resolve_method(cname, file=rec.file)
            for h in hits[:2]:
                if h.method_id != rec.method_id and not h.is_test and h.method_id not in seen_g:
                    seen_g.add(h.method_id)
                    guards.append((h.surface_score + 6.0, h.method_id))

        # Match dynamic interface dispatch calls on sliced lines against CodeQL `overrides` keys
        # (bridges plugin/handler dispatchers like `plugin.execute(...)` even on AST-fallback repos!)
        if self.graph.overrides:
            all_sliced_calls = {
                c["name"] for c in rec.calls if int(c.get("line", -1)) in kept_lines and c.get("receiver")
            }
            if all_sliced_calls:
                for base_mid, impl_ids in self.graph.overrides.items():
                    if not impl_ids or base_mid in seen_i:
                        continue
                    bm = self.index.methods.get(base_mid)
                    if bm and bm.simple_name in all_sliced_calls and len(impl_ids) >= 2:
                        seen_i.add(base_mid)
                        ifaces.append((bm.surface_score + min(6.0, len(impl_ids) * 0.5), base_mid))

        guards.sort(reverse=True)
        ifaces.sort(reverse=True)
        return [g for _, g in guards[:4]], [i for _, i in ifaces[:2]]

    def _shortest_call_hops(
        self,
        src_mid: str,
        snk_mid: str,
        *,
        src_line: int | None = None,
        max_hops: int = 4,
    ) -> list[dict[str, Any]]:
        """Recover shortest interprocedural call-graph path from CodeQL taint source -> sink (BFS, 0 LLM cost)."""
        if src_mid == snk_mid or src_mid not in self.index.production_methods or snk_mid not in self.index.production_methods:
            return []
        q: deque[list[tuple[str, int | None]]] = deque([[(src_mid, src_line)]])
        visited: set[str] = {src_mid}
        while q:
            path = q.popleft()
            if len(path) >= max_hops + 1:
                continue
            cur_mid, _ = path[-1]
            for nxt_mid, meta in self.graph.outgoing.get(cur_mid, {}).items():
                if nxt_mid == snk_mid:
                    call_ln = int(meta.get("line") or 0) or None
                    hops = [{"method_id": m, "line": ln} for m, ln in path]
                    if hops and call_ln and hops[-1]["line"] is None:
                        hops[-1]["line"] = call_ln
                    return hops
                if nxt_mid in visited or nxt_mid not in self.index.production_methods:
                    continue
                visited.add(nxt_mid)
                call_ln = int(meta.get("line") or 0) or None
                q.append(path + [(nxt_mid, call_ln)])
        return [{"method_id": src_mid, "line": src_line}]

    def build_slice_bundle(
        self,
        *,
        method_id: str,
        criterion_line: int | None = None,
        origin: str = "SEED",
        theme: str = "general",
        security_question: str = "",
        priority: float = 8.0,
        taint_source_method_id: str | None = None,
        taint_source_line: int | None = None,
        bridge_method_id: str | None = None,
        bridge_line: int | None = None,
        path_hops: list[dict[str, Any]] | None = None,
        direction: str = "both",
    ) -> SecuritySliceBundle:
        """Construct a lean, gap-free Turn-1 SecuritySliceBundle (v14.1).

        Key lesson from Gate-1 telemetry:
        - Deliver the primary method 100% VERBATIM up to 200 lines (0 omitted gaps!) so CaseAuditor never
          misses bypass branches or wastes Turn 1 re-reading the same method. Thin-slice only giant >200L methods.
        - Keep Turn-1 lean (at most 1-2 essential supporting windows: direct field-bridge mutator / taint source
          or 1 directly-invoked guard) instead of dumping 6-9 speculative neighbor windows; expose all other
          callers/implementations as lightweight graph pointers for on-demand deep tracing!
        """
        primary = self.slice_method(
            method_id,
            [criterion_line] if criterion_line else None,
            max_lines=160,
            direction=direction,
            preserve_full_under=200,
        )
        used_mids = {method_id}

        # 1. Auto-inline at most 1 directly-invoked in-repo guard/validator (skip if primary itself is a guard!)
        guard_slices: list[SliceResult] = []
        if "GUARD" not in origin:
            for gmid in primary.called_guard_ids[:1]:
                if gmid in used_mids:
                    continue
                try:
                    gs = self.slice_method(gmid, max_lines=80, preserve_full_under=90)
                    guard_slices.append(gs)
                    used_mids.add(gmid)
                except ValueError:
                    pass

        # 2. CodeQL Field-Bridge mutator OR direct CodeQL taint source hop (max 1 supporting upstream window on Turn 1!)
        upstream_slices: list[SliceResult] = []
        if bridge_method_id and bridge_method_id != method_id and bridge_method_id in self.index.production_methods and bridge_method_id not in used_mids:
            try:
                ms = self.slice_method(
                    bridge_method_id,
                    [int(bridge_line)] if bridge_line else None,
                    max_lines=80,
                    preserve_full_under=90,
                )
                upstream_slices.append(ms)
                used_mids.add(bridge_method_id)
            except ValueError:
                pass

        if not upstream_slices:
            effective_hops: list[dict[str, Any]] = list(path_hops or [])
            if not effective_hops and taint_source_method_id and taint_source_method_id != method_id:
                effective_hops = self._shortest_call_hops(
                    taint_source_method_id,
                    method_id,
                    src_line=taint_source_line,
                    max_hops=4,
                )
            elif not effective_hops and direction == "backward":
                # Trace 1-2 hops upstream along incoming call edges to surface parameterized public callers (e.g. fromXML -> parse -> DocumentBuilderFactory)
                caller_rows: list[tuple[int, float, str, int | None]] = []
                for cmid, meta in self.graph.incoming.get(method_id, {}).items():
                    crec = self.index.production_methods.get(cmid)
                    if not crec or cmid == method_id:
                        continue
                    is_pub_param = 1 if ("public" in crec.modifiers and crec.parameters) else 0
                    caller_rows.append((is_pub_param, crec.surface_score, cmid, int(meta.get("line") or 0) or None))
                caller_rows.sort(reverse=True)
                for _pub, _sc, cmid, cln in caller_rows[:2]:
                    effective_hops.append({"method_id": cmid, "line": cln})
                    if len(effective_hops) == 1 and "public" not in self.index.production_methods[cmid].modifiers:
                        for gmid, gmeta in self.graph.incoming.get(cmid, {}).items():
                            grec = self.index.production_methods.get(gmid)
                            if grec and "public" in grec.modifiers and grec.parameters:
                                effective_hops.insert(0, {"method_id": gmid, "line": int(gmeta.get("line") or 0) or None})
                                break
            for hop in effective_hops:
                if len(upstream_slices) >= 2:
                    break
                hmid = hop.get("method_id")
                if not hmid or hmid in used_mids or hmid not in self.index.production_methods:
                    continue
                hln = hop.get("line")
                try:
                    us = self.slice_method(
                        hmid,
                        [int(hln)] if isinstance(hln, int) and hln > 0 else None,
                        max_lines=55,
                        preserve_full_under=70,
                    )
                    upstream_slices.append(us)
                    used_mids.add(hmid)
                except ValueError:
                    pass

        # 3. At most 1 concrete implementation ONLY when primary directly invokes an abstract/interface call
        impl_slices: list[SliceResult] = []
        for imid in primary.called_interface_ids[:1]:
            if impl_slices:
                break
            for impl in self.graph.resolve_implementations(imid, limit=2):
                if impl.method_id not in used_mids:
                    try:
                        impl_slices.append(self.slice_method(impl.method_id, max_lines=55, preserve_full_under=70))
                        used_mids.add(impl.method_id)
                        break
                    except ValueError:
                        pass

        crit_ln = primary.criterion_lines[0] if primary.criterion_lines else self.index.methods[method_id].start_line
        bid = "bundle-" + sha256_obj([method_id, crit_ln, origin])[:12]
        return SecuritySliceBundle(
            bundle_id=bid,
            primary_method_id=method_id,
            criterion_line=crit_ln,
            origin=origin,
            theme=theme,
            security_question=security_question or f"Audit slice in `{self.index.methods[method_id].qualified_name}`.",
            priority=priority,
            primary_slice=primary,
            guard_slices=guard_slices,
            upstream_slices=upstream_slices,
            impl_slices=impl_slices,
        )

    @staticmethod
    def _taint_sink_bucket(t: dict[str, Any]) -> str:
        s = f"{t.get('sink_kind', '')} {t.get('sink_callee', '')}".casefold()
        if any(k in s for k in ("path", "file", "zip", "resource")):
            return "path"
        if any(k in s for k in ("ssrf", "url", "uri", "http", "socket", "connect", "openstream", "jndi", "ldap")):
            return "ssrf_jndi"
        if any(k in s for k in ("xss", "html", "writer", "print", "response", "script")):
            return "xss"
        if any(k in s for k in ("sql", "query", "jdbc", "statement")):
            return "sql"
        if any(k in s for k in ("cmd", "exec", "process", "runtime")):
            return "cmd"
        if any(k in s for k in ("el", "ognl", "spel", "mvel", "jexl", "eval", "template", "interpolat", "code")):
            return "code_el"
        if any(k in s for k in ("deser", "objectinput", "xmldecoder", "yaml", "xstream")):
            return "deser"
        if any(k in s for k in ("xml", "xxe", "sax", "dom", "digester", "xslt")):
            return "xxe"
        return "other"

    def harvest_slice_bundles(
        self,
        spec_leads: list[dict[str, Any]],
        *,
        max_bundles: int = 28,
    ) -> tuple[list[SecuritySliceBundle], dict[str, int]]:
        """Uniform, zero-overfitting Agent-First + Compiler-Verified GATS bundle harvester."""
        bundles: list[SecuritySliceBundle] = []
        seen_methods: set[str] = set()
        stats = {
            "pruned_constant": 0,
            "from_field_bridges": 0,
            "from_high_sinks": 0,
            "from_entrypoints": 0,
            "from_sarif": 0,
            "from_view_bridges": 0,
            "from_spec": 0,
            "from_mad_taint": 0,
            "from_guards": 0,
            "from_fallback": 0,
        }

        def try_add(
            mid: str,
            *,
            crit_line: int | None = None,
            origin: str,
            theme: str,
            question: str,
            priority: float,
            src_mid: str | None = None,
            src_line: int | None = None,
            bridge_mid: str | None = None,
            bridge_line: int | None = None,
            path_hops: list[dict[str, Any]] | None = None,
            stat_key: str,
            direction: str = "both",
        ) -> bool:
            if len(bundles) >= max_bundles or mid not in self.index.production_methods or mid in seen_methods:
                return False
            if crit_line is not None and self.is_constant_only_sink(mid, crit_line):
                stats["pruned_constant"] += 1
                return False
            try:
                b = self.build_slice_bundle(
                    method_id=mid,
                    criterion_line=crit_line,
                    origin=origin,
                    theme=theme,
                    security_question=question,
                    priority=priority,
                    taint_source_method_id=src_mid,
                    taint_source_line=src_line,
                    bridge_method_id=bridge_mid,
                    bridge_line=bridge_line,
                    path_hops=path_hops,
                    direction=direction,
                )
            except ValueError:
                return False
            seen_methods.add(mid)
            bundles.append(b)
            stats[stat_key] += 1
            return True

        # Track A (Compiler-Verified CodeQL Field-Config Bridges + Rare CMD_EXEC / CODE_EVAL / RESOURCE_PATH Sinks):
        # Connects reflection/config-broken flows (e.g. remote config update -> field -> Runtime.exec / eval / getResource / file write)
        # directly on Turn 1 while reserving >=50% of slots for Agent-First Regex SeedScan!
        bridge_cap = min(2, max(1, max_bundles // 10))
        bridge_classes: set[str] = set()
        sk_prio = {"CMD_EXEC": 3, "CODE_EVAL": 3, "XML_PARSER_XXE": 3, "RESOURCE_PATH": 2, "FILE_WRITE": 2, "WEB_HTML_SINK": 1, "DESER_SINK": 1}

        def _bridge_rank(fb: dict[str, Any]) -> tuple[int, int, int, float, str, int]:
            mut_id = fb["mutator_method_id"]
            snk_id = fb["sink_method_id"]
            mut_remote = 1 if (
                mut_id in self.graph.remote_entries
                or any(c in self.graph.remote_entries for c in self.graph.incoming.get(mut_id, ()))
            ) else 0
            mut_rec = self.index.production_methods.get(mut_id)
            mut_cfg = 1 if (
                mut_rec is not None
                and any(tok in mut_rec.simple_name.casefold() for tok in ("update", "config", "apply", "save", "process", "handle"))
            ) else 0
            snk_sc = self.index.production_methods[snk_id].surface_score if snk_id in self.index.production_methods else 0.0
            return (sk_prio.get(fb.get("sink_kind", ""), 0), mut_remote, mut_cfg, snk_sc, fb["sink_file"], int(fb["sink_line"]))

        for fb in sorted(self.graph.codeql_field_bridges, key=_bridge_rank, reverse=True):
            if stats["from_field_bridges"] >= bridge_cap or len(bundles) >= max_bundles:
                break
            smid = fb["sink_method_id"]
            if smid not in self.index.production_methods:
                continue
            cls_k = self.index.production_methods[smid].enclosing_type
            if cls_k in bridge_classes:
                continue
            if try_add(
                smid,
                crit_line=int(fb["sink_line"]),
                origin=f"CODEQL_FIELD_BRIDGE:{fb['sink_kind']}",
                theme="codeql_field_bridge",
                question=f"Verify CodeQL field-config bridge ({fb['detail']}): can external/remote input mutate this field to control the `{fb['sink_kind']}` sink?",
                priority=10.0,
                bridge_mid=fb["mutator_method_id"],
                bridge_line=int(fb["mutator_line"]),
                stat_key="from_field_bridges",
            ):
                bridge_classes.add(cls_k)

        # Rare high-consequence sinks (CMD_EXEC / CODE_EVAL / XML_PARSER_XXE / RESOURCE_PATH), strictly bounded so static tracks stay balanced
        rare_sinks = [
            s for s in self.graph.codeql_sinks
            if s.get("sink_kind") in {"CMD_EXEC", "CODE_EVAL", "XML_PARSER_XXE", "RESOURCE_PATH"}
            and s.get("sink_method_id") in self.index.production_methods
        ]
        has_prio3_sink = any(s.get("sink_kind") in {"CMD_EXEC", "CODE_EVAL", "XML_PARSER_XXE"} for s in rare_sinks)
        sink_cap = (2 if has_prio3_sink else 1) if stats["from_field_bridges"] >= 1 else min(3 if has_prio3_sink else 2, max(1, max_bundles // 9))
        sink_classes: set[str] = set(bridge_classes)
        rare_sinks.sort(
            key=lambda s: (
                sk_prio.get(s["sink_kind"], 0),
                self.index.production_methods[s["sink_method_id"]].surface_score,
                -int(s["sink_line"]),
            ),
            reverse=True,
        )
        for sk in rare_sinks:
            if stats["from_high_sinks"] >= sink_cap or len(bundles) >= max_bundles:
                break
            smid = sk["sink_method_id"]
            cls_k = self.index.production_methods[smid].enclosing_type
            if cls_k in sink_classes:
                continue
            if try_add(
                smid,
                crit_line=int(sk["sink_line"]),
                origin=f"CODEQL_HIGH_SINK:{sk['sink_kind']}",
                theme="codeql_high_sink",
                question=f"Trace backward from compiler-verified `{sk['sink_kind']}` sink ({sk['detail']}) to determine whether external/caller/config input reaches it unguarded.",
                priority=9.7,
                stat_key="from_high_sinks",
                direction="backward",
            ):
                sink_classes.add(cls_k)

        # Track 0 (Purely Structural — Standard Java Web/Servlet/JAX-RS Annotations + Polymorphic Request Handlers):
        # Standard HTTP/Servlet/JAX-RS annotated endpoints + high-fanout polymorphic request-handler overrides.
        # Pure libraries have 0 matching handlers so Track 0 naturally stays at 0 and never disturbs library scans!
        web_ann_re = re.compile(
            r"@(?:RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|"
            r"Path|GET|POST|PUT|DELETE|WebServlet|WebFilter|MessageMapping|Endpoint)\b",
            re.I,
        )
        poly_handler_re = re.compile(r"^(?:handle|process|execute|dispatch|service)[A-Z]", re.I)
        req_handler_re = re.compile(r"^(?:handle|process|dispatch|service).*Request$|^do(?:Get|Post|Put|Delete|Filter)$|^service$", re.I)
        req_ctx_tokens = ("servletrequest", "httpservlet", "facescontext", "externalcontext", "requestcontext", "webexchange", "httpcontext")
        poly_impl_rank: dict[str, int] = {}
        for base_mid, impl_ids in self.graph.overrides.items():
            concrete_impls = [
                im
                for im in impl_ids
                if im in self.index.production_methods
                and "abstract" not in self.index.production_methods[im].modifiers
                and (self.index.production_methods[im].end_line - self.index.production_methods[im].start_line) >= 5
            ]
            if len(concrete_impls) < 2:
                continue
            for im in concrete_impls:
                rec = self.index.production_methods[im]
                if not rec.parameters:
                    continue
                if len(concrete_impls) >= 5 and poly_handler_re.match(rec.simple_name):
                    poly_impl_rank[im] = max(poly_impl_rank.get(im, 0), len(concrete_impls))
                elif req_handler_re.match(rec.simple_name):
                    poly_impl_rank[im] = max(poly_impl_rank.get(im, 0), len(concrete_impls) + 3)

        entry_cands: list[tuple[tuple[int, float, int, str, int], MethodRecord, str]] = []
        for mid, rec in self.index.production_methods.items():
            if rec.kind == "CONSTRUCTOR" or "abstract" in rec.modifiers or (rec.end_line - rec.start_line) < 5:
                continue
            low_cls = rec.enclosing_type.casefold()
            if any(tok in low_cls for tok in ("wrapper", "implbase", "mock", "stub", "noop")):
                continue
            has_web_ann = any(web_ann_re.search(a) for a in rec.annotations)
            is_servlet = bool(
                req_handler_re.match(rec.simple_name)
                and any(k in p.casefold() for p in rec.parameters for k in req_ctx_tokens)
            )
            poly_fan = poly_impl_rank.get(mid, 0)
            in_cql_remote = mid in self.graph.remote_entries
            if not (has_web_ann or is_servlet or poly_fan > 0 or in_cql_remote):
                continue
            tier = 3 if (has_web_ann or is_servlet) else (2 if poly_fan > 0 else 1)
            out_deg = len(self.graph.outgoing.get(mid, ()))
            kind_lbl = "HTTP/Servlet handler" if tier == 3 else ("polymorphic request handler" if tier == 2 else "remote entry")
            entry_cands.append(((tier, rec.surface_score + min(5.0, poly_fan * 0.3) + min(3.0, out_deg * 0.2), out_deg, rec.file, rec.start_line), rec, kind_lbl))

        entry_cands.sort(key=lambda item: (-item[0][0], -item[0][1], -item[0][2], item[0][3], item[0][4]))
        n_prod_all = len(self.index.production_methods)
        is_large_monolith = n_prod_all >= 1500
        tier3_classes = len({rec.enclosing_type for sc, rec, _ in entry_cands if sc[0] == 3})
        entry_cap = 4 if (is_large_monolith and tier3_classes >= 3) else (3 if (tier3_classes >= 3 and len(self.graph.native_alerts) < 3) else 2)
        hi_sarif_re = re.compile(
            r"(?:xss|cross-site|path-injection|zipslip|tar|command-line|code-injection|spel|ognl|el-injection|"
            r"sql-injection|xxe|xml-external|deserializ|ssrf|request-forgery|template-injection|jndi|ldap)",
            re.I,
        )

        def _is_hi_sarif(a: dict[str, Any]) -> bool:
            blob = f"{a.get('rule', '')} {a.get('description', '')}"
            if "url-redirection" in blob.casefold():
                return False
            return bool(hi_sarif_re.search(blob))

        hi_sarif_classes = len(
            {
                self.index.production_methods[tmid].enclosing_type
                for a in self.graph.native_alerts
                for tmid in [a.get("sink_method_id") or (a.get("method_ids") or [None])[0]]
                if tmid in self.index.production_methods and _is_hi_sarif(a)
            }
        )
        max_sarif_slots = 4 if is_large_monolith else 6
        sarif_cap = min(len(self.graph.native_alerts), min(max_sarif_slots, max(3, hi_sarif_classes))) if self.graph.native_alerts else 0
        guard_cap = 5 if is_large_monolith else 2
        mad_cap = 3
        entry_classes: set[str] = set()
        # Tier-preserving module round-robin: cover tier-3 HTTP/framework handlers across modules first,
        # NEVER letting a tier-1 heuristic in another module displace an actual tier-3 request handler!
        def _mod_key(rec: MethodRecord) -> str:
            return rec.file.split("/", 1)[0] if "/" in rec.file else "root"

        ordered_entry_cands: list[tuple[tuple[int, float, int, str, int], MethodRecord, str]] = []
        for tier_val in (3, 2, 1):
            tier_items = [it for it in entry_cands if it[0][0] == tier_val]
            if not tier_items:
                continue
            by_mod: dict[str, list[tuple[tuple[int, float, int, str, int], MethodRecord, str]]] = {}
            for item in tier_items:
                by_mod.setdefault(_mod_key(item[1]), []).append(item)
            mod_order = sorted(by_mod.keys(), key=lambda mk: (-by_mod[mk][0][0][1], mk))
            mod_ptrs = {mk: 0 for mk in mod_order}
            added_in_tier = 0
            while added_in_tier < len(tier_items):
                prog = False
                for mk in mod_order:
                    if mod_ptrs[mk] < len(by_mod[mk]):
                        ordered_entry_cands.append(by_mod[mk][mod_ptrs[mk]])
                        mod_ptrs[mk] += 1
                        added_in_tier += 1
                        prog = True
                if not prog:
                    break

        for _score, rec, kind_lbl in ordered_entry_cands:
            if stats["from_entrypoints"] >= entry_cap or len(bundles) >= max_bundles:
                break
            if rec.enclosing_type in entry_classes:
                continue
            if try_add(
                rec.method_id,
                origin="PRIMARY_ENTRYPOINT_SLICE",
                theme="primary_entrypoint",
                question=f"Trace untrusted input forward from {kind_lbl} `{rec.qualified_name}` to downstream sinks, resources, or state changes and verify all guards.",
                priority=9.6,
                stat_key="from_entrypoints",
                direction="forward",
            ):
                entry_classes.add(rec.enclosing_type)

        # Track 1: Official CodeQL `java-security-extended.qls` high-impact SARIF alerts (adaptive compiler quota, diverse classes)
        sarif_per_rule_cap = 2 if is_large_monolith else 4
        sarif_classes: set[str] = set()
        sarif_rule_cnt: dict[str, int] = {}
        cls_rule_hits: dict[tuple[str, str], int] = {}
        for alert in self.graph.native_alerts:
            tmid = alert.get("sink_method_id") or (alert.get("method_ids") or [None])[0]
            rec = self.index.production_methods.get(tmid) if tmid else None
            if rec:
                k = (str(alert.get("rule") or ""), rec.enclosing_type)
                cls_rule_hits[k] = cls_rule_hits.get(k, 0) + 1

        def _sarif_prio(a: dict[str, Any]) -> tuple[int, int, int, int, float]:
            tmid = a.get("sink_method_id") or (a.get("method_ids") or [None])[0]
            rec = self.index.production_methods.get(tmid) if tmid else None
            if not rec:
                return (0, 0, 0, 0, 0.0)
            hi = 1 if _is_hi_sarif(a) else 0
            low_cls = rec.enclosing_type.casefold()
            non_wrap = 1 if ((rec.end_line - rec.start_line) >= 5 and "wrapper" not in low_cls and "implbase" not in low_cls) else 0
            has_flow = 1 if a.get("source_method_id") and a.get("source_method_id") != tmid else 0
            mult = cls_rule_hits.get((str(a.get("rule") or ""), rec.enclosing_type), 1)
            return (hi, non_wrap, has_flow, mult, rec.surface_score)

        # High-impact rules first, then rule-family round-robin across distinct classes so 1 rule never starves another!
        by_sarif_rule: dict[str, list[dict[str, Any]]] = {}
        for alert in sorted(self.graph.native_alerts, key=_sarif_prio, reverse=True):
            rname = str(alert.get("rule") or "codeql-alert")
            by_sarif_rule.setdefault(rname, []).append(alert)
        ordered_rules = sorted(
            by_sarif_rule.keys(),
            key=lambda rk: _sarif_prio(by_sarif_rule[rk][0]),
            reverse=True,
        )
        hi_rules = [rk for rk in ordered_rules if _is_hi_sarif(by_sarif_rule[rk][0])]
        lo_rules = [rk for rk in ordered_rules if rk not in hi_rules]
        rule_ptrs = {rk: 0 for rk in ordered_rules}
        # First exhaust ALL high-impact CodeQL rules across distinct classes so low-impact noise
        # (regex-injection, url-redirection, user-controlled-bypass) NEVER starves 2nd/3rd/4th java/xss or path-injection alerts!
        s_prog = True
        while stats["from_sarif"] < sarif_cap and len(bundles) < max_bundles and s_prog and hi_rules:
            s_prog = False
            for rk in hi_rules:
                if stats["from_sarif"] >= sarif_cap or len(bundles) >= max_bundles:
                    break
                if sarif_rule_cnt.get(rk, 0) >= sarif_per_rule_cap:
                    continue
                rows = by_sarif_rule[rk]
                while rule_ptrs[rk] < len(rows):
                    alert = rows[rule_ptrs[rk]]
                    rule_ptrs[rk] += 1
                    tmid = alert.get("sink_method_id") or (alert.get("method_ids") or [None])[0]
                    if not tmid or tmid not in self.index.production_methods:
                        continue
                    cls_k = self.index.production_methods[tmid].enclosing_type
                    if cls_k in sarif_classes:
                        continue
                    if try_add(
                        tmid,
                        crit_line=int(alert["sink_line"]) if alert.get("sink_line") else None,
                        origin="CODEQL_SARIF_SUITE",
                        theme="codeql_sarif",
                        question=f"Verify CodeQL `{rk}`: {alert.get('description', '')}",
                        priority=10.0,
                        src_mid=alert.get("source_method_id"),
                        path_hops=alert.get("flow_hops"),
                        stat_key="from_sarif",
                    ):
                        sarif_classes.add(cls_k)
                        sarif_rule_cnt[rk] = sarif_rule_cnt.get(rk, 0) + 1
                        s_prog = True
                        break
        # Fallback to non-high-impact rules ONLY when high-impact rules left remaining sarif_cap on repos with <2 high-impact hits
        if stats["from_sarif"] < min(sarif_cap, 3) and lo_rules:
            lo_prog = True
            while stats["from_sarif"] < min(sarif_cap, 3) and len(bundles) < max_bundles and lo_prog:
                lo_prog = False
                for rk in lo_rules:
                    if stats["from_sarif"] >= min(sarif_cap, 3) or len(bundles) >= max_bundles:
                        break
                    rows = by_sarif_rule[rk]
                    while rule_ptrs[rk] < len(rows):
                        alert = rows[rule_ptrs[rk]]
                        rule_ptrs[rk] += 1
                        tmid = alert.get("sink_method_id") or (alert.get("method_ids") or [None])[0]
                        if not tmid or tmid not in self.index.production_methods:
                            continue
                        cls_k = self.index.production_methods[tmid].enclosing_type
                        if cls_k in sarif_classes:
                            continue
                        if try_add(
                            tmid,
                            crit_line=int(alert["sink_line"]) if alert.get("sink_line") else None,
                            origin="CODEQL_SARIF_SUITE",
                            theme="codeql_sarif",
                            question=f"Verify CodeQL `{rk}`: {alert.get('description', '')}",
                            priority=9.0,
                            src_mid=alert.get("source_method_id"),
                            path_hops=alert.get("flow_hops"),
                            stat_key="from_sarif",
                        ):
                            sarif_classes.add(cls_k)
                            sarif_rule_cnt[rk] = sarif_rule_cnt.get(rk, 0) + 1
                            lo_prog = True
                            break

        # Track 1B (Deterministic View-to-Controller & HTML-Component Bridge — 0 slots on pure backend libraries, up to 3 on Web/UI repos):
        view_cap = 3
        view_classes: set[str] = set(entry_classes) | set(sarif_classes)
        for vrec, vorigin, vquestion in self.index.find_view_and_renderer_candidates(max_items=6, exclude_classes=view_classes):
            if stats["from_view_bridges"] >= view_cap or len(bundles) >= max_bundles:
                break
            if vrec.enclosing_type in view_classes:
                continue
            if try_add(
                vrec.method_id,
                origin=f"{vorigin}:SOURCE" if vorigin == "VIEW_CONTROLLER_BRIDGE" else vorigin,
                theme="theme_c_web_markup_xss",
                question=vquestion,
                priority=9.4,
                stat_key="from_view_bridges",
                direction="forward" if vorigin == "VIEW_CONTROLLER_BRIDGE" else "both",
            ):
                view_classes.add(vrec.enclosing_type)

        # Track 4 (Reserved BEFORE SeedScan/MaD overflow so Guards NEVER starve to 0 on large repos!):
        # Hybrid CodeQL Security Guards & Filters (1 top surface_score CodeQL guard + caller-weighted/filter/URI normalizers across distinct packages)
        guard_classes: set[str] = set()
        guard_pkg_counts: dict[str, int] = {}
        cql_guards = [
            self.index.production_methods[mid]
            for mid in self.graph.codeql_guards
            for _ in (0,)
            if mid in self.index.production_methods
            and "abstract" not in self.index.production_methods[mid].modifiers
            and (self.index.production_methods[mid].end_line - self.index.production_methods[mid].start_line) >= 2
        ]
        cql_guards.sort(key=lambda m: (-m.surface_score, m.file, m.start_line))
        for gm in cql_guards:
            if stats["from_guards"] >= min(1, guard_cap) or len(bundles) >= max_bundles:
                break
            if gm.enclosing_type in guard_classes:
                continue
            if try_add(
                gm.method_id,
                origin="CODEQL_GUARD_SLICE",
                theme="codeql_guard",
                question=f"Test concrete adversarial bypass counterexamples against security guard `{gm.qualified_name}` and its callers.",
                priority=9.2,
                stat_key="from_guards",
            ):
                guard_classes.add(gm.enclosing_type)
                g_pkg = gm.enclosing_type.rsplit(".", 1)[0] if "." in gm.enclosing_type else ""
                guard_pkg_counts[g_pkg] = guard_pkg_counts.get(g_pkg, 0) + 1

        filter_cls_suffixes = ("filter", "interceptor", "valve", "sanitizer", "cleaner", "escaper", "validator", "guard")
        guard_ids = set(self.graph.codeql_guards) | {
            mid
            for mid, m in self.index.production_methods.items()
            if "security_guard_boundary" in m.surface_tags
            or any(tok in m.simple_name.casefold() for tok in ("isvalid", "getvalid", "validate", "verify", "sanitize", "normalize", "canonical", "clean", "escape", "encodefor", "issafe", "isallowed", "isaccessallowed", "pathsmatch", "removesemicolon", "getpathwithin"))
            or (
                m.kind != "CONSTRUCTOR"
                and "abstract" not in m.modifiers
                and (m.end_line - m.start_line) >= 12
                and m.surface_score >= 4.0
                and m.enclosing_type.rsplit(".", 1)[-1].casefold().endswith(filter_cls_suffixes)
            )
        }
        guard_cands = [
            self.index.production_methods[mid]
            for mid in guard_ids
            if mid in self.index.production_methods
            and "abstract" not in self.index.production_methods[mid].modifiers
            and (self.index.production_methods[mid].end_line - self.index.production_methods[mid].start_line) >= 2
        ]

        def _guard_rank(gm: MethodRecord) -> tuple[int, int, float, str, int]:
            in_deg = sum(1 for c in self.graph.incoming.get(gm.method_id, ()) if c in self.index.production_methods)
            is_val = 1 if (
                any(tok in gm.simple_name.casefold() for tok in ("valid", "verify", "sanit", "normal", "canon", "clean", "escap", "safe", "allow", "check", "guard", "pathsmatch", "semicolon", "pathwithin"))
                or gm.enclosing_type.rsplit(".", 1)[-1].casefold().endswith(filter_cls_suffixes)
            ) else 0
            in_cql = 1 if gm.method_id in self.graph.codeql_guards else 0
            return (-(in_deg + in_cql * 2), -is_val, -gm.surface_score, gm.file, gm.start_line)

        guard_cands.sort(key=_guard_rank)
        is_compact_guard_lib = (
            (n_prod_all < 120 and len(bundles) <= 4)
            or (tier3_classes == 0 and stats["from_sarif"] <= 1 and n_prod_all < 300 and len(guard_cands) >= 4)
        )
        eff_guard_cap = 5 if is_compact_guard_lib else guard_cap
        guard_cls_counts: dict[str, int] = {cls_n: 1 for cls_n in guard_classes}
        for gm in guard_cands:
            if stats["from_guards"] >= eff_guard_cap or len(bundles) >= max_bundles:
                break
            if gm.enclosing_type in guard_classes:
                continue
            g_pkg = gm.enclosing_type.rsplit(".", 1)[0] if "." in gm.enclosing_type else ""
            if is_large_monolith and g_pkg and guard_pkg_counts.get(g_pkg, 0) >= 2:
                continue
            if try_add(
                gm.method_id,
                origin="CODEQL_GUARD_SLICE",
                theme="codeql_guard",
                question=f"Test concrete adversarial bypass counterexamples against security guard `{gm.qualified_name}` and its callers.",
                priority=9.2,
                stat_key="from_guards",
            ):
                guard_classes.add(gm.enclosing_type)
                guard_cls_counts[gm.enclosing_type] = guard_cls_counts.get(gm.enclosing_type, 0) + 1
                if g_pkg:
                    guard_pkg_counts[g_pkg] = guard_pkg_counts.get(g_pkg, 0) + 1
        # Second pass on compact sanitizer/validator libraries: audit up to 3 distinct public guard/encoder methods per class
        # rather than wasting remaining slots on AdapterFactory/boilerplate classes!
        if is_compact_guard_lib and stats["from_guards"] < eff_guard_cap:
            for gm in guard_cands:
                if stats["from_guards"] >= eff_guard_cap or len(bundles) >= max_bundles:
                    break
                if "public" not in gm.modifiers or guard_cls_counts.get(gm.enclosing_type, 0) >= 3:
                    continue
                if try_add(
                    gm.method_id,
                    origin="CODEQL_GUARD_SLICE",
                    theme="codeql_guard",
                    question=f"Test concrete adversarial bypass counterexamples against public security API `{gm.qualified_name}` across all branches and fallback paths.",
                    priority=9.0,
                    stat_key="from_guards",
                ):
                    guard_cls_counts[gm.enclosing_type] = guard_cls_counts.get(gm.enclosing_type, 0) + 1

        # Track 2: Agentic Multi-Theme SeedScan leads (leave room for Track 3 MaD when MaD flows exist!)
        eff_mad_cap = 2 if stats["from_sarif"] >= 3 else mad_cap
        has_mad = bool(self.graph.dynamic_taint_paths)
        reserved_for_mad = min(eff_mad_cap, len({t.get("sink_method_id") for t in self.graph.dynamic_taint_paths if t.get("sink_method_id") in self.index.production_methods and t.get("sink_method_id") not in seen_methods})) if has_mad else 0
        max_spec_slots = 16 if is_large_monolith else 12
        spec_cap = min(max_spec_slots, max(4, max_bundles - len(bundles) - reserved_for_mad))
        for lead in spec_leads:
            if stats["from_spec"] >= spec_cap or len(bundles) >= max_bundles:
                break
            mid = lead.get("method_id", "")
            kind = str(lead.get("kind", "SINK")).upper()
            origin_base = str(lead.get("origin", "SEEDSCAN"))
            try_add(
                mid,
                origin=f"{origin_base}:{kind}" if not origin_base.endswith(f":{kind}") else origin_base,
                theme=str(lead.get("theme", "spec")),
                question=str(lead.get("security_question", "")),
                priority=float(lead.get("priority", 9.0)),
                src_mid=lead.get("taint_source_method_id"),
                stat_key="from_spec",
                direction="forward" if kind == "SOURCE" else "both",
            )

        # Track 3: CodeQL MaD Global Taint flows — sink-family round-robin (diverse classes)
        taint_classes: set[str] = set()
        taint_buckets: dict[str, list[dict[str, Any]]] = {}
        for t in sorted(
            self.graph.dynamic_taint_paths,
            key=lambda x: (0 if x.get("is_remote") else 1, 0 if x.get("interprocedural") else 1),
        ):
            taint_buckets.setdefault(self._taint_sink_bucket(t), []).append(t)
        bucket_names = sorted(taint_buckets.keys())
        b_idx = {b: 0 for b in bucket_names}
        t_prog = True
        while stats["from_mad_taint"] < eff_mad_cap and len(bundles) < max_bundles and t_prog:
            t_prog = False
            for bk in bucket_names:
                if stats["from_mad_taint"] >= eff_mad_cap or len(bundles) >= max_bundles:
                    break
                rows = taint_buckets[bk]
                while b_idx[bk] < len(rows):
                    t = rows[b_idx[bk]]
                    b_idx[bk] += 1
                    mid = t.get("sink_method_id")
                    if not mid or mid not in self.index.production_methods:
                        continue
                    cls_k = self.index.production_methods[mid].enclosing_type
                    if cls_k in taint_classes:
                        continue
                    if try_add(
                        mid,
                        crit_line=int(t["sink_line"]),
                        origin="CODEQL_MAD_TAINT",
                        theme="codeql_taint",
                        question=f"CodeQL ({t.get('source_kind', 'PUBLIC_API')}) taint to `{t.get('sink_callee', '')}` at {t['sink_file']}:{t['sink_line']}.",
                        priority=9.5 if t.get("is_remote") else 8.5,
                        src_mid=t.get("source_method_id"),
                        src_line=int(t["source_line"]) if t.get("source_line") else None,
                        stat_key="from_mad_taint",
                    ):
                        taint_classes.add(cls_k)
                        t_prog = True
                        break

        # Track 5: Bounded high-signal static surface fallback (max 2 slots, score >= 6.5)
        if len(bundles) < max_bundles:
            fallback_cap = 2
            seen_types = {self.index.production_methods[b.primary_method_id].enclosing_type for b in bundles}
            ranked = sorted(self.index.production_methods.values(), key=lambda m: (-m.surface_score, m.file, m.start_line))
            for m in ranked:
                if len(bundles) >= max_bundles or stats["from_fallback"] >= fallback_cap:
                    break
                if m.surface_score < 6.5 or m.enclosing_type in seen_types:
                    continue
                if try_add(
                    m.method_id,
                    origin="STATIC_SURFACE_SLICE",
                    theme="static_surface",
                    question=f"Audit security boundary slice in `{m.qualified_name}` (tags: {', '.join(m.surface_tags)}).",
                    priority=6.5,
                    stat_key="from_fallback",
                ):
                    seen_types.add(m.enclosing_type)

        return bundles, stats
