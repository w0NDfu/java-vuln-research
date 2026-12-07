"""L0 Unified Contract Layer: Grounded Evidence Primitives, Trust-Boundary Planes & P1-P4 Proof Gate.

Supports Open-World CWEs across ALL four vulnerability mechanisms (`DATAFLOW`, `CONTROL_AUTH`,
`API_MISUSE`, `STATE_LOGIC`) with zero reverse dependencies on upper Agent layers:
- Grounded line/node extraction (`extract_exact_line`, `focal_node_expression`, `resolve_grounded_line`,
  `actual_source_node`, `actual_sink_node`)
- Attack-surface bucketing (`candidate_surface_bucket`)
- Qualitative Trust-Boundary Plane classification (`classify_boundary_plane`:
  `NON_VULN_DROPPED` | `CONTROL_PLANE` | `DATA_PLANE`)
- Monotonic Four-Obligation Counterexample Proof Gate (`evaluate_proof_obligations`: `P1`..`P4`)
"""
from __future__ import annotations

import re
from typing import Any

from .models import CandidateFinding, SourceWindow
from .repo_index import RepositoryIndex
from .static_engine import StaticGraph

OBLIGATION_KEYS: tuple[str, ...] = (
    "P1_boundary_crossing",
    "P2_execution_feasibility",
    "P3_defense_failure_or_differential",
    "P4_material_security_impact",
)

# Pure business-domain identifier / check-digit / numeric-format concepts (zero security interpreter sink)
_PURE_DOMAIN_ID_RE = re.compile(
    r"\b(?:cnpj|cpf|pesel|nip|regon|inn|ssn|tin|iban|bic|isbn|ean|ean13|ean8|"
    r"luhn|mod10|mod11|modulo\s*1[01]|check\s*digit|checkdigit|tax\s*id|taxpayer|"
    r"credit\s*card\s*number|currency\s*code|postal\s*code)\b",
    re.I,
)

# Genuine security-effect indicators (if ANY appear in the effect/sink, never classify as pure domain format)
_SECURITY_SINK_EFFECT_RE = re.compile(
    r"\b(?:xss|cross-site|jsonp|xssi|text/javascript|application/javascript|html|script|dom|markup|"
    r"javascript:|sql|jdbc|query|command|shell|processbuilder|exec|option\s+injection|"
    r"argument\s+injection|spel|ognl|mvel|groovy|expression|eval|rce|code\s+execution|"
    r"newinstance|forname|deserializ|unmarshal|snakeyaml|xxe|external\s+entity|doctype|ssrf|"
    r"redirect|traversal|file\s+read|file\s+write|overwrite|archive|zip|"
    r"authentication|authorization|privilege|token\s+forgery|signature|certificate|tls|acl|filter-chain)\b",
    re.I,
)

# Passive local OS process-list (`ps` / `/proc`) cleartext argument visibility without command/option injection
_PASSIVE_PS_EXPOSURE_RE = re.compile(
    r"(?:\bprocess\s+(?:list(?:ing)?|table|arguments?)\b|\bps\s+output\b|\b/proc/\b|"
    r"\bcommand[- ]line\s+argument\s+(?:exposure|disclosure|visibility)\b|"
    r"\bvisible\s+to\s+local\s+(?:os\s+)?users\b)",
    re.I,
)

_ACTIVE_CMD_OR_OPT_INJECTION_RE = re.compile(
    r"\b(?:command\s+injection|argument\s+injection|option\s+injection|flag\s+injection|"
    r"arbitrary\s+command|shell\s+metacharacter|--upload-pack|--config|-o\w*)\b",
    re.I,
)

_STATIC_DESC_RE = re.compile(
    r"(?:\b(?:faces[- _]?config\w*|web[- _]?xml\w*|validation\.xml|policy\s+xml|access[- ]policy|constraint[- ]mapping\s+xml|mapping\s+xml)\b"
    r"|facesconfig|webxmlparser|facesconfiguration)",
    re.I,
)

_LOCAL_UPLOAD_RE = re.compile(r"^(?:upload|copy|addFile|createArchive)", re.I)
_SAMPLE_PATH_RE = re.compile(r"(?:^|/)(?:Sample|Demo|Example|Mock)[A-Z]")
_PASSIVE_CLIENT_TLS_RE = re.compile(
    r"(?:\bcheckservertrusted\b|\bhostnameverifier\b|"
    r"\bsingle[- ]certificate\s+server\s+chains?\b|"
    r"\bserver\s+certificate\s+chain\b|"
    r"\btls\s+clients?\s+accept\b.*\bcertificates?\b|"
    r"\buntrusted\s+server\s+certificates?\b|"
    r"\bwildcard\b.*\b(?:certificate|hostname)\b|"
    r"\bhostname\s+verification\b)",
    re.I,
)

_FRAMEWORK_SETUP_CLS_RE = re.compile(
    r"(?:Policy|Config|Configuration|Descriptor|Mapping|WSDD|WebXml)",
    re.I,
)


def _base_class_name(enclosing_type: str) -> str:
    return enclosing_type.split("$anon@", 1)[0].split("$local@", 1)[0]


def extract_exact_line(win: SourceWindow, line: int, end_line: int | None = None) -> str:
    last = line if end_line is None else end_line
    if not (win.start_line <= line <= last <= win.end_line):
        raise ValueError(f"Line range [{line}, {last}] outside window [{win.start_line}, {win.end_line}] for {win.evidence_id}.")
    by_num: dict[int, str] = {}
    for row in win.source.splitlines():
        num_s, sep, content = row.partition(" | ")
        if sep and num_s.strip().isdigit():
            by_num[int(num_s.strip())] = content
    if line not in by_num or last not in by_num:
        raise ValueError(f"Missing line(s) [{line}, {last}] in window {win.evidence_id}.")
    selected = [by_num[n] for n in range(line, last + 1) if n in by_num]
    if not win.evidence_id.startswith("slc-") and len(selected) != last - line + 1:
        raise ValueError(f"Missing line(s) in window {win.evidence_id}.")
    return "\n".join(selected).strip()


def focal_node_expression(extracted: str, raw_expr: str | None = None) -> str:
    """Return a clean AST-focused call/symbol expression for SARIF codeFlow locations."""
    cleaned_lines = [re.sub(r"//.*$", "", ln) for ln in extracted.splitlines()]
    no_comments = re.sub(r"/\*.*?\*/", "", "\n".join(cleaned_lines), flags=re.DOTALL).strip()
    base = no_comments if no_comments else extracted.strip()
    cand = base
    if isinstance(raw_expr, str) and raw_expr.strip() and raw_expr.strip() in base:
        cand = raw_expr.strip()
    if "toString" in cand and not re.search(r"\bString\s+toString\s*\(\s*\)", cand):
        chained_call = re.search(r"\b([A-Za-z_][A-Za-z0-9_$.]*\s*\([^;{}]*?\))\s*\.toString\s*\(\s*\)", cand)
        if chained_call:
            inner_call = chained_call.group(1).strip()
            inner_callee = inner_call.split("(", 1)[0].rsplit(".", 1)[-1].strip()
            if inner_callee not in {"toString", "println", "print", "printf"} and "toString" not in inner_call:
                return inner_call[:300]
        m = re.search(r"\b([A-Za-z_][A-Za-z0-9_$.]*)\s*\((.*)\)", cand, flags=re.DOTALL)
        if m:
            outer_callee = m.group(1).rsplit(".", 1)[-1]
            inner_args = m.group(2)
            if outer_callee not in {"toString", "println", "print", "printf"} and "toString" in inner_args:
                cleaned_args = re.sub(r"\.toString\s*\(\s*\)", "", inner_args)
                return f"{m.group(1)}({cleaned_args})"[:300]
            if outer_callee == "toString":
                for im in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_$.]*)\s*\(([^()]*)\)", inner_args):
                    ic = im.group(1).rsplit(".", 1)[-1]
                    if ic not in {"toString", "println", "print", "printf"}:
                        return f"{im.group(1)}({im.group(2)})"[:300]
    return cand[:300]


def resolve_grounded_line(
    win: SourceWindow,
    line: int,
    end_line: int | None = None,
    expr_hint: str | None = None,
    max_delta: int = 3,
) -> tuple[int, int, str]:
    """Extract grounded source lines from `win`, allowing bounded ±max_delta alignment within delivered lines."""
    last = line if (end_line is None or end_line < line) else end_line
    by_num: dict[int, str] = {}
    for row in win.source.splitlines():
        num_s, sep, content = row.partition(" | ")
        if sep and num_s.strip().isdigit():
            by_num[int(num_s.strip())] = content
    if not by_num:
        raise ValueError(f"No numbered source lines in window {win.evidence_id}.")
    hint = (expr_hint or "").strip()
    try:
        exact = extract_exact_line(win, line, last)
        if not hint or len(hint) < 6:
            return line, last, exact
        hint_norm = " ".join(hint.split())
        exact_norm = " ".join(exact.split())
        if hint_norm in exact_norm or exact_norm in hint_norm:
            return line, last, exact
        for delta in range(1, max_delta + 1):
            for cand in (line - delta, line + delta):
                if cand in by_num:
                    cand_norm = " ".join(by_num[cand].split())
                    if hint_norm in cand_norm or cand_norm in hint_norm:
                        return cand, cand, by_num[cand].strip()
        return line, last, exact
    except ValueError:
        pass
    if hint and len(hint) >= 4:
        hint_norm = " ".join(hint.split())
        for delta in range(0, max_delta + 1):
            for cand in ([line] if delta == 0 else [line - delta, line + delta]):
                if cand in by_num:
                    cand_norm = " ".join(by_num[cand].split())
                    if hint_norm in cand_norm or cand_norm in hint_norm:
                        return cand, cand, by_num[cand].strip()
    for delta in range(1, max_delta + 1):
        for cand in (line - delta, line + delta):
            if cand in by_num and by_num[cand].strip():
                return cand, cand, by_num[cand].strip()
    raise ValueError(f"Line {line} not found within ±{max_delta} lines of delivered window {win.evidence_id}.")


def actual_sink_node(c: CandidateFinding) -> dict[str, Any]:
    return next((n for n in reversed(c.ordered_nodes) if n.get("role") == "SINK"), c.ordered_nodes[-1])


def actual_source_node(c: CandidateFinding) -> dict[str, Any]:
    return next((n for n in c.ordered_nodes if n.get("role") == "SOURCE"), c.ordered_nodes[0])


# Backward-compatible underscore aliases
_extract_exact_line = extract_exact_line
_focal_node_expression = focal_node_expression
_resolve_grounded_line = resolve_grounded_line
_actual_sink_node = actual_sink_node
_actual_source_node = actual_source_node


def candidate_surface_bucket(c: CandidateFinding) -> str:
    """Classify a candidate into 6 orthogonal security-effect buckets (CWE-agnostic)."""
    eff_txt = f"{c.title} {c.effect_reason}".casefold()
    full_txt = f"{c.title} {c.security_property} {c.effect_reason}".casefold()

    # 1. Explicit Web / HTML / JS / CSS / JSONP / Sanitizer / Browser XSS effects (excluding backend XML/SQL/Deser)
    is_backend_db_xml = bool(re.search(r"\bsql(?:i|\s+injection|\s+query|\s+statement|\s+expression)?\b", full_txt)) or any(
        k in full_txt
        for k in (
            "xml injection", "database xml", "xxe", "external entity", "jndi", "ldap",
            "deserializ", "unmarshal", "snakeyaml", "readobject", "objectinputstream", "xmldecoder",
        )
    )
    if not is_backend_db_xml and any(
        k in full_txt
        for k in (
            "xss", "cross-site", "jsonp", "xssi", "text/javascript", "application/javascript",
            "html", "markup", "sanitiz", "ecmascript", "javascript:", "javascript ", "href",
            "escapehtml", "escapexml", "attribute-name", "attribute injection", "template-literal",
        )
    ):
        return "markup_web"

    # 2. Server-Side Network / URL Fetching / SSRF / Open Redirect
    is_explicit_ssrf = bool(re.search(r"\bredirect(?:s|ed|ing|ion)?\b", full_txt)) or any(
        k in full_txt
        for k in (
            "ssrf", "server-side request", "server-side url", "url access", "arbitrary url",
            "external url", "outbound http", "request forgery", "remote url", "url fetch",
            "fetch attacker", "private-network", "https redirect", "open redirect",
            "makes server-side requests",
        )
    )
    if is_explicit_ssrf and "path traversal" not in c.title.casefold():
        return "network_ssrf"

    if is_backend_db_xml:
        return "db_query_xml"

    # 3. Code / Script / Expression / OS Command Execution
    is_explicit_exec = bool(
        re.search(r"\b(?:script|scripts|groovy|spel|ognl|mvel|command|shell|executor)\b", eff_txt)
        and re.search(r"\b(?:execut|evaluat|eval|inject|compil|rce)\b", eff_txt)
    ) or any(
        k in eff_txt
        for k in (
            "scriptengine", "code execution", "command injection", "option injection",
            "argument injection", "expression injection", "bean validation", "message template",
        )
    )

    # 4. Filesystem / Archive / Local File / Classpath or Web-App Resource Read-Write-Traversal
    if not is_explicit_exec and (
        any(
            k in full_txt
            for k in (
                "path traversal", "path-containment", "path containment", "directory containment",
                "directory-path", "directory path", "parent path", "local file", "properties file",
                "xml file", "document read", "archive", "zip", "tar ", "symlink", "upload",
            )
        )
        or (
            bool(re.search(r"\b(?:file|files|properties|document|classpath|resource|resources|directory|path|paths)\b", full_txt))
            and bool(re.search(r"\b(?:read|reads|write|writes|overwrite|overwrites|load|loads|open|opens|expose|exposes|travers\w*|contain\w*|outside|escape|escapes)\b", full_txt))
            and "request dispatch" not in full_txt
        )
    ):
        return "filesystem"

    if is_explicit_exec or any(
        k in eff_txt
        for k in ("command", "shell", "spel", "ognl", "groovy", "scriptengine", "code execution", "rce")
    ):
        return "code_exec"

    if any(
        k in full_txt
        for k in ("auth", "permis", "privileg", "token", "session", "login", "credential", "access control", "acl", "role", "replay", "digest", "filter-chain", "protected")
    ):
        return "auth_policy"

    return "other_syntax"


_candidate_surface_bucket = candidate_surface_bucket


def is_sample_or_demo_candidate(c: CandidateFinding) -> bool:
    return any(
        bool(_SAMPLE_PATH_RE.search(str(n.get("repository_relative_path", ""))))
        for n in c.ordered_nodes
    )


def classify_boundary_plane(
    c: CandidateFinding,
    static_facts: dict[str, Any],
    *,
    drop_reason: str = "",
    has_non_sample_root: bool = True,
    is_server_app: bool = False,
    index: RepositoryIndex | None = None,
) -> str:
    """Qualitative Trust-Boundary Gate (`NON_VULN_DROPPED` | `CONTROL_PLANE` | `DATA_PLANE`)."""
    if has_non_sample_root and is_sample_or_demo_candidate(c):
        return "NON_VULN_DROPPED"
    if drop_reason in {"RAW_CAPABILITY_API", "SAMPLE_OR_DEMO"}:
        return "NON_VULN_DROPPED"
    if drop_reason == "TRUSTED_STATIC_CONFIG" and not (
        static_facts.get("entry_reachability_kind") == "REMOTE_ANNOTATED_HANDLER"
        and c.guard_verdict == "BYPASSED"
    ):
        return "CONTROL_PLANE"
    sinks_j = {
        str(n.get("repository_relative_path", ""))
        for n in c.ordered_nodes
        if n.get("role") == "SINK" and str(n.get("repository_relative_path", "")).endswith(".java")
    }
    if c.guard_verdict == "NO_GUARD" and sinks_j and all("/apt/" in f.replace("\\", "/") for f in sinks_j):
        return "CONTROL_PLANE"
    if not is_server_app and c.guard_verdict != "BYPASSED" and index is not None:
        s_mid = actual_source_node(c).get("entity_id")
        s_rec = index.methods.get(s_mid) if s_mid else None
        if s_rec and _LOCAL_UPLOAD_RE.match(s_rec.simple_name) and re.search(r"\b(?:Path|File)\b", s_rec.signature):
            return "CONTROL_PLANE"
    node_exprs = " ".join(str(n.get("expression", "")) for n in c.ordered_nodes[:2])
    blob = f"{c.title} {c.input_reason} {c.security_property} {c.effect_reason} {c.triage_cluster} {node_exprs}"
    if len(c.ordered_nodes) >= 2 and (
        _PASSIVE_CLIENT_TLS_RE.search(blob)
        or any(
            any(tok in str(n.get("repository_relative_path", "")) for tok in ("TrustManager", "SSLProtocolSocketFactory", "HostnameVerifier"))
            for n in c.ordered_nodes
        )
    ):
        return "CONTROL_PLANE"
    if not any(k in blob.casefold() for k in ("pom.xml", "fromxml", "xmldecoder", "saml")) and _STATIC_DESC_RE.search(blob):
        return "CONTROL_PLANE"
    # General Control-Plane Principle: non-remote framework policy/schema/mapping/descriptor XML or URL-include loaders
    reach_kind = str(static_facts.get("entry_reachability_kind") or "")
    surf_bk = str(static_facts.get("surface_bucket") or "") or candidate_surface_bucket(c)
    if (
        reach_kind != "REMOTE_ANNOTATED_HANDLER"
        and surf_bk in {"db_query_xml", "network_ssrf"}
        and not any(k in blob.casefold() for k in ("pom.xml", "fromxml", "xmldecoder", "snakeyaml", "yaml", "objectmapper", "responseparser", "jdbc:"))
    ):
        src_n = actual_source_node(c)
        src_fp = str(src_n.get("repository_relative_path", "")).rsplit("/", 1)[-1].removesuffix(".java")
        src_ex = str(src_n.get("expression", ""))
        if _FRAMEWORK_SETUP_CLS_RE.search(src_fp) or _FRAMEWORK_SETUP_CLS_RE.search(src_ex):
            if any(k in blob.casefold() for k in ("policy", "mapping", "wsdd", "descriptor", "dtd", "external entity", "resolveentity", "include")):
                return "CONTROL_PLANE"
    return "DATA_PLANE"


def evaluate_proof_obligations(
    candidate: CandidateFinding,
    judge_row: dict[str, Any],
    index: RepositoryIndex,
    graph: StaticGraph,
) -> tuple[bool, str | None, dict[str, str]]:
    """Evaluate 4 Mechanism-Adaptive Proof Obligations (`P1..P4`) monotonically."""
    raw_obs = judge_row.get("proof_obligations")
    normalized: dict[str, str] = {}

    if isinstance(raw_obs, dict) and raw_obs:
        for key in OBLIGATION_KEYS:
            val = raw_obs.get(key)
            if isinstance(val, dict):
                status = str(val.get("status") or "VERIFIED").strip().upper()
            elif isinstance(val, str):
                status = val.strip().upper()
            else:
                status = "VERIFIED"
            if status in {"REFUTED", "REJECTED", "FALSE", "FAILED"}:
                normalized[key] = "REFUTED"
            elif status in {"UNPROVEN", "INCONCLUSIVE", "UNKNOWN", "UNVERIFIED"}:
                normalized[key] = "UNPROVEN"
            else:
                normalized[key] = "VERIFIED"
    else:
        verdict_up = str(judge_row.get("verdict") or "").upper()
        default_st = "VERIFIED" if verdict_up == "CONFIRMED_VULN" else "REFUTED"
        normalized = {k: default_st for k in OBLIGATION_KEYS}

    failed_keys = [k for k, st in normalized.items() if st != "VERIFIED"]
    if failed_keys:
        return (
            False,
            f"Proof obligation falsified ({', '.join(f'{k}={normalized[k]}' for k in failed_keys)}).",
            normalized,
        )

    full_txt = f"{candidate.title} {candidate.security_property} {candidate.effect_reason}"
    path_classes = {
        _base_class_name(index.methods[n["entity_id"]].enclosing_type)
        for n in candidate.ordered_nodes
        if n.get("entity_id") in index.methods
    }

    is_demoted_business = bool(path_classes and path_classes <= graph.demoted_business_types)
    matches_domain_id = bool(_PURE_DOMAIN_ID_RE.search(full_txt))
    has_real_security_effect = bool(_SECURITY_SINK_EFFECT_RE.search(f"{candidate.title} {candidate.effect_reason}"))
    if (is_demoted_business or matches_domain_id) and not has_real_security_effect:
        normalized["P4_material_security_impact"] = "REFUTED"
        return (
            False,
            "Rejected by P4_material_security_impact: pure business-domain identifier/checksum format validation quirk without a security interpreter or authorization sink.",
            normalized,
        )

    if _PASSIVE_PS_EXPOSURE_RE.search(full_txt) and not _ACTIVE_CMD_OR_OPT_INJECTION_RE.search(full_txt):
        normalized["P4_material_security_impact"] = "REFUTED"
        return (
            False,
            "Rejected by P4_material_security_impact: passive local OS process-list argument visibility without command or CLI option injection.",
            normalized,
        )

    return True, None, normalized
