"""Bounded, read-only collection of likely Web output evidence."""

from __future__ import annotations

import os
import hashlib
import json
from pathlib import PurePosixPath
import re

from .resource_references import ViewScripts, children, descendants, local_path, resource_identity, text


_TEMPLATES = {".html", ".htm", ".ftl", ".jsp"}
_MAX_FILES = 128
_MAX_SCRIPTS = 4
_MAX_FIELDS = 3
_OUTPUT_WRITE = re.compile(
    r"\b(?:innerHTML|outerHTML|textContent|innerText)\s*=|\binsertAdjacentHTML\s*\(|"
    r"\.(?:html|text)\s*\("
)
_RENDER = re.compile(r"\b(?:render|mRender|columns|aoColumns|columnDefs)\s*:")
_CONSUMER = re.compile(_RENDER.pattern + r"|\$\{[A-Za-z_][\w.]*")
_ROUTE = re.compile(
    r"""(?:\bfetch\s*\(|\burl\s*:)\s*(?:[\w.$]+\s*\+\s*)?['"](/[/\w.-]+)['"]"""
)
_FIELD = re.compile(
    r"""(?:\b(?:data|mData|mDataProp|field)\s*:\s*['"]|\b(?:row|data|item|result|response)\s*\.)([A-Za-z_]\w*)"""
    r"|\$\{[A-Za-z_]\w*\.([A-Za-z_]\w*)"
)
_MAPPING = re.compile(
    r"""@(?:[\w.]+\.)?(?:Request|Get|Post|Put|Delete|Patch)Mapping\s*\(\s*(?:(?:path|value)\s*=\s*)?"(/?[\w/.-]*)"(?=\s*[,)]|\s*$)"""
)


def connection_options(proofs):
    """Turn existing source matches into questions, without asserting value flow."""
    options = {}
    for proof in proofs:
        if "resource_id" not in proof:
            continue
        if PurePosixPath(proof["file"]).suffix not in _TEMPLATES | {".js", ".mjs"}:
            continue
        for numbered in proof["source"].splitlines():
            number, separator, raw = numbered.partition(" | ")
            if not separator or not number.strip().isdigit():
                continue
            for pattern, kind in ((_FIELD, "FIELD_READ_OR_CONFIGURATION"),
                                  (_OUTPUT_WRITE, "OUTPUT_OPERATION"), (_RENDER, "RENDER_CONFIGURATION")):
                for match in pattern.finditer(raw):
                    expression = match[0] if kind == "FIELD_READ_OR_CONFIGURATION" or len(raw.strip()) > 500 else raw.strip()
                    anchor = {key: proof[key] for key in ("evidence_id", "resource_id", "file")}
                    anchor.update(line=int(number), expression=expression)
                    identity = (proof["file"], int(number), expression, kind)
                    key = "connection-" + hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:24]
                    options.setdefault(key, {
                        "connection_id": key, "kind": kind,
                        "value_anchor": anchor if kind == "FIELD_READ_OR_CONFIGURATION" else None,
                        "consumer_anchor": anchor if kind != "FIELD_READ_OR_CONFIGURATION" else None,
                        "open_connection": ("Which concrete value reaches this expression, through which configured "
                                            "consumer and transformations? Confirm each connection in source."),
                        "relation_basis": "TEXTUAL_HINT",
                    })
    return sorted(options.values(), key=lambda item: (
        (item["value_anchor"] or item["consumer_anchor"])["file"],
        (item["value_anchor"] or item["consumer_anchor"])["line"], item["connection_id"],
    ))


def _page_files(root, methods):
    bases = {"src/main"}
    for method in methods.values():
        parts = method.repository_relative_path.split("/")
        for index in range(len(parts) - 2):
            if parts[index:index + 3] == ["src", "main", "java"]:
                bases.add("/".join(parts[:index + 2]))
                break
    inspected = 0
    for base in sorted(bases):
        for suffix in ("resources/templates", "webapp", "resources/static", "resources/public",
                       "resources/META-INF/resources"):
            folder = root / base / suffix
            if not folder.is_dir() or folder.resolve() != folder:
                continue
            for directory, dirs, files in os.walk(folder):
                dirs[:] = sorted(name for name in dirs if not (root / directory / name).is_symlink())
                for name in sorted(files):
                    inspected += 1
                    if inspected > _MAX_FILES:
                        return
                    path = (root / directory / name).relative_to(root).as_posix()
                    if PurePosixPath(path).suffix.lower() in _TEMPLATES and local_path(root, path):
                        yield base, path


def _script_path(root, base, page, src):
    if not src:
        return None
    for prefix in ("${request.contextPath}", "${pageContext.request.contextPath}"):
        src = src.removeprefix(prefix)
    if not re.fullmatch(r"/?[\w.-]+(?:/[\w.-]+)*", src) or ".." in PurePosixPath(src).parts:
        return None
    if PurePosixPath(src).suffix.lower() not in {".js", ".mjs"}:
        return None
    if src.startswith("/"):
        suffix = src.lstrip("/")
        paths = [f"{base}/{folder}/{suffix}" for folder in
                 ("resources/static", "resources/public", "resources/META-INF/resources", "webapp", "resources")]
    else:
        paths = [f"{PurePosixPath(page).parent}/{src}"]
    candidates = [path for path in paths if local_path(root, path)]
    return candidates[0] if len(candidates) == 1 else None


def _pages(references, methods):
    for base, page in _page_files(references.root, methods):
        try:
            raw = references.file(page)[0].decode("utf-8")
            parser = ViewScripts()
            parser.feed(re.sub(r"<#--.*?-->", lambda m: "\n" * m[0].count("\n"), raw, flags=re.S))
        except (ValueError, OSError, UnicodeError):
            continue
        scripts = {}
        local_scripts = sorted(parser.references[:16], key=lambda ref: ".min." in (ref[2] or ""))
        for line, _, src in local_scripts:
            path = _script_path(references.root, base, page, src)
            if path and path not in scripts:
                try:
                    script = references.file(path)[0].decode("utf-8")
                except (ValueError, OSError, UnicodeError):
                    continue
                scripts[path] = (line, script)
                if len(scripts) == _MAX_SCRIPTS:
                    break
        signals = [raw, *(script for _, script in scripts.values())]
        score = sum(weight for pattern, weight in (
            (_OUTPUT_WRITE, 6), (_ROUTE, 3), (_FIELD, 2), (_CONSUMER, 1),
        ) if any(pattern.search(s) for s in signals))
        if score:
            yield score, page, raw, scripts


def _anchor(raw, match):
    return raw.count("\n", 0, match.start()) + 1


def _route_methods(runner, references, route):
    leaf = route.rstrip("/").rsplit("/", 1)[-1]
    hits = runner.tools.search_code(leaf, file_glob="*.java", max_hits=24, case_sensitive=True)
    candidates = set()
    for file in sorted({hit["location"]["repository_relative_path"] for hit in hits}):
        try:
            tree = references.parser.parse(references.file(file)[0])
        except (ValueError, OSError, UnicodeError):
            continue
        if tree.root_node.has_error:
            continue
        for owner in descendants(tree.root_node):
            if owner.type not in {"class_declaration", "record_declaration"}:
                continue
            class_modifiers = text(next(iter(children(owner, {"modifiers"})), None))
            prefixes = _MAPPING.findall(class_modifiers)
            if len(prefixes) > 1 or (not prefixes and "Mapping" in class_modifiers):
                continue
            prefix = prefixes[0] if prefixes else ""
            for node in children(owner.child_by_field_name("body"), {"method_declaration"}):
                modifiers = text(next(iter(children(node, {"modifiers"})), None))
                mapped = _MAPPING.findall(modifiers)
                if len(mapped) == 1 and "/" + "/".join(
                    part.strip("/") for part in (prefix, mapped[0]) if part.strip("/")
                ) == route:
                    first = node.start_point.row + 1
                    last = node.end_point.row + 1
                    candidates.update(m.entity_id for m in runner.methods.values()
                                      if m.repository_relative_path == file
                                      and m.start_line == first and m.end_line == last)
    return sorted(candidates)


def resource_followups(references, proofs, files):
    """Offer bounded unseen consumer windows in already resolved local resources."""
    offered = []
    for file in files:
        raw, lines, file_hash = references.file(file)
        content = raw.decode("utf-8")
        for pattern, purpose in ((_OUTPUT_WRITE, "Output operation"), (_RENDER, "Rendering callback"),
                                 (_FIELD, "Consumed field"), (_ROUTE, "Interface reference")):
            for match in list(pattern.finditer(content))[:6]:
                line = _anchor(content, match)
                first, last = max(1, line - 4), min(len(lines), line + 30)
                if any(p["file"] == file and p["start_line"] <= line <= p["end_line"] for p in proofs):
                    continue
                if any(p["file"] == file and p["start_line"] <= line <= p["end_line"] for p in offered):
                    continue
                offered.append({"resource_id": resource_identity(file, file_hash), "file": file,
                                "start_line": first, "end_line": last,
                                "control": f"{purpose} at line {line}. Check the actual output context."})
                if len(offered) == 8:
                    return offered
    return offered


def web_output_packets(runner, references, *, maximum=2, only_page=None):
    """Yield exact windows and reference hints. No dynamic data-flow claims."""
    ranked = sorted(_pages(references, runner.methods), key=lambda page: (-page[0], page[1]))
    if only_page is not None:
        ranked = [item for item in ranked if item[1] == only_page]
    for _, page, raw, scripts in ranked[:maximum]:
        ranges, relations, java = [], [], {}

        def resource_window(file, content, line):
            bounds = (file, max(1, line - 3), min(len(content.splitlines()), line + 12))
            if bounds[1] <= bounds[2] and bounds not in ranges:
                ranges.append(bounds)

        page_match = _OUTPUT_WRITE.search(raw) or _ROUTE.search(raw) or _CONSUMER.search(raw) or _FIELD.search(raw)
        resource_window(page, raw, _anchor(raw, page_match) if page_match else next(
            line for line, script in scripts.values()
            if any(p.search(script) for p in (_OUTPUT_WRITE, _ROUTE, _CONSUMER, _FIELD))
        ))
        checked_routes, checked_fields = set(), set()
        ordered_scripts = sorted(scripts, key=lambda p: (
            not bool(_ROUTE.search(scripts[p][1]) and _FIELD.search(scripts[p][1])),
            ".min." in p, p,
        ))
        for file, content in [*((p, scripts[p][1]) for p in ordered_scripts), (page, raw)]:
            consumer = _OUTPUT_WRITE.search(content) or _CONSUMER.search(content)
            script_anchor = consumer or _ROUTE.search(content) or _FIELD.search(content)
            if file != page and script_anchor:
                line = scripts[file][0]
                resource_window(page, raw, line)
                relations.append({"kind": "SCRIPT_SRC", "from_file": page, "from_line": line,
                                  "to_file": file, "to_line": _anchor(content, script_anchor),
                                  "scope": "STATIC_REFERENCE"})
            if consumer:
                resource_window(file, content, _anchor(content, consumer))
            for route_match in _ROUTE.finditer(content):
                route = route_match[1]
                if route in checked_routes or len(checked_routes) >= 2:
                    continue
                checked_routes.add(route)
                line = _anchor(content, route_match)
                resource_window(file, content, line)
                targets = _route_methods(runner, references, route)
                row = {"kind": "ROUTE_LITERAL_MATCH", "from_file": file, "from_line": line, "literal": route,
                       "status": "RESOLVED" if len(targets) == 1 else "UNKNOWN", "scope": "STATIC_REFERENCE"}
                if len(targets) == 1:
                    method = runner.methods[targets[0]]
                    java[method.entity_id] = (method, method.start_line)
                    row.update(to_file=method.repository_relative_path, to_line=method.start_line,
                               method_id=method.entity_id)
                relations.append(row)
            for field_match in _FIELD.finditer(content):
                field = field_match[1] or field_match[2]
                if field in checked_fields or len(checked_fields) >= _MAX_FIELDS or len(field) > 80:
                    continue
                checked_fields.add(field)
                line = _anchor(content, field_match)
                resource_window(file, content, line)
                relation = {"kind": "FIELD_NAME_MATCH", "from_file": file, "from_line": line,
                            "field": field, "scope": "TEXTUAL_HINT"}
                relations.append(relation)
                property_name = re.escape(field[0].upper() + field[1:])
                name = re.compile(rf"\b(?:(?:get|set|is)({property_name})|({re.escape(field)}))\b")
                for hit in runner.tools.search_code(field, file_glob="*.java", max_hits=12):
                    location = hit["location"]
                    path, at = location["repository_relative_path"], location["line"]
                    try:
                        source_line = references.file(path)[1][at - 1]
                    except (ValueError, OSError, IndexError):
                        continue
                    column = location["column"] - 1
                    if not any(column in {m.start(), m.start(1)} for m in name.finditer(source_line)):
                        continue
                    possible = [m for m in runner.methods.values()
                                if m.repository_relative_path == path and m.start_line <= at <= m.end_line]
                    if len(possible) != 1 or len(java) >= 5:
                        continue
                    method = possible[0]
                    java.setdefault((method.entity_id, at), (method, at))
                    relation.update(to_file=path, to_line=at)
                    break
        remaining = runner.tool_limit - runner.tool_calls
        if remaining <= 0:
            return
        packet = references.build([], methods=runner.methods, window_limit=min(8, remaining),
                                  resource_ranges=ranges, package_bytes=9_000, window_bytes=3_000)
        runner.tool_calls += len(packet["window_reads"])
        if not packet["source_evidence"] or packet["source_evidence"][0]["file"] != page:
            continue
        java_proofs = []
        for method, at in list(java.values())[:5]:
            if runner.tool_calls >= runner.tool_limit:
                break
            start = max(method.start_line, at - 4)
            java_proofs.append(runner.read(method.entity_id, start, min(start + 39, method.end_line)))
        linked = references.build(java_proofs, methods=runner.methods,
                                  window_limit=min(4, runner.tool_limit - runner.tool_calls),
                                  package_bytes=5_000, window_bytes=3_000, include_views=False)
        runner.tool_calls += len(linked["window_reads"])
        proofs = list({p["evidence_id"]: p for p in (
            *packet["source_evidence"], *java_proofs, *linked["source_evidence"]
        )}.values())
        for link in relations:
            for side in ("from", "to"):
                proof = next((p for p in proofs if p["file"] == link.get(f"{side}_file")
                              and p["start_line"] <= link.get(f"{side}_line", 0) <= p["end_line"]), None)
                if proof:
                    link[f"{side}_evidence_id"] = proof["evidence_id"]
            link["status"] = ("RESOLVED" if "from_evidence_id" in link and "to_evidence_id" in link
                              else "UNKNOWN")
        yield (proofs, [*relations, *linked["relations"]], [*packet["truncations"], *linked["truncations"]],
               resource_followups(references, proofs, ordered_scripts))
