"""Tree-sitter Java repository indexer, CWE-agnostic surface scorer, and safe reader."""
from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
from pathlib import Path, PurePosixPath
import re
import threading
from typing import Any

from .models import MethodRecord, SourceWindow, sha256_obj

DECLARATIONS = {
    "class_declaration",
    "interface_declaration",
    "enum_declaration",
    "record_declaration",
    "annotation_type_declaration",
}
METHODS = {"method_declaration", "constructor_declaration", "compact_constructor_declaration"}
RESOURCE_EXTS = {".xml", ".ftl", ".html", ".htm", ".jsp", ".jspx", ".js", ".mjs", ".yml", ".yaml", ".properties", ".vm", ".thymeleaf", ".tld", ".ini", ".conf", ".wsdd"}

# Broad, CWE-agnostic security surface domains (NOT restricted to any CWE list).
# Used ONLY for initial triage prioritization, never for vulnerability verdicts.
ENTRY_ANNOTATIONS = re.compile(
    r"@(?:RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|"
    r"Path|GET|POST|PUT|DELETE|WebServlet|WebFilter|MessageMapping|JmsListener|KafkaListener|"
    r"RabbitListener|RestController|Controller|Endpoint|Operation|Scheduled)\b",
    re.I,
)
ENTRY_METHOD_NAMES = re.compile(
    r"^(?:do(?:Get|Post|Put|Delete|Head|Options|StartTag|EndTag|Tag)|service|handle|filter|doFilter|"
    r"processRequest|onMessage|receive|accept|execute|process|run|main|resolve|parse|"
    r"render|clean|sanitize|scan|validate|interpolat|lookup|decode|deserialize)",
    re.I,
)
SENSITIVE_API_DOMAINS: dict[str, re.Pattern[str]] = {
    "filesystem_archive": re.compile(
        r"(?:File(?:Input|Output)?Stream|RandomAccessFile|Paths?\.get|Files\.|"
        r"getCanonical(?:Path|File)|normalize|toRealPath|resolve|createTemp|extract|unpack|"
        r"createRelative|getResource|Zip(?:InputStream|Entry|File)|TarArchive|ArchiveEntry|"
        r"mkdir|delete|copy|move|newInputStream|newOutputStream)",
        re.I,
    ),
    "process_os": re.compile(
        r"(?:Runtime\.getRuntime|\.exec\b|ProcessBuilder|Commandline|CommandLine|Launcher|"
        r"ArgumentListBuilder|ProcStarter|CliBuilder|addQuoted|addKeyValuePair|"
        r"startProcess|createProcess|spawn|\bshell\b|\bbash\b|/bin/sh|cmd\.exe)",
        re.I,
    ),
    "web_output_markup": re.compile(
        r"(?:getWriter|getOutputStream|PrintWriter|ServletOutputStream|sendRedirect|"
        r"ModelAndView|ResponseEntity|MediaType\.TEXT_HTML|Response\.ok|ResponseBuilder|UriBuilder|"
        r"escape|encode|sanitize|Escaper|Appendable|Policy|PolicyFactory|Safelist|Whitelist|Cleaner|parseBodyFragment|"
        r"createResponse|FreeMarker|Mustache|"
        r"render|innerHTML|html|script|template|xss|getParameter|getHeader|getQuery|getRequestURI)",
        re.I,
    ),
    "code_expr_deser": re.compile(
        r"(?:ScriptEngine|\.eval\b|evaluate|parseExpression|SpelExpression|StandardEvaluationContext|"
        r"TEMPLATE_EXPRESSION|TemplateParserContext|Ognl|MVEL|Groovy|"
        r"ExpressionEvaluator|ValueExpression|MethodExpression|"
        r"ObjectInputStream|readObject|XMLDecoder|XStream|Yaml|ObjectMapper|enableDefaultTyping|"
        r"fromXML|parseXML|readXML|unmarshal|"
        r"Class\.forName|loadClass|defineClass|URLClassLoader|Method\.invoke|"
        r"InitialContext|DirContext|LdapContext|javax\.naming|jndi|UnicastRemoteObject|"
        r"interpolat|buildConstraintViolationWithTemplate|ConstraintValidator)",
        re.I,
    ),
    "database_query": re.compile(
        r"(?:createStatement|prepareStatement|prepareCall|executeQuery|executeUpdate|executeBatch|"
        r"createQuery|createNativeQuery|JdbcTemplate|DriverManager|getConnection|Statement|jdbc)",
        re.I,
    ),
    "network_xml": re.compile(
        r"(?:openConnection|openStream|HttpURLConnection|HttpClient|RestTemplate|WebClient|Socket|"
        r"DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory|"
        r"Unmarshaller|JAXB|SAXBuilder|SAXReader|setFeature|ServerSocket|DatagramSocket)",
        re.I,
    ),
    "security_guard_boundary": re.compile(
        r"(?:isInvalid[A-Z]\w*|isValid\w*|is(?:Attribute|Path|Url|Uri|Host|Class|Method|Origin|Redirect)?Allowed|"
        r"isSafe\w*|check(?:Path|Permission|Access|Auth|Token|Host|Url|Uri|Class)|"
        r"verify(?:Redirect|Url|Uri|Origin|Host|Token|Path)\w*|validate(?:Redirect|Url|Uri|Origin|Host|Path)\w*|"
        r"allowlist|whitelist|blacklist|sanitize\w*|normalize\b\w*|canonicalize\b\w*|"
        r"pathsMatch\b|removeSemicolon\w*|decodeRequestString\b|getPathWithin\w*|getRequestUri\b)",
        re.I,
    ),
    "auth_crypto_config": re.compile(
        r"(?:SecurityContext|Authentication|Authorization|hasRole|hasAuthority|checkPermission|"
        r"isAllowed|isAuthorized|TrustManager|HostnameVerifier|SSLContext|Cipher\.getInstance|"
        r"MessageDigest|SecretKey|Jwt|Signature|SecureRandom|java\.util\.Random)",
        re.I,
    ),
}

EXTERNAL_PARAM_TYPES = re.compile(
    r"(?:String|CharSequence|Path|File|URI|URL|InputStream|Reader|byte\[\]|Object|Map|List|"
    r"ServletRequest|ServletResponse|FilterChain|HttpServletRequest|ServerHttpRequest|WebRequest|"
    r"HttpExchange|ContainerRequestContext|UriInfo|HttpHeaders|MultipartFile|ArchiveEntry|ZipEntry|"
    r"Attributes|Properties)",
    re.I,
)
SECURITY_CORE_TYPE_HINTS = re.compile(
    r"(?:Filter|Interceptor|Valve|Realm|Authenticator|Scanner|Sanitizer|Validator|Resolver|Command|"
    r"Shell|Launcher|Parser|Printer|Interpolator|Substitutor|Policy|Security|Controller|Endpoint|"
    r"Servlet|Tenant|Archiver|Extractor|Processor|RequestHandler|ServiceFactory|Decoder|"
    r"Deserializer|Serializer|Notifier|Redirect|ResourceRepository|Escaper|Template|OAuth|Saml|Broker)",
    re.I,
)
RESOURCE_SINK_PATTERNS = re.compile(
    r"(?:innerHTML|outerHTML|document\.write|eval\s*\(|dangerouslySetInnerHTML|"
    r"\$\{[^}]+\}|<%=|<\s*script\b|th:utext|v-html|\.\s*html\s*\(|\.\s*append\s*\(|"
    r"escapeXml\s*=\s*['\"]false['\"])",
    re.I,
)


def _is_minified_resource(rel_path: str, text: str) -> bool:
    """Detect bundled/minified third-party JS/CSS assets using generic structural metrics."""
    low = rel_path.casefold()
    if low.endswith((".min.js", ".min.css", ".bundle.js")):
        return True
    if len(text) > 4096:
        lines = text.splitlines() or [text]
        if (len(text) / max(1, len(lines))) > 280:
            return True
    return False


def is_test_path(rel_path: str) -> bool:
    parts = rel_path.casefold().split("/")
    stem = parts[-1].removesuffix(".java")
    non_prod_dirs = {
        "test", "tests", "testing", "testsuite", "testsuites", "test-suite", "test-utils",
        "test-framework", "testfixtures", "integration-tests", "buildsrc", "build-logic",
        "jmh", "benchmark", "benchmarks", "samples", "examples", "demos",
    }
    return (
        bool(non_prod_dirs & set(parts[:-1]))
        or stem.endswith(("test", "tests", "it", "spec"))
        or any(part.endswith(("-testsuite", "-sample", "-samples", "-example", "-examples", "-demos")) for part in parts[:-1])
        or any(marker in part for part in parts for marker in ("testcase", "mock", "fixture"))
    )


def strip_cve_ids(text: str) -> str:
    """Prevent accidental advisory ID leakage from comments into model context."""
    return re.sub(r"CVE-\d{4}-\d+", "[advisory-redacted]", text, flags=re.I)


def _compact(text: str) -> str:
    return re.sub(r"\s+", "", text)


def _is_constant_expr(node: Any) -> bool:
    t = node.type
    if t.endswith("_literal") or t in {"true", "false", "null_literal", "class_literal"}:
        return True
    if t in {"parenthesized_expression", "array_initializer"}:
        return all(_is_constant_expr(c) for c in node.named_children if not c.is_extra)
    if t == "cast_expression":
        val = node.child_by_field_name("value")
        return val is not None and _is_constant_expr(val)
    if t == "binary_expression":
        op = node.child_by_field_name("operator")
        return op is not None and op.type == "+" and all(
            _is_constant_expr(c) for c in node.named_children if not c.is_extra
        )
    return False


class RepositoryIndex:
    """AST-backed Java repository index + safe source & resource reader."""

    def __init__(self, root: Path) -> None:
        from tree_sitter import Language, Parser
        import tree_sitter_java

        self.root = Path(root).resolve()
        self._java_lang = Language(tree_sitter_java.language())
        self.parser = Parser(self._java_lang)
        self._lock = threading.RLock()
        self._tls = threading.local()
        self.methods: dict[str, MethodRecord] = {}
        self.production_methods: dict[str, MethodRecord] = {}
        self.by_file: dict[str, list[MethodRecord]] = defaultdict(list)
        self.file_lines: dict[str, list[str]] = {}
        self.file_hashes: dict[str, str] = {}
        self.type_parents: dict[str, list[str]] = {}
        self.imports_by_file: dict[str, list[str]] = {}
        self.resource_files: list[str] = []
        self.descriptor_referenced_types: set[str] = set()
        self.parse_errors: list[str] = []
        self.evidence: dict[str, SourceWindow] = {}
        self.tool_calls = 0
        self.read_failures = 0

        self._index_repository()

    def get_parser(self) -> Any:
        """Return a thread-local Tree-sitter Java parser so concurrent workers never share C state."""
        p = getattr(self._tls, "parser", None)
        if p is None:
            from tree_sitter import Parser

            p = Parser(self._java_lang)
            self._tls.parser = p
        return p

    def _index_repository(self) -> None:
        java_files: list[Path] = []
        for path in sorted(self.root.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(self.root).as_posix()
            if any(part.startswith(".") or part in {"target", "build", "node_modules", ".git"} for part in rel.split("/")):
                continue
            if path.suffix == ".java":
                java_files.append(path)
            elif (path.suffix.lower() in RESOURCE_EXTS or "META-INF/services/" in rel) and not is_test_path(rel):
                try:
                    if path.stat().st_size <= 512 * 1024:
                        self.resource_files.append(rel)
                except OSError:
                    pass

        for path in java_files:
            rel = path.relative_to(self.root).as_posix()
            try:
                raw = path.read_bytes()
            except OSError:
                continue
            self.file_hashes[rel] = hashlib.sha256(raw).hexdigest()
            text = raw.decode("utf-8", errors="replace")
            self.file_lines[rel] = text.splitlines()
            tree = self.parser.parse(raw)
            if tree.root_node.has_error:
                self.parse_errors.append(rel)
            package = ""
            imports: list[str] = []
            for child in tree.root_node.named_children:
                if child.type == "package_declaration":
                    package = child.text.decode("utf-8", errors="replace").removeprefix("package").strip().rstrip(";").strip()
                elif child.type == "import_declaration":
                    imp = child.text.decode("utf-8", errors="replace").removeprefix("import").strip().rstrip(";").strip()
                    imports.append(imp)
            self.imports_by_file[rel] = imports
            self._visit(tree.root_node, rel, package, imports, owner=None, current_method=None)

        for mid, rec in self.methods.items():
            self._compute_surface_score(rec)
            if not rec.is_test:
                self.production_methods[mid] = rec

        prod_types = {rec.enclosing_type for rec in self.production_methods.values() if rec.enclosing_type}
        if prod_types and self.resource_files:
            res_tokens: set[str] = set()
            res_qnames: set[str] = set()
            tok_pat = re.compile(r"[A-Za-z_][A-Za-z0-9_$]{5,}")
            qn_pat = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_$]+)+")
            for r_rel in self.resource_files:
                r_path = self.root / r_rel
                try:
                    if r_path.stat().st_size > 256 * 1024:
                        continue
                    r_txt = r_path.read_bytes().decode("utf-8", errors="replace")
                except OSError:
                    continue
                res_tokens.update(tok_pat.findall(r_txt))
                res_qnames.update(qn_pat.findall(r_txt))
            for enc in prod_types:
                simple = enc.rsplit(".", 1)[-1].split("$", 1)[0]
                if enc in res_qnames or (len(simple) >= 6 and simple in res_tokens):
                    self.descriptor_referenced_types.add(enc)
                    self.descriptor_referenced_types.add(simple)

    def _visit(
        self,
        node: Any,
        rel: str,
        package: str,
        imports: list[str],
        owner: str | None,
        current_method: MethodRecord | None,
    ) -> None:
        is_anon = (
            node.type == "class_body"
            and node.parent is not None
            and node.parent.type in {"object_creation_expression", "enum_constant"}
        )
        if node.type in DECLARATIONS or is_anon:
            name_node = node.child_by_field_name("name")
            name = (
                name_node.text.decode("utf-8", errors="replace")
                if name_node is not None
                else f"$anon@{node.start_point.row + 1}"
            )
            if current_method is not None and not is_anon:
                name += f"$local@{node.start_point.row + 1}"
            qualified = ".".join(p for p in (owner or package, name) if p)
            parents: list[str] = []
            for child in node.named_children:
                if child.type in {"superclass", "super_interfaces", "extends_interfaces"}:
                    t = re.sub(r"^(?:extends|implements)\s+", "", child.text.decode("utf-8", errors="replace")).strip()
                    parents.extend(x.strip() for x in t.split(",") if x.strip())
            if is_anon and node.parent.type == "object_creation_expression":
                typ = node.parent.child_by_field_name("type")
                if typ is not None:
                    parents.append(typ.text.decode("utf-8", errors="replace"))
            self.type_parents[qualified] = parents
            owner = qualified
            current_method = None

        if node.type in METHODS:
            name_node = node.child_by_field_name("name")
            if name_node is None:
                return
            name = name_node.text.decode("utf-8", errors="replace")
            params_node = node.child_by_field_name("parameters")
            params: list[str] = []
            if params_node is not None:
                for p in params_node.named_children:
                    if p.type not in {"formal_parameter", "spread_parameter", "receiver_parameter"}:
                        continue
                    typ = p.child_by_field_name("type")
                    if typ is None:
                        typ = next(
                            (x for x in p.named_children if x.type not in {"modifiers", "variable_declarator", "identifier"}),
                            None,
                        )
                    pt = _compact(typ.text.decode("utf-8", errors="replace")) if typ is not None else "?"
                    if p.type == "spread_parameter":
                        pt += "..."
                    params.append(pt)
            signature = f"{name}({','.join(params)})"
            mod_text = " ".join(
                c.text.decode("utf-8", errors="replace")
                for c in node.named_children
                if c.type == "modifiers"
            )
            annotations = re.findall(r"@[A-Za-z_][\w.]*(?:\([^)]*\))?", mod_text)
            modifiers = [tok for tok in mod_text.split() if not tok.startswith("@")]
            ret_node = node.child_by_field_name("type")
            ret_type = ret_node.text.decode("utf-8", errors="replace") if ret_node is not None else (owner or "")
            qname = f"{owner}.{name}" if owner else name
            start_line = node.start_point.row + 1
            end_line = node.end_point.row + 1
            mid = "m-" + sha256_obj([rel, qname, signature, start_line, node.start_byte])[:16]
            rec = MethodRecord(
                method_id=mid,
                file=rel,
                enclosing_type=owner or "",
                simple_name=name,
                qualified_name=qname,
                signature=signature,
                kind="METHOD" if node.type == "method_declaration" else "CONSTRUCTOR",
                start_line=start_line,
                end_line=end_line,
                return_type=ret_type,
                modifiers=modifiers,
                annotations=annotations,
                parameters=params,
                imports=imports,
                is_test=is_test_path(rel),
            )
            self.methods[mid] = rec
            self.by_file[rel].append(rec)
            current_method = rec

        if node.type in {"method_invocation", "object_creation_expression"} and current_method is not None:
            cname_node = node.child_by_field_name("name") or node.child_by_field_name("type")
            recv_node = node.child_by_field_name("object")
            args_node = node.child_by_field_name("arguments")
            arg_nodes = list(args_node.named_children) if args_node is not None else []
            dyn_args = sum(not _is_constant_expr(a) for a in arg_nodes)
            current_method.calls.append(
                {
                    "name": cname_node.text.decode("utf-8", errors="replace") if cname_node is not None else "",
                    "receiver": recv_node.text.decode("utf-8", errors="replace")[:80] if recv_node is not None else "",
                    "arity": len(arg_nodes),
                    "dynamic_args": dyn_args,
                    "line": node.start_point.row + 1,
                }
            )

        for child in node.named_children:
            self._visit(child, rel, package, imports, owner, current_method)

    def _compute_surface_score(self, rec: MethodRecord) -> None:
        # Exclude pure Object boilerplate methods from security surface prioritization
        if rec.simple_name in {"toString", "hashCode", "equals", "compareTo"}:
            rec.surface_score = 0.0
            rec.surface_tags = []
            return
        lines = self.file_lines.get(rec.file, [])
        body = "\n".join(lines[rec.start_line - 1 : min(rec.end_line, rec.start_line + 200)])
        score = 0.0
        tags: list[str] = []

        # 1. External / public entry surface
        ann_joined = " ".join(rec.annotations)
        if ENTRY_ANNOTATIONS.search(ann_joined):
            score += 6.0
            tags.append("web_or_framework_entry")
        if "public" in rec.modifiers:
            score += 1.5
            if any(EXTERNAL_PARAM_TYPES.search(p) for p in rec.parameters):
                score += 2.0
                tags.append("public_external_param")
        elif "protected" in rec.modifiers and SECURITY_CORE_TYPE_HINTS.search(rec.enclosing_type):
            if any(EXTERNAL_PARAM_TYPES.search(p) for p in rec.parameters):
                score += 2.5
                tags.append("public_external_param")
        if ENTRY_METHOD_NAMES.match(rec.simple_name):
            score += 2.0

        # 2. Broad domain-level security operations (CWE-agnostic)
        dyn_calls = [c for c in rec.calls if c["dynamic_args"] > 0 or c["receiver"]]
        call_blob = " ".join(f"{c['receiver']}.{c['name']}" for c in dyn_calls)
        combined = body + "\n" + call_blob
        for domain, pattern in SENSITIVE_API_DOMAINS.items():
            hits = set(m.group(0).casefold() for m in pattern.finditer(combined))
            if hits:
                # Dynamic calls weigh more than mere comments/text
                call_hits = sum(bool(pattern.search(f"{c['receiver']}.{c['name']}")) for c in dyn_calls)
                score += min(len(hits), 4) * 1.5 + min(call_hits, 3) * 2.5
                tags.append(domain)

        # 3. Security-critical core class signal & non-trivial body bonus
        if SECURITY_CORE_TYPE_HINTS.search(rec.enclosing_type):
            score += 2.0
        length = rec.end_line - rec.start_line + 1
        if 4 <= length <= 180 and len(rec.calls) >= 2:
            score += 1.5
        elif length <= 3 and len(rec.calls) == 0:
            score -= 3.0

        rec.surface_score = round(score, 2)
        rec.surface_tags = sorted(set(tags))

    def source_hash(self) -> str:
        return sha256_obj(sorted(self.file_hashes.items()))

    def method_at(self, rel_path: str, line: int) -> list[MethodRecord]:
        hits = [m for m in self.by_file.get(rel_path, []) if m.start_line <= line <= m.end_line]
        # Prefer innermost method
        return [
            m
            for m in hits
            if not any(
                m.start_line <= other.start_line
                and other.end_line <= m.end_line
                and (other.start_line, other.end_line) != (m.start_line, m.end_line)
                for other in hits
            )
        ]

    def resolve_method(self, query: str, *, file: str | None = None, line: int | None = None) -> list[MethodRecord]:
        if query in self.methods:
            return [self.methods[query]]
        if file and isinstance(line, int):
            hits = self.method_at(file, line)
            return [m for m in hits if not m.is_test] or hits
        q = _compact(str(query)).replace("#", ".").replace("$", ".")
        name, sep, sig_rest = q.partition("(")
        type_part, _, short = name.rpartition(".")
        short = short or name
        pool = list(self.production_methods.values()) or list(self.methods.values())
        hits = [
            m
            for m in pool
            if m.simple_name == short
            and (
                not type_part
                or m.enclosing_type.replace("$", ".") == type_part
                or m.enclosing_type.replace("$", ".").endswith("." + type_part)
            )
        ]
        if sep:
            wanted = sig_rest.rstrip(")")
            exact = [m for m in hits if _compact(m.signature).partition("(")[2].rstrip(")") == wanted]
            if exact:
                hits = exact
        if file:
            hits = [m for m in hits if m.file == file]
        return sorted(hits, key=lambda m: (m.file, m.start_line, m.signature))

    def read_method(self, method_id: str, start_line: int | None = None, end_line: int | None = None) -> SourceWindow:
        rec = self.methods.get(method_id)
        if rec is None:
            with self._lock:
                self.read_failures += 1
            raise ValueError(f"Unknown method_id: {method_id}")
        lines = self.file_lines[rec.file]
        first = rec.start_line if start_line is None else max(rec.start_line, start_line)
        last = min(rec.end_line, first + 239) if end_line is None else min(rec.end_line, end_line, first + 239)
        if first > last or first < 1 or last > len(lines):
            with self._lock:
                self.read_failures += 1
            raise ValueError(f"Invalid line range [{start_line}, {end_line}] for method [{rec.start_line}, {rec.end_line}].")
        key = ("JAVA_METHOD", method_id, first, last)
        eid = "src-" + sha256_obj(key)[:12]
        with self._lock:
            if eid in self.evidence:
                return self.evidence[eid]
            self.tool_calls += 1
        numbered = [f"{n:>5} | {lines[n - 1]}" for n in range(first, last + 1)]
        text = strip_cve_ids("\n".join(numbered))
        win = SourceWindow(
            evidence_id=eid,
            kind="JAVA_METHOD",
            file=rec.file,
            start_line=first,
            end_line=last,
            source=text,
            content_sha256=sha256_obj(numbered),
            method_id=method_id,
            file_sha256=self.file_hashes.get(rec.file),
        )
        with self._lock:
            self.evidence[eid] = win
        return win

    def read_file_window(self, rel_path: str, start_line: int = 1, end_line: int | None = None) -> SourceWindow:
        """Read any production Java source file range (up to 220 lines) to inspect fields, class wiring, or full methods."""
        norm = rel_path.replace("\\", "/").lstrip("/")
        if norm not in self.file_lines:
            # Allow suffix match if unambiguous
            matches = [f for f in self.file_lines if not is_test_path(f) and (f == norm or f.endswith("/" + norm))]
            if len(matches) == 1:
                norm = matches[0]
            else:
                with self._lock:
                    self.read_failures += 1
                raise ValueError(f"Java file not found or ambiguous: {rel_path}")
        lines = self.file_lines[norm]
        first = max(1, int(start_line))
        last = min(len(lines), first + 219) if end_line is None else min(len(lines), int(end_line), first + 219)
        if first > last or first > len(lines):
            with self._lock:
                self.read_failures += 1
            raise ValueError(f"Invalid line range [{start_line}, {end_line}] for {norm} (1..{len(lines)}).")
        # Bind method_id if the midpoint or entire window lies inside one method
        mid_line = (first + last) // 2
        owners = self.method_at(norm, mid_line)
        bound_mid = owners[0].method_id if len(owners) == 1 and owners[0].start_line <= first and last <= owners[0].end_line else None
        key = ("JAVA_FILE", norm, first, last)
        eid = "src-" + sha256_obj(key)[:12]
        with self._lock:
            if eid in self.evidence:
                return self.evidence[eid]
            self.tool_calls += 1
        numbered = [f"{n:>5} | {lines[n - 1]}" for n in range(first, last + 1)]
        win = SourceWindow(
            evidence_id=eid,
            kind="JAVA_METHOD",
            file=norm,
            start_line=first,
            end_line=last,
            source=strip_cve_ids("\n".join(numbered)),
            content_sha256=sha256_obj(numbered),
            method_id=bound_mid,
            file_sha256=self.file_hashes.get(norm),
        )
        with self._lock:
            self.evidence[eid] = win
        return win

    def find_type_references(self, type_name: str, *, exclude_file: str | None = None, max_hits: int = 12) -> list[dict[str, Any]]:
        """Find production methods/enums/factories that instantiate, register, or reference a class/interface name.

        Closes virtual-dispatch and registry/factory blind spots (e.g. Map/Enum lookup registries, plugin factories,
        interface dispatchers) that CodeQL fanout pruning drops.
        """
        simple = type_name.strip().replace("$", ".").rsplit(".", 1)[-1]
        if len(simple) < 3:
            return []
        pat = re.compile(rf"\b{re.escape(simple)}\b")
        hits: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, str | None]] = set()
        factory_tokens = ("factory", "default", "register", "init", "create", "interpolat", "lookup", "resolver", "handler", "provider", "builder", "config", "service")
        for rel, lines in self.file_lines.items():
            if is_test_path(rel) or (exclude_file and rel == exclude_file):
                continue
            for idx, line in enumerate(lines, 1):
                stripped = line.strip()
                if stripped.startswith(("import ", "package ", "//", "*", "/*")):
                    continue
                if not pat.search(stripped):
                    continue
                owners = self.method_at(rel, idx)
                m = owners[0] if owners else None
                key = (rel, m.method_id if m else f"top:{idx // 20}")
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                low_rel = rel.casefold()
                prio = (m.surface_score if m else 2.0) + (5.0 if any(t in low_rel for t in factory_tokens) else 0.0)
                if "new " in stripped or "INSTANCE" in stripped or "put(" in stripped or "add(" in stripped:
                    prio += 4.0
                hits.append(
                    {
                        "file": rel,
                        "line": idx,
                        "method_id": m.method_id if m else None,
                        "method_name": m.qualified_name if m else rel.rsplit("/", 1)[-1],
                        "snippet": strip_cve_ids(stripped[:160]),
                        "priority": round(prio, 2),
                    }
                )
        hits.sort(key=lambda r: (-r["priority"], r["file"], r["line"]))
        return hits[:max_hits]

    @staticmethod
    def _submodule_key(rel_path: str) -> str:
        """Extract canonical Maven/Gradle submodule prefix (e.g., 'forms/common-themes' or 'root')."""
        norm = rel_path.replace("\\", "/").lstrip("/")
        if "/src/" in norm:
            prefix = norm.split("/src/", 1)[0].strip("/")
            return prefix or "root"
        if norm.startswith("src/") or "/" not in norm:
            return "root"
        return norm.split("/", 1)[0]

    def thematic_recon_packets(self) -> dict[str, dict[str, Any]]:
        """Partition repository attack surface into 4 orthogonal CWE-agnostic security themes for SeedScan."""
        themes: dict[str, dict[str, Any]] = {
            "theme_a_path_resource": {
                "title": "Filesystem, Path Resolution, Archive Extraction & Resource Containment",
                "tags": {"filesystem_archive", "security_guard_boundary"},
                "name_pat": re.compile(r"(?:file|path|dir|zip|tar|jar|archive|extract|unpack|resource|resolve|canonical|normaliz|containment|upload|download)", re.I),
            },
            "theme_b_exec_expr_code": {
                "title": "OS Command/Shell Execution, Expression/Script/Template Evaluation & Dynamic Dispatch",
                "tags": {"process_os", "code_expr_deser"},
                "name_pat": re.compile(r"(?:exec|cmd|command|shell|process|script|eval|expr|spel|ognl|mvel|groovy|interpolat|lookup|template|el|tag)", re.I),
            },
            "theme_c_web_markup_xss": {
                "title": "Web/HTTP Handlers, HTML/CSS/Markup Rendering, Sanitizers, Escaping & Redirects",
                "tags": {"web_output_markup", "web_or_framework_entry", "security_guard_boundary"},
                "name_pat": re.compile(r"(?:html|xhtml|xss|sanitiz|clean|escap|encod|style|css|markup|render|print|writer|servlet|controller|action|page|view|redirect|macro|plugin)", re.I),
            },
            "theme_d_deser_xml_sql_net_auth": {
                "title": "Deserialization, XML Parsers (XXE), SQL/JDBC, JNDI/Reflection, Outbound Network (SSRF) & Privileged Config/Auth Boundaries",
                "tags": {"database_query", "network_xml", "auth_crypto_config", "code_expr_deser"},
                "name_pat": re.compile(r"(?:deserial|objectinput|xmldecoder|xstream|yaml|xml|sax|dom|entity|sql|jdbc|query|schema|jndi|ldap|url|uri|http|socket|connect|service|config|auth|acl|permission|token)", re.I),
            },
        }
        ranked = sorted(self.production_methods.values(), key=lambda m: (-m.surface_score, m.file, m.start_line))
        all_submodules = {self._submodule_key(m.file) for m in ranked}
        multi_module_monolith = len(ranked) >= 1000 and len(all_submodules) >= 4
        large_repo = len(ranked) >= 1200
        out: dict[str, dict[str, Any]] = {}
        for tid, spec in themes.items():
            tags = spec["tags"]
            npat = spec["name_pat"]
            scored: list[tuple[float, MethodRecord]] = []
            for m in ranked:
                tag_hit = len(tags & set(m.surface_tags))
                name_hit = 1 if npat.search(m.qualified_name + " " + m.file) else 0
                if tag_hit == 0 and name_hit == 0:
                    continue
                sc = m.surface_score + tag_hit * 4.0 + name_hit * 3.0
                scored.append((sc, m))
            scored.sort(key=lambda x: (-x[0], x[1].file, x[1].start_line))

            submod_stats: dict[str, dict[str, Any]] = {}
            for sc, m in scored:
                sm = self._submodule_key(m.file)
                st = submod_stats.get(sm)
                if st is None:
                    submod_stats[sm] = {
                        "submodule": sm,
                        "candidate_count": 1,
                        "max_score": round(sc, 1),
                        "top_method_id": m.method_id,
                        "top_method": m.qualified_name,
                    }
                else:
                    st["candidate_count"] += 1
            submodule_hotspots = (
                sorted(
                    submod_stats.values(),
                    key=lambda d: (-d["max_score"], -d["candidate_count"], d["submodule"]),
                )[:14]
                if len(submod_stats) >= 2
                else []
            )

            cands: list[dict[str, Any]] = []
            cls_cnt: Counter[str] = Counter()
            pkg_cnt: Counter[str] = Counter()
            mod_cnt: Counter[str] = Counter()
            seen_mids: set[str] = set()

            if multi_module_monolith:
                # Level 1: Guarantee 1 top representative from up to 14 distinct Maven/Gradle submodules
                # so giant modules with 15+ subpackages cannot drown out smaller security-critical modules.
                seen_submod_rep: set[str] = set()
                for _sc, m in scored:
                    sm = self._submodule_key(m.file)
                    if sm in seen_submod_rep:
                        continue
                    seen_submod_rep.add(sm)
                    seen_mids.add(m.method_id)
                    cls_cnt[m.enclosing_type] += 1
                    pkg = m.enclosing_type.rsplit(".", 1)[0] if "." in m.enclosing_type else ""
                    if pkg:
                        pkg_cnt[pkg] += 1
                    mod_cnt[sm] += 1
                    cands.append(m.brief())
                    if len(cands) >= 14:
                        break
                # Level 2: Score-ranked fill with class/package/submodule caps up to 48
                for _sc, m in scored:
                    if len(cands) >= 48:
                        break
                    if m.method_id in seen_mids:
                        continue
                    if cls_cnt[m.enclosing_type] >= 2:
                        continue
                    pkg = m.enclosing_type.rsplit(".", 1)[0] if "." in m.enclosing_type else ""
                    if pkg and pkg_cnt[pkg] >= 4:
                        continue
                    sm = self._submodule_key(m.file)
                    if mod_cnt[sm] >= 6:
                        continue
                    seen_mids.add(m.method_id)
                    cls_cnt[m.enclosing_type] += 1
                    if pkg:
                        pkg_cnt[pkg] += 1
                    mod_cnt[sm] += 1
                    cands.append(m.brief())
            else:
                # Pick diverse classes (max 2 methods per class, max 5 per package on large repos) up to 48 candidates per theme
                for _sc, m in scored:
                    if cls_cnt[m.enclosing_type] >= 2:
                        continue
                    pkg = m.enclosing_type.rsplit(".", 1)[0] if "." in m.enclosing_type else ""
                    if large_repo and pkg and pkg_cnt[pkg] >= 5:
                        continue
                    cls_cnt[m.enclosing_type] += 1
                    if pkg:
                        pkg_cnt[pkg] += 1
                    cands.append(m.brief())
                    if len(cands) >= 48:
                        break
            out[tid] = {
                "theme_id": tid,
                "title": spec["title"],
                "candidate_count": len(scored),
                "submodule_hotspots": submodule_hotspots,
                "top_methods": cands,
            }
        return out

    def read_resource(self, rel_path: str, start_line: int = 1, end_line: int | None = None) -> SourceWindow:
        parts = PurePosixPath(rel_path)
        if parts.is_absolute() or ".." in parts.parts or "\\" in rel_path:
            raise ValueError(f"Unsafe resource path: {rel_path}")
        full = (self.root / rel_path).resolve()
        if not full.is_relative_to(self.root) or not full.is_file():
            raise ValueError(f"Resource file not found: {rel_path}")
        raw = full.read_bytes()
        if len(raw) > 512 * 1024:
            raise ValueError(f"Resource file exceeds 512 KiB: {rel_path}")
        fhash = hashlib.sha256(raw).hexdigest()
        lines = raw.decode("utf-8", errors="replace").splitlines()
        first = max(1, start_line)
        last = min(len(lines), first + 159) if end_line is None else min(len(lines), end_line, first + 159)
        if first > last:
            raise ValueError(f"Invalid resource line range [{start_line}, {end_line}] for {rel_path} (1..{len(lines)}).")
        rid = "rsrc-" + sha256_obj([rel_path, fhash])[:12]
        eid = "rwin-" + sha256_obj([rid, first, last])[:12]
        with self._lock:
            if eid in self.evidence:
                return self.evidence[eid]
            self.tool_calls += 1
        numbered = [f"{n:>5} | {lines[n - 1]}" for n in range(first, last + 1)]
        win = SourceWindow(
            evidence_id=eid,
            kind="RESOURCE",
            file=rel_path,
            start_line=first,
            end_line=last,
            source=strip_cve_ids("\n".join(numbered)),
            content_sha256=sha256_obj(numbered),
            resource_id=rid,
            file_sha256=fhash,
        )
        with self._lock:
            self.evidence[eid] = win
        return win

    def search_code(
        self,
        query: str,
        max_hits: int = 16,
        *,
        regex: bool = False,
        path_prefix: str = "",
        file_kind: str = "all",
        max_per_file: int = 2,
    ) -> list[dict[str, Any]]:
        """Ripgrep-grade search across production Java & non-minified resources with per-file diversity."""
        with self._lock:
            self.tool_calls += 1
        q = query.strip()
        if not q or len(q) > 200:
            raise ValueError("search_code requires a non-empty query <= 200 chars.")
        compiled: re.Pattern[str] | None = None
        if regex:
            try:
                compiled = re.compile(q, re.I)
            except re.error as exc:
                raise ValueError(f"Invalid regex in search_code: {exc}") from exc
        ql = q.casefold()
        pf = path_prefix.strip().replace("\\", "/").casefold()
        fk = str(file_kind or "all").strip().casefold()
        if fk not in {"all", "java", "resource"}:
            fk = "all"
        per_file_cap = max(1, int(max_per_file or 2))

        def _matches(line: str) -> bool:
            return bool(compiled.search(line)) if compiled is not None else (ql in line.casefold())

        java_hits: list[tuple[float, dict[str, Any]]] = []
        res_hits: list[dict[str, Any]] = []

        if fk in {"all", "java"}:
            for rel, lines in self.file_lines.items():
                if is_test_path(rel):
                    continue
                if pf and pf not in rel.casefold():
                    continue
                file_cnt = 0
                for idx, line in enumerate(lines, 1):
                    if _matches(line):
                        owners = self.method_at(rel, idx)
                        ow = owners[0] if owners else None
                        sc = ow.surface_score if ow else 0.0
                        java_hits.append(
                            (
                                sc,
                                {
                                    "file": rel,
                                    "line": idx,
                                    "method_id": ow.method_id if ow else None,
                                    "method_name": ow.qualified_name if ow else None,
                                    "surface_score": round(sc, 1),
                                    "snippet": strip_cve_ids(line.strip()[:160]),
                                },
                            )
                        )
                        file_cnt += 1
                        if file_cnt >= per_file_cap:
                            break
                        if len(java_hits) >= max_hits * 6:
                            break
                if len(java_hits) >= max_hits * 6:
                    break
            java_hits.sort(key=lambda item: (-item[0], item[1]["file"], item[1]["line"]))

        if fk in {"all", "resource"}:
            res_limit = max_hits if fk == "resource" else max(4, max_hits // 3)
            for rel in self.resource_files:
                if pf and pf not in rel.casefold():
                    continue
                try:
                    text = (self.root / rel).read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if _is_minified_resource(rel, text):
                    continue
                file_cnt = 0
                for idx, line in enumerate(text.splitlines(), 1):
                    if _matches(line):
                        res_hits.append({"file": rel, "line": idx, "resource": True, "snippet": strip_cve_ids(line.strip()[:160])})
                        file_cnt += 1
                        if file_cnt >= per_file_cap or len(res_hits) >= res_limit:
                            break
                if len(res_hits) >= res_limit:
                    break

        if fk == "resource":
            return res_hits[:max_hits]
        if fk == "java":
            return [h for _, h in java_hits[:max_hits]]
        # Balanced merge when file_kind == "all": guarantee resource matches aren't drowned out by Java hits!
        res_quota = min(len(res_hits), max(4, max_hits // 3)) if res_hits else 0
        java_quota = max_hits - res_quota
        return [h for _, h in java_hits[:java_quota]] + res_hits[:res_quota]

    def search_symbols(self, query: str, max_hits: int = 16) -> list[dict[str, Any]]:
        self.tool_calls += 1
        q = query.strip().casefold()
        if not q or len(q) > 160:
            raise ValueError("search_symbols requires a non-empty query <= 160 chars.")
        hits = [
            m.brief()
            for m in self.production_methods.values()
            if q in m.qualified_name.casefold() or q in m.signature.casefold() or q in m.file.casefold()
        ]
        hits.sort(key=lambda r: (-r["surface_score"], r["file"], r["start_line"]))
        return hits[:max_hits]

    def project_recon_summary(self, max_apis: int = 55, max_methods: int = 110) -> dict[str, Any]:
        """Compact, CWE-agnostic project profile for Agent 1 (Spec & Triage)."""
        import_counts: Counter[str] = Counter()
        call_counts: Counter[str] = Counter()
        packages: Counter[str] = Counter()
        for rel, imps in self.imports_by_file.items():
            if is_test_path(rel):
                continue
            for imp in imps:
                prefix = ".".join(imp.split(".")[:3])
                import_counts[prefix] += 1
        for m in self.production_methods.values():
            pkg = m.enclosing_type.rsplit(".", 1)[0] if "." in m.enclosing_type else ""
            if pkg:
                packages[pkg] += 1
            for c in m.calls:
                if c["dynamic_args"] > 0 or c["receiver"]:
                    label = f"{c['receiver']}.{c['name']}" if c["receiver"] else c["name"]
                    call_counts[label] += 1

        ranked = sorted(
            self.production_methods.values(),
            key=lambda m: (-m.surface_score, m.file, m.start_line),
        )
        # Ensure balanced security-domain AND package diversity across large enterprise repositories
        selected: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for m in ranked[: max_methods // 3]:
            selected.append(m.brief())
            seen_ids.add(m.method_id)
        # Reserve up to 6 slots per distinct architectural security domain so one noisy domain
        # cannot crowd out guards, parsers, deserializers, RPC/servlet handlers, or expression evaluators.
        domain_buckets: dict[str, list[MethodRecord]] = defaultdict(list)
        for m in ranked:
            for tag in m.surface_tags:
                if tag in SENSITIVE_API_DOMAINS:
                    domain_buckets[tag].append(m)
        for dom in sorted(domain_buckets):
            added_dom = 0
            dom_types: set[str] = set()
            for m in domain_buckets[dom]:
                if len(selected) >= max_methods or added_dom >= 6:
                    break
                if m.method_id not in seen_ids and m.enclosing_type not in dom_types:
                    selected.append(m.brief())
                    seen_ids.add(m.method_id)
                    dom_types.add(m.enclosing_type)
                    added_dom += 1
        pkg_seen: Counter[str] = Counter()
        for m in ranked:
            if len(selected) >= max_methods:
                break
            if m.method_id in seen_ids:
                continue
            pkg = m.enclosing_type.rsplit(".", 1)[0] if "." in m.enclosing_type else m.file
            if pkg_seen[pkg] < 3:
                selected.append(m.brief())
                seen_ids.add(m.method_id)
                pkg_seen[pkg] += 1

        # Top security-relevant packages & top-level modules (ranked by max & sum surface score)
        pkg_scores: dict[str, list[float]] = defaultdict(list)
        mod_scores: dict[str, list[float]] = defaultdict(list)
        for m in self.production_methods.values():
            pkg = m.enclosing_type.rsplit(".", 1)[0] if "." in m.enclosing_type else ""
            if pkg:
                pkg_scores[pkg].append(m.surface_score)
            mod = m.file.split("/", 1)[0] if "/" in m.file else "root"
            mod_scores[mod].append(m.surface_score)
        ranked_packages = sorted(
            pkg_scores.items(),
            key=lambda kv: (max(kv[1]), sum(sorted(kv[1], reverse=True)[:5]), len(kv[1])),
            reverse=True,
        )
        ranked_modules = sorted(
            mod_scores.items(),
            key=lambda kv: (max(kv[1]), len(kv[1])),
            reverse=True,
        )

        # Web/Config Resource-to-Java Bridge: scan ALL non-minified templates/JS/XML descriptors (no [:100] truncation!)
        resource_signals: list[dict[str, Any]] = []
        non_min_resources: list[str] = []
        referenced_classes: set[str] = set()
        frontend_stems: set[str] = set()
        frontend_routes: set[str] = set()
        class_ref_re = re.compile(r"\b([a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){1,6}\.[A-Z][A-Za-z0-9_]+)\b")
        route_lit_re = re.compile(r"""["'`](/[A-Za-z0-9_/-]{3,48})["'`]""")
        generic_stems = {"index", "common", "main", "base", "default", "error", "login", "header", "footer", "layout", "app", "util", "utils"}
        for rf in self.resource_files:
            try:
                text = (self.root / rf).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if _is_minified_resource(rf, text):
                continue
            non_min_resources.append(rf)
            hits = sorted({m.group(0)[:40] for m in RESOURCE_SINK_PATTERNS.finditer(text)})
            if hits:
                if len(resource_signals) < 24:
                    resource_signals.append({"file": rf, "patterns": hits[:5]})
                if rf.endswith((".js", ".jsp", ".jspx", ".ftl", ".vm", ".html", ".xhtml")):
                    base_stem = re.split(r"[._-]", PurePosixPath(rf).name.casefold())[0]
                    if len(base_stem) >= 4 and base_stem not in generic_stems:
                        frontend_stems.add(base_stem)
                    for rm in route_lit_re.finditer(text[:32768]):
                        seg = rm.group(1).strip("/").split("/", 1)[0].casefold()
                        if len(seg) >= 4 and seg not in generic_stems:
                            frontend_routes.add(seg)
            if rf.endswith((".xml", ".yml", ".yaml", ".properties", ".jsp", ".jspx", ".tld", ".ftl", ".vm", ".wsdd")):
                for cm in class_ref_re.finditer(text[:32768]):
                    referenced_classes.add(cm.group(1))
        resource_linked_methods: list[dict[str, Any]] = []
        linked_types: set[str] = set()
        target_tokens = frontend_stems | frontend_routes
        if target_tokens:
            web_ann_pat = re.compile(r"@(?:RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|Path|WebServlet)\b", re.I)
            for m in ranked:
                if m.enclosing_type in linked_types or m.surface_score <= 0:
                    continue
                cls_hdr = "\n".join(self.file_lines.get(m.file, [])[: m.start_line]).casefold()
                is_web_ctrl = any(web_ann_pat.search(a) for a in m.annotations) or bool(web_ann_pat.search(cls_hdr)) or m.enclosing_type.endswith(("Controller", "Servlet", "Action", "Resource"))
                if not is_web_ctrl:
                    continue
                cls_low = m.enclosing_type.rsplit(".", 1)[-1].casefold()
                ann_low = (" ".join(m.annotations) + " " + cls_hdr).casefold()
                if any(tok in cls_low or f"/{tok}" in ann_low for tok in target_tokens):
                    linked_types.add(m.enclosing_type)
                    resource_linked_methods.append(m.brief())
                    if len(resource_linked_methods) >= 10:
                        break
        if referenced_classes and len(resource_linked_methods) < 16:
            for m in ranked:
                if m.enclosing_type in referenced_classes and m.enclosing_type not in linked_types and m.surface_score > 0:
                    linked_types.add(m.enclosing_type)
                    resource_linked_methods.append(m.brief())
                    if len(resource_linked_methods) >= 16:
                        break

        return {
            "total_production_methods": len(self.production_methods),
            "total_java_files": sum(not is_test_path(f) for f in self.file_lines),
            "top_modules": [
                {"module": k, "methods": len(v), "max_surface": round(max(v), 1)}
                for k, v in ranked_modules[:16]
            ],
            "top_packages": [
                {"package": k, "methods": len(v), "max_surface": round(max(v), 1)}
                for k, v in ranked_packages[:28]
            ],
            "top_imports": [{"import_prefix": k, "files": v} for k, v in import_counts.most_common(25)],
            "top_dynamic_calls": [{"call": k, "count": v} for k, v in call_counts.most_common(max_apis)],
            "web_and_config_resources": non_min_resources[:36],
            "resource_dynamic_signals": resource_signals,
            "resource_linked_methods": resource_linked_methods,
            "repo_archetype": self.repo_archetype(),
            "candidate_methods": selected,
        }

    def repo_archetype(self) -> dict[str, Any]:
        """Purely structural classification: multi-endpoint SERVER_APPLICATION vs LIBRARY_OR_FRAMEWORK."""
        web_ann_re = re.compile(
            r"@(?:Controller|RestController|RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|Path|WebServlet)\b",
            re.I,
        )
        web_classes: set[str] = set()
        rpc_classes: set[str] = set()
        for m in self.production_methods.values():
            if "abstract" in m.modifiers:
                continue
            simple_cls = m.enclosing_type.rsplit(".", 1)[-1]
            low_cls = simple_cls.casefold()
            if any(tok in low_cls for tok in ("mock", "stub", "wrapper", "base", "abstract")):
                continue
            if any(web_ann_re.search(a) for a in m.annotations) or simple_cls.endswith("Servlet"):
                web_classes.add(m.enclosing_type)
            if simple_cls.endswith(("RequestProcessor", "RemotingProcessor")):
                rpc_classes.add(m.enclosing_type)
        is_server_app = len(web_classes) >= 4 or len(rpc_classes) >= 4
        return {
            "archetype": "SERVER_APPLICATION" if is_server_app else "LIBRARY_OR_FRAMEWORK",
            "web_endpoint_classes": len(web_classes),
            "rpc_processor_classes": len(rpc_classes),
        }

    def find_view_and_renderer_candidates(
        self,
        max_items: int = 6,
        exclude_classes: set[str] | None = None,
    ) -> list[tuple[MethodRecord, str, str]]:
        """Deterministic cross-layer bridge for Web/UI repositories (0 items on pure backend libraries):
        1) Controllers/Servlets statically linked to frontend resources (.js/.jsp/.ftl/.html) containing unescaped DOM/markup sinks;
        2) Concrete Plugin/Tag/Macro/Renderer implementations that concatenate raw HTML tags with dynamic inputs.
        """
        out: list[tuple[MethodRecord, str, str]] = []
        seen_classes: set[str] = set(exclude_classes or ())

        # 1. Frontend unescaped-sink resource -> Controller/Servlet method bridge
        frontend_stems: set[str] = set()
        frontend_routes: set[str] = set()
        stem_to_file: dict[str, str] = {}
        route_lit_re = re.compile(r"""["'`](/[A-Za-z0-9_/-]{3,48})["'`]""")
        generic_stems = {"index", "common", "main", "base", "default", "error", "login", "header", "footer", "layout", "app", "util", "utils"}
        for rf in self.resource_files:
            if not rf.endswith((".js", ".jsp", ".jspx", ".ftl", ".vm", ".html", ".xhtml")):
                continue
            try:
                text = (self.root / rf).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if _is_minified_resource(rf, text):
                continue
            if not RESOURCE_SINK_PATTERNS.search(text):
                continue
            base_stem = re.split(r"[._-]", PurePosixPath(rf).name.casefold())[0]
            if len(base_stem) >= 4 and base_stem not in generic_stems:
                frontend_stems.add(base_stem)
                stem_to_file.setdefault(base_stem, rf)
            for rm in route_lit_re.finditer(text[:32768]):
                seg = rm.group(1).strip("/").split("/", 1)[0].casefold()
                if len(seg) >= 4 and seg not in generic_stems:
                    frontend_routes.add(seg)
                    stem_to_file.setdefault(seg, rf)

        target_tokens = frontend_stems | frontend_routes
        if target_tokens:
            web_ann_pat = re.compile(r"@(?:RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|Path|WebServlet)\b", re.I)
            ctrl_hits: list[tuple[tuple[int, int, float, str, int], MethodRecord, str]] = []
            for m in self.production_methods.values():
                if m.kind == "CONSTRUCTOR" or "abstract" in m.modifiers or (m.end_line - m.start_line) < 2:
                    continue
                cls_hdr = "\n".join(self.file_lines.get(m.file, [])[: m.start_line]).casefold()
                is_web_ctrl = any(web_ann_pat.search(a) for a in m.annotations) or bool(web_ann_pat.search(cls_hdr)) or m.enclosing_type.endswith(("Controller", "Servlet", "Action", "Resource"))
                if not is_web_ctrl:
                    continue
                cls_low = m.enclosing_type.rsplit(".", 1)[-1].casefold()
                ann_low = (" ".join(m.annotations) + " " + cls_hdr).casefold()
                matched_tok = next((tok for tok in sorted(target_tokens) if tok in cls_low or f"/{tok}" in ann_low), None)
                if not matched_tok:
                    continue
                has_params = 1 if m.parameters else 0
                is_data_op = 1 if any(k in m.simple_name.casefold() for k in ("save", "add", "update", "page", "list", "detail", "callback", "api", "render", "do")) else 0
                rf_hint = stem_to_file.get(matched_tok, "frontend template/JS")
                ctrl_hits.append(((has_params, is_data_op, m.surface_score, m.file, m.start_line), m, rf_hint))
            ctrl_hits.sort(key=lambda item: (-item[0][0], -item[0][1], -item[0][2], item[0][3], item[0][4]))
            for _sc, m, rf_hint in ctrl_hits:
                if len(out) >= max(2, max_items // 2):
                    break
                if m.enclosing_type in seen_classes:
                    continue
                seen_classes.add(m.enclosing_type)
                out.append(
                    (
                        m,
                        "VIEW_CONTROLLER_BRIDGE",
                        f"Trace untrusted request/callback/entity fields through `{m.qualified_name}` and verify whether they reach unescaped DOM/template sinks in `{rf_hint}` or downstream storage.",
                    )
                )

        # 2. Concrete Plugin / Tag / Macro / Renderer /ChainingListener implementations constructing raw HTML/XML fragments or attributes
        html_tag_re = re.compile(
            r'"\s*<(?:a|div|span|form|input|table|tr|td|li|ul|img|script|iframe|p|h[1-6])\b'
            r'|\b(?:printXMLStartElement|printXMLElement|printRaw|writeAttribute|startElement)\s*\(',
            re.I,
        )
        render_names = {"execute", "render", "dowikistarttag", "dostarttag", "doendtag", "dotag", "process"}
        render_prefixes = ("begin", "end", "on", "render", "visit", "handle", "print")
        comp_hits: list[tuple[tuple[int, float, str, int], MethodRecord]] = []
        for m in self.production_methods.values():
            if m.kind == "CONSTRUCTOR" or "abstract" in m.modifiers or (m.end_line - m.start_line) < 2:
                continue
            simple_cls = m.enclosing_type.rsplit(".", 1)[-1]
            if not simple_cls.endswith(("Plugin", "Tag", "Macro", "Renderer", "TagHandler")):
                continue
            low_sname = m.simple_name.casefold()
            if low_sname not in render_names and not low_sname.startswith(render_prefixes) and "String" not in m.return_type:
                continue
            flines = self.file_lines.get(m.file, [])
            body = "\n".join(flines[max(0, m.start_line - 1) : min(len(flines), m.end_line)])
            if not html_tag_re.search(body):
                continue
            has_unencoded_concat = 1 if ("+" in body or "append(" in body or "Parameters" in body or "Map<" in body) and not re.search(r"\b(?:escapeHtml|encodeForHTML|htmlEscape)\b", body) else 0
            comp_hits.append(((has_unencoded_concat, m.surface_score, m.file, m.start_line), m))
        comp_hits.sort(key=lambda item: (-item[0][0], -item[0][1], item[0][2], item[0][3]))
        for _sc, m in comp_hits:
            if len(out) >= max_items:
                break
            if m.enclosing_type in seen_classes:
                continue
            seen_classes.add(m.enclosing_type)
            out.append(
                (
                    m,
                    "HTML_COMPONENT_SLICE",
                    f"Verify whether caller/request/page parameters in HTML-rendering component `{m.qualified_name}` are concatenated into returned HTML markup without context-appropriate escaping.",
                )
            )

        return out

    def list_package_methods(self, package_prefix: str, max_hits: int = 20) -> list[dict[str, Any]]:
        """List highest-surface production methods inside a package or module path prefix."""
        self.tool_calls += 1
        q = package_prefix.strip().casefold()
        if not q or len(q) > 160:
            raise ValueError("package_prefix must be non-empty <= 160 chars.")
        hits = [
            m.brief()
            for m in self.production_methods.values()
            if q in m.enclosing_type.casefold() or q in m.file.casefold()
        ]
        hits.sort(key=lambda r: (-r["surface_score"], r["file"], r["start_line"]))
        return hits[:max_hits]
