"""Source-grounded, typed navigation graph over one frozen project."""
from collections import Counter, defaultdict
from pathlib import Path
import re

from research.next_stage.expansion_agent.react import json_bytes, sha


CWES = ('CWE-22', 'CWE-78', 'CWE-79', 'CWE-94')
ORIGINS = ('codeql', 'operation', 'framework', 'template', 'field', 'local_flow', 'dispatch',
           'dependency', 'symbol')
RESOURCE_TYPES = {'.jsp', '.jspx', '.ftl', '.ftlh', '.vm', '.html', '.jelly', '.mustache', '.hbs',
                  '.xml', '.yaml', '.yml', '.properties', '.gradle', '.kts'}
TEMPLATE_TYPES = RESOURCE_TYPES- {'.xml', '.yaml', '.yml', '.properties', '.gradle', '.kts'}
BUILD_FILES = {'pom.xml', 'build.gradle', 'build.gradle.kts'}
NON_PRODUCTION = {'test', 'tests', 'testing', 'testfixtures', 'test-fixtures', 'src/test', 'buildsrc',
                  'build-logic', 'target', 'build', 'node_modules'}


def production(path):
    parts = Path(path).parts
    return not any(part.casefold() in NON_PRODUCTION or part.startswith('.') for part in parts)


def label_neutral(text):
    return re.sub(r'\bCVE-\d{4}-\d+\b', '[identifier removed]', text, flags=re.I)


class ProjectGraph:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.files = {}
        self.lines = {}
        self.nodes = {}
        self.edges = {}
        self.entries = {}
        self.gaps = Counter()
        self.partitions = defaultdict(Counter)
        self.method_edges = defaultdict(list)
        self.build_roots = sorted({p.parent.relative_to(self.root).as_posix()
                                   for p in self.root.rglob('*') if p.name in BUILD_FILES
                                   and production(p.relative_to(self.root)) and p.is_file()
                                   and p.resolve().is_relative_to(self.root)}, key=lambda p: (-len(p), p))

    def module(self, file):
        return next((p for p in self.build_roots if p != '.' and file.startswith(p+'/')), '.')

    def register(self, file, kind):
        path = self.root/file
        if not path.resolve().is_relative_to(self.root):
            raise ValueError('Source path escapes project snapshot')
        raw = path.read_bytes()
        self.files[file] = {'sha256': sha(raw), 'kind': kind, 'module': self.module(file)}
        self.partitions[self.module(file)][kind] += 1
        try:
            self.lines[file] = raw.decode('utf-8-sig').splitlines()
        except UnicodeDecodeError:
            self.lines[file] = []
            self.gaps['non_utf8_source_or_resource'] += 1
        return self.node('file', file, kind=kind)

    def node(self, node_type, key, **metadata):
        identity = node_type+':'+sha(json_bytes(key))[:24]
        self.nodes.setdefault(identity, {'node_type': node_type, 'identity': key, **metadata})
        return identity

    def location(self, file, line, column=1, encoding='utf8'):
        if file not in self.lines or not 1 <= line <= len(self.lines[file]) or column < 1:
            return None
        raw = self.lines[file][line-1].encode('utf-16-le' if encoding == 'utf16' else 'utf-8')
        width = len(raw)//2 if encoding == 'utf16' else len(raw)
        if column > width+1:
            return None
        return {'file': file, 'line': line, 'column': column, 'column_encoding': encoding,
                'source_sha256': self.files[file]['sha256']}

    def edge(self, source, target, relation_type, location, provenance, confidence, conditions=(),
             status='SUPPORTED', **extra):
        if not location:
            self.gaps['unanchored_'+relation_type] += 1
            return None
        row = {'source': source, 'target': target, 'relation_type': relation_type, 'direction': 'forward',
               'source_location': location, 'provenance': provenance, 'confidence': confidence,
               'applicable_conditions': list(conditions), 'status': status, **extra}
        evidence = 'psg-'+sha(json_bytes(row))[:24]
        if evidence not in self.edges:
            self.edges[evidence] = {**row, 'evidence_id': evidence}
            methods = {self.nodes[end].get('method_id') for end in (source, target)}
            for method in methods-{None}:
                self.method_edges[method].append(evidence)
        return evidence

    def lead(self, origin, location, evidence, *, method=None, cwes=CWES, detail=None):
        if not location or not evidence:
            return
        file = location['file']
        row = {'origin': origin, 'partition': self.module(file), 'file': file,
               'line': location['line'], 'column': location['column'], 'evidence_id': evidence,
               'method_id': method, 'cwes': list(cwes)}
        if detail:
            row['detail'] = label_neutral(str(detail))[:220]
        self.entries.setdefault(sha(json_bytes(row)), row)

    def summary(self):
        return {'files': dict(Counter(x['kind'] for x in self.files.values())),
                'nodes': dict(Counter(x['node_type'] for x in self.nodes.values())),
                'edges': dict(Counter(x['relation_type'] for x in self.edges.values())),
                'edge_status': dict(Counter(x['status'] for x in self.edges.values())),
                'entries': dict(Counter(x['origin'] for x in self.entries.values())),
                'partitions': {p: dict(v) for p, v in sorted(self.partitions.items())},
                'gaps': dict(self.gaps)}

    def write(self, output):
        with (output/'semantic-graph.jsonl').open('xb') as stream:
            for name, rows in (('file', self.files), ('node', self.nodes), ('edge', self.edges), ('entry', self.entries)):
                for key, value in rows.items():
                    stream.write(json_bytes({'record': name, 'id': key, **value})+b'\n')
