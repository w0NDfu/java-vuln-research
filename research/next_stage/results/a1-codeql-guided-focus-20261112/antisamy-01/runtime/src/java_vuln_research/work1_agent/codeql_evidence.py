"""Bounded, read-only evidence from an existing, hash-bound CodeQL export."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
import csv
from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .proposal.model import canonical_json
from .repository.entity import normalise_repository_path


MAX_FACT_REFS = 8
PRIORITY = {
    'NATIVE_TAINT_PATH': 0, 'CODEQL_DIRECT_CALL': 1, 'CODEQL_CALL': 2,
    'CODEQL_VIRTUAL_DISPATCH': 2, 'CODEQL_LOCAL_FLOW': 3, 'CODEQL_FIELD_STATE': 4,
    'CODEQL_CFG': 5,
}
MEANING = {
    'NATIVE_TAINT_PATH': ('Path reported by the named Java taint query.',
                          ('runtime feasibility', 'guard effectiveness', 'security impact')),
    'CODEQL_DIRECT_CALL': ('Statically resolved direct call site and target declaration.',
                           ('runtime reachability', 'argument value propagation')),
    'CODEQL_CALL': ('Declared virtual call target.', ('runtime dispatch target', 'value propagation')),
    'CODEQL_VIRTUAL_DISPATCH': ('Possible override target.', ('actual runtime dispatch', 'value propagation')),
    'CODEQL_LOCAL_FLOW': ('One CodeQL local value-flow step.', ('end-to-end taint', 'runtime feasibility')),
    'CODEQL_FIELD_STATE': ('Write and read of the same field declaration.',
                          ('same object instance', 'execution order', 'observed value transfer')),
    'CODEQL_CFG': ('Control-flow successor relation.', ('branch polarity', 'guard effectiveness')),
}


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def checked_bytes(receipt):
    path = Path(receipt['file'])
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != receipt['sha256']:
        raise ValueError(f'Frozen CodeQL input hash mismatch: {path}')
    return data


def checked_file(receipt):
    if sha(receipt['file']) != receipt['sha256']:
        raise ValueError(f"Frozen CodeQL input hash mismatch: {receipt['file']}")


def source_hash(root):
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob('*') if p.is_file()):
        if not path.resolve().is_relative_to(root):
            raise ValueError('Frozen source file escapes the repository.')
        digest.update(path.relative_to(root).as_posix().encode() + b'\0')
        with path.open('rb') as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b''):
                digest.update(block)
    return digest.hexdigest()


def table_hash(directory):
    digest = hashlib.sha256()
    for path in sorted(p for p in directory.rglob('*') if p.is_file()):
        if not path.resolve().is_relative_to(directory):
            raise ValueError('Database table escapes the frozen database.')
        digest.update(path.relative_to(directory).as_posix().encode() + b'\0' + bytes.fromhex(sha(path)))
    return digest.hexdigest()


def point(file, line, column):
    if type(line) is not int or type(column) is not int or min(line, column) < 1:
        raise ValueError('CodeQL point lacks an exact positive line and column.')
    return normalise_repository_path(file), line, column


@dataclass(frozen=True)
class Record:
    kind: str
    locations: tuple
    locator: tuple
    detail: str = ''
    rule_id: str = ''


class CodeQLEvidenceProvider:
    """Index existing record locations once. No source-language analysis occurs here."""

    def __init__(self, manifest_path, manifest_sha256, sample, repository):
        manifest = json.loads(checked_bytes({'file':manifest_path,'sha256':manifest_sha256}))
        item = manifest['projects'][sample]
        self.repository = Path(repository).resolve()
        if self.repository != Path(item['source_root']).resolve():
            raise ValueError('CodeQL manifest belongs to a different repository.')
        if not item['database_finalised'] or item['native_status'] != 'complete':
            raise ValueError('A finalized database and a completed native query receipt are required.')
        if source_hash(self.repository) != item['source_tree_sha256']:
            raise ValueError('Frozen CodeQL source tree hash mismatch.')
        db = Path(item['database']).resolve()
        tables = db/'db-java'
        if Path(item['database_table_fingerprint']['directory']).resolve() != tables or not tables.is_dir():
            raise ValueError('Database tables do not match the manifest.')
        db_hash = table_hash(tables)
        if db_hash != item['database_table_fingerprint']['tree_sha256']:
            raise ValueError('Frozen CodeQL database table hash mismatch.')
        for key,name in (('database_metadata','codeql-database.yml'),('database_source_zip','src.zip')):
            if Path(item[key]['file']).resolve()!=db/name:
                raise ValueError('Database metadata or archive does not belong to the frozen database.')
            checked_file(item[key])
        graph_receipt = json.loads(checked_bytes(item['query_execution_receipt']))
        native_receipt = json.loads(checked_bytes(item['native_execution_receipt']))
        checked_file(item['native_report'])
        if (graph_receipt['source_tree_sha256']!=item['source_tree_sha256']
                or native_receipt['source_tree_sha256']!=item['source_tree_sha256']
                or Path(graph_receipt['database']).resolve()!=db
                or graph_receipt['graph_sha256']!=item['graph_csv']['sha256']
                or graph_receipt['query_sha256']!=manifest['navigation_query']['sha256']
                or native_receipt['sarif_sha256']!=item['native_sarif']['sha256']
                or native_receipt['report_sha256']!=item['native_report']['sha256']):
            raise ValueError('Static execution receipts do not bind these CodeQL inputs.')
        self._database = {'source_tree_sha256':item['source_tree_sha256'],'table_sha256':db_hash,
                          'source_archive_sha256':item['database_source_zip']['sha256']}
        self._graph_query = manifest['navigation_query']
        checked_file(self._graph_query)
        self._native_queries = {}
        for query in item['native_queries']:
            checked_file(query)
            if query['id'] in self._native_queries:
                raise ValueError('Ambiguous native query rule ID.')
            self._native_queries[query['id']] = query
        if {(q['path'],q['sha256']) for q in native_receipt['queries']} != {
                (q['file'],q['sha256']) for q in item['native_queries']}:
            raise ValueError('Native query inventory differs from execution receipt.')
        self._artifacts = {'csv':item['graph_csv'],'sarif':item['native_sarif']}
        self.graph_path = Path(item['graph_csv']['file'])
        self.static_report = Path(item['native_report']['file'])
        self.graph_sha256 = item['graph_csv']['sha256']
        self.report_sha256 = item['native_report']['sha256']
        self._records = []
        self._by_file = defaultdict(list)
        self._methods = None
        self._by_method_file = defaultdict(list)
        self._method_cache = {}
        self._focus_cache = {}
        self._fact_cache = {}
        self._stats = Counter()
        self._load_csv(checked_bytes(item['graph_csv']))
        self._stats['csv_reads'] += 1
        self._load_sarif(json.loads(checked_bytes(item['native_sarif'])))
        self._stats['sarif_reads'] += 1
        for rows in self._by_file.values():
            rows.sort()

    @property
    def stats(self):
        return dict(self._stats)

    def _add(self, record):
        i = len(self._records)
        self._records.append(record)
        for file,line in dict.fromkeys((p[0],p[1]) for p in record.locations):
            self._by_file[file].append((line,i))

    def _load_csv(self, data):
        table = csv.reader(io.StringIO(data.decode('utf-8-sig'),newline=''))
        width = len(next(table,()))
        if width not in (7,8):
            raise ValueError('Invalid RepositorySiteGraph CSV schema.')
        for n,row in enumerate(table,2):
            if len(row)!=width:
                raise ValueError(f'Invalid CodeQL CSV record {n}.')
            kind = row[0]
            if kind not in PRIORITY or kind=='NATIVE_TAINT_PATH':
                continue
            left = point(row[1],int(row[2]),int(row[3]))
            right = point(row[4],int(row[5]),int(row[6]))
            self._add(Record(kind,(left,right),('csv_record',n),row[7] if width==8 else ''))

    def _sarif_point(self, step, run):
        physical = step.get('location',{}).get('physicalLocation',{})
        item = physical.get('artifactLocation',{})
        uri = item.get('uri')
        index = item.get('index')
        if uri is None and type(index) is int and 0<=index<len(run.get('artifacts',[])):
            item = run['artifacts'][index].get('location',{})
            uri = item.get('uri')
        if not uri:
            raise ValueError('Missing SARIF path URI.')
        parsed = urlsplit(uri)
        if parsed.scheme not in ('','file') or parsed.netloc or parsed.query or parsed.fragment:
            raise ValueError('Unsupported SARIF path URI.')
        uri_path = Path(unquote(parsed.path))
        if uri_path.is_absolute():
            uri_path = uri_path.relative_to(self.repository)
        elif item.get('uriBaseId') not in (None,'%SRCROOT%'):
            raise ValueError('Unbound SARIF base URI.')
        region = physical.get('region',{})
        return point(uri_path.as_posix(),region.get('startLine'),region.get('startColumn'))

    def _load_sarif(self, sarif):
        if sarif.get('version')!='2.1.0':
            raise ValueError('Expected SARIF 2.1.0.')
        for ri,run in enumerate(sarif['runs']):
            if any(i.get('executionSuccessful') is not True for i in run.get('invocations',[])):
                raise ValueError('Native SARIF contains an unsuccessful invocation.')
            for ai,result in enumerate(run.get('results',[])):
                if not result.get('codeFlows'):
                    continue
                rule = result.get('ruleId')
                if rule not in self._native_queries or self._native_queries[rule]['kind']!='path-problem':
                    raise ValueError('Native path rule is not bound to a frozen path query.')
                for ci,flow in enumerate(result['codeFlows']):
                    for ti,thread in enumerate(flow.get('threadFlows',[])):
                        locations = []
                        try:
                            for step in thread.get('locations',[]):
                                if 'index' in step:
                                    i = step['index']
                                    indexed = run.get('threadFlowLocations',[])
                                    if type(i) is not int or not 0<=i<len(indexed):
                                        raise ValueError('Invalid SARIF thread-flow location index.')
                                    step = {**indexed[i],**step}
                                locations.append(self._sarif_point(step,run))
                        except ValueError:
                            self._stats['native_paths_with_unbound_coordinates'] += 1
                            continue
                        if len(locations)<2:
                            self._stats['native_paths_with_unbound_coordinates'] += 1
                            continue
                        self._add(Record('NATIVE_TAINT_PATH',tuple(locations),('sarif',ri,ai,ci,ti),rule_id=rule))

    def _bind_methods(self, methods):
        if self._methods is not None:
            return
        self._methods = dict(methods)
        for identity,method in self._methods.items():
            self._by_method_file[method.repository_relative_path].append((method.start_line,method.end_line,identity))

    def _location(self, coord):
        file,line,column = coord
        result = {'file':file,'line':line,'column':column}
        identity = self._method_at(file,line)
        if identity is not None:
            result['method_id'] = identity
        return result

    def _method_at(self, file, line):
        key = file,line
        if key in self._method_cache:
            return self._method_cache[key]
        hits = [i for lo,hi,i in self._by_method_file.get(file,()) if lo<=line<=hi]
        self._method_cache[key] = hits[0] if len(hits)==1 else None
        return self._method_cache[key]

    def _fact(self, i):
        if i in self._fact_cache:
            self._stats['fact_cache_hits'] += 1
            return json.loads(self._fact_cache[i])
        record = self._records[i]
        native = record.kind=='NATIVE_TAINT_PATH'
        artifact = self._artifacts['sarif' if native else 'csv']
        query = self._native_queries[record.rule_id] if native else self._graph_query
        origin = (dict(zip(('run','result','code_flow','thread_flow'),record.locator[1:])) if native
                  else {'csv_record':record.locator[1]})
        fact_id = 'ceg-' + hashlib.sha256(canonical_json(
            [self._database['table_sha256'],artifact['sha256'],record.locator]).encode()).hexdigest()
        meaning,unknown = MEANING[record.kind]
        fact = {'fact_id':fact_id,'type':record.kind,'from':self._location(record.locations[0]),
                'to':self._location(record.locations[-1]),'meaning':meaning,'unknown':list(unknown),
                'query':{'file':query.get('pack_relative_path') or Path(query['file']).name,
                         'sha256':query['sha256'],'rule_id':record.rule_id or None},
                'database':self._database,'artifact':{'file':Path(artifact['file']).name,'sha256':artifact['sha256']},
                'origin':origin}
        if record.detail:
            fact['detail'] = record.detail
        if native:
            fact['path_points'] = [{'step':j,**self._location(location)}
                                   for j,location in enumerate(record.locations)]
            fact['omitted_path_points'] = 0
        self._fact_cache[i] = canonical_json(fact)
        return json.loads(self._fact_cache[i])

    def pack(self, focus_id, visible_source, methods):
        self._bind_methods(methods)
        focus = methods.get(focus_id)
        if focus is None or not any(
                p.get('method_id')==focus_id and p.get('file')==focus.repository_relative_path
                and focus.start_line<=p['start_line']<=p['end_line']<=focus.end_line
                for p in visible_source):
            return [],{'status':'FOCUS_SOURCE_NOT_VISIBLE','eligible':0,'selected':0,
                       'truncated_count':0,'truncated_bytes':0,'omitted_path_points':0,'utf8_bytes':2}
        key = focus.repository_relative_path,focus.start_line,focus.end_line,focus_id
        if key not in self._focus_cache:
            file,lo,hi,_ = key
            hits = self._by_file.get(file,())
            first,last = bisect_left(hits,(lo,-1)),bisect_right(hits,(hi,len(self._records)))
            raw = hits[first:last]
            indices = {i for line,i in raw if self._method_at(file,line)==focus_id}
            unknown = len({i for _,i in raw}-indices)
            self._focus_cache[key] = sorted(indices,key=lambda i:(PRIORITY[self._records[i].kind],i)),unknown
        else:
            self._stats['focus_cache_hits'] += 1
        indices,unknown = self._focus_cache[key]
        facts = [self._fact(i) for i in indices]
        size = len(canonical_json(facts).encode('utf-8'))
        return facts,{'status':'OK','eligible':len(indices),'selected':len(facts),
                      'truncated_count':0,'truncated_bytes':0,'utf8_bytes':size,
                      'focus_anchors_without_exact_owner':unknown,
                      'eligible_by_type':dict(Counter(self._records[i].kind for i in indices)),
                      'omitted_path_points':sum(f.get('omitted_path_points',0) for f in facts)}


def fact_reference(fact):
    return {'fact_id':fact['fact_id'],'type':fact['type'],'artifact_sha256':fact['artifact']['sha256'],
            'from':fact['from'],'to':fact['to']}


def verify_fact_refs(refs, active):
    if not isinstance(refs,list) or len(refs)>MAX_FACT_REFS:
        raise ValueError('fact_refs must be a bounded list.')
    accepted, seen = [],set()
    for ref in refs:
        if not isinstance(ref,dict) or not isinstance(ref.get('fact_id'),str):
            raise ValueError('Invalid CodeQL fact reference.')
        identity = ref['fact_id']
        if identity not in active or identity in seen:
            raise ValueError('CodeQL fact is unknown, duplicated or not visible in this request.')
        expected = fact_reference(active[identity])
        if canonical_json(ref)!=canonical_json(expected):
            raise ValueError('CodeQL fact type, provenance or exact endpoint coordinates differ.')
        accepted.append(json.loads(canonical_json(expected)))
        seen.add(identity)
    return accepted
