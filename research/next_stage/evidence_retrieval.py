"""Bounded, opt-in semantic queries over source and existing CodeQL records."""
from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
import re


RULE_VERSION = 'e2-contract-query-01'
RELATIONS = {'CODEQL_DIRECT_CALL': 'ordinary_call', 'CODEQL_CALL': 'ordinary_call',
             'CODEQL_VIRTUAL_DISPATCH': 'possible_call', 'CODEQL_LOCAL_FLOW': 'local_value_flow',
             'CODEQL_FIELD_STATE': 'field_state_association'}


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True).encode()).hexdigest()


class EvidenceRetrieval:
    def __init__(self, source, symbols, graph, dependencies=(), *, enabled=False):
        self.source, self.symbols, self.graph = Path(source).resolve(), symbols, Path(graph)
        self.dependencies, self.enabled = list(dependencies), enabled
        self.graph_hash = hashlib.sha256(self.graph.read_bytes()).hexdigest()

    def _snippet(self, file, first, last, symbol):
        path = (self.source/file).resolve()
        if not path.is_relative_to(self.source):
            raise ValueError('Evidence outside source snapshot')
        raw = path.read_bytes()
        lines = raw.decode('utf-8').splitlines()
        if not 1 <= first <= last <= len(lines) or last-first >= 160:
            raise ValueError('Invalid bounded evidence range')
        return {'file': file, 'start_line': first, 'end_line': last, 'symbol': symbol,
                'source': '\n'.join(lines[first-1:last]), 'source_hash': hashlib.sha256(raw).hexdigest(),
                'origin': 'project_source'}

    def _endpoint(self, file, line, column):
        owners = self.symbols.at(file, line, column)
        return {'file': file, 'line': line, 'column': column,
                'canonical_callable_id': owners[0].entity_id if len(owners)==1 else None}

    def _declaration(self, method):
        file = method.repository_relative_path
        root = self.symbols.parser.parse((self.source/file).read_bytes()).root_node
        stack = [root]
        while stack:
            node = stack.pop()
            if node.type in {'method_declaration', 'constructor_declaration'}:
                name = node.child_by_field_name('name')
                if name and node.start_point.row+1 == method.start_line and name.text.decode()==method.simple_name:
                    return node
            stack.extend(node.named_children)
        return None

    def _relation(self, kind, source, target, evidence, conditions):
        return {'relation_type': kind, 'source': source, 'target': target, 'direction': 'forward',
                'confidence': 'source_anchored' if evidence else 'unknown', 'evidence': evidence,
                'applicable_conditions': conditions,
                'provenance': {'rule_version': RULE_VERSION, 'graph_sha256': self.graph_hash}}

    def _contract(self, method):
        results = []
        node = self._declaration(method)
        if node is None:
            return results
        comment = node.prev_named_sibling
        if comment is not None and comment.type=='block_comment' and comment.text.startswith(b'/**'):
            results.append(self._relation('security_contract', self.symbols.describe(method),
                {'kind':'declared_contract','method_signature':method.signature},
                [self._snippet(method.repository_relative_path, comment.start_point.row+1,
                               min(node.end_point.row+1,method.start_line+6), method.qualified_name)],
                ['Javadoc describes a contract. Implementation and actual usage must be checked independently.']))
        # Resolve @see by exact type and parameter list to the version in this source tree.
        text = comment.text.decode() if comment is not None and comment.type=='block_comment' else ''
        for reference in re.findall(r'@see\s+([\w.$]+#[\w$]+\([^)]*\))', text):
            targets = self.symbols.resolve(reference)
            if len(targets)!=1 or targets[0].entity_id==method.entity_id:
                continue
            target = targets[0]
            target_node = self._declaration(target)
            doc = target_node.prev_named_sibling if target_node is not None else None
            if doc is not None and doc.type=='block_comment' and doc.text.startswith(b'/**'):
                results.append(self._relation('security_contract', self.symbols.describe(method),
                    self.symbols.describe(target),
                    [self._snippet(method.repository_relative_path, comment.start_point.row+1,method.start_line,
                                   method.qualified_name),
                     self._snippet(target.repository_relative_path,doc.start_point.row+1,target.end_line,target.qualified_name)],
                    ['Explicit @see declaration reference. No caller or value propagation is inferred.']))
        # Dependency rows are explicitly pinned to the caller and contain verified versioned source evidence.
        for contract in self.dependencies:
            if contract['caller_method_id'] != method.entity_id:
                continue
            if contract['api_coordinate'] not in contract['source_text']:
                continue
            results.append(self._relation('security_contract', self.symbols.describe(method),
                {'dependency':contract['dependency'],'api_coordinate':contract['api_coordinate']},
                contract['evidence'],
                ['Version is declared in the project POM.', 'Dependency behavior applies only in its documented parser context.',
                 'No production consumer or attacker control is established.']))
        return results

    def query(self, *, method_id, query_type, direction='forward', slot=None, context=None, limit=8):
        if not self.enabled:
            return {'status':'disabled','relations':[],'unresolved':[]}
        if direction not in {'forward','backward'} or type(limit) is not int or not 1 <= limit <= 16:
            raise ValueError('Use a bounded direction and limit')
        method = self.symbols.methods.get(method_id)
        if method is None:
            return {'status':'unknown','relations':[],'unresolved':['Exact callable ID was not found.']}
        if query_type=='api_contract':
            relations = self._contract(method)
        elif query_type in {'value_consumer','dynamic_dispatch'}:
            if query_type=='value_consumer' and (not isinstance(slot,dict) or slot.get('kind') not in {'parameter','return','field','local'}):
                raise ValueError('Value query requires an explicit value slot')
            relations = []
            if query_type=='value_consumer' and not all(type(slot.get(k)) is int for k in ('line','column')):
                return {'status':'unknown','relations':[], 'unresolved':['Value slot needs a source coordinate to avoid joining unrelated values.']}
            if query_type=='value_consumer':
                owners = self.symbols.at(method.repository_relative_path,slot['line'],slot['column'])
                if len(owners)!=1 or owners[0].entity_id!=method_id:
                    return {'status':'unknown','relations':[], 'unresolved':['Value slot is outside the uniquely selected callable.']}
            with self.graph.open(encoding='utf-8-sig',newline='') as stream:
                for row in csv.reader(stream):
                    if len(row)!=8 or row[0] not in RELATIONS or not all(row[i].isdigit() for i in (2,3,5,6)):
                        continue
                    kind,left,ln,col,right,rln,rcol,detail = row
                    a,b = (left,int(ln),int(col)),(right,int(rln),int(rcol))
                    selected = a if direction=='forward' else b
                    if query_type=='value_consumer':
                        if selected!=(method.repository_relative_path,slot['line'],slot['column']):
                            continue
                    else:
                        if kind not in {'CODEQL_CALL','CODEQL_DIRECT_CALL','CODEQL_VIRTUAL_DISPATCH'}:
                            continue
                        found = self.symbols.at(*selected)
                        if len(found)!=1 or found[0].entity_id!=method_id:
                            continue
                    source,target = self._endpoint(*a),self._endpoint(*b)
                    conditions = ['Static relation from the pinned CodeQL export.', 'This edge alone does not prove a feasible vulnerability path.']
                    if kind=='CODEQL_FIELD_STATE':
                        conditions += ['The exact declaration is shared. Receiver identity and lifecycle ordering are unknown.']
                    if kind=='CODEQL_VIRTUAL_DISPATCH':
                        conditions += ['Possible runtime target only. Registration or receiver binding must be checked.']
                    evidence = [self._snippet(a[0],a[1],a[1],method.qualified_name),
                                self._snippet(b[0],b[1],b[1],None)]
                    relation = self._relation(RELATIONS[kind],source,target,evidence,conditions)
                    relation['direction']=direction
                    relation['provenance'].update(codeql_kind=kind,detail=detail)
                    if relation not in relations:
                        relations.append(relation)
                    if len(relations)>=limit:
                        break
        elif query_type in {'framework_consumer','template_binding'}:
            return {'status':'unknown','relations':[], 'unresolved':[
                'A concrete framework configuration and consumer binding are required. API names or annotations alone do not close this relation.']}
        else:
            raise ValueError('Unknown query type')
        return {'status':'supported' if relations else 'unknown','relations':relations[:limit],
                'unresolved':['Input control, runtime consumers and vulnerability-specific guarantees remain separate questions.'],
                'query_context':context,'rule_version':RULE_VERSION}


class EvidenceCache:
    def __init__(self, directory, *, enabled=False):
        self.directory, self.enabled = Path(directory),enabled
        self.lookups = self.hits = self.executions = 0
        if enabled:
            self.directory.mkdir(parents=True,exist_ok=True)

    def fetch(self, key, operation):
        required = {'source_sha256','dependencies','method_id','slot','context','query_type','rule_version'}
        if set(key)!=required:
            raise ValueError('Semantic cache key must bind all evidence dimensions')
        self.lookups += 1
        path = self.directory/(digest(key)+'.json')
        if self.enabled and path.exists():
            record = json.loads(path.read_text(encoding='utf-8'))
            if record['key']!=key:
                raise ValueError('Cache identity mismatch')
            if record['status']!='query_failed':
                self.hits += 1
                return record['result']
        self.executions += 1
        try:
            result = operation()
            status = result['status']
            if status not in {'supported','contradicted','unknown','disabled'}:
                raise ValueError('Unsupported result state')
        except Exception as error:
            result = {'status':'query_failed','error_type':type(error).__name__,'relations':[]}
            status = 'query_failed'
        if self.enabled:
            record = {'key':key,'status':status,'result':result,
                      'reuse_allowed':status!='query_failed','scope':'Only the exact keyed source, value slot and context.'}
            temporary = path.with_suffix('.tmp')
            temporary.write_text(json.dumps(record,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
            temporary.replace(path)
        return result


def cwe_diagnostic(states, effect):
    needed = {'controllability','value_relation','execution_effect','security_context','framework_contract'}
    if set(states)!=needed:
        raise ValueError('Five evidence dimensions required')
    if any(s['status'] not in {'supported','contradicted','unknown'} or
           s['status']!='unknown' and not s['evidence'] for s in states.values()):
        raise ValueError('Known evidence state needs an anchor')
    effects = {'path_boundary_violation':'CWE-22','controlled_os_command':'CWE-78',
               'unneutralized_web_context':'CWE-79','controlled_code_syntax':'CWE-94'}
    sufficient = all(states[k]['status']=='supported' for k in needed-{'security_context'}) and states['security_context']['status']=='contradicted'
    return {'type':effects[effect] if sufficient and effect in effects else 'type_unresolved',
            'effect_tested':effect,'unknown_dimensions':[k for k,v in states.items() if v['status']=='unknown'],
            'action':'diagnostic_only','candidate_filtering':False}
