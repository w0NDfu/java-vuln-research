from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import csv
import hashlib
import json
from pathlib import Path
import time

from research.next_stage.evidence_retrieval import EvidenceCache, EvidenceRetrieval, digest
from java_vuln_research.work1_agent.dag_retrieval import test_source
from java_vuln_research.work1_agent.risk_shadow import build_index
from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded


@dataclass(frozen=True)
class ExpansionConfig:
    enabled: bool = False
    cache_enabled: bool = True
    max_steps: int = 8
    max_tools: int = 16
    max_candidates: int = 12
    per_cwe: int = 4


class ExpansionTools:
    """Source-grounded views, not a second graph or a dataflow prover.

    EvidenceCache and EvidenceRetrieval retain E3's exact key/context policy.
    Source windows are bounded to 160 lines. Possible dispatch/field edges stay
    possible; method membership alone never establishes a value relationship.
    """
    def __init__(self, source, symbols, graph, cache_dir, *, source_sha256,
                 cache_enabled=True, contract_recovery=None, dependencies=()):
        self.source, self.symbols, self.graph = Path(source), symbols, Path(graph)
        self.graph_hash = hashlib.sha256(self.graph.read_bytes()).hexdigest()
        self.source_hash = source_sha256
        self.dependencies = list(dependencies)
        self.contract_recovery = contract_recovery
        self.cache = EvidenceCache(cache_dir, enabled=cache_enabled)
        self.retrieval = EvidenceRetrieval(source, symbols, graph, enabled=True)
        self.events, self.proofs, self.read_methods = [], {}, set()
        self.contract_packages = {}
        self.shared_runner = None
        self.rows = []
        with self.graph.open(newline='', encoding='utf-8') as stream:
            for row in csv.reader(stream):
                if len(row)==8 and row[0].startswith('CODEQL_'):
                    try:
                        self.rows.append((row[0], (row[1],int(row[2]),int(row[3])),
                                          (row[4],int(row[5]),int(row[6])), row[7]))
                    except ValueError:
                        continue

    def _method(self, method_id):
        if method_id not in self.symbols.methods:
            raise ValueError('Canonical callable ID required; use search_symbol for candidates')
        method = self.symbols.methods[method_id]
        if test_source(method.repository_relative_path):
            raise ValueError('Production callable required')
        return method

    def inspect(self, method_id, start_line=None, end_line=None):
        method = self._method(method_id)
        first = method.start_line if start_line is None else start_line
        if type(first) is not int or end_line is not None and type(end_line) is not int:
            raise ValueError('Integer method coordinates required')
        last = min(method.end_line, first+159) if end_line is None else end_line
        if type(first) is not int or type(last) is not int or not method.start_line<=first<=last<=method.end_line or last-first>=160:
            raise ValueError('Invalid method window; B1 repair is disabled')
        raw = (self.source/method.repository_relative_path).read_bytes()
        lines = raw.decode().splitlines()
        proof = {'file':method.repository_relative_path,'method_id':method_id,'start_line':first,'end_line':last,
                 'source':'\n'.join(lines[first-1:last]),'source_hash':hashlib.sha256(raw).hexdigest()}
        proof['evidence_id'] = 'expand-src-'+digest(proof)[:24]
        self.proofs[proof['evidence_id']] = proof
        self.read_methods.add(method_id)
        return {'status':'supported','evidence':proof,'callable':self.symbols.describe(method)}

    def relations(self, method_id, direction, kinds, limit=8):
        method = self._method(method_id)
        output = []
        for kind, source, target, detail in self.rows:
            here, there = (source,target) if direction=='forward' else (target,source)
            if kind not in kinds or here[0]!=method.repository_relative_path or not method.start_line<=here[1]<=method.end_line:
                continue
            matches = self.symbols.at(*there)
            if len(matches)!=1 or test_source(there[0]):
                continue
            other = matches[0]
            record = {'kind':kind,'source':source,'target':target,'detail':detail,
                      'target_method_id':other.entity_id,'target_callable':self.symbols.describe(other),
                      'status':'STATIC_RELATION_NOT_END_TO_END_DATAFLOW', 'graph_sha256':self.graph_hash}
            record['evidence_id']='expand-edge-'+digest(record)[:24]
            if record not in output:
                output.append(record)
        return {'status':'supported' if output else 'unknown','relations':output[:limit],
                'unresolved':['Dispatch feasibility, receiver identity and value continuity require separate evidence.']}

    def dispatch(self, name, arguments):
        if self.shared_runner is not None:
            if self.shared_runner.tool_calls>=self.shared_runner.tool_limit:
                raise BudgetExceeded('Shared A1 tool budget exhausted')
            self.shared_runner.tool_calls+=1
        if name=='search_symbol':
            query = arguments['query']
            if not isinstance(query,str) or not query.strip():
                raise ValueError('Nonempty symbol query required')
            candidates = [self.symbols.describe(m) for m in self.symbols.methods.values()
                          if not test_source(m.repository_relative_path) and query.lower() in (m.qualified_name+m.signature).lower()]
            return {'status':'supported' if candidates else 'unknown','candidates':candidates[:16], 'total':len(candidates)}
        if name=='inspect_method':
            return self.inspect(**arguments)
        method_id = arguments.get('method_id')
        kinds = {'CODEQL_CALL','CODEQL_DIRECT_CALL','CODEQL_VIRTUAL_DISPATCH'}
        if name in {'inspect_callers','inspect_callees','inspect_dispatch','expand_subgraph'}:
            return self.relations(method_id, 'backward' if name=='inspect_callers' else 'forward',
                                  {'CODEQL_VIRTUAL_DISPATCH'} if name=='inspect_dispatch' else kinds)
        if name=='inspect_field_relations':
            return self.relations(method_id,'forward',{'CODEQL_FIELD_STATE'})
        if name in {'inspect_consumers','query_local_dataflow','inspect_template_binding'}:
            query_type = {'inspect_consumers':'value_consumer','query_local_dataflow':'value_consumer',
                          'inspect_template_binding':'template_binding'}[name]
            self._method(method_id)
            slot = arguments.get('slot')
            context = {**arguments.get('context',{}),'graph_sha256':self.graph_hash,'direction':arguments.get('direction','forward'),'limit':8}
            key = {'source_sha256':self.source_hash,'dependencies':self.dependencies,'method_id':method_id,
                   'slot':slot,'context':context,'query_type':query_type,'rule_version':'e2-contract-query-01'}
            return self.cache.fetch(key,lambda:self.retrieval.query(method_id=method_id,query_type=query_type,slot=slot,context=context,
                                                                    direction=context['direction'],limit=8))
        if name=='inspect_dependency_contract':
            if self.contract_recovery is None:
                return {'status':'unknown','reason':'AUTOMATIC_CONTRACT_DISABLED'}
            if 'evidence_id' in arguments:
                package=self.contract_packages.get(arguments['evidence_id'])
                if package is None:
                    return {'status':'unknown','reason':'CONTRACT_NOT_RETRIEVED_IN_THIS_PROJECT'}
                anchor=next((e for e in package['evidence'] if e['entry']==arguments.get('entry')),None)
                if anchor is None:
                    return {'status':'unknown','reason':'CONTRACT_ENTRY_NOT_FOUND'}
                import zipfile
                first,last=arguments.get('start_line'),arguments.get('end_line')
                if type(first) is not int or type(last) is not int or not 1<=first<=last or last-first>=160:
                    raise ValueError('Exact bounded dependency source window required')
                with zipfile.ZipFile(anchor['archive']) as archive:
                    raw=archive.read(anchor['entry'])
                if hashlib.sha256(raw).hexdigest()!=anchor['source_hash'] or last>len(raw.splitlines()):
                    raise ValueError('Dependency source hash or bounds mismatch')
                return {'status':'supported','evidence':{**{k:v for k,v in anchor.items() if k!='source'},
                        'start_line':first,'end_line':last,'source':'\n'.join(raw.decode().splitlines()[first-1:last])}}
            # Dependency identity and exact types come from the local declaration/call;
            # no fallback from a similar method name or a different version.
            package=self.contract_recovery.recover(**arguments)
            if package.get('status')!='supported':
                return package
            self.contract_packages[package['evidence_id']]=package
            # E2's bounded source-window convention: keep the full artifact local;
            # expose the selected declaration and hash-addressed support references.
            view={k:package[k] for k in ('status','evidence_id','coordinate','method_signature','parameters',
                                         'parameter_semantics','return_semantics','applicability','security_status','unresolved')}
            view['evidence']=[package['evidence'][0]] if package['evidence'][0]['end_line']-package['evidence'][0]['start_line']<160 else []
            view['support_references']=[{k:v for k,v in e.items() if k!='source'} for e in package['evidence']]
            return view
        raise ValueError('Unsupported expansion tool')

    def independent_entries(self):
        sites, census = build_index(self.source,self.symbols,self.graph,{},[],[],[],enabled=True)
        groups = defaultdict(list)
        for site in sites:
            groups[site['file']].append({'method_id':site['canonical_callable_id'],
                                        'kind':'unresolved_operation' if site['sink_semantics']=='UNKNOWN' else 'risk_operation',
                                        'evidence':site,'unresolved':site['unresolved_evidence']})
        # Framework declarations are exploration entries, never inferred vulnerabilities.
        for method in self.symbols.methods.values():
            if test_source(method.repository_relative_path):
                continue
            lines = (self.source/method.repository_relative_path).read_text().splitlines()
            declaration = '\n'.join(lines[max(0,method.start_line-3):min(method.end_line,method.start_line+2)])
            if any(annotation in declaration for annotation in ('@RequestMapping','@GetMapping','@PostMapping','@Override')):
                groups[method.repository_relative_path].append({'method_id':method.entity_id,'kind':'framework_declaration',
                    'evidence':{'file':method.repository_relative_path,'line':method.start_line,
                                'source_hash':hashlib.sha256((self.source/method.repository_relative_path).read_bytes()).hexdigest(),
                                'declaration':declaration},'unresolved':['Actual framework binding and input operands']})
        # File interleaving is only a preview; the policy may search any indexed symbol,
        # caller, consumer or relationship, irrespective of this queue or native alerts.
        queue=[]
        while any(groups.values()):
            for file in sorted(groups):
                if groups[file]:
                    queue.append(groups[file].pop(0))
        return queue, {'native_alert_required':False,'risk_census':census,
                       'unknown_operations_are_navigation_only':True}


class ExpansionAgent:
    """One ReAct policy using a scheduler callback and A1's candidate adapter.

    scheduler(context) must be the existing budgeted/journaled Harness callable.
    This module creates no provider and cannot spend tokens by itself. The caller
    must give it only the *remaining* shared request/token allowance. Offline
    scripts supply a clearly labelled deterministic policy, never model replay.
    """
    def __init__(self, tools, scheduler, submit_candidate, *, config=ExpansionConfig()):
        self.tools, self.scheduler, self.submit_candidate, self.config = tools,scheduler,submit_candidate,config
        if not 1<=config.max_steps<=28 or not 1<=config.max_tools<=128:
            raise ValueError('Bounded exploration required')
        self.seen=set()
        self.ledger=[]
        self.candidates=[]

    def run(self, initial):
        if not self.config.enabled:
            return {'status':'disabled','ledger':[],'candidates':[]}
        observations=[]
        tool_calls=0
        started=time.monotonic()
        for turn in range(self.config.max_steps):
            remaining=self.config.max_tools-tool_calls
            if self.tools.shared_runner is not None:
                remaining=min(remaining,self.tools.shared_runner.tool_limit-self.tools.shared_runner.tool_calls)
            if remaining<=0:
                break
            action = self.scheduler({'agent':'Expansion','initial':initial,'observations':observations[-4:],
                                     'tools_remaining':remaining,'turn':turn})
            if action.get('action')=='finish':
                break
            for field in ('hypothesis','missing_fact','purpose','expected_evidence'):
                if not isinstance(action.get(field),str) or not action[field].strip():
                    raise ValueError('Every exploration action needs '+field)
            if action.get('action')=='submit_candidate':
                # Original A1 validates exact expression anchors, protocol and caps.
                candidate_id=self.submit_candidate(action['candidate'])
                result={'candidate_id':candidate_id,'status':'submitted' if candidate_id else 'deferred_cap'}
                if candidate_id:
                    self.candidates.append(candidate_id)
            else:
                if tool_calls>=self.config.max_tools:
                    break
                semantic_tool={'expand_subgraph':'inspect_callees','query_local_dataflow':'inspect_consumers'}.get(action.get('tool'),action.get('tool'))
                key=digest([semantic_tool,action.get('arguments',{})])
                if key in self.seen:
                    result={'status':'DUPLICATE_QUERY_REJECTED'}
                else:
                    self.seen.add(key)
                    tool_calls+=1
                    try:
                        result=self.tools.dispatch(action['tool'],action.get('arguments',{}))
                    except (ValueError,KeyError) as error:
                        result={'status':'invalid_request','reason':str(error)}
            record={'action':action,'result':result}
            self.ledger.append(record)
            observations.append(record)
        return {'status':'stopped','ledger':self.ledger,'candidates':self.candidates,'tool_calls':tool_calls,
                'elapsed_s':time.monotonic()-started,'model_usage':'Owned by the shared Harness journal; never inferred from tool turns.'}
