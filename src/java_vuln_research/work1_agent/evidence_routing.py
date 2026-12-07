"""Read-only A3 audit primitives. Not connected to A1 detection or scoring."""
from __future__ import annotations

import json
import re
from collections.abc import Mapping
from types import MappingProxyType


def freeze(value):
    if isinstance(value, Mapping): return MappingProxyType({k:freeze(v) for k,v in value.items()})
    if isinstance(value, (list,tuple)): return tuple(freeze(v) for v in value)
    return value


class ReadOnlyEvidenceView:
    """A project-scoped view of existing frozen records, never another source cache."""
    def __init__(self, project_id, records):
        self.project_id = project_id
        values = {}
        for record in records:
            if record.get('project_id',project_id) != project_id:
                raise ValueError('Cross-project evidence is not permitted.')
            identity = record['evidence_id']
            if identity in values: raise ValueError('Duplicate evidence ID in one snapshot.')
            values[identity] = freeze({**record,'project_id':project_id})
        self.records = MappingProxyType(values)


class SinkSemanticRouter:
    """Propose effects from resolved API identity; never retag or create a finding."""
    RULES = {
        'CWE-22': {
            'hudson.FilePath': {'readToString','read','write'},
            'java.nio.file.Files': {'readString','readAllBytes','readAllLines','newInputStream','newOutputStream','write','writeString'},
            'java.io.FileInputStream': {'<init>'}, 'java.io.FileOutputStream': {'<init>'},
            'org.apache.sling.api.resource.ResourceResolver': {'getResource','resolve'},
        },
        'CWE-78': {
            'java.lang.Runtime': {'exec'}, 'java.lang.ProcessBuilder': {'start'},
            'hudson.Launcher.ProcStarter': {'start'},
        },
        'CWE-79': {
            'javax.servlet.ServletOutputStream': {'write','print','println'},
            'jakarta.servlet.ServletOutputStream': {'write','print','println'},
            'javax.servlet.jsp.JspWriter': {'write','print','println'},
            'jakarta.servlet.jsp.JspWriter': {'write','print','println'},
        },
        'CWE-94': {
            'javax.script.ScriptEngine': {'eval'}, 'groovy.lang.GroovyShell': {'evaluate','parse'},
            'groovy.lang.GroovyClassLoader': {'parseClass'},
            'org.apache.commons.jexl3.JexlExpression': {'evaluate'},
            'org.apache.commons.jexl3.JexlScript': {'execute'},
        },
    }
    EFFECTS = {'CWE-22':'FILE_OR_RESOURCE_ACCESS','CWE-78':'PROCESS_EXECUTION',
               'CWE-79':'WEB_OUTPUT','CWE-94':'DYNAMIC_CODE_EVALUATION'}

    @staticmethod
    def supported_arity(owner, method, arity):
        if owner=='java.lang.Runtime': return method=='exec' and arity in {1,2,3}
        if owner in {'java.lang.ProcessBuilder','hudson.Launcher.ProcStarter'}: return arity==0
        if owner=='hudson.FilePath':
            return arity in ({0} if method in {'read','readToString'} else {0,2})
        if owner in {'java.io.FileInputStream','java.io.FileOutputStream'}:
            return arity in ({1} if owner.endswith('InputStream') else {1,2})
        if owner=='java.nio.file.Files':
            if method in {'readString','readAllLines'}: return arity in {1,2}
            if method=='readAllBytes': return arity==1
            return arity >= (2 if method in {'write','writeString'} else 1)
        if owner=='org.apache.sling.api.resource.ResourceResolver': return arity in {1,2}
        if owner.startswith(('javax.servlet.','jakarta.servlet.')):
            return arity in ({1,3} if method=='write' else {0,1} if method=='println' else {1})
        if owner=='javax.script.ScriptEngine': return arity in {1,2}
        if owner in {'groovy.lang.GroovyShell','groovy.lang.GroovyClassLoader'}: return arity in {1,2,3}
        if owner.startswith('org.apache.commons.jexl3.'): return arity>=1
        return False

    def route(self, call):
        owners = {re.sub(r'<.*>','',o).replace('$','.') for o in call.get('resolved_owners', [])}
        base = {k:call.get(k) for k in ['file','line','column','end_line','expression','arguments','evidence_ids','source_sha256']}
        base.update(status='UNRESOLVED_HYPOTHESIS',cwe_hypotheses=[],flow_status='NOT_PROVEN',
                    confirmation_status='NOT_A_VERIFIED_VULNERABILITY')
        if len(owners) != 1:
            return {**base,'effect':'UNKNOWN','reason':'Call target absent or ambiguous; method name cannot select a CWE.'}
        owner = next(iter(owners));method = call['name']
        base.update(api_owner=owner,api_method=method,arity=len(call.get('arguments',[])),
                    signature_resolution='DECLARING_TYPE_AND_AST_NAME_ARITY_ONLY')
        for cwe, rules in self.RULES.items():
            if method in rules.get(owner,set()) and self.supported_arity(owner,method,len(call.get('arguments',[]))):
                base['cwe_hypotheses'].append({'cwe':cwe,'effect':self.EFFECTS[cwe],
                    'sink_confidence':'RESOLVED_API_EFFECT','status':'UNRESOLVED_HYPOTHESIS',
                    'command_interpretation':'NOT_ASSUMED' if cwe=='CWE-78' else None,
                    'needs':['input_control','argument_or_receiver_value_link','guard_and_context_check']})
        if not base['cwe_hypotheses']:
            base.update(effect='NO_RECOGNIZED_SENSITIVE_EFFECT',reason='Resolved API is not a supported sink; no name-based inference.')
        return base


def shadow_rank(rows, features):
    """One fixed lexicographic shadow inside the existing pool, without labels."""
    pool = list(rows[:30])
    def key(item):
        f = features.get(item['method_id'],{})
        return tuple(-int(f.get(k,0)) for k in [
            'resolved_sensitive_calls','static_parameter_argument_links',
            'verified_field_transfers','verified_lifecycle_transfers',
            'known_static_input_sink_links','method_resolvable','evidence_complete'])
    # Python's stable sort retains A1 order on ties. No fields/name/co-location bonus.
    return sorted(pool,key=key)


def conservative_dedup(candidates, sink_resolver):
    """Only exact anchored-path/mechanism equivalence; all originals remain available."""
    seen, retained, mapping = {}, [], []
    for candidate in candidates:
        nodes = candidate['ordered_nodes']
        sink = sink_resolver(nodes[-1])
        if not sink:
            key = ('UNRESOLVED_SINK',candidate['candidate_path_id'])
        else:
            path = [(n['repository_relative_path'],n['start_line'],n.get('end_line',n['start_line']),
                     n['role'],n['expression'].strip(),n.get('content_sha256')) for n in nodes]
            mechanism = {k:candidate.get(k) for k in ['input_reason','effect_reason','guard_analysis','conditions','uncertainties']}
            key = json.dumps([candidate['cwe'],sink,path,mechanism],sort_keys=True,ensure_ascii=False)
        target = seen.get(key)
        if target is None:
            target = candidate['candidate_path_id'];seen[key] = target;retained.append(candidate)
        mapping.append({'original':candidate['candidate_path_id'],'retained':target,
                        'reason':'EXACT_EQUIVALENCE' if target!=candidate['candidate_path_id'] else 'PRESERVED'})
    return retained,mapping
