"""Typed proof payloads retain semantics and hashes; verbose process logs stay immutable."""
from copy import deepcopy
from .standalone_common import digest
from pathlib import Path
import hashlib

def producer_projection(record):
    full=record.get('producer_provenance',{});p=full.get('provenance',{})
    view={k:deepcopy(v) for k,v in full.items() if k not in ('provenance','native_database')}
    view['provenance']={k:deepcopy(p[k]) for k in ('source_hash','source_file_hash','database_hash','database_hash_basis','codeql_version','query_hash','query_template_hash','result_hash','exit_code','limitations','arguments') if k in p}
    if 'native_database' in full:view['native_database']={k:v for k,v in full['native_database'].items() if k in ('input_core_hash','input_preserved','scratch_initial_core_hash','scratch_final_core_hash','policy')}
    view['complete_archive']={'evidence_id':record['evidence_id'],'producer_provenance_sha256':digest(full),'contents':'Complete command, compiler logs and artifact paths in immutable evidence record; source/DB/query/result identities retained here'}
    return view

def counterexample_projection(record):
    view={k:deepcopy(v) for k,v in record.items() if k!='receipt'};receipt=record['receipt']
    view['receipt']={'receipt_id':receipt['receipt_id'],'stages':[{**{k:deepcopy(s[k]) for k in ('command','exit_code','stdout_sha256','stderr_sha256','parent_environment_keys')},'sandbox_flags':[f for f in s['sandbox_command'] if f in ('--unshare-all','--new-session','--ro-bind','--bind','--proc','--dev')],'complete_sandbox_command_sha256':digest(s['sandbox_command'])} for s in receipt['stages']],'artifacts':[{'name':Path(p).name,'sha256':h} for p,h in receipt['artifacts'].items()]}
    view['complete_execution_archive']={'evidence_id':record['evidence_id'],'receipt_sha256':digest(receipt),'all_paths_commands_logs_preserved':True}
    if record.get('fixture_mode')=='BASH_INTERPRETER':
        targets=[(Path(p),h) for p,h in receipt['artifacts'].items() if Path(p).name=='CounterexampleTarget.java']
        if len(targets)!=1:raise ValueError('Interpreter probe source missing')
        path,expected=targets[0];raw=path.read_bytes()
        if hashlib.sha256(raw).hexdigest()!=expected:raise ValueError('Interpreter probe source changed')
        view['executed_fixture']={'kind':'FIXED_INTERPRETER_PROBE','source':raw.decode(),'sha256':expected,'not_the_project_command_body':True}
    return view
