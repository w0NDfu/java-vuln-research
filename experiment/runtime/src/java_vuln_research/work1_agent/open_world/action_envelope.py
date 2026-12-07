"""Versioned action decoding; a response cannot declare its own accepted format."""
from copy import deepcopy
from .action_contract import METADATA, describe, normalize

FORMATS = {'flat-v1', 'operation-params-v1', 'executable-wrapper-v1'}


def shape(raw):
    if not isinstance(raw, dict):
        return 'invalid'
    if isinstance(raw.get('params'), dict) and isinstance(raw.get('operation'), str):
        return 'operation-params-v1'
    if isinstance(raw.get('allowed_executable_parameters'), dict) and 'operation' not in raw and 'params' not in raw:
        return 'executable-wrapper-v1'
    return 'flat-v1'


def decode(raw, schema):
    """Decode only the version explicitly delivered by the request builder.

    The exact historical unversioned operation registry advertised flat fields.
    Its two observed wrappers are schema mismatches, not inferred new versions.
    """
    if not isinstance(schema, dict):
        raise ValueError('ACTION_SCHEMA_UNKNOWN')
    version = schema.get('format_version')
    if version is None:
        historical = describe()
        historical.pop('format_version', None)
        if schema != historical:
            raise ValueError('ACTION_SCHEMA_UNKNOWN')
        version = 'flat-v1'
    if version not in FORMATS:
        raise ValueError('ACTION_SCHEMA_UNKNOWN')
    if not isinstance(raw, dict) or shape(raw) != version:
        raise ValueError('ACTION_SCHEMA_MISMATCH: request=' + version + ', response=' + shape(raw))
    if version == 'operation-params-v1':
        if set(raw) - METADATA - {'operation', 'params', 'allowed_executable_parameters'}:
            raise ValueError('Ambiguous operation/params envelope')
        params = raw['params']
        allowed = raw.get('allowed_executable_parameters')
        if allowed is not None and (not isinstance(allowed, list) or any(not isinstance(k, str) for k in allowed) or set(allowed) != set(params)):
            raise ValueError('Envelope parameter declaration mismatch')
        if 'operation' in params or set(params) & METADATA:
            raise ValueError('Envelope executable/metadata conflict')
        value = {'operation': raw['operation'], **deepcopy(params)}
    elif version == 'executable-wrapper-v1':
        if set(raw) - METADATA - {'allowed_executable_parameters'}:
            raise ValueError('Ambiguous executable wrapper')
        value = deepcopy(raw['allowed_executable_parameters'])
        if set(value) & METADATA:
            raise ValueError('Wrapper executable/metadata conflict')
    else:
        value = deepcopy(raw)
    operation = value.get('operation')
    entry = schema.get('operations', {}).get(operation)
    if not isinstance(entry, dict):
        reason=schema.get('unavailable_operations',{}).get(operation,'Operation was not offered in this request.')
        raise ValueError('Operation absent from request allowlist: '+str(operation)+'. '+reason+
                         ' Available operations: '+', '.join(sorted(schema.get('operations',{})))+'. No action executed.')
    permitted = set(entry.get('required', [])) | set(entry.get('optional', []))
    extra=set(value)-METADATA-permitted-{'operation'}
    missing=set(entry.get('required',[]))-set(value)
    if extra or missing:
        raise ValueError('Action fields differ from request schema for '+str(operation)+
                         ': missing='+str(sorted(missing))+'; extra='+str(sorted(extra))+
                         '; required='+str(entry.get('required',[]))+'; optional='+str(entry.get('optional',[]))+
                         '. Do not mix parameter names from another operation. No action executed.')
    if operation in ('program_fact_query', 'codeql_generic_facts', 'joern_query'):
        key = 'template_id' if operation == 'joern_query' else 'query_id'
        if value.get(key) not in schema.get('query_ids', {}).get(operation, []):
            raise ValueError('Query absent from request allowlist')
    value.update({k: deepcopy(v) for k, v in raw.items() if k in METADATA})
    return value


def normalize_declared(raw, schema, model=None):
    return normalize(decode(raw, schema), model)
