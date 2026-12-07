"""Lossless key/value tables for an oversized reassessment, with exact decoding."""
from collections import Counter
from copy import deepcopy
import hashlib
import json

FORMAT = '_reassessment_serialization'
VERSION = 'exact-reassessment-tables-v1'


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def sha(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def factor_reassessment(context):
    if context.get('role') != 'violation_reassess' or FORMAT in context:
        raise ValueError('Exact reassessment encoding requires an unencoded reassessment')
    return _factor_exact_tables(context)


def factor_portfolio(context):
    if context.get('role') != 'behavior_portfolio_review' or FORMAT in context:
        raise ValueError('Exact Portfolio encoding requires an unencoded Portfolio')
    return _factor_exact_tables(context)


def factor_assessment(context):
    """Retain the complete assessment schema and evidence through exact tables."""
    if context.get('role') not in ('assess', 'investigate', 'invariant_review') or FORMAT in context:
        raise ValueError('Exact assessment encoding requires an unencoded assessment/investigation')
    return _factor_exact_tables(context)


def _factor_exact_tables(context):
    counts = Counter(); keyset = set(); record_counts = Counter()
    def count(value):
        if isinstance(value, (dict, list)):
            raw = canonical(value)
            if len(raw) >= 256: record_counts[raw] += 1
        if isinstance(value, dict):
            if not all(isinstance(k, str) for k in value):
                raise ValueError('JSON object keys must be strings')
            keyset.update(value)
            for key, child in value.items():
                counts[key] += 1; count(child)
        elif isinstance(value, list):
            for child in value: count(child)
        elif isinstance(value, str) and len(value) >= 8:
            counts[value] += 1
    count(context)
    from context_serialization import token_count
    selected_strings = {s for s, n in counts.items() if n > 1 and token_count(s) > 8}
    path_prefixes = Counter()
    for text, n in counts.items():
        if not text.startswith('/home/') or text in selected_strings: continue
        for index, char in enumerate(text):
            if char == '/' and index > 40: path_prefixes[text[:index+1]] += n
    prefix = max((p for p,n in path_prefixes.items() if n > 1),
                 key=lambda p: (path_prefixes[p]-1)*token_count(p)-6*path_prefixes[p], default=None)
    if prefix and (path_prefixes[prefix]-1)*token_count(prefix) <= 6*path_prefixes[prefix]: prefix = None
    strings = sorted(keyset | selected_strings | ({prefix} if prefix else set()))
    aliases = {s: i for i, s in enumerate(strings)}
    schemas, schema_ids, records, record_ids = [], {}, [], {}
    def encode(value, expanded=False):
        if not expanded and isinstance(value, (dict, list)):
            raw = canonical(value)
            if record_counts[raw] > 1:
                if raw not in record_ids:
                    record_ids[raw] = len(records); records.append(None)
                    records[record_ids[raw]] = encode(value, expanded=True)
                return [-3, record_ids[raw]]
        if isinstance(value, dict):
            keys = tuple(sorted(value))
            if keys not in schema_ids:
                schema_ids[keys] = len(schemas); schemas.append([aliases[k] for k in keys])
            return [schema_ids[keys], *[encode(value[k]) for k in keys]]
        if isinstance(value, list): return [-1, *[encode(v) for v in value]]
        if isinstance(value, str) and value in selected_strings: return '~' + str(aliases[value])
        if isinstance(value, str) and prefix and value.startswith(prefix): return [-4, aliases[prefix], value[len(prefix):]]
        if isinstance(value, str) and value.startswith('~'): return '~' + value
        return value
    data = encode(context)
    output = {'schemas': schemas, 'strings': strings, 'records': records, 'data': data}
    output[FORMAT] = {
        'version': VERSION, 'sha256': sha(output), 'semantic_sha256': sha(context),
        'rule': ('Decode recursively: [n,...v] (n>=0) is an object with keys '
                 'strings[schemas[n][i]]; [-1,...v] is an array; string "~i" is strings[i]; '
                 'a string starting "~~" loses one leading tilde; '
                 '[-3,i] is records[i]; [-4,i,s] is strings[i]+s. Scalars are literal. '
                 'Cite decoded IDs; encoding proves nothing.')}
    assert expand_reassessment(output) == context
    return output


def expand_reassessment(context):
    if FORMAT not in context: return context
    form = context[FORMAT]
    if (set(context) != {FORMAT, 'schemas', 'strings', 'records', 'data'}
            or not isinstance(form, dict) or form.get('version') != VERSION
            or form.get('sha256') != sha({k: v for k, v in context.items() if k != FORMAT})):
        raise ValueError('Exact reassessment identity mismatch')
    schemas, strings, records = context['schemas'], context['strings'], context['records']
    if (not isinstance(schemas, list) or not isinstance(strings, list)
            or not all(isinstance(s, str) for s in strings)
            or not all(isinstance(s, list) and all(type(k) is int and 0 <= k < len(strings) for k in s)
                       and len(set(s)) == len(s) for s in schemas)):
        raise ValueError('Invalid reassessment tables')
    if not isinstance(records, list): raise ValueError('Invalid reassessment records')
    def decode(value, visiting=()):
        if isinstance(value, str) and value.startswith('~'):
            if value.startswith('~~'): return value[1:]
            if not value[1:].isascii() or not value[1:].isdigit() or not 0 <= int(value[1:]) < len(strings):
                raise ValueError('Invalid reassessment string reference')
            return strings[int(value[1:])]
        if isinstance(value, dict): raise ValueError('Invalid reassessment encoded object')
        if isinstance(value, list):
            if not value or type(value[0]) is not int: raise ValueError('Invalid reassessment tag')
            tag = value[0]
            if tag == -4:
                if (len(value) != 3 or type(value[1]) is not int
                        or not 0 <= value[1] < len(strings) or not isinstance(value[2], str)):
                    raise ValueError('Invalid reassessment prefix reference')
                return strings[value[1]] + value[2]
            if tag == -3:
                if (len(value) != 2 or type(value[1]) is not int
                        or not 0 <= value[1] < len(records) or value[1] in visiting):
                    raise ValueError('Invalid/cyclic reassessment record reference')
                return decode(records[value[1]], (*visiting, value[1]))
            if tag == -1: return [decode(v, visiting) for v in value[1:]]
            if not 0 <= tag < len(schemas) or len(value) != len(schemas[tag]) + 1:
                raise ValueError('Invalid reassessment object reference')
            return {strings[k]: decode(v, visiting) for k, v in zip(schemas[tag], value[1:])}
        return value
    output = decode(context['data'])
    if sha(output) != form.get('semantic_sha256'):
        raise ValueError('Exact reassessment semantic mismatch')
    return deepcopy(output)
