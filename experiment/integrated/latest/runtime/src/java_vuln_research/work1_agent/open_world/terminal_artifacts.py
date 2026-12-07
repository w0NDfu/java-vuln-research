"""Export a truthful empty candidate set without overwriting prior output."""


def empty_candidate_export(output, candidate_count):
    if type(candidate_count) is not int or candidate_count != 0:
        raise ValueError('Candidate adapter unavailable for a nonempty candidate set')
    path = output / 'candidates.jsonl'
    if path.is_symlink():
        raise ValueError('Candidate export must not be a symlink')
    if path.exists():
        if not path.is_file() or path.stat().st_size:
            raise ValueError('Existing candidate export disagrees with the empty candidate set')
        return {'status': 'REUSED_EMPTY', 'candidate_count': 0, 'adapter_enabled': False}
    with path.open('xb'):
        pass
    return {'status': 'EXPORTED_EMPTY', 'candidate_count': 0, 'adapter_enabled': False}
