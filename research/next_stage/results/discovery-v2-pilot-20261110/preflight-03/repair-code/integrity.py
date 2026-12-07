"""Fatal frozen-input and evidence checks, separate from recoverable tool errors."""
from pathlib import Path

from research.next_stage.discovery_v2.runtime import tree_hash
from research.next_stage.expansion_agent.react import sha
from research.next_stage.candidate_fusion.a1_adapter import A1CandidateAdapter
from research.next_stage.evidence_retrieval import digest


class IntegrityFailure(RuntimeError):
    def __init__(self, kind, detail, *, expected=None, actual=None):
        super().__init__(detail)
        self.kind, self.detail = kind, detail
        self.expected, self.actual = expected, actual

    def record(self):
        return {'status': 'RUN_ABORTED_INTEGRITY_FAILURE', 'failure_kind': self.kind,
                'reason': self.detail, 'expected_sha256': self.expected, 'actual_sha256': self.actual}


class FrozenInputs:
    def __init__(self, source, export, native, expected):
        self.source, self.expected = Path(source), dict(expected)
        self.paths = {'static_graph': Path(export)}
        if native is not None:
            self.paths['static_report'] = Path(native)
        self.failure = None
        self.last_snapshot = {}

    def bind_semantic_graph(self, path, expected):
        self.paths['semantic_graph'] = Path(path)
        self.expected['semantic_graph'] = expected

    def snapshot(self):
        values = {}
        try:
            values['source'] = tree_hash(self.source)
        except (OSError, ValueError) as error:
            values['source'] = {'error': type(error).__name__, 'detail': str(error)}
        for name, path in self.paths.items():
            try:
                values[name] = sha(path.read_bytes())
            except OSError as error:
                values[name] = {'error': type(error).__name__, 'detail': str(error)}
        self.last_snapshot = values
        return values

    def abort(self, kind, detail, *, expected=None, actual=None):
        if self.failure is None:
            self.failure = IntegrityFailure(kind, detail, expected=expected, actual=actual)
        raise self.failure

    def check(self):
        if self.failure is not None:
            raise self.failure
        actual = self.snapshot()
        for name, value in actual.items():
            expected = self.expected.get(name)
            if value != expected:
                kind = 'SOURCE_HASH_MISMATCH' if name == 'source' else 'STATIC_GRAPH_MISMATCH'
                self.abort(kind, f'Frozen {name} input changed or is unavailable',
                           expected=expected, actual=value)
        return actual

    def check_candidate(self, action, observed, proofs):
        self.check()
        draft = action.get('candidate', {})
        for ref in action.get('known_evidence', []):
            if ref not in observed:
                self.abort('EVIDENCE_PROVENANCE_INVALID', f'Unobserved supporting evidence {ref}')
        for step in draft.get('steps', []):
            if not isinstance(step, dict):
                continue
            ref = step.get('evidence_id')
            proof = proofs.get(ref)
            if proof is None or ref not in observed or step.get('method_id') != proof.get('method_id'):
                self.abort('EVIDENCE_PROVENANCE_INVALID', f'Unverifiable source evidence {ref}')
            payload = {key: value for key, value in proof.items() if key != 'evidence_id'}
            if proof.get('evidence_id') != ref or ref != 'expand-src-'+digest(payload)[:24]:
                self.abort('EVIDENCE_PROVENANCE_INVALID', 'Source evidence identity does not match its content')
            path = (self.source/proof['file']).resolve()
            if not path.is_relative_to(self.source.resolve()):
                self.abort('EVIDENCE_PROVENANCE_INVALID', 'Source proof escaped the frozen source root')
            actual = sha(path.read_bytes())
            if actual != proof['source_hash']:
                self.abort('SOURCE_HASH_MISMATCH', 'Candidate source proof hash mismatch',
                           expected=proof['source_hash'], actual=actual)
            lines = path.read_text(encoding='utf-8').splitlines()
            if ('\n'.join(lines[proof['start_line']-1:proof['end_line']]) != proof['source']):
                self.abort('EVIDENCE_PROVENANCE_INVALID', 'Source evidence window differs from frozen source')


class CheckedCandidateAdapter(A1CandidateAdapter):
    def __init__(self, runner, tools, integrity):
        super().__init__(runner, tools)
        self.integrity = integrity

    def __call__(self, draft):
        self.integrity.check_candidate({'candidate': draft}, set(self.tools.proofs), self.tools.proofs)
        return super().__call__(draft)
