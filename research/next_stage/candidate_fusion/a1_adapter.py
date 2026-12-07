"""Transfer only revalidated source windows to an isolated original A1 runner."""
from copy import deepcopy
import hashlib


class A1CandidateAdapter:
    def __init__(self, runner, expansion_tools):
        self.runner, self.tools = runner,expansion_tools
        if expansion_tools.shared_runner is not None and expansion_tools.shared_runner is not runner:
            raise ValueError('Expansion must use one shared A1 budget')
        expansion_tools.shared_runner=runner

    def __call__(self, draft):
        normalized=deepcopy(draft)
        for step in normalized.get('steps',[]):
            proof=self.tools.proofs.get(step.get('evidence_id'))
            if proof is None:
                # Existing A1 evidence is checked by A1.candidate itself.
                continue
            raw=(self.tools.source/proof['file']).read_bytes()
            if hashlib.sha256(raw).hexdigest()!=proof['source_hash']:
                raise ValueError('Expansion source changed')
            method_id=self.runner.legacy_for_ast.get(proof['method_id'],proof['method_id'])
            transferred=self.runner.read(method_id,proof['start_line'],proof['end_line'])
            step['method_id']=transferred['method_id']
            step['evidence_id']=transferred['evidence_id']
        return self.runner.candidate(normalized)
