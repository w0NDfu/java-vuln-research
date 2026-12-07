"""Unknown model references are action errors. Frozen changes remain fatal."""
from research.next_stage.discovery_v2_repair02.integrity import (
    FrozenInputs as FrozenInputsBase, IntegrityFailure, CheckedCandidateAdapter,
)
from .protocol import ActionError


class FrozenInputs(FrozenInputsBase):
    def check_candidate(self, action, observed, proofs):
        self.check()
        if any(ref not in observed for ref in action.get('known_evidence', [])):
            raise ActionError('UNOBSERVED_EVIDENCE', 'Support must reference already observed evidence IDs')
        for step in action.get('candidate', {}).get('steps', []):
            if (not isinstance(step, dict) or step.get('evidence_id') not in proofs
                    or step.get('evidence_id') not in observed
                    or step.get('method_id') != proofs[step['evidence_id']].get('method_id')):
                raise ActionError('UNOBSERVED_SOURCE', 'Candidate steps must reference observed source in this worker')
        return super().check_candidate(action, observed, proofs)
