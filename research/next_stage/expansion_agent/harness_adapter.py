"""Existing RequestJournal owns all requests, retries, tokens and time limits."""
import json
import re

EXPANSION_PROMPT = '''You are the single Expansion Agent. Explore current project source and
versioned dependency evidence. Do not assume a vulnerability from API names or a
static edge. Keep unknown input, consumer and protection conditions unresolved.
Return one JSON action: finish, tool, or submit_candidate. Every non-finish action
must include hypothesis, missing_fact, purpose, expected_evidence. Tool actions
have tool and arguments. Candidate actions use the unchanged A1 draft protocol.
Never retag old candidates or infer TP from a benchmark location hit.'''


class JournaledExpansionPolicy:
    """Explicit adapter; constructing it does not create or contact a provider.

    journal must be the SAME live A1 RequestJournal (not an extra budget). Reuse
    is disabled: changed A1/A2/A3 inputs cannot consume another arm's output.
    Only the separately approved experiment entry point may construct this with
    an externally configured policy. Offline code never constructs a provider.
    """
    def __init__(self, journal, policy, *, experiment_arm):
        if not experiment_arm:
            raise ValueError('Independent experiment arm required')
        self.journal, self.policy, self.arm = journal,policy,experiment_arm
        if policy.system_prompt != EXPANSION_PROMPT:
            raise ValueError('Explicit Expansion prompt required')

    def __call__(self, context):
        # Arm is part of the complete request key, preventing cross-arm replay.
        context=json.loads(re.sub(r'CVE-\d{4}-\d+','[identifier removed]',json.dumps(context),flags=re.I))
        result=self.journal.wrap(self.policy)({**context,'role':'expansion','benchmark_first':True,
                                               'experiment_arm':self.arm})
        return json.loads(result.content)
