"""Dispatch exactly the twelve new, sealed continuation denials, once each."""
from concurrent.futures import ThreadPoolExecutor
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from replay_unadmitted import body_key, reconstruct, rows, send_plan
from java_vuln_research.work1_agent.codeql_evidence import sha
from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded
from java_vuln_research.work1_agent.fasttrack_supplement import verify_seal
from java_vuln_research.work1_agent.harness import ModelTurn
from java_vuln_research.work1_agent.run_harness import OpenLuxChatPolicy


def load(path):
    return json.loads(path.read_bytes())


def final_context(path):
    context = [row['context'] for row in rows(path) if row['event'] == 'model_input'][-1]
    if context['role'] != 'reasoning':
        raise ValueError('Expected the final archived Reasoning request.')
    return context


def denied(path):
    matches = [row for row in rows(path) if row.get('reason') == 'FULL_FACT_PACKAGE_NOT_ADMITTED']
    if len(matches) != 1 or matches[0]['event'] != 'not_admitted':
        raise ValueError(f'Expected one sealed full-fact denial: {path.parent.name}')
    return matches[0]


class Capture:
    def __init__(self, first_reply, target, archived, policy):
        self.first_reply = first_reply
        self.target = target
        self.archived = archived
        self.policy = policy
        self.journal = SimpleNamespace(requests=0, tokens=0)
        self.context = None

    def accept_replay(self, requests, tokens, policy, context):
        reply = self.first_reply
        if body_key(policy, context) != (reply['request_key'], reply['request_bytes']) or reply['status'] != 'RESPONSE':
            raise ValueError('The first supplemental response does not bind this request.')
        self.journal.requests = requests + 1
        self.journal.tokens = tokens + reply['usage']['total_tokens']
        return ModelTurn(reply['content'], reply['usage'], reply['metadata'])

    def call(self, role, context):
        if (self.context is not None or role != 'reasoning' or context != self.archived
                or body_key(self.policy, context) != (self.target['request_key'], self.target['request_bytes'])
                or len(context['codeql_facts']) != self.target['full_fact_count']):
            raise ValueError('Reconstructed continuation differs from the sealed request.')
        self.context = context
        raise BudgetExceeded(self.target['reason'])


def main(original, first, continuation, output, credential):
    for root in (original, first, continuation):
        verify_seal(root, 'SHA256SUMS')
    binding = load(continuation/'input-binding.json')
    if (binding['original_pair'] != sha(original/'pair-config.json')
            or binding['original_batch'] != sha(original/'batch-summary.json')
            or binding['replay_seal'] != sha(first/'SHA256SUMS')):
        raise ValueError('Continuation did not use these sealed inputs.')
    batch = load(continuation/'summary.json')
    if len(batch['samples']) != 12 or any(r['status'] != 'COMPLETE' or r['new_ledger']['requests']
                                        for r in batch['samples']):
        raise ValueError('The second replay requires twelve complete, undispatched continuations.')
    pair = load(original/'pair-config.json')
    cfg = pair['arms']['B']
    prompts = load(original/'system-prompts.json')
    keys = [r['pool_id'] for r in load(original/'samples.json')['projects']]
    if len(set(keys)) != 12 or pair['parallelism'] != 8:
        raise ValueError('Replay scope differs from the authorization.')
    policy = OpenLuxChatPolicy(cfg['endpoint'], cfg['model'], '', system_prompt=prompts['reasoning'],
        timeout=cfg['transport']['read_seconds'], max_output_tokens=cfg['resource_budget_per_arm']['completion_tokens_per_request'],
        json_mode=cfg['json_mode'])
    with TemporaryDirectory(prefix='ceg-second-reconstruct-') as temporary:
        def restore(sample):
            arm = original/'arms'/sample/'B'
            verify_seal(arm, 'SHA256SUMS')
            new = continuation/sample
            target = denied(new/'new-requests.jsonl')
            original_denial = denied(arm/'requests.jsonl')
            first_reply = load(first/sample/'receipt.json')
            capture = Capture(first_reply, target, final_context(new/'trace.jsonl'), policy)
            work = Path(temporary)/sample
            work.mkdir()
            reconstruct(original, sample, cfg, prompts, list(rows(arm/'requests.jsonl')), original_denial,
                        final_context(arm/'trace.jsonl'), work, continuation=capture)
            if capture.context is None:
                raise ValueError(f'Original continuation boundary not reached: {sample}')
            print(sample, 'HASH_VERIFIED', flush=True)
            return sample, target, capture.context

        with ThreadPoolExecutor(max_workers=4) as executor:
            plan = list(executor.map(restore, keys))
    if len({row['request_key'] for _, row, _ in plan}) != 12:
        raise ValueError('Duplicate request in the authorized batch.')
    send_plan(original, output, credential, cfg, prompts, plan, continuation_seal=sha(continuation/'SHA256SUMS'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('original', 'first', 'continuation', 'output', 'credential'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    main(args.original, args.first, args.continuation, args.output, args.credential)
