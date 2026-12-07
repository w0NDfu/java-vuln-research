"""Independent FastTrack A1 CodeQL Evidence Guidance experiment entry."""
from __future__ import annotations

import json
from pathlib import Path

from . import candidate_capacity
from .codeql_evidence import CodeQLEvidenceProvider, verify_fact_refs
from .fasttrack import build_runner
from .proposal.model import canonical_json


INSTRUCTIONS = (
    'codeql_facts are static evidence only. Follow each type, meaning and unknown list. '
    'A possible dispatch is not a runtime call. A same-field pair does not prove value transfer. '
    'A CFG successor is not a guard. A call is not a taint path. Native paths are query-model paths. '
    'Candidate steps still require the original visible source anchors. Optionally add fact_refs '
    'to a candidate as a list of objects with fact_id, type, artifact_sha256 and exact from/to '
    'objects copied from the fact (artifact_sha256 is artifact.sha256). Never change a fact. '
    'A fact reference does not confirm the candidate.'
)


def install_ceg(runner, provider):
    """Leave the uncapped A1 runner untouched when the provider is disabled."""
    if provider is None:
        return
    original_ask, original_candidate = runner.ask, runner.candidate
    active, seen = {}, set()
    refs_file = runner.output/'codeql-fact-refs.jsonl'

    def ask(role, context):
        active.clear()
        if role=='reasoning':
            facts, stats = provider.pack(context['focus']['method_id'],context['source_evidence'],runner.methods)
            # Validation holds a private canonical copy even if a policy mutates its input.
            active.update({f['fact_id']:json.loads(canonical_json(f)) for f in facts})
            runner.event('ceg_packet',focus=context['focus'],fact_ids=list(active),**stats)
            context = {**context,'codeql_facts':facts,'codeql_fact_instructions':INSTRUCTIONS}
        return original_ask(role,context)

    def candidate(draft):
        refs = verify_fact_refs(draft.get('fact_refs',[]),active)
        identity = original_candidate(draft)
        if identity is None or not refs:
            return identity
        new = [r for r in refs if (identity,r['fact_id']) not in seen]
        if new:
            record = {'candidate_path_id':identity,'fact_refs':new}
            with refs_file.open('a',encoding='utf-8') as stream:
                stream.write(canonical_json(record)+'\n')
            seen.update((identity,r['fact_id']) for r in new)
            runner.event('ceg_fact_refs_accepted',**record)
        return identity

    runner.ask, runner.candidate = ask, candidate


def build_ceg_runner(repository, output, team, *, r12_implementation, static_graph, static_report,
                     manifest=None, manifest_sha256=None, sample=None, enabled=False, **runner_options):
    """Build either experimental arm. Both use the existing uncapped A1 candidate adapter."""
    repository, output = Path(repository).resolve(), Path(output).resolve()
    if output.is_relative_to(repository):
        raise ValueError('CEG output must be outside model-visible source.')
    graph, report = Path(static_graph).resolve(), Path(static_report).resolve()
    provider = None
    if enabled:
        if not manifest or not manifest_sha256 or not sample:
            raise ValueError('CEG requires a pinned evidence manifest and sample.')
        provider = CodeQLEvidenceProvider(manifest,manifest_sha256,sample,repository)
        if provider.graph_path.resolve()!=graph or provider.static_report.resolve()!=report:
            raise ValueError('A1 graph or native report does not match the CEG manifest.')
    runner = build_runner(repository,output,team,r12_implementation=r12_implementation,
                          strategy='A1',static_graph=graph,static_report=report,**runner_options)
    if provider is not None and (runner.retrieval.graph.sha256!=provider.graph_sha256
                                 or runner.retrieval.static_sha256!=provider.report_sha256):
        runner.trace.close()
        raise ValueError('A1 loaded different static inputs from those used by CEG.')
    candidate_capacity.install(runner)
    install_ceg(runner,provider)
    return runner,provider


def run_ceg(repository, output, team, **options):
    """Run a supplied A1 policy team. This module does not construct a network client."""
    output = Path(output).resolve()
    if output.is_relative_to(Path(repository).resolve()):
        raise ValueError('CEG output must be outside model-visible source.')
    output.mkdir(parents=True,exist_ok=False)
    runner,provider = build_ceg_runner(repository,output,team,**options)
    try:
        result = runner.run()
        if provider is not None:
            (output/'ceg-provider.json').write_text(canonical_json(provider.stats)+'\n',encoding='utf-8')
        return result
    finally:
        runner.trace.close()
