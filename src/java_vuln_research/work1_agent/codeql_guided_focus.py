"""A small, focus-local automatic packet over the existing on-demand CEG interface."""
from .candidate_capacity import bounded_archive_context
from .selective_ceg import SelectiveCEG


AUTOMATIC_FACTS = 3
PRIMARY = ('NATIVE_TAINT_PATH', 'CODEQL_DIRECT_CALL', 'CODEQL_LOCAL_FLOW')
SECONDARY = ('CODEQL_CALL', 'CODEQL_VIRTUAL_DISPATCH', 'CODEQL_FIELD_STATE')
TASK = (
    'Inspect the supplied codeql_facts as part of this current Java focus. In the existing disposition field, '
    'name the fact IDs you considered, explain their relationship to the current hypothesis, and state whether '
    'and why each changes your judgment or leaves a condition UNKNOWN. Explicitly distinguish static call targets, '
    'local value-flow steps, possible dispatch and same-field pairs from proven propagation or runtime behavior. '
    'Native paths are complete query-model results, with all original intermediate positions. '
    'Source visibility is recorded separately. Request more source or complete fact_id/path_id records through '
    'the existing requests interface when needed. A fact does not require a candidate and does not confirm one. '
    'The initial small packet is automatic; additional facts are expanded only on an explicit request.'
)
PROTECTED_STOPS = {'VERIFICATION_TOKENS_PROTECTED', 'REQUEST_SLOTS_PROTECTED', 'RUN_TIME_PROTECTED'}


class CodeQLGuidedFocus(SelectiveCEG):
    """Keep all existing validation and on-demand operations, adding at most three whole records."""

    def __init__(self, *args):
        super().__init__(*args)
        self.automatic_ids = set()
        self.selection_focus = None
        self.selection = {}

    def augment(self, context):
        if self.focus != self.selection_focus:
            self.selection_focus = self.focus
            self.automatic_ids = set()
        explicit = {key: fact for key, fact in self.delivered.items() if key not in self.automatic_ids}
        self.delivered = dict(explicit)
        chosen, skipped = [], []
        for kind in (*PRIMARY, *SECONDARY):
            if len(chosen) >= AUTOMATIC_FACTS:
                break
            matches = [fact for fact in self.available.values() if fact['type'] == kind]
            if kind == 'CODEQL_DIRECT_CALL':
                matches.sort(key=lambda fact: fact['from'].get('method_id') != self.focus)
            fact = matches[0] if matches else None
            if fact is None:
                continue
            identity = fact['fact_id']
            self.delivered = {**self.delivered, identity: fact}
            payload = super().augment(context)
            payload['codeql_focus_task'] = TASK
            if self.admit(payload, reserve_verification=True, dry_run=True):
                chosen.append(identity)
            else:
                self.delivered.pop(identity, None)
                skipped.append({'fact_id': identity, 'type': kind,
                                'reason': 'COMPLETE_FACT_NOT_ADMITTED', 'budget_reason': self.admit.last_denial})
        self.automatic_ids = set(chosen)
        self.selection = {'automatic_fact_ids': chosen, 'whole_facts_not_admitted': skipped}
        payload = super().augment(context)
        payload['codeql_fact_instructions'] = payload['codeql_fact_instructions'].replace(
            'Unrequested facts are not expanded.',
            'The small initial packet is automatic. Other facts require an explicit request.')
        payload['codeql_focus_task'] = TASK
        payload['codeql_focus_selection'] = self.selection
        # This short explicit status allows source-only A1 work if the directory itself cannot fit.
        if not self.admit(payload, reserve_verification=True, dry_run=True):
            self.delivered = dict(explicit)
            payload = bounded_archive_context(context, len(self.runner.candidates))
            payload['codeql_focus_status'] = {'status': 'GUIDED_PACKAGE_NOT_ADMITTED',
                'reason': self.admit.last_denial, 'complete_fact_ids_omitted': chosen,
                'whole_facts_not_admitted': skipped}
        return payload

    def install(self):
        super().install()
        guided_ask = self.runner.ask

        def ask(role, context):
            previous_stop = self.runner.stop
            result = guided_ask(role, context)
            # A protocol correction is dispatched inside frozen A1.ask, after the outer
            # admission check. Keep its budget stop from disabling the original review phase.
            if (role in ('reasoning', 'discovery') and not previous_stop
                    and self.runner.stop == 'BENCHMARK_BUDGET_COMPLETE'
                    and self.admit.last_denial in PROTECTED_STOPS):
                self.runner.stop = None
                self.exploration_closed = True
                self.event('guided_verification_handoff', reason=self.admit.last_denial)
            if role == 'reasoning':
                self.event('guided_focus_selection', focus=self.focus, **self.selection)
            return result

        self.runner.ask = ask
