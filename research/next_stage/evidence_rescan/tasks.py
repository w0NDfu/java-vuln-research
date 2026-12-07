"""Deterministic, bounded tasks; no extra LLM or unconfirmed pattern promotion."""
from research.next_stage.evidence_retrieval import digest


class RescanGenerator:
    def __init__(self, *, enabled=False):
        self.enabled=enabled
        self.triggered=set()
        self.tasks={}

    def generate(self, candidate, verdict, facts, targets, *, level=0, budget=2):
        if not self.enabled:
            return []
        if verdict not in {'TP','FP','UNCONFIRMED'} or type(budget) is not int or not 1<=budget<=4:
            raise ValueError('Explicit semantic verdict and bounded budget required')
        origin=candidate['candidate_path_id']
        trigger=(origin,level)
        if trigger in self.triggered:
            return []
        existing={n['entity_id'] for n in candidate['ordered_nodes']}
        usable=[f for f in facts if f.get('status')=='CONFIRMED' and f.get('evidence_ids')
                and f.get('source_hash') and f.get('file') and type(f.get('line')) is int]
        if verdict=='FP':
            usable=[f for f in usable if f.get('kind')=='protection']
        if not usable:
            return []
        output=[]
        for target in targets:
            # A new method, consumer or specifically new relationship is mandatory.
            if target['method_id'] in existing and not target.get('new_relation'):
                continue
            if not target.get('evidence_ids') or not target.get('relation'):
                continue
            pattern={'confirmed_facts':[f['fact'] for f in usable],
                     'intent':{'TP':'find_similar_effect_and_check_conditions','FP':'check_whether_protection_applies',
                               'UNCONFIRMED':'retrieve_missing_facts_only'}[verdict],
                     'unknown_conditions':candidate.get('uncertainties',[])}
            task={'origin_candidate':origin,'evidence_ids':sorted({e for f in usable for e in f['evidence_ids']}|set(target['evidence_ids'])),
                  'search_pattern':pattern,'target_symbols':[target['method_id']], 'target_relation':target['relation'],
                  'expected_evidence':target.get('expected_evidence','Exact source, value operands and applicable conditions'),
                  'exclusion_conditions':['No vulnerability assumed','Already explored same relation excluded',
                                          'Benchmark location hits are not semantic TP'],
                  'budget':{'tool_calls':budget,'model_requests':0},'status':'PENDING','level':level,
                  'semantic_verdict':verdict}
            task['task_id']='rescan-'+digest([pattern,target['method_id'],target['relation'],level])[:24]
            if task['task_id'] not in self.tasks:
                self.tasks[task['task_id']]=task
                output.append(task)
            if len(output)>=budget:
                break
        if output:
            self.triggered.add(trigger)
        return output

    def execute(self, task, tools):
        if task['status']!='PENDING':
            raise ValueError('A rescan task executes at most once')
        result=tools.dispatch('inspect_method',{'method_id':task['target_symbols'][0]})
        task['status']='EVIDENCE_RETRIEVED' if result.get('status')=='supported' else 'UNRESOLVED'
        task['result']=result
        return result
