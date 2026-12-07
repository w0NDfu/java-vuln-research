"""All proposed actions survive until executed, deduplicated or explicitly rejected."""
from copy import deepcopy
import json
from .standalone_common import digest,save

from .action_contract import ACTION_FIELDS,METADATA,OPERATIONS,normalize

class ActionQueue:
    def __init__(self,path,source_hash,model=None):
        self.path=path;self.source_hash=source_hash;self.model=model
        self.state=json.loads(path.read_text()) if path.exists() else {'source_hash':source_hash,'actions':{},'occurrences':[]}
        if self.state['source_hash']!=source_hash:raise ValueError('Action queue source mismatch')
    def save(self):save(self.path,self.state)
    def enqueue(self,raw,*,behavior_id,invariant_id,gap_id,question,expected_evidence,origin,declared_schema=None):
        reason=None
        try:
            if declared_schema is None:normalized=normalize(raw,self.model)
            else:
                from .action_envelope import normalize_declared
                normalized=normalize_declared(raw,declared_schema,self.model)
                selectors=declared_schema.get('source_entity_selectors')
                if selectors is not None:
                    for action in normalized:
                        if action['operation']!='read_source':continue
                        selected=selectors.get(action.get('entity_id'))
                        if selected is None:raise ValueError('SOURCE_ACTION_SELECTOR_NOT_DELIVERED; select the requested method from the current Wire catalog')
                        first=action.get('start_line',selected['permitted_start_line']);last=action.get('end_line',min(selected['permitted_end_line'],first+79))
                        if not selected['permitted_start_line']<=first<=last<=selected['permitted_end_line']:raise ValueError('SOURCE_ACTION_RANGE_MISMATCH; another method needs its own delivered selector')
        except (ValueError,KeyError,TypeError) as exc:normalized=[];reason=str(exc)
        if len(normalized)>1:
            ids=[self.enqueue({**a,**{k:v for k,v in raw.items() if k in METADATA}},behavior_id=behavior_id,invariant_id=invariant_id,gap_id=gap_id,question=question,expected_evidence=expected_evidence,origin={'source_window_split':origin,'ordinal':n}) for n,a in enumerate(normalized)]
            return ids[0]
        action=normalized[0] if normalized else deepcopy(raw) if isinstance(raw,dict) else {};invalid=not normalized
        identity='action-'+digest([self.source_hash,behavior_id,invariant_id,gap_id,action if not invalid else raw])[:32]
        self.state['occurrences'].append({'action_id':identity,'raw_action':deepcopy(raw),'origin':origin,'ordinal':len(self.state['occurrences'])})
        self.state['actions'].setdefault(identity,{'action_id':identity,'behavior_id':behavior_id,'invariant_id':invariant_id,'gap_id':gap_id,'question':raw.get('question',question) if isinstance(raw,dict) else question,'expected_evidence':raw.get('expected_evidence',expected_evidence) if isinstance(raw,dict) else expected_evidence,'estimated_cost':raw.get('estimated_cost',{'tools':1}) if isinstance(raw,dict) else {'tools':1},'action':action,'status':'REJECTED_INVALID' if invalid else 'PENDING','reason':reason if invalid else 'Question-driven investigation','result_evidence_id':None,'origin':origin})
        self.save();return identity
    def next(self,context=None):
        return next((a for a in self.state['actions'].values() if a['status']=='PENDING' and (context is None or (a['behavior_id'],a['invariant_id'])==context)),None)
    def finish(self,identity,evidence_id,status):
        a=self.state['actions'][identity];a.update(status='DONE' if status not in ('ERROR','FAILED') else 'FAILED',result_status=status,result_evidence_id=evidence_id);self.save()
    def pending(self):return [a for a in self.state['actions'].values() if a['status']=='PENDING']
