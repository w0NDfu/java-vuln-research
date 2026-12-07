"""Fresh physical calls, final-body admission and no speculative verification hold."""
import json,time,hashlib
from dataclasses import dataclass,field,asdict
from pathlib import Path
from ..run_harness import OpenLuxChatPolicy,OPENLUX_ENDPOINT
from .standalone_common import save,append,digest,BudgetStop,span
from .context_builder import OpenWorldContextBuilder
from .request_accounting import provider_usage,summarize
from .generation_profiles import NATIVE_REASSESSMENT_PROFILE,reasoning_effort,reasoning_exhausted

# Exact production role names. The uppercase research stages are recorded in
# ROLE_COMPLETION_CAPS.json; unknown actual names are never silently mapped.
ROLE_COMPLETION_CAPS = {
    'native_reassess':NATIVE_REASSESSMENT_PROFILE['max_completion_tokens'],
    'behavior_portfolio_review':12288,
    'invariant_role_binding':4096,
    'invariant_plan_repair':4096,
    'invariant_investigate':4096,
    'violation_reassess':12288,
    'assess':12288,
    'invariant_review':8192,
    'classification':4096,
    'understand':4096,
    'infer':4096,
    'violation':12288,
    'investigate':12288,
    'discovery':4096,
    'reasoning':4096,
    'verification':8192,
}

def completion_cap(role):
    if role not in ROLE_COMPLETION_CAPS:raise ValueError('Unknown completion-cap role: '+str(role))
    return ROLE_COMPLETION_CAPS[role]

@dataclass
class ResponseOutcome:
    request_id:str
    raw_response_hash:str|None
    transport_state:str
    accounting_state:str
    content_state:str
    accepted_items:list=field(default_factory=list)
    rejected_items:list=field(default_factory=list)
    retained_unknown_ids:list=field(default_factory=list)

class ResponseNotComplete(ValueError):
    def __init__(self,outcome):
        self.outcome=outcome;super().__init__('OUTPUT_INCOMPLETE:'+outcome.content_state)

class OpenWorldModelClient:
    def __init__(self,output,token=None,test_responder=None,max_requests=28,max_tokens=300000,max_seconds=1200,max_output_tokens=4096,*,model='gpt-6-luna'):
        if type(max_output_tokens) is not int or not 1<=max_output_tokens<=32768:raise ValueError('Explicit bounded completion token cap required')
        self.max_output_tokens=max_output_tokens
        if model not in ('gpt-6-luna','gpt-6.1-luna'):raise ValueError('Undeclared experiment model')
        self.model=model
        self.last_outcome=None;self.stage_duration_samples={};self.stage_duration_floor=180.0;self.postprocess_margin=15.0
        self.output=output;self.token=token;self.test_responder=test_responder;self.max_requests=max_requests;self.max_tokens=max_tokens;self.max_seconds=max_seconds;self.started=time.monotonic();self.requests=0;self.tokens=0;self.unsettled=0;self.purpose_usage={};self.actual_model_requests=0
        carry=json.loads((output/'BUDGET_CARRY.json').read_text()) if (output/'BUDGET_CARRY.json').exists() else {}
        self.carry_elapsed_seconds=carry.get('elapsed_seconds',0);self.carry_tool_operations=carry.get('tool_operations',0);self.carry_query_executions=carry.get('unique_query_executions',0)
        self.token_holds=carry.get('held_token_reservations',0)
        if type(self.token_holds)is not int or self.token_holds<0:raise ValueError('Invalid carried unreported token reservation')
        for k in ('physical_requests','reported_tokens','tool_operations','unique_query_executions'):
            if type(carry.get(k,0)) is not int or carry.get(k,0)<0:raise ValueError('Invalid carried accounting')
        if type(self.carry_elapsed_seconds) not in (int,float) or not 0<=self.carry_elapsed_seconds<=1200 or carry.get('unsettled_requests',0):raise ValueError('Cannot restart with invalid or unsettled prior requests')
        self.requests=carry.get('physical_requests',0);self.actual_model_requests=self.requests;self.tokens=carry.get('reported_tokens',0);self.purpose_usage=dict(carry.get('purpose_usage',{}));self.started-=self.carry_elapsed_seconds
        if (output/'requests.jsonl').exists():
            rows=[json.loads(l) for l in (output/'requests.jsonl').read_text().splitlines()];summary=summarize(rows);self.requests+=summary['physical_requests'];self.tokens+=summary['reported_tokens'];self.unsettled=summary['unsettled_requests'];self.token_holds+=summary['held_reservations']
            self.actual_model_requests+=sum(r['event']=='request_started' and not r.get('test_only') for r in rows)
            if test_responder is None and any(r.get('test_only') for r in rows):raise ValueError('TEST_ONLY history cannot become a live pilot')
            for role,charged in summary['purpose_usage'].items():self.purpose_usage[role]=self.purpose_usage.get(role,0)+charged
            import math
            starts={r['request_id']:r for r in rows if r['event']=='request_started' and r.get('request_id')}
            for row in rows:
                duration=row.get('metadata',{}).get('elapsed_seconds') if row['event']=='response' else row.get('end',0)-row.get('start',0) if row.get('phase')=='provider_call' and row.get('status')=='OK' else None
                role=row.get('role',starts.get(row.get('request_id'),{}).get('role'))
                if role and type(duration) in (int,float) and math.isfinite(duration) and duration>0:self.stage_duration_samples.setdefault(role,[]).append(duration)
    def persistence_margin(self):
        """Admission includes measured durable processing, without importing cost."""
        import math
        samples=[];profile=self.output/'PERSISTENCE_PROFILE.json'
        if profile.exists():
            value=json.loads(profile.read_text())
            if value.get('format')!='OFFLINE_PERSISTENCE_CALIBRATION_V1':raise ValueError('Unsupported persistence calibration')
            samples.extend(value['response_processing_seconds'])
        ledger=self.output/'requests.jsonl'
        if ledger.exists():
            for row in (json.loads(line) for line in ledger.read_text().splitlines()):
                if row.get('phase')=='state_commit' and row.get('status')=='OK':samples.append(row['end']-row['start'])
        if any(type(v) not in (int,float) or not math.isfinite(v) or v<0 for v in samples):raise ValueError('Invalid persistence duration')
        self.postprocess_margin=max(self.postprocess_margin,1.2*max(samples,default=0))
        return self.postprocess_margin
    def ingest_response(self,request_id,role,body,context,raw,folder):
        """Durable envelope and idempotent accounting precede every content check."""
        if len(raw)>8*1024*1024:
            # Preserve a bounded overflow receipt, never misreport received bytes as no response.
            rawhash=hashlib.sha256(raw).hexdigest();prefix=raw[:8*1024*1024]
            (folder/'provider-response-over-limit-prefix.bin').write_bytes(prefix)
            save(folder/'response-overflow.json',{'received_bytes':len(raw),'full_response_sha256':rawhash,'retained_prefix_sha256':hashlib.sha256(prefix).hexdigest(),'full_body_retained':False,'reason':'DECLARED_TRANSPORT_BOUND_EXCEEDED'})
            self.last_outcome=ResponseOutcome(request_id,rawhash,'RESPONSE_RECEIVED','UNKNOWN_COST_HOLD','INVALID_SCHEMA')
            save(folder/'RESPONSE_OUTCOME.json',asdict(self.last_outcome))
            self.refresh_accounting()
            raise ResponseNotComplete(self.last_outcome)
        rawhash=hashlib.sha256(raw).hexdigest();rawpath=folder/'actual-provider-response.json'
        if rawpath.exists() and hashlib.sha256(rawpath.read_bytes()).hexdigest()!=rawhash:raise ValueError('Conflicting response for request')
        if not rawpath.exists():
            import os
            tmp=folder/'actual-provider-response.json.tmp'
            with tmp.open('wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
            tmp.replace(rawpath)
            if os.name=='posix':
                descriptor=os.open(folder,os.O_RDONLY)
                try:os.fsync(descriptor)
                finally:os.close(descriptor)
        events=[json.loads(l) for l in (self.output/'requests.jsonl').read_text().splitlines()]
        starts=[e for e in events if e.get('event')=='request_started' and e.get('request_id')==request_id]
        if len(starts)!=1 or starts[0].get('wire_body_hash',starts[0].get('body_hash')) not in (None,digest(body)):raise ValueError('Unbound provider response')
        usage=provider_usage(raw,8*1024*1024)
        prior=[e for e in events if e.get('request_id')==request_id and e.get('event') in ('usage_settled','response','response_received')]
        known=[e for e in prior if e.get('event')!='response_received' or e.get('usage_known')]
        if usage is not None and any(e.get('charged_tokens')!=usage['total_tokens'] for e in known):raise ValueError('Conflicting provider usage')
        if usage is not None and not known:
            event={'event':'usage_settled','request_id':request_id,'role':role,'usage':usage,'charged_tokens':usage['total_tokens'],'raw_response_sha256':rawhash,'body_hash':digest(body),'answer_acceptance_independent':True}
            append(self.output/'requests.jsonl',event);save(folder/'response-settlement.json',event)
        if not any(e.get('event') in ('response','response_received') for e in prior):
            append(self.output/'requests.jsonl',{'event':'response_received','request_id':request_id,'role':role,'usage_known':usage is not None,'charged_tokens':usage['total_tokens'] if usage else starts[0]['reserved_tokens'],'raw_response_sha256':rawhash,'transport_state':'RESPONSE_RECEIVED'})
        self.refresh_accounting()
        outcome=ResponseOutcome(request_id,rawhash,'RESPONSE_RECEIVED','KNOWN_SETTLED' if usage is not None else 'UNKNOWN_COST_HOLD','INVALID_SCHEMA')
        answer=None
        with span(self.output,'response_validation',request_id=request_id,parent_span=getattr(self,'validation_parent_span',None),input_hash=rawhash) as validation_span:
            try:
                packet=json.loads(raw);message=packet['choices'][0]['message'];finish=packet['choices'][0].get('finish_reason')
                if packet.get('model')!=body['model']:raise ValueError('Returned model identity mismatch')
                text=message.get('content')
                if reasoning_exhausted(packet,body):outcome.content_state='REASONING_BUDGET_EXHAUSTED'
                elif finish=='length':outcome.content_state='TRUNCATED'
                elif message.get('refusal') or finish=='content_filter':outcome.content_state='REFUSED'
                elif not isinstance(text,str):outcome.content_state='INVALID_SCHEMA'
                elif not text.strip():outcome.content_state='EMPTY'
                elif finish!='stop':outcome.content_state='INVALID_SCHEMA'
                elif len(text.encode())>max(16384,64*body['max_completion_tokens']):outcome.content_state='INVALID_SCHEMA'
                else:
                    try:answer=json.loads(text)
                    except ValueError:outcome.content_state='INVALID_JSON'
                    else:
                        from .reference_protocol import require_object,declared_contract,check_schema
                        require_object(answer,'');contract=declared_contract(context,role)
                        static_submission=(context.get('static_conditional_contract') in ('STATIC_CONDITIONAL_V6','STATIC_CONDITIONAL_V7') and role in ('investigate','invariant_review'))
                        if static_submission:
                            # Parsed static JSON is archived and fully schema-checked
                            # by its dedicated consumer before qualification.
                            # Early root checks used to abort the whole controller
                            # before it could preserve malformed submissions or
                            # schedule the existing single bounded correction.
                            save(folder/'static-submission-contract-handoff.json',{
                                'declared_contract_sha256':digest(contract),
                                'consumer':'conditional_static.run' if role=='investigate' else 'conditional_static.review_existing',
                                'role':role,
                                'host_contract_validation_required':True,
                                'transport_delivered_json_object_only':True,
                                'no_field_repair':True})
                        else:
                            check_schema(answer,{'type':'object','required':contract.get('required',[])},'')
                            for name,value in answer.items():
                                if name in contract['properties']:
                                    schema={k:v for k,v in contract['properties'][name].items() if k!='items'}
                                    check_schema(value,schema,'/'+name)
                        outcome.content_state='COMPLETE'
            except (ValueError,TypeError,KeyError,IndexError,AttributeError) as exc:
                outcome.rejected_items.append(exc.record() if hasattr(exc,'record') else {'json_pointer':'','error_code':'INVALID_ENVELOPE_OR_SCHEMA','expected_type':'declared envelope/schema','actual_type':type(exc).__name__})
            validation_span['output_hash']=digest(asdict(outcome))
        self.last_outcome=outcome;save(folder/'RESPONSE_OUTCOME.json',asdict(outcome))
        if outcome.content_state!='COMPLETE':raise ResponseNotComplete(outcome)
        save(folder/'response.json',answer)
        return answer
    def refresh_accounting(self):
        events=[json.loads(l) for l in (self.output/'requests.jsonl').read_text().splitlines()]
        account=summarize(events)
        carry=json.loads((self.output/'BUDGET_CARRY.json').read_text()) if (self.output/'BUDGET_CARRY.json').exists() else {}
        self.requests=carry.get('physical_requests',0)+account['physical_requests'];self.tokens=carry.get('reported_tokens',0)+account['reported_tokens'];self.token_holds=carry.get('held_token_reservations',0)+account['held_reservations'];self.unsettled=account['unsettled_requests']
        self.purpose_usage=dict(carry.get('purpose_usage',{}))
        for role,tokens in account['purpose_usage'].items():self.purpose_usage[role]=self.purpose_usage.get(role,0)+tokens
    def call_once(self,role,context,prompt):
        """Recover an exact current-run response; never manufacture or resend a missing one."""
        from .reference_protocol import response_contract,declared_contract
        context=dict(context);context.setdefault('response_schema',response_contract(role))
        declared_contract(context,role)
        body,_=OpenWorldContextBuilder.wire(context,prompt,completion_cap(role))
        for folder in sorted((self.output/'request-audit').glob('*-'+role)):
            saved=folder/'request-body.json'
            if not saved.exists() or json.loads(saved.read_text())!=body:continue
            raw=folder/'actual-provider-response.json'
            if not raw.exists():raise BudgetStop('UNSETTLED_REQUEST_NO_AUTOMATIC_RETRY')
            events=[json.loads(l) for l in (self.output/'requests.jsonl').read_text().splitlines()]
            request=next(e for e in events if e.get('event')=='request_started' and e.get('request_id','').startswith(folder.name+'-'))
            return self.ingest_response(request['request_id'],role,body,context,raw.read_bytes(),folder)
        return self.call(role,context,prompt)
    def call(self,role,context,prompt):
        from .reference_protocol import response_contract,declared_contract,delivery_manifest
        cap=completion_cap(role)
        if self.test_responder is None and not self.token:raise ValueError('Explicit live credential missing')
        context=dict(context)
        pinned=getattr(self,'_explicit_failed_body',None)
        if pinned is None:context.setdefault('response_schema',response_contract(role))
        declared_contract(context,role)
        deadline=getattr(self,'hard_deadline',None)
        if deadline:
            try:admission=deadline.admit_stage(role,self.stage_duration_samples.get(role,()),self.stage_duration_floor,self.persistence_margin())
            except BudgetStop as exc:
                append(self.output/'requests.jsonl',{'event':'request_not_sent','role':role,'transport_state':'NOT_SENT','admission':exc.admission});raise
        else:admission={'calibration':'NO_HARD_DEADLINE'}
        with span(self.output,'wire_encode_and_admit',input_hash=digest(context)):
            if pinned is None:body,audit=OpenWorldContextBuilder.wire(context,prompt,cap,model=self.model)
            else:
                from context_serialization import unpack,token_count
                if pinned.get('model')!=self.model or pinned.get('reasoning_effort')!=reasoning_effort(role) or pinned.get('max_completion_tokens')!=cap or pinned['messages'][0]['content']!=prompt or unpack(json.loads(pinned['messages'][1]['content']))!=context:raise ValueError('Pinned request binding mismatch')
                from .source_citation_index import validate_pinned
                validate_pinned(pinned,context)
                count=token_count(json.dumps(pinned,ensure_ascii=False,sort_keys=True))
                if count>16000:raise BudgetStop('PINNED_REQUEST_CONTEXT_LIMIT')
                body=pinned;audit={'final_wire_prompt_tokens_estimate':count,'wire_body_hash':digest(body),'semantic_hash':digest(context),'encoding_roundtrip_equal':True,'explicit_new_request_not_free_retry':True}
            audit.update(completion_cap_by_role={'role':role,'max_completion_tokens':cap},stage_admission=admission)
            # Declared estimate error allowance, not reported consumption.
            audit['estimate_error_margin_tokens']=max(128,(audit['final_wire_prompt_tokens_estimate']+19)//20)
            reserve=audit['final_wire_prompt_tokens_estimate']+cap+audit['estimate_error_margin_tokens']
            if getattr(self,'iteration_budget',None) is not None:self.iteration_budget.admit(reserve)
            if self.unsettled:raise BudgetStop('UNSETTLED_REQUEST_NO_AUTOMATIC_RETRY')
            if time.monotonic()-self.started>=self.max_seconds:raise BudgetStop('TIME_BUDGET_EXHAUSTED')
            if self.requests>=self.max_requests or self.tokens+self.token_holds+reserve>self.max_tokens:raise BudgetStop('MODEL_BUDGET_EXHAUSTED')
            if deadline:deadline.admit_stage(role,self.stage_duration_samples.get(role,()),self.stage_duration_floor,self.postprocess_margin)
        folder=self.output/'request-audit'/f'{self.requests+1:03d}-{role}';folder.mkdir(parents=True)
        save(folder/'request-body.json',body);save(folder/'semantic-context.json',context);save(folder/'wire-budget.json',audit)
        request_id=f'{self.requests+1:03d}-{role}-'+digest(body)
        wire=json.dumps(body,ensure_ascii=False,sort_keys=True).encode()
        save(folder/'DELIVERY_MANIFEST.json',delivery_manifest(request_id,body,context,hashlib.sha256(wire).hexdigest(),source_hash=getattr(self,'source_hash',None)))
        append(self.output/'requests.jsonl',{'request_id':request_id,'event':'request_started','role':role,'source_hash':getattr(self,'source_hash',None),'reserved_tokens':reserve,**audit,'transport_state':'POSSIBLY_SENT','test_only':self.test_responder is not None})
        self.refresh_accounting()
        started=time.monotonic()
        try:
            with span(self.output,'provider_call',request_id=request_id,input_hash=digest(body)) as provider_span:
                if self.test_responder is not None:
                    answer=self.test_responder(role,context);usage={'prompt_tokens':audit['final_wire_prompt_tokens_estimate'],'completion_tokens':1,'total_tokens':audit['final_wire_prompt_tokens_estimate']+1}
                    raw=json.dumps({'model':body['model'],'choices':[{'finish_reason':'stop','message':{'content':json.dumps(answer)}}],'usage':usage}).encode()
                    result=self.ingest_response(request_id,role,body,context,raw,folder)
                else:
                    self.actual_model_requests+=1
                    policy=OpenLuxChatPolicy(OPENLUX_ENDPOINT,self.model,self.token,system_prompt=prompt,max_output_tokens=cap,json_mode=True)
                    policy.request_body=lambda _:body
                    def observe(raw):
                        if json.loads(raw)!=body:raise ValueError('Actual wire differs from admitted body')
                        (folder/'actual-wire-request.json').write_bytes(raw)
                        save(folder/'DELIVERY_MANIFEST.json',delivery_manifest(request_id,body,context,hashlib.sha256(raw).hexdigest(),source_hash=getattr(self,'source_hash',None)))
                    policy.record_wire_request=observe
                    def capture(raw):
                        self.validation_parent_span=provider_span['span_id']
                        result=self.ingest_response(request_id,role,body,context,raw,folder)
                        from ..harness import ModelTurn
                        return ModelTurn(json.dumps(result),provider_usage(raw,policy.max_transport_bytes) or {},{'finish_reason':'stop'})
                    policy.response_turn=capture;policy.deadline=self.started+self.max_seconds if deadline is None else time.monotonic()+deadline.admit()
                    result=json.loads(policy(context).content)
            self.stage_duration_samples.setdefault(role,[]).append(time.monotonic()-started)
            if self.tokens+self.token_holds>self.max_tokens:raise BudgetStop('PROVIDER_USAGE_EXCEEDED_DECLARED_CAP')
            return result
        except BaseException as exc:
            self.refresh_accounting()
            if not (folder/'actual-provider-response.json').exists() and (self.last_outcome is None or self.last_outcome.request_id!=request_id or self.last_outcome.transport_state!='RESPONSE_RECEIVED'):
                self.last_outcome=ResponseOutcome(request_id,None,'TERMINAL_NO_RESPONSE','UNKNOWN_COST_HOLD','EMPTY')
                save(folder/'RESPONSE_OUTCOME.json',asdict(self.last_outcome))
            from .transport_failures import failure_receipt
            receipt=failure_receipt(exc,request_id=request_id,wire_body_hash=digest(body),response_received=(folder/'actual-provider-response.json').exists())
            save(folder/'TRANSPORT_FAILURE.json',receipt)
            save(folder/'failure.json',{'type':type(exc).__name__,'no_automatic_retry':True,'unknown_cost_hold_preserved':bool(self.unsettled),'transport_failure':receipt})
            raise
    def can_reserve_verification(self,context,prompt):
        from .reference_protocol import response_contract,declared_contract
        role='verification' if context.get('role')=='verification' else 'invariant_review'
        cap=completion_cap(role);context=dict(context);context.setdefault('response_schema',response_contract(role))
        declared_contract(context,role)
        body,audit=OpenWorldContextBuilder.wire(context,prompt,cap,model=self.model)
        reserve=audit['final_wire_prompt_tokens_estimate']+body['max_completion_tokens']+max(128,(audit['final_wire_prompt_tokens_estimate']+19)//20)
        deadline=getattr(self,'hard_deadline',None)
        if deadline:
            try:deadline.admit_stage(role,self.stage_duration_samples.get(role,()),self.stage_duration_floor,self.postprocess_margin)
            except BudgetStop:return False
        return not self.unsettled and self.requests<self.max_requests and self.tokens+self.token_holds+reserve<=self.max_tokens and time.monotonic()-self.started<self.max_seconds
    def retry_failed(self,role,context,prompt,pinned_body):
        if getattr(self,'_explicit_failed_body',None) is not None:raise ValueError('Nested failed-request retry prohibited')
        self._explicit_failed_body=pinned_body
        try:return self.call(role,context,prompt)
        finally:self._explicit_failed_body=None
