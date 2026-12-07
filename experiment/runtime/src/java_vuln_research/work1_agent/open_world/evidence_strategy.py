"""Compile a declared property into source-bound queries, never into a verdict."""
from copy import deepcopy
import re,hashlib
from .standalone_common import digest
from .query_registry import template_receipt

def producer_identity(model,entity_id):
    """Bind existing export mappings; no AST-derived native ID or new edge."""
    entity=model.entities.get(entity_id,{})
    if entity.get('raw_id'):return entity['raw_id']
    keys=('path','start_line','start_column','end_line','end_column','file_hash','source_hash')
    matches=[m for m in model.graph.get('entity_mappings',[]) if m.get('tool')=='CODEQL' and m.get('entity_id')==entity_id
        and m.get('mapping_status') in ('EXACT','UNIQUE_RANGE_MATCH') and m.get('raw_id')
        and all(m.get('raw_entity',{}).get(k)==entity.get(k) for k in keys)]
    values={m['raw_id'] for m in matches}
    if len(values)!=1:return None
    raw=next(iter(values))
    from .native_endpoint import parse_native_id
    try:p=parse_native_id(raw)
    except ValueError:return None
    if any(p[k]!=entity.get(k) for k in ('path','start_line','start_column')):return None
    # Copy the canonical view; the frozen graph and its hash stay unchanged.
    model.entities[entity_id]={**entity,'raw_id':raw,'native_identity_origin':'EXISTING_CODEQL_EXPORT_MAPPING',
        'native_mapping_receipt_sha256':digest(matches)}
    return raw

def _location(node,path):
    return {'path':path,'start_line':node.start_point.row+1,'start_column':node.start_point.column+1,
        'end_line':node.end_point.row+1,'end_column':node.end_point.column}

def _selector(model,node,data,source):
    location=_location(node,source['path'])
    if not source['start_line']<=location['start_line']<=location['end_line']<=source['end_line']:return None
    expression=data[node.start_byte:node.end_byte].decode('utf-8')
    candidates=[e['entity_id'] for e in model.entities.values() if e.get('source_hash')==model.source_hash
        and e.get('file_hash')==source['file_hash'] and all(e.get(k)==v for k,v in location.items())]
    native=[e for e in candidates if producer_identity(model,e)]
    # An explicit full span disambiguates nested producer expressions.
    chosen=native[0] if len(native)==1 else candidates[0] if len(candidates)==1 else None
    return {'selector_id':'source-selector-'+digest([model.source_hash,source['evidence_id'],location,node.type])[:24],
        'entity_id':chosen,'source_hash':model.source_hash,'file_hash':source['file_hash'],'evidence_id':source['evidence_id'],
        'expression':expression,'syntax':node.type,'source_location':location,
        'binding_status':'RESOLVED_UNIQUE' if chosen else 'WAITING_FOR_ROLE_BINDING',
        'native_id':producer_identity(model,chosen) if chosen else None,
        'identity_is_not_flow_or_security_proof':True}

def _native_endpoint(model,selector):
    if not selector or not selector.get('entity_id') or not selector.get('native_id'):return None
    entity=model.entities[selector['entity_id']];owner=model.entities.get(model.owner(entity))
    if not owner:return None
    from .native_endpoint import exact_endpoint
    try:return exact_endpoint(model,selector['native_id'],entity['entity_id'],owner['path'],owner['start_line'])
    except ValueError:return None

def native_preview(model,plan):
    if plan.get('plan_type')=='TYPED_RELATION_PLAN' and plan.get('relation_kind')!='DATA_DEPENDENCY':
        return {'status':'UNAVAILABLE_WITH_REASON','reason':'This exact-role compiler has no verified endpoint template for '+str(plan.get('relation_kind'))+'; registry navigation queries do not prove the declared relation','executed':False}
    method=model.entities.get(plan.get('method_entity_id'),{})
    span=plan.get('source_span',{})
    if not method or not span:return {'status':'WAITING_FOR_ROLE_BINDING','reason':'No unique source-bound method/range','executed':False}
    action={'operation':'codeql_generic_facts','query_id':'EXPRESSION_FACTS','path':method['path'],
        'start_line':span['start_line'],'end_line':min(span['end_line'],span['start_line']+79),'max_rows':24,'max_depth':1}
    points={};selectors=[plan.get('source_expression_selector'),plan.get('target_expression_selector')]
    if not all(selectors):return {'status':'WAITING_FOR_ROLE_BINDING','reason':'Declared selectors are not uniquely bound to the delivered source','executed':False}
    for side,selector in zip(('source','target'),selectors):points[side]=_native_endpoint(model,selector)
    if plan.get('plan_type')=='TYPED_RELATION_PLAN' and plan.get('relation_kind')=='DATA_DEPENDENCY':
        if not all(points.values()):return {'status':'WAITING_FOR_ROLE_BINDING','reason':'Unique producer-proven expression endpoints required; run bounded L0 first',
            'l0_action':action,'executed':False,'plan_id':plan['plan_id']}
        left,right=[model.entities[s['entity_id']] for s in selectors]
        owners=[model.entities.get(model.owner(e),e) for e in (left,right)]
        if owners[0]['entity_id']!=owners[1]['entity_id']:
            bridges=[r for r in model.graph['relations'] if r.get('kind') in ('CALL','FIELD_READ','FIELD_WRITE') and r.get('source_hash')==model.source_hash
                and r.get('artifact_hash') and r.get('evidence_grade') in ('STATIC_RELATION','FRAMEWORK_MODELLED')
                and {model.owner(model.entities[r['source']]),model.owner(model.entities[r['target']])}=={o['entity_id'] for o in owners}]
            if not bridges:return {'status':'WAITING_FOR_ROLE_BINDING','reason':'Interprocedural plan lacks producer-bound CALL/FIELD bridge','executed':False}
            query='INTERPROCEDURAL_DATAFLOW_ENDPOINTS'
        else:query='LOCAL_DATAFLOW_ENDPOINTS'
        constraints={'source_entity_id':left['entity_id'],'target_entity_id':right['entity_id'],
            'source_id':points['source'],'target_id':points['target'],'source_hash':model.source_hash,'graph_hash':model.graph_hash,
            'database_hash':model.binding.get('database_core_hash',model.binding.get('database_hash')),'relation_kind':'DATA_DEPENDENCY','direction':'OUT'}
        for side,owner in zip(('source','target'),owners):constraints.update({side+'_owner_path':owner['path'],side+'_owner_line':owner['start_line']})
        action.update(query_id=query,max_depth=4,endpoint_constraints=constraints)
    receipt=template_receipt(action['query_id'])
    if receipt['status']!='INSTALLED':return {**receipt,'executed':False}
    from .action_contract import normalize
    normalize(action,model,split_source=False)
    return {'status':'READY_PREVIEW_ONLY','action':action,'template':receipt,'plan_id':plan['plan_id'],
        'method_entity_id':method['entity_id'],'endpoint_selectors':selectors,'exact_native_endpoints':points,
        'executed':False,'native_query_count':0,'claim_effect':plan['claim_effect'],
        'limits':['The query has not executed','EMPTY/PARTIAL will not close a gap','Source contribution is not value-preserving flow or applicability proof']}

def compile_strategy(index,behavior,invariant,context):
    """Generic AST def/use and branch candidates restricted to this actual Wire."""
    from tree_sitter import Parser,Language
    import tree_sitter_java
    from .effect_inventory import walk
    model=index.model
    windows=context.get('source_windows',[])
    if context.get('operation_slices'):
        scopes=[s for s in context['operation_slices'] if s['behavior_id']==behavior['behavior_id']]
        allowed=set(scopes[0].get('delivered_evidence_ids',[])) if len(scopes)==1 else set()
        windows=[s for s in windows if s['evidence_id'] in allowed]
    def terms(value):
        text=re.sub(r'([a-z])([A-Z])',r'\1 \2',str(value))
        return set(re.findall(r'[a-z_$][a-z0-9_$]*',text.casefold()))|set(re.findall(r'[a-z_$][a-z0-9_$]*',str(value).casefold()))
    words=terms({k:invariant.get(k) for k in ('statement','expected_property','canonical_property','applicability','property_name')})
    plans=[];parser=Parser(Language(tree_sitter_java.language()));trees={}
    for source in windows:
        if source.get('kind')!='SOURCE' or not source['path'].endswith('.java'):continue
        path=source['path'];data=(model.root/path).read_bytes()
        if hashlib.sha256(data).hexdigest()!=source['file_hash']:raise ValueError('Plan source changed')
        if path not in trees:trees[path]=parser.parse(data).root_node
        for method in walk(trees[path]):
            if method.type not in ('method_declaration','constructor_declaration'):continue
            if not source['start_line']<=method.start_point.row+1<=method.end_point.row+1<=source['end_line']:continue
            methods={index.canonical(eid) for eid,e in index.methods.items() if e['path']==path and model.method_span(eid)['start_line']==method.start_point.row+1 and model.method_span(eid)['end_line']==method.end_point.row+1}
            if len(methods)!=1:continue
            mid=next(iter(methods));nodes=list(walk(method))
            def text(n):return data[n.start_byte:n.end_byte].decode('utf-8') if n else ''
            def under(n,kind):
                p=n.parent
                while p is not None and p!=method:
                    if p.type==kind:return True
                    p=p.parent
                return False
            # A declaration initializer and its actual later argument/receiver use.
            for declaration in [n for n in nodes if n.type=='variable_declarator']:
                value=declaration.child_by_field_name('value');name=declaration.child_by_field_name('name')
                if value is None or name is None:continue
                ids=set().union(*(terms(text(n)) for n in walk(value) if n.type=='identifier'))
                related=bool(ids&words) or bool(terms(text(name))&words)
                uses=[n for n in nodes if n.type=='identifier' and text(n)==text(name) and n.start_byte>declaration.end_byte
                    and (n.parent.type=='argument_list' or n.parent.type=='method_invocation' and n.parent.child_by_field_name('object')==n)]
                for use in uses[:3]:
                    if not related:continue
                    left=_selector(model,value,data,source);right=_selector(model,use,data,source)
                    if not left or not right:continue
                    base={'method_entity_id':mid,'source_expression_selector':left,'target_expression_selector':right,
                        'required_source_evidence_ids':[source['evidence_id']],'source_span':{'start_line':method.start_point.row+1,'end_line':method.end_point.row+1},
                        'source_hash':model.source_hash,'origin':'HOST_COMPILATION_OF_DELIVERED_SOURCE; not a reconstructed model plan',
                        'falsification_condition':deepcopy(invariant['falsification_conditions']),
                        'what_must_remain_unknown':deepcopy(invariant['unknowns'])}
                    local={**base,'plan_type':'LOCAL_SEMANTIC_CHECK','expected_local_relation':'OBSERVE_INITIALIZER_AND_EXACT_LOCAL_USE',
                        'claim_effect':'SOURCE_EXPRESSION_FACT_ONLY','capability_id':'LOCAL_EXPRESSION_SEMANTICS'}
                    plans.append(local)
                    plans.append({**base,'plan_type':'TYPED_RELATION_PLAN','from_role':'initializer value','to_role':'subsequent argument or receiver',
                        'relation_kind':'DATA_DEPENDENCY','direction':'OUT','role_selector_ids':[left['selector_id'],right['selector_id']],
                        'expected_evidence':'Producer-bound bounded local value-flow rows between these exact expressions',
                        'claim_effect':'ESTABLISH_LOCAL_TYPED_DATAFLOW_ONLY','capability_id':'LOCAL_VALUE_PROPAGATION'})
            # Conditional expressions are source checks, never inferred control edges.
            for branch in [n for n in nodes if n.type=='if_statement']:
                condition=branch.child_by_field_name('condition')
                if condition is None:continue
                atoms=[n for n in walk(condition) if n.type=='method_invocation']
                for call in atoms:
                    if not {text(n).casefold() for n in walk(call) if n.type=='identifier'}&words:continue
                    receiver=call.child_by_field_name('object')
                    if receiver is None:continue
                    left=_selector(model,receiver,data,source);right=_selector(model,call,data,source)
                    if left and right:plans.append({'plan_type':'LOCAL_SEMANTIC_CHECK','method_entity_id':mid,
                        'source_expression_selector':left,'target_expression_selector':right,'expected_local_relation':'OBSERVE_CONDITIONAL_CALL_AND_ACCEPT_REJECT_BRANCH',
                        'required_source_evidence_ids':[source['evidence_id']],'source_span':{'start_line':method.start_point.row+1,'end_line':method.end_point.row+1},
                        'claim_effect':'SOURCE_EXPRESSION_FACT_ONLY','falsification_condition':deepcopy(invariant['falsification_conditions']),
                        'capability_id':'LOCAL_EXPRESSION_SEMANTICS','origin':'HOST_COMPILATION_OF_DELIVERED_SOURCE; no library semantics inferred',
                        'what_must_remain_unknown':deepcopy(invariant['unknowns'])})
    def relevance(plan):
        selectors=[plan.get('source_expression_selector',{}),plan.get('target_expression_selector',{})]
        value=' '.join(s.get('expression','') for s in selectors)
        exact_calls=re.findall(r'\.([A-Za-z_$][\w$]*)\s*\(',value)
        score=len(terms(value)&words)+5*sum(name.casefold() in words for name in exact_calls)
        return (-score,plan['plan_type']!='LOCAL_SEMANTIC_CHECK',digest(plan))
    # Prefer distinct source checks and retain their paired typed test. Multiple
    # uses of one initializer cannot evict all other meaningful expressions.
    unique={digest([p['plan_type'],p['method_entity_id'],p['source_expression_selector']['source_location'],p['target_expression_selector']['source_location']]):p for p in plans}
    ranked=sorted(unique.values(),key=relevance);plans=[];groups=set()
    for p in ranked:
        key=digest([p['method_entity_id'],p['source_expression_selector']['source_location']])
        if key in groups:continue
        pair=[q for q in ranked if q['method_entity_id']==p['method_entity_id'] and q['source_expression_selector']==p['source_expression_selector'] and q['target_expression_selector']==p['target_expression_selector']]
        if len(plans)+len(pair)>6:continue
        plans.extend(pair);groups.add(key)
    host_candidates=deepcopy(plans)
    declared=[p for p in invariant.get('evidence_plan',[]) if p.get('plan_type')]
    if declared:
        # Declared plans remain intact. Complementary queries below can only
        # retrieve exact original static edges, never infer a replacement flow.
        plans=[]
        def bind(value):
            spec=value if isinstance(value,dict) else {'entity_id':value} if value in model.entities else {'expression':value}
            matches=[]
            for source in windows:
                if source.get('kind')!='SOURCE' or not source['path'].endswith('.java'):continue
                data=(model.root/source['path']).read_bytes()
                root=trees.get(source['path']) or parser.parse(data).root_node
                for node in walk(root):
                    if spec.get('expression') is not None and data[node.start_byte:node.end_byte].decode('utf-8')!=spec['expression']:continue
                    selected=_selector(model,node,data,source)
                    if not selected:continue
                    if spec.get('entity_id') and selected['entity_id']!=spec['entity_id']:continue
                    if spec.get('source_location') and selected['source_location']!=spec['source_location']:continue
                    if not spec.get('entity_id') and not spec.get('expression') and not spec.get('source_location'):continue
                    matches.append(selected)
            unique={digest([m['entity_id'],m['source_location']]):m for m in matches}
            return next(iter(unique.values())) if len(unique)==1 else None
        for raw in declared:
            p=deepcopy(raw);p['origin']='DECLARED_MODEL_PLAN_BOUND_TO_ACTUAL_WIRE'
            if p['plan_type']=='EXTERNAL_MATERIAL_PLAN':
                p.update(plan_id='external-plan-'+digest([invariant['invariant_id'],p])[:24],status='EXTERNAL_MATERIAL_REQUIRED',claim_effect='NONE');plans.append(p);continue
            values=[p.get('source_expression_selector'),p.get('target_expression_selector')] if p['plan_type']=='LOCAL_SEMANTIC_CHECK' else p['role_selector_ids']
            left,right=[bind(v) for v in values]
            p['source_expression_selector']=left;p['target_expression_selector']=right
            owner=model.owner(model.entities[left['entity_id']]) if left and left.get('entity_id') else None
            mid=index.canonical(p.get('method_entity_id',owner));method=model.entities.get(mid,{})
            covered=any(s.get('kind')=='SOURCE' and s['path']==method.get('path') and s['start_line']<=method.get('start_line',-1)<=method.get('end_line',-1)<=s['end_line'] for s in windows)
            if not covered or p.get('required_source_evidence_ids') and not set(p['required_source_evidence_ids'])<={s['evidence_id'] for s in windows}:left=right=None;p['source_expression_selector']=p['target_expression_selector']=None
            p['method_entity_id']=mid;p['source_span']={k:method[k] for k in ('start_line','end_line')} if covered else {}
            p['capability_id']='LOCAL_EXPRESSION_SEMANTICS' if p['plan_type']=='LOCAL_SEMANTIC_CHECK' else 'LOCAL_VALUE_PROPAGATION'
            p['what_must_remain_unknown']=deepcopy(invariant['unknowns']);plans.append(p)
        from .frozen_relation_plan import frozen_plan_action
        from .evidence_role_binding import match_constraints
        def endpoint_key(p):
            return digest([p.get('plan_type'),p.get('method_entity_id'),
                (p.get('source_expression_selector') or {}).get('source_location'),
                (p.get('target_expression_selector') or {}).get('source_location')])
        seen={endpoint_key(p) for p in plans}
        external_reserve=int(bool(invariant.get('unknowns')) and not any(p['plan_type']=='EXTERNAL_MATERIAL_PLAN' for p in plans))
        room=min(2,max(0,6-len(plans)-external_reserve))
        for candidate in host_candidates:
            if room<=0:break
            if candidate['plan_type']!='TYPED_RELATION_PLAN' or endpoint_key(candidate) in seen:continue
            action=frozen_plan_action(index,behavior,candidate)
            if action is None:continue
            matched=match_constraints(model,action['role_constraints'],model.graph['relations'])
            candidate.update(origin='EXACT_EXISTING_STATIC_RELATION_COMPLEMENT',
                declared_plan_basis_sha256=digest(declared),
                original_relation_ids=matched['relation_ids'],
                relation_lookup_not_executed=True)
            plans.append(candidate);seen.add(endpoint_key(candidate));room-=1
    for p in plans:
        if p['plan_type']=='EXTERNAL_MATERIAL_PLAN':continue
        p['plan_id']='evidence-plan-'+digest([invariant['invariant_id'],p])[:24]
        p['native_query_preview']=native_preview(model,p)
        from .static_source_plan import source_plan_action
        static_action=source_plan_action(model,p)
        if static_action:p['static_source_action']=static_action
        from .frozen_relation_plan import frozen_plan_action
        frozen_action=frozen_plan_action(index,behavior,p)
        if frozen_action:p['exact_frozen_relation_query_available']=True
        p['status']='BOUND_QUERY_TARGET' if static_action or frozen_action or p['native_query_preview']['status']=='READY_PREVIEW_ONLY' else 'WAITING_FOR_ROLE_BINDING'
    if invariant.get('unknowns') and not any(p['plan_type']=='EXTERNAL_MATERIAL_PLAN' for p in plans):
        plans.append({'plan_type':'EXTERNAL_MATERIAL_PLAN','plan_id':'external-plan-'+digest([invariant['invariant_id'],invariant['unknowns']])[:24],
            'required_material':deepcopy(invariant['unknowns']),'why_static_analysis_cannot_establish_it':'Source/typed observations alone do not establish the declared deployment, authority, version and impact prerequisites',
            'which_existing_evidence_is_already_sufficient':[s['evidence_id'] for s in windows],
            'what_must_remain_unknown':deepcopy(invariant['unknowns']),'status':'EXTERNAL_MATERIAL_REQUIRED','claim_effect':'NONE'})
    actionable=any(p.get('status')=='BOUND_QUERY_TARGET' for p in plans)
    return {'status':'BOUND_EVIDENCE_STRATEGY' if actionable else 'UNACTIONABLE_INVARIANT_PROPOSAL',
        'plans':plans,'original_model_evidence_plan':deepcopy(invariant.get('evidence_plan',[])),
        'model_empty_plan_retained':not bool(invariant.get('evidence_plan')),
        'source_observations_do_not_establish_propagation_or_violation':True,
        'property_source_hash':model.source_hash,'native_queries_executed':0}
