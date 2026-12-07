"""Typed, bounded transport receipts. Never persist exception text or headers."""
import math,re

def _name(value):
    return value if isinstance(value,str) and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,79}',value) else None

def _number(value):
    return value if type(value) in (int,float) and math.isfinite(value) and 0<=value<=86400 else None

def _identifier(value):
    if not isinstance(value,str) or value.lower().startswith(('sk-','bearer','secret')):return None
    return value if re.fullmatch(r'[A-Za-z0-9_.:-]{1,200}',value) else None

def exception_types(error):
    result=[];seen=set()
    while isinstance(error,BaseException) and id(error) not in seen and len(result)<8:
        seen.add(id(error));result.append(_name(type(error).__name__) or 'Exception')
        error=error.__cause__ if error.__cause__ is not None else error.__context__
    return result

def sanitize(value):
    value=value if isinstance(value,dict) else {}
    names=value.get('cause_chain',[])
    names=[n for n in names[:8] if _name(n)] if isinstance(names,list) else []
    timeout=value.get('timeout');timeout=timeout if isinstance(timeout,dict) else {}
    status=value.get('http_status')
    return {'format':'TRANSPORT_ERROR_V1','error_type':_name(value.get('error_type')),
      'cause_type':_name(value.get('cause_type')),'cause_chain':names,
      'elapsed_seconds':_number(value.get('elapsed_seconds')),
      'timeout':{k:_number(timeout.get(k)) for k in ('connect','read','write','pool')},
      'max_retries':0 if type(value.get('max_retries')) is int and value['max_retries']==0 else None,
      'http_status':status if type(status)is int and 100<=status<=599 else None,
      'request_id':_identifier(value.get('request_id'))}

def policy_detail(error,elapsed,timeout):
    chain=exception_types(error)
    return sanitize({'error_type':chain[0],'cause_type':chain[1] if len(chain)>1 else chain[0],
      'cause_chain':chain,'elapsed_seconds':elapsed,'timeout':timeout,'max_retries':0,
      'http_status':getattr(error,'status_code',None),'request_id':getattr(error,'request_id',None)})

def failure_receipt(error,*,request_id,wire_body_hash,response_received):
    current=error;seen=set();detail=None
    while isinstance(current,BaseException) and id(current) not in seen:
        seen.add(id(current));candidate=getattr(current,'transport_detail',None)
        if isinstance(candidate,dict) and candidate.get('format')=='TRANSPORT_ERROR_V1':detail=sanitize(candidate);break
        current=current.__cause__ if current.__cause__ is not None else current.__context__
    chain=exception_types(error)
    if detail is None:detail=sanitize({'error_type':chain[0],'cause_type':chain[1] if len(chain)>1 else chain[0],'cause_chain':chain})
    names=set(detail['cause_chain']);status=detail['http_status']
    if response_received:kind='RESPONSE_PROCESSING_ERROR'
    elif status is not None:kind='HTTP_'+str(status)
    elif 'ReadTimeout' in names:kind='READ_TIMEOUT'
    elif 'ConnectTimeout' in names:kind='CONNECT_TIMEOUT'
    elif 'WriteTimeout' in names:kind='WRITE_TIMEOUT'
    elif 'PoolTimeout' in names:kind='POOL_TIMEOUT'
    elif 'APITimeoutError' in names:kind='SDK_TIMEOUT_PHASE_UNKNOWN'
    elif 'gaierror' in names:kind='DNS_ERROR'
    elif names & {'ConnectError','APIConnectionError'}:kind='CONNECTION_ERROR'
    elif names & {'BudgetStop','BudgetExceeded'}:kind='LOCAL_BUDGET_STOP'
    else:kind='UNCLASSIFIED_NO_INFERRED_CAUSE'
    return {'format':'TRANSPORT_FAILURE_RECEIPT_V1','outer_error_type':chain[0],
      'request_id':_identifier(request_id),'wire_body_hash':wire_body_hash,
      'response_received':bool(response_received),'classification':kind,'detail':detail,
      'automatic_retry':False,'error_messages_and_response_bodies_excluded':True}
