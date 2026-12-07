"""Persistence for the independent explorer; no A1 runtime imports."""
import hashlib
import json
import os,time
from contextlib import contextmanager
from pathlib import Path

def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()

def save(path, value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_suffix(path.suffix+'.tmp')
    with tmp.open('w',encoding='utf-8') as stream:
        stream.write(json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2)+'\n');stream.flush();os.fsync(stream.fileno())
    tmp.replace(path)
    if os.name=='posix':
        fd=os.open(path.parent,os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)

def append(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('a',encoding='utf-8') as stream:
        stream.write(json.dumps(value,ensure_ascii=False,sort_keys=True)+'\n');stream.flush();os.fsync(stream.fileno())

@contextmanager
def span(root,phase,*,task_id=None,request_id=None,parent_span=None,input_hash=None):
    start=time.monotonic();identity=digest([str(root),phase,start,task_id,request_id]);record={'event':'span','span_id':identity,'run_id':str(root),'task_id':task_id,'request_id':request_id,'parent_span':parent_span,'phase':phase,'start':start,'input_hash':input_hash,'output_hash':None,'status':'OK'}
    try:yield record
    except BaseException:
        record['status']='ERROR';raise
    finally:
        record['end']=time.monotonic();append(Path(root)/'requests.jsonl',record)

class BudgetStop(RuntimeError):pass
class ContextSplit(BudgetStop):pass

def driver_exit_code(result,driver_error,account,*,freeze_valid,input_valid=True):
    if not freeze_valid or not input_valid:return 4
    if driver_error or result and (result.get('error') or result.get('status')=='INCOMPLETE_ERROR'):return 3
    if account.get('unsettled_requests') or account.get('held_reservations'):return 2
    if not result or result.get('status') in ('CLOSED_BOUNDED_PARTIAL','OUTPUT_INCOMPLETE') or result.get('stop_reason') in ('TIME_BUDGET_EXHAUSTED','INSUFFICIENT_TIME_FOR_STAGE','OUTPUT_INCOMPLETE'):return 2
    return 0 if result.get('engineering_task_complete') is True else 2
