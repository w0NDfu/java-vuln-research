"""Independent object versions, immutable history and referential integrity."""
from copy import deepcopy
import json
from contextlib import contextmanager
from .standalone_common import digest,save

def _restore(current, before):
    """Restore savepoints in place so controller row/task references stay valid."""
    if isinstance(current,dict) and isinstance(before,dict):
        for key in list(current):
            if key not in before:del current[key]
        for key,value in before.items():
            if key in current and isinstance(current[key],dict) and isinstance(value,dict):_restore(current[key],value)
            elif key in current and isinstance(current[key],list) and isinstance(value,list):current[key][:]=deepcopy(value)
            else:current[key]=deepcopy(value)
    else:raise TypeError('Mapping savepoint required')

def response_scope(method):
    """An interrupted response remains paid but unconsumed, ready for exact replay."""
    from functools import wraps
    @wraps(method)
    def scoped(controller,*args,**kwargs):
        try:return method(controller,*args,**kwargs)
        finally:
            if controller.store.response_active:controller.store.abort_response()
    return scoped

LAYERS={'behaviors':'behavior_id','invariants':'invariant_id','violations':'hypothesis_id','assessments':'assessment_id','classifications':'classification_id','candidates':'candidate_id'}

class BehaviorStore:
    def __init__(self,root,source_hash):
        self.root=root;self.path=root/'behavior-state.json';self.source_hash=source_hash
        self._transaction=None;self._response_transaction=None
        for journal in sorted((root/'commit-journal').glob('*.json')):
            if journal.name.endswith('.committed.json'):continue
            entry=json.loads(journal.read_text())
            if entry['source_hash']!=source_hash:raise ValueError('Journal source mismatch')
            if entry.get('format_version')=='RESPONSE_TX_V1':
                marker=journal.with_name(journal.stem+'.committed.json')
                if marker.exists():
                    import hashlib
                    value=json.loads(marker.read_text())
                    if value.get('source_hash')!=source_hash or value.get('journal_sha256')!=hashlib.sha256(journal.read_bytes()).hexdigest():raise ValueError('Response commit marker mismatch')
                    continue
            if entry['status']=='PREPARED':self._install(entry,journal)
        self.state=json.loads(self.path.read_text()) if self.path.exists() else {'source_hash':source_hash,'objects':{k:{} for k in LAYERS},'tasks':{},'gaps':{},'deliveries':{},'clock':0}
        if self.state['source_hash']!=source_hash:raise ValueError('Behavior checkpoint source mismatch')
    def save(self):
        if self._transaction is None:save(self.path,self.state)
    def _install(self,entry,journal):
        for relative,value in entry['history'].items():
            path=self.root/relative
            if not path.resolve().is_relative_to(self.root.resolve()):raise ValueError('Invalid journal path')
            save(path,value)
        save(self.root/'action-queue.json',entry['queue']);save(self.path,entry['state'])
        if entry.get('format_version')=='RESPONSE_TX_V1':
            import hashlib
            marker=journal.with_name(journal.stem+'.committed.json')
            save(marker,{'source_hash':self.source_hash,'status':'COMMITTED','response_key':entry['response_key'],'journal_sha256':hashlib.sha256(journal.read_bytes()).hexdigest()})
            return
        entry['status']='COMMITTED';save(journal,entry)

    @property
    def response_active(self):return self._response_transaction is not None

    def begin_response(self,key,queue):
        if self._transaction is not None:raise ValueError('Nested response transaction')
        self._response_transaction={'key':key,'queue':queue,'before':deepcopy(self.state),'before_queue':deepcopy(queue.state),'queue_save':queue.save}
        self._transaction={'history':{}};queue.save=lambda:None

    def stage_response_file(self,relative,value):
        if not self.response_active:raise ValueError('No response transaction')
        path=self.root/relative
        if not path.resolve().is_relative_to(self.root.resolve()):raise ValueError('Invalid response output path')
        self._transaction['history'][relative]=deepcopy(value)

    def abort_response(self):
        if not self.response_active:return
        tx=self._response_transaction
        _restore(self.state,tx['before']);_restore(tx['queue'].state,tx['before_queue'])
        tx['queue'].save=tx['queue_save'];self._transaction=None;self._response_transaction=None

    def commit_response(self):
        if not self.response_active:return
        import signal
        tx=self._response_transaction;queue=tx['queue'];intent=False
        entry={'format_version':'RESPONSE_TX_V1','source_hash':self.source_hash,'status':'PREPARED','response_key':tx['key'],
            'state':self.state,'queue':queue.state,'history':self._transaction['history']}
        journal=self.root/'commit-journal'/('response-'+tx['key']+'.json')
        if journal.exists():raise ValueError('Response journal already exists; recover before replay')
        previous=signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGALRM}) if hasattr(signal,'pthread_sigmask') else None
        try:
            hook=getattr(self,'commit_fault',None)
            if hook:hook('before_journal')
            save(journal,entry);intent=True
            if hook:hook('after_journal')
            # An installation fault leaves the PREPARED journal intact for restart.
            for relative,value in entry['history'].items():
                path=self.root/relative
                if not path.resolve().is_relative_to(self.root.resolve()):raise ValueError('Invalid journal path')
                save(path,value)
            save(self.root/'action-queue.json',entry['queue'])
            if hook:hook('during_install')
            save(self.path,entry['state'])
            import hashlib
            save(journal.with_name(journal.stem+'.committed.json'),{'source_hash':self.source_hash,'status':'COMMITTED','response_key':tx['key'],'journal_sha256':hashlib.sha256(journal.read_bytes()).hexdigest()})
        except BaseException:
            if not intent:_restore(self.state,tx['before']);_restore(queue.state,tx['before_queue'])
            raise
        finally:
            queue.save=tx['queue_save'];self._transaction=None;self._response_transaction=None
            if previous is not None:signal.pthread_sigmask(signal.SIG_SETMASK,previous)
    @contextmanager
    def atomic_item(self,receipt,queue):
        """Receipt and semantic/queue state share one redo record; restart replays it."""
        if self.response_active:
            before=deepcopy(self.state);before_queue=deepcopy(queue.state);history=deepcopy(self._transaction['history'])
            try:
                yield
                self.state.setdefault('processing_receipts',{})[receipt['receipt_id']]=deepcopy(receipt)
            except BaseException:
                _restore(self.state,before);_restore(queue.state,before_queue);self._transaction['history']=history
                raise
            return
        if self._transaction is not None:raise ValueError('Nested item transaction')
        before=deepcopy(self.state);before_queue=deepcopy(queue.state);queue_save=queue.save
        self._transaction={'history':{}};queue.save=lambda:None;intent_durable=False
        try:
            yield
            self.state.setdefault('processing_receipts',{})[receipt['receipt_id']]=deepcopy(receipt)
            entry={'source_hash':self.source_hash,'status':'PREPARED','state':deepcopy(self.state),'queue':deepcopy(queue.state),'history':self._transaction['history']}
            journal=self.root/'commit-journal'/(receipt['receipt_id']+'.json')
            # SIGALRM may interrupt validation, never the durable commit/install window.
            import signal
            previous=signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGALRM}) if hasattr(signal,'pthread_sigmask') else None
            try:
                save(journal,entry)
                intent_durable=True
                hook=getattr(self,'commit_fault',None)
                if hook:hook('after_journal')
                self._install(entry,journal)
            finally:
                if previous is not None:signal.pthread_sigmask(signal.SIG_SETMASK,previous)
        except BaseException as exc:
            # A deadline delivered when unmasking SIGALRM must not overwrite a
            # durable transaction with the pre-commit checkpoint. The redo record
            # owns recovery after this point, including partially installed I/O.
            if not intent_durable:self.state=before;queue.state=before_queue
            elif isinstance(exc,(ValueError,TypeError,KeyError)):raise RuntimeError('DURABLE_COMMIT_RECOVERY_REQUIRED') from exc
            raise
        finally:self._transaction=None;queue.save=queue_save
    def put(self,layer,value,*,persist=True):
        if layer not in LAYERS:raise ValueError('Unknown object layer')
        value=deepcopy(value);identity=value[LAYERS[layer]]
        if layer=='behaviors' and value.get('source_hash')!=self.source_hash:raise ValueError('Behavior object source mismatch')
        if layer=='invariants' and value['behavior_id'] not in self.state['objects']['behaviors']:raise ValueError('Missing behavior')
        if layer=='violations' and (value['behavior_id'] not in self.state['objects']['behaviors'] or value['invariant_id'] not in self.state['objects']['invariants']):raise ValueError('Missing violation parent')
        if layer=='assessments' and value['hypothesis_id'] not in self.state['objects']['violations']:raise ValueError('Missing assessed hypothesis')
        if layer=='classifications' and value['assessment_id'] not in self.state['objects']['assessments']:raise ValueError('Missing assessment')
        if layer=='candidates' and value['classification_id'] not in self.state['objects']['classifications']:raise ValueError('Missing classification')
        old=self.state['objects'][layer].get(identity)
        if old and old['value']==value:return old['version']
        version=old['version']+1 if old else 1
        record={'source_hash':self.source_hash,'version':version,'value':value,'hash':digest(value)}
        path=self.root/'object-history'/layer/identity/(str(version)+'.json')
        if self._transaction is None:save(path,record)
        else:self._transaction['history'][str(path.relative_to(self.root))]=record
        self.state['objects'][layer][identity]=record
        if persist:self.save()
        return version
    def get(self,layer,identity,version=None):
        r=self.state['objects'][layer][identity] if version is None else json.loads((self.root/'object-history'/layer/identity/(str(version)+'.json')).read_text())
        if digest(r['value'])!=r['hash']:raise ValueError('Object history integrity failure')
        return deepcopy(r['value'])
    def lineage(self,candidate_id):
        c=self.get('candidates',candidate_id);k=self.get('classifications',c['classification_id']);a=self.get('assessments',k['assessment_id']);h=self.get('violations',a['hypothesis_id']);i=self.get('invariants',h['invariant_id']);b=self.get('behaviors',h['behavior_id'])
        if i['behavior_id']!=b['behavior_id']:raise ValueError('Candidate lineage mismatch')
        return {'candidate':c,'classification':k,'assessment':a,'violation':h,'invariant':i,'behavior':b}
