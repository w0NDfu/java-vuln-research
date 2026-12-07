"""Immutable complete evidence, with stable semantic dedup and explicit delivery."""
import json
from copy import deepcopy
from .standalone_common import digest,save

class EvidenceVault:
    def __init__(self,root,source_hash):
        self.root=root;root.mkdir(parents=True,exist_ok=True);self.source_hash=source_hash;self.records={}
        for p in root.glob('*.json'):
            r=json.loads(p.read_text());self.records[r['evidence_id']]=r
    def commit(self,value):
        if value.get('source_hash')!=self.source_hash:raise ValueError('Cross snapshot evidence injection')
        record=deepcopy(value);record.pop('evidence_id',None)
        identity='ow-evidence-'+digest(record);record['evidence_id']=identity
        if identity not in self.records:save(self.root/(identity+'.json'),record);self.records[identity]=record
        return identity
    def get(self,identity):
        r=self.records[identity]
        if identity!='ow-evidence-'+digest({k:v for k,v in r.items() if k!='evidence_id'}):raise ValueError('Evidence content hash mismatch')
        if json.loads((self.root/(identity+'.json')).read_text())!=r:raise ValueError('Evidence archive changed')
        return deepcopy(r)
    def catalog(self,ids):return [{'evidence_id':i,'kind':self.records[i]['kind'],'source_hash':self.source_hash,'sha256':digest(self.records[i]),'summary':self.records[i].get('query_id',self.records[i].get('path','source'))} for i in ids]
