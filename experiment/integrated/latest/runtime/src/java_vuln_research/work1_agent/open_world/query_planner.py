"""Typed gaps drive retrieval without a guessed model tool call."""
from .standalone_common import digest

GAP_QUERY_MAP={
 'UNKNOWN_CALLER':[('CALL_RELATIONS','IN')], 'UNKNOWN_CALLEE_OR_DISPATCH':[('CALL_RELATIONS','OUT')],
 'UNKNOWN_INPUT_ORIGIN':[('LOCAL_DATA_DEPENDENCY','IN'),('PARAMETER_FACTS','IN')],
 'UNKNOWN_PARAMETER_PROPAGATION':[('INTERPROCEDURAL_DATAFLOW','BOTH')],
 'UNKNOWN_FIELD_WRITER':[('FIELD_READ_WRITE','BOTH')],
 'UNKNOWN_CONFIGURATION_SOURCE':[('CONFIGURATION_FACTS','IN'),('FIELD_READ_WRITE','BOTH'),('ANNOTATION_AND_FRAMEWORK_FACTS','IN')],
 'UNKNOWN_EXTERNAL_EFFECT':[('EXTERNAL_EFFECTS','OUT')],
 'UNKNOWN_SHELL_INTERPRETATION':[('PROCESS_EXECUTION_SEMANTICS','OUT')],
 'UNKNOWN_AUTHORITY_OR_PERMISSION':[('ANNOTATION_AND_FRAMEWORK_FACTS','IN'),('CONTROL_DEPENDENCY','IN')],
 'UNKNOWN_GUARD':[('CONTROL_DEPENDENCY','IN')], 'UNKNOWN_COUNTEREVIDENCE':[('CONTROL_BRANCHES','BOTH')],
 'UNKNOWN_ASYNC_HANDOFF':[('ASYNC_RELATIONS','BOTH')],
 'UNKNOWN_PATH_SEMANTICS':[('PATH_TRANSFORMATIONS','BOTH'),('PATH_CONSUMERS','OUT'),('CONTROL_DEPENDENCY','IN')],
 'UNKNOWN_FRAMEWORK_CONTRACT':[], 'UNKNOWN_RUNTIME_SEMANTICS':[], 'UNKNOWN_UNCLASSIFIED':[]}

class EvidenceGapQueryPlanner:
    def __init__(self,source_hash):self.source_hash=source_hash;self.attempted=set()
    def identity(self,action):return digest([self.source_hash,action])
    def plan(self,h):
        for gap in sorted(h['evidence_gaps'],key=lambda g:g['claim_impact']!='CRITICAL'):
            if gap['status']=='RESOLVED':continue
            for query,direction in GAP_QUERY_MAP.get(gap['kind'],[]):
                action={'operation':'program_fact_query','query_id':query,'direction':direction,'seeds':gap['related_entity_ids'][:3],'max_depth':4,'max_nodes':16,'max_edges':8}
                if digest([h['hypothesis_id'],self.identity(action)]) not in self.attempted:return gap,action
        return None
    def mark(self,h,action):self.attempted.add(digest([h['hypothesis_id'],self.identity(action)]))
