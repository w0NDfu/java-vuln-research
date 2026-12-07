from .entity_identity import digest
DIMENSIONS=('TRUST_BOUNDARY','AUTHORITY_AND_IDENTITY','DATA_INTEGRITY','CONFIDENTIALITY','INTERPRETATION_AND_PARSING','RESOURCE_LIFECYCLE','STATE_AND_CONCURRENCY','PROTOCOL_AND_WORKFLOW','CONFIGURATION_AND_DEFAULTS','EXTERNAL_INTERACTION','ERROR_AND_EXCEPTION_PATHS','DEPENDENCY_AND_FRAMEWORK_CONTRACTS')
def relation_seeds(graph):
 result=[]
 for e in graph['entities']:
  name=e['qualified_name'];prop=None
  if e['kind']=='CALL':
   if name.startswith('java.io.ObjectInputStream.'):prop='INTERPRETATION_AND_PARSING'
   elif name.startswith(('java.net.','java.net.http.')):prop='EXTERNAL_INTERACTION'
   elif name.startswith(('java.io.','java.nio.')):prop='RESOURCE_LIFECYCLE'
   elif name.startswith(('java.lang.reflect.','java.lang.Class.')):prop='INTERPRETATION_AND_PARSING'
   elif name.startswith('java.util.concurrent.'):prop='STATE_AND_CONCURRENCY'
  elif e['kind']=='CONTROL_STRUCTURE':prop='ERROR_AND_EXCEPTION_PATHS'
  if prop:
   x={'security_property':prop,'entities':[e['entity_id']],'location':{k:e[k] for k in ('path','start_line','end_line','file_hash')},'source_hash':graph['source_hash'],'evidence_grade':'HEURISTIC_INFERRED','status':'RELATION_SEED_ONLY','unknowns':['Input authority and runtime reachability unresolved','Read source and guards before making any security claim']};x['seed_id']='seed-'+digest(x)[:24];result.append(x)
 return sorted(result,key=lambda x:(x['security_property'],x['location']['path'],x['location']['start_line'],x['seed_id']))
