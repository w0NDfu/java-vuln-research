"""Explicit falsification plans select fixed source-bound probes, never project commands."""
import re

def plan_counterexample(model,behavior,invariant,hypothesis=None):
 plan=(hypothesis or {}).get('falsification_plan',[]) or invariant.get('falsification_conditions',[])
 if not plan or not getattr(model,'counterexample_inventory',None):return None
 from .counterexample_runner import CounterexampleRunner
 runner=object.__new__(CounterexampleRunner);runner.model=model
 for identity in behavior['primary_entity_ids']:
  try:e,raw,tree,node,body,params=runner.method(identity)
  except (ValueError,KeyError):continue
  original=raw[body.start_byte:body.end_byte].decode();question='Test explicit falsification plan; caller and authority remain unresolved'
  if behavior['family'] in ('INTERPRETER:bash','INTERPRETER_BOUNDARY') and 'bash' in original and re.search(r'counter|probe|shell|bash|interpret|substitut|literal|command',str(plan),re.I):
   return {'operation':'deterministic_counterexample','entity_id':identity,'fixture_mode':'BASH_INTERPRETER','arguments':[],'expected':'$(printf CODEX_LITERAL_PROBE)','question':question}
  if behavior['family']=='PATH_SCOPE_CHECK' and re.search(r'sibling|prefix|neighbor|contain|path|directory',str(plan),re.I) and len(params)==2 and all(t in ('String','java.lang.String') for t,n in params):
   names=[n.casefold() for t,n in params];base=next((k for k,n in enumerate(names) if re.search(r'dir|base|root',n)),None)
   if base is None:continue
   args=['/work/root-neighbor/file']*2;args[base]='/work/root'
   return {'operation':'deterministic_counterexample','entity_id':identity,'fixture_mode':'PURE_METHOD','arguments':args,'expected':bool(re.search(r'outside|escape',e['qualified_name'],re.I)),'question':question}
 return None
