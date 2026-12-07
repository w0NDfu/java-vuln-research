"""Independent proof shapes; no universal source-to-sink requirement."""
OUTER=('applicability','expected','observed','violation','triggerability','impact','protection','counterevidence','conditions_review')
FAMILIES={
 'DATA_INTERPRETER':('input_origin','input_control','trust_boundary','propagation','sensitive_effect','interpretation','guard_semantics'),
 'AUTHORITY_OWNERSHIP':('subject','resource','action','required_authority','actual_check','check_operation_control','owner_or_tenant','bypass_path'),
 'STATE_TRANSACTION_CONCURRENCY':('state_variables','read_write_positions','legal_transition','actual_transition','atomicity_or_lock','feasible_interleaving','exceptional_exit'),
 'API_FRAMEWORK_CONTRACT':('api_identity','contract_origin','actual_call','argument_semantics','contract_violation','platform_version','deterministic_counterexample','caller_applicability','guards'),
 'PATH_RESOURCE_SCOPE':('path_origin','path_transformations','comparison_semantics','component_boundary','platform_semantics','downstream_operation','caller_guard','deterministic_counterexample'),
 'RESOURCE_LIFECYCLE':('acquisition','ownership','use','release','exceptional_paths','invalid_lifecycle_transition'),
 'ERROR_FALLBACK':('failure_condition','exception_path','fallback_behavior','security_state_change','decision_consequence','branch_coverage')}
# These are proof capabilities, never discovery-property/CWE enums.
RELATION_REQUIREMENTS={'DATA_INTERPRETER':{'propagation':{'DATA_DEPENDENCY'}},'AUTHORITY_OWNERSHIP':{'check_operation_control':{'CONTROL_DEPENDENCY','CFG'},'bypass_path':{'CONTROL_DEPENDENCY','CFG'}},'STATE_TRANSACTION_CONCURRENCY':{'read_write_positions':{'FIELD_READ','FIELD_WRITE','STATE_READ','STATE_WRITE'},'feasible_interleaving':{'ASYNC_HANDOFF','CFG'}},'RESOURCE_LIFECYCLE':{'exceptional_paths':{'CFG','CONTROL_DEPENDENCY'}},'ERROR_FALLBACK':{'exception_path':{'CFG','CONTROL_DEPENDENCY'},'branch_coverage':{'CFG','CONTROL_DEPENDENCY'}}}

def obligations(family):
    if family not in FAMILIES:raise ValueError('Unsupported proof capability; preserve unresolved property')
    return OUTER+FAMILIES[family]
