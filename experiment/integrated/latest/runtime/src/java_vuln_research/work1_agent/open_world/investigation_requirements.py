"""Conservative routing prerequisites, never claim discharge or relabelling."""
import re

def material_requirement(g):
    explicit=g.get('required_material')
    if explicit in ('business_contract','framework_version','runtime_configuration'):
        return {'material':explicit,'basis':'Explicit required material retained'}
    text=g['question'].casefold()
    remote=bool(re.search(r'\b(remote|service)\b',text))
    if remote and ('contract' in text or ('requires' in text and ('query parameter' in text or 'credential' in text)) or ('supports' in text and 'alternative credential' in text)):
        return {'material':'business_contract','basis':'Question explicitly asks for a remote/service contract or supported credential channel'}
    if any(phrase in text for phrase in ('deployed configuration','invoked in deployment','runtime execution')):
        return {'material':'runtime_configuration','basis':'Question explicitly requires actual deployment or runtime execution evidence'}
    if 'intermediary' in text and ('records' in text or 'exposes' in text):
        return {'material':'runtime_configuration','basis':'Actual intermediary recording/exposure requires runtime material'}
    return None

def needs_endpoint_binding(g):
    if g['kind']!='DATA_PROPAGATION':return False
    if (g.get('evidence_plan') or {}).get('required_relations'):return False
    # Storage investigations remain useful navigation, not propagation proof.
    return not re.search(r'\b(fields?|writers?|state|storage)\b',g['question'].casefold())
