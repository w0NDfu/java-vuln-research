"""A proof-completeness status is derived, not an independent runtime premise."""
STATUSES=frozenset(('the complete invariant violation is not established',
                    'the complete invariant violation is not yet established'))


def is_derived_status(gap):
    return (gap.get('kind')=='OTHER_QUERYABLE' and gap.get('claim_impact')=='CRITICAL'
        and not gap.get('required_material') and gap.get('answerability')!='EXTERNAL_MATERIAL_REQUIRED'
        and not gap.get('proof_obligation')
        and ' '.join(gap.get('question','').strip().rstrip('.').casefold().split()) in STATUSES)
