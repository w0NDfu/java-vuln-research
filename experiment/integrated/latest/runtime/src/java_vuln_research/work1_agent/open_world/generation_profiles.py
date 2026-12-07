"""Explicit generation policy for bounded delta review; legacy roles stay fixed."""
NATIVE_REASSESSMENT_PROFILE={'profile_id':'native-delta-low-v1','model':'gpt-6-luna',
    'reasoning_effort':'low','max_completion_tokens':12288,'visible_output_target_tokens':2048,
    'visibility_reservation_is_advisory':True,'automatic_retry':False}

def reasoning_effort(role):
    return NATIVE_REASSESSMENT_PROFILE['reasoning_effort'] if role=='native_reassess' else 'medium'

def reasoning_exhausted(packet,body):
    try:
        choice=packet['choices'][0];content=choice['message'].get('content') or ''
        usage=packet['usage'];reasoning=usage.get('completion_tokens_details',{}).get('reasoning_tokens')
        return choice.get('finish_reason')=='length' and not content.strip() and type(reasoning)is int and reasoning>=body['max_completion_tokens'] and usage['completion_tokens']>=body['max_completion_tokens']
    except (KeyError,IndexError,TypeError,AttributeError):return False
