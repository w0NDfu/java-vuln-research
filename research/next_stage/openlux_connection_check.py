"""One OpenLux diagnostic request; isolated from frozen experiment configurations."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--env-file', type=Path,
                        default=Path(__file__).resolve().parents[2]/'vEcho/.env')
    parser.add_argument('--model', default='gpt-6.1-sol')
    parser.add_argument('--read-timeout', type=float, default=180.0)
    parser.add_argument('--models-only', action='store_true', help='List-models check, without generation')
    parser.add_argument('--output', type=Path, help='Write a new JSON receipt; never overwrite')
    args = parser.parse_args()
    if not 0 < args.read_timeout <= 300:
        parser.error('--read-timeout must be between 0 and 300 seconds')
    if args.output and args.output.exists():
        parser.error('Receipt already exists; no request sent')
    from dotenv import dotenv_values
    import httpx
    from openai import OpenAI
    key = os.environ.get('OPENLUX_API_KEY') or dotenv_values(args.env_file).get('OPENLUX_API_KEY')
    if not key:
        parser.error('OPENLUX_API_KEY is unavailable; no request sent')
    receipt = {'created_utc': datetime.now(timezone.utc).isoformat(),
               'base_url': 'https://api.openlux.ai/v1', 'requested_model': args.model,
               'read_timeout_seconds': args.read_timeout, 'transport_retries': 0,
               'diagnostic_only': True, 'experiment_run': False,
               'mode': 'models' if args.models_only else 'chat', 'requests_attempted': 1,
               'usage': None}
    started = time.monotonic()
    try:
        # A non-streaming answer can take >90 seconds before headers arrive.
        with OpenAI(api_key=key, base_url=receipt['base_url'], max_retries=0,
                    timeout=httpx.Timeout(args.read_timeout, connect=15.0, write=30.0, pool=15.0)) as client:
            if args.models_only:
                raw = client.models.with_raw_response.list()
                models = raw.parse()
                present = any(item.id == args.model for item in models.data)
                receipt.update(status='ok' if present else 'model_unavailable',
                               model_present=present, model_count=len(models.data))
            else:
                raw = client.chat.completions.with_raw_response.create(
                    model=args.model, messages=[{'role': 'user', 'content': 'Reply with exactly OK.'}],
                    max_completion_tokens=128)
                answer = raw.parse()
                choice = answer.choices[0]
                receipt.update(reply=choice.message.content, model=answer.model,
                               finish_reason=choice.finish_reason,
                               usage=answer.usage.model_dump() if answer.usage else None,
                               status='ok' if choice.message.content == 'OK' and choice.finish_reason == 'stop'
                               else 'unexpected_response')
            receipt.update(http_status=raw.status_code, request_id=raw.headers.get('x-request-id'))
    except Exception as error:
        receipt.update(status='error', error_type=type(error).__name__,
                       error=str(error).replace(key, '[REDACTED]')[:1500],
                       http_status=getattr(error, 'status_code', None),
                       request_id=getattr(error, 'request_id', None), usage_unsettled=True)
    receipt['elapsed_seconds'] = round(time.monotonic()-started, 2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open('x', encoding='utf-8') as stream:
            stream.write(json.dumps(receipt, ensure_ascii=False, indent=2)+'\n')
            stream.flush()
            os.fsync(stream.fileno())
    print(json.dumps(receipt, ensure_ascii=False))
    return 0 if receipt['status'] == 'ok' else 1


if __name__ == '__main__':
    raise SystemExit(main())
