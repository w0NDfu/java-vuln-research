"""Transport guards use a fake opener only. Never contact a model service."""
import json
from pathlib import Path

import pytest

try:
    from research.next_stage import e4_real_validation as probe
except ImportError:
    import e4_real_validation as probe


@pytest.fixture
def sealed(tmp_path,monkeypatch):
    root=tmp_path/'run';root.mkdir();(root/'sealed-input').mkdir()
    request=Path(__file__).resolve().parents[1]/'results/e4-e5-20261110/real-model-plan/request.json'
    # The deployed test receives only the frozen byte-exact fixture, not labels.
    if not request.exists():
        request=Path('/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/a1-e4-e5-20261110/run-01/real-model-plan/request.json')
    (root/'sealed-input/request.json').write_bytes(request.read_bytes())
    probe.write(root/'preflight.json',{'endpoint':probe.ENDPOINT,'authorized_scope_basis':'LOCAL FAKE TRANSPORT TEST'})
    (root/'executed-driver.py').write_bytes(Path(probe.__file__).read_bytes())
    (root/'SHA256SUMS').write_text(''.join(f'{probe.sha(p)}  {p.relative_to(root)}\n' for p in sorted(root.rglob('*')) if p.is_file()))
    monkeypatch.setenv('OPENLUX_API_KEY','local-fake-transport-only')
    return root


def test_single_exact_post_and_exclusive_execution(sealed,monkeypatch,tmp_path):
    calls=[]
    class Reply:
        status=200
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def read(self,_):
            return json.dumps({'model':probe.MODEL,'usage':{'total_tokens':100,'completion_tokens':5},
                'choices':[{'finish_reason':'stop','message':{'content':'{"candidates":[],"requests":[],"leads":[]}'}}]}).encode()
    class Opener:
        def open(self,request,timeout):
            calls.append(request)
            assert timeout==120 and request.full_url==probe.ENDPOINT
            assert request.data==(sealed/'sealed-input/request.json').read_bytes()
            return Reply()
    monkeypatch.setattr(probe,'build_opener',lambda *_:Opener())
    probe.execute(sealed,tmp_path/'nonexistent.env')
    assert len(calls)==1
    assert probe.load(sealed/'execution/execution.json')['new_model_tokens']==100
    with pytest.raises(FileExistsError):probe.execute(sealed,tmp_path/'nonexistent.env')
    assert len(calls)==1


def test_timeout_is_logged_and_never_retried(sealed,monkeypatch,tmp_path):
    calls=[]
    class Opener:
        def open(self,request,timeout):
            calls.append(request);raise TimeoutError('fake transport timeout')
    monkeypatch.setattr(probe,'build_opener',lambda *_:Opener())
    probe.execute(sealed,tmp_path/'nonexistent.env')
    result=probe.load(sealed/'execution/execution.json')
    assert len(calls)==1 and result['new_model_tokens'] is None
    assert result['charged_or_reserved_tokens']==40000 and result['error_type']=='TimeoutError'
    assert len(probe.rows(sealed/'execution/request-journal.jsonl'))==2


def test_tamper_or_redirect_cannot_silently_send(sealed,monkeypatch,tmp_path):
    (sealed/'sealed-input/request.json').write_bytes(b'{}')
    monkeypatch.setattr(probe,'build_opener',lambda *_:pytest.fail('Tampered request reached transport'))
    with pytest.raises(AssertionError):probe.execute(sealed,tmp_path/'nonexistent.env')
    assert not (sealed/'execution').exists()
    assert probe.NoRedirect().redirect_request(None,None,None,None,None,None) is None
