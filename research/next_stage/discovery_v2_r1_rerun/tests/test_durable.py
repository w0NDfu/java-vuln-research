import json
from pathlib import Path
import pytest

from research.next_stage.discovery_v2_r1_rerun import durable
from research.next_stage.discovery_v2_r1_rerun.execute import journal_cost


def test_empty_manifest_and_truncated_metadata_are_rejected(tmp_path):
    manifest=tmp_path/'detector.sha256'
    manifest.write_bytes(b'')
    with pytest.raises(ValueError, match='Empty'):
        durable.verify(manifest,tmp_path)
    for name in ('run.json','integrity.json','workers.json','budget-events.json'):
        (tmp_path/name).write_bytes(b'')
    with pytest.raises(ValueError):
        durable.freeze(tmp_path)


def test_durable_seal_accepts_zero_candidates_but_rejects_tampered_metadata(tmp_path):
    for name,data in [('run.json',{'eligible_for_scoring':True}),('integrity.json',{}),
                      ('workers.json',[]),('budget-events.json',[])]:
        durable.write(tmp_path/name,data)
    (tmp_path/'benchmark-candidates.jsonl').write_bytes(b'')
    durable.freeze(tmp_path)
    assert durable.verify(tmp_path/'detector.sha256',tmp_path)==5
    (tmp_path/'run.json').write_bytes(b'')
    with pytest.raises(ValueError,match='mismatch'):
        durable.verify(tmp_path/'detector.sha256',tmp_path)


def test_atomic_write_fsync_precedes_replace_and_syncs_directory(tmp_path,monkeypatch):
    events=[]
    original_sync, original_replace=durable.os.fsync,durable.os.replace
    def sync(fd):
        events.append('fsync'); original_sync(fd)
    def replace(source,target):
        events.append('replace'); original_replace(source,target)
    monkeypatch.setattr(durable.os,'fsync',sync)
    monkeypatch.setattr(durable.os,'replace',replace)
    durable.write(tmp_path/'receipt.json',{'state':'frozen'})
    assert events[:2]==['fsync','replace']
    if durable.os.name!='nt': assert events[-1]=='fsync'
    assert json.loads((tmp_path/'receipt.json').read_bytes())=={'state':'frozen'}
    assert not list(tmp_path.glob('*.pending-*'))


def test_repeated_request_body_failure_retains_each_occurrence_cost():
    ledger=[{'event':'request_started','request_key':'same','reserved_tokens':100},
            {'event':'response','request_key':'same','charged_tokens':70},
            {'event':'request_started','request_key':'same','reserved_tokens':100}]
    assert journal_cost(ledger)==(2,170)


def test_rerun_runtime_only_changes_artifact_writer():
    old=Path('research/next_stage/discovery_v2_r1/runtime.py').read_text()
    new=Path('research/next_stage/discovery_v2_r1_rerun/runtime.py').read_text()
    new=new.replace('from research.next_stage.discovery_v2.runtime import tree_hash\nfrom .durable import freeze, write',
                    'from research.next_stage.discovery_v2.runtime import freeze, tree_hash, write')
    for module in ('budget','integrity','workers'):
        new=new.replace('from research.next_stage.discovery_v2_r1.'+module+' import','from .'+module+' import')
    assert old==new
