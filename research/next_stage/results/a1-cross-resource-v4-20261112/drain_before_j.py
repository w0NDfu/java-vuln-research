"""Finish the two v4 arms already in flight and leave J for the retry-enabled pair."""
from pathlib import Path
import os
import signal
import sys
import time

from parallel_continue import PAIR, command, process_state, read, receipt, sha, write


def main(root,batch):
    parent = 477252
    arms = {('pool_0030','automatic_resources'):632983,('pool_0026','automatic_resources'):798835}
    plan, state_file = root/'pair.json',batch/'batch-status.json'
    state = read(state_file)
    assert sha(plan)==PAIR and state['pair_sha256']==PAIR
    assert process_state(parent)=='T' and b'tmp/a1_resource_v4_incoming/parallel_continue.py' in command(parent)
    assert {(a['sample'],a['arm']) for a in state['active_parallel']}==set(arms)
    for (sample,arm),pid in arms.items():
        if process_state(pid) not in (None,'Z'):
            assert str(batch/'detection'/sample/arm).encode() in command(pid)
    assert not (batch/'detection'/'J-0077').exists()
    os.kill(parent,signal.SIGKILL)
    completed = state['completed']
    halted = None
    deferred = [dict(sample='J-0077',arm=a) for a in ('interface_only','automatic_resources')]
    while arms:
        for (sample,arm),pid in list(arms.items()):
            if process_state(pid) not in (None,'Z'):
                continue
            row = receipt(batch/'detection'/sample/arm,sample,arm,None)
            completed.append(row)
            halted = halted or row.get('batch_stop_reason')
            del arms[(sample,arm)]
        active = [dict(sample=s,arm=a) for s,a in arms]
        closed = not active
        write(state_file,{**state,'status':('HALTED_INTEGRITY' if halted else 'DETECTION_CLOSED') if closed else 'RUNNING',
                          'reason':halted,'closed_at':time.time() if closed else None,
                          'active':active[0] if active else None,'active_parallel':active,
                          'completed':completed,'not_started':state['reused']+deferred})
        if not closed:
            time.sleep(5)


if __name__=='__main__':
    main(*(Path(p).resolve() for p in sys.argv[1:]))
