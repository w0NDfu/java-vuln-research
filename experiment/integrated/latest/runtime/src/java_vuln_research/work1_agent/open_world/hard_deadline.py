"""Monotonic active-time admission, including preparation and a freeze reserve."""
import time,math
from contextlib import contextmanager
from .standalone_common import BudgetStop

def trusted_deadline_cause(error):
    """Only actual local exception objects qualify; provider strings never do."""
    pending=[error];seen=set()
    while pending:
        item=pending.pop()
        if id(item) in seen:continue
        seen.add(id(item))
        if isinstance(item,BudgetStop):return item
        pending.extend(x for x in (item.__cause__,item.__context__) if isinstance(x,BaseException))
    return None
class HardDeadline:
    def __init__(self,seconds=1200,carried=0,reserve=5,clock=time.monotonic):
        if not all(math.isfinite(x) and x>=0 for x in (seconds,carried,reserve)):raise ValueError('Invalid time budget')
        self.clock=clock;self.started=clock();self.seconds=seconds;self.carried=carried;self.reserve=reserve
    def remaining(self):return max(0,self.seconds-self.carried-(self.clock()-self.started)-self.reserve)
    def admit(self,minimum=0.05):
        remaining=self.remaining()
        if remaining<minimum:raise BudgetStop('TIME_BUDGET_EXHAUSTED')
        return remaining
    def timeout(self,requested,minimum=None):
        remaining=self.admit(requested if minimum is None else minimum)
        return min(requested,remaining)
    def admit_stage(self,role,samples=(),floor=180.0,postprocess_margin=15.0):
        if any(not math.isfinite(x) or x<0 for x in (*samples,floor,postprocess_margin)):raise ValueError('Invalid stage duration estimate')
        estimate=max([floor,*samples]);remaining=self.remaining()
        audit={'role':role,'sample_count':len(samples),'calibration':'HISTORICAL_UPPER_BOUND_WITH_CONFIGURED_FLOOR' if samples else 'UNCALIBRATED','configured_floor_seconds':floor,'duration_estimate_seconds':estimate,'postprocess_margin_seconds':postprocess_margin,'remaining_before_freeze_seconds':remaining}
        if remaining<estimate+postprocess_margin:
            error=BudgetStop('INSUFFICIENT_TIME_FOR_STAGE');error.admission=audit;raise error
        return audit
    @contextmanager
    def enforce(self):
        """On the laboratory Linux main thread, interrupt expensive preparation."""
        import signal,threading
        if not hasattr(signal,'setitimer') or threading.current_thread() is not threading.main_thread():
            yield;return
        previous_handler=signal.getsignal(signal.SIGALRM)
        previous_timer=signal.getitimer(signal.ITIMER_REAL)
        remaining=self.admit()
        def expired(*args):raise BudgetStop('TIME_BUDGET_EXHAUSTED')
        signal.signal(signal.SIGALRM,expired);signal.setitimer(signal.ITIMER_REAL,min(remaining,previous_timer[0]) if previous_timer[0] else remaining)
        started=time.monotonic()
        try:yield
        finally:
            signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,previous_handler)
            if previous_timer[0]:signal.setitimer(signal.ITIMER_REAL,max(.001,previous_timer[0]-(time.monotonic()-started)),previous_timer[1])
