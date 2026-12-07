"""The fixed diagnostic batch continues across ordinary detection outcomes."""


RUNS = [('J', 'BASE'), ('J', 'V2-R1'), ('K', 'BASE'), ('K', 'V2-R1'),
        ('negative_http', 'V2-R1'), ('negative_fixed', 'V2-R1')]


def execute_batch(execute, save):
    outcomes = []
    for index, (case, arm) in enumerate(RUNS):
        outcome = execute(index, case, arm)
        outcomes.append(outcome)
        save(outcomes)
        if outcome.get('shared_defect'):
            break
    return outcomes
