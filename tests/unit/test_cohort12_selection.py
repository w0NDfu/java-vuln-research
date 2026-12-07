from agentic_detection.cohort12_lab import native_gap, version_matches


def metric(path=0, location=False, status='available'):
    return {'status': status, 'recall': path, 'location_match': {'status': 'available', 'hit': location}}


def test_native_gap_requires_successful_scoring_and_resolved_targets():
    assert native_gap(metric(), True)
    assert not native_gap(metric(), False)
    assert not native_gap(metric(status='unscorable_source_or_locations'), True)


def test_location_only_or_any_path_hit_excludes_a_sample():
    assert not native_gap(metric(location=True), True)
    assert not native_gap(metric(path=1), True)


def test_version_audit_rejects_different_release_and_checks_hash_versions():
    assert not version_matches('1.5.3', '1.7.6-SNAPSHOT', 'a' * 40)
    assert version_matches('1.9', '1.9', 'a' * 40)
    assert version_matches('544.vff04fa68714d', '${changelist}', 'ff04fa68714d' + '0' * 28)
    assert not version_matches('544.vff04fa68714d', '${changelist}', 'b' * 40)
