from script.validate_inputs import audit

def test_source_checks():
    result = audit()
    assert all(result['checks'].values()), result['checks']

def test_expected_counts():
    counts = audit()['counts']
    assert counts['hosts'] == 27
    assert counts['weakness_associations'] == 26
    assert counts['exposed_service_pairs'] == 155
    assert counts['threats'] == 129
