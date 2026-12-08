from script.exposure_baseline import summarize

def test_inventory_totals():
    d = summarize()
    assert d['totals'] == {'hosts':27,'exposed_service_pairs':155,'threats':129}
    assert sum(z['hosts'] for z in d['zones']) == 27

def test_zone_aggregation():
    d = summarize()
    assert sum(z['exposed_service_pairs'] for z in d['zones']) == 155
    assert len(d['zones']) == 6
    assert abs(sum(z['share_percent'] for z in d['zones'])-100) < .05

def test_evidence_and_unknown_risk():
    d = summarize()
    assert d['evidence_status'] == {'supported':74,'conditional':33,'hypothetical':22}
    assert d['compromise_risk'] is None
