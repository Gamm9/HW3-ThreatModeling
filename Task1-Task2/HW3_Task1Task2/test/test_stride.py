"""Sanity checks for STRIDE (Task 2). Run: python -m pytest -v test/"""
import copy
import re

import pytest

import STRIDE

ALLOWED = {"external_entity": set("SR"), "data_flow": set("TID"), "data_store": set("TIDR"),
           "process": set("STRIDE")}


def element_exists(model, eid):
    kind, _, rest = eid.partition(":")
    if kind == "P":
        return rest in model.hosts
    if kind == "DS":
        host, _, asset = rest.partition(":")
        return any(d["name"] == asset for d in model.hosts[host]["data_assets"])
    if kind == "DF":
        return rest in model.flows
    if kind == "EE":
        return rest in model.external_entities
    return False


def test_every_threat_points_to_a_real_element(engine, model):
    assert engine.threats
    for t in engine.threats:
        assert element_exists(model, t["element_id"]), t["threat_id"]
        if t["host_id"]:
            assert t["host_id"] in model.hosts


def test_ids_unique_and_stable(model, engine):
    ids = [t["threat_id"] for t in engine.threats]
    assert len(ids) == len(set(ids))
    again = [t["threat_id"] for t in STRIDE.run(model).threats]
    assert again == ids
    assert all(re.match(r"^TH-[A-Za-z0-9.:_-]+-[STRIDE](-[A-Za-z0-9._-]+)?$", i) for i in ids)


def test_categories_respect_element_type(engine):
    for t in engine.threats:
        assert t["stride"] in ALLOWED[t["element_type"]], t["threat_id"]
        if t["element_type"] == "data_store" and t["stride"] == "R":
            assert "audit-logs" in t["element_id"]


def test_no_element_gets_all_six_categories(engine):
    cats = {}
    for t in engine.threats:
        cats.setdefault(t["element_id"], set()).add(t["stride"])
    assert max(len(c) for c in cats.values()) < 6


def test_required_columns_filled(engine):
    for t in engine.threats:
        for col in ("threat_id", "element_id", "stride_category", "violated_property", "description",
                    "trust_boundary_crossed", "evidence", "status"):
            assert t[col], (t["threat_id"], col)
        assert t["status"] in ("supported", "conditional", "hypothetical")
        if t["status"] != "supported":
            assert t["condition"], t["threat_id"]


def test_misconfigurations_considered_without_overclaiming(engine):
    mc1 = [t for t in engine.threats if "MC1" in t["threat_id"]]
    mc2 = [t for t in engine.threats if "MC2" in t["threat_id"]]
    assert mc1 and all(t["status"] == "conditional" for t in mc1)   # web UI unreachable under A2
    assert any(t["status"] == "supported" and t["stride"] == "S" for t in mc2)


def test_local_cves_stay_local(engine):
    local = {"CVE-2021-4034", "CVE-2021-3156", "CVE-2022-0847", "CVE-2016-5195"}
    for t in engine.threats:
        if t["element_type"] == "process" and any(t["threat_id"].endswith(c) for c in local):
            assert t["rule_id"] == "P-E2" and t["trust_boundary_crossed"] == "none"


def test_every_host_cve_association_is_handled(engine, model):
    text = " ".join(t["evidence"] + " " + t["threat_id"] for t in engine.threats)
    for h in model.hosts.values():
        for v in h["vulnerabilities"]:
            assert v["cve"] in text, (h["id"], v["cve"])


def test_unreachable_services_are_conditional_until_zones_are_flat(engine, flat_model):
    by_id = {t["threat_id"]: t for t in engine.threats}
    for tid in ("TH-H23-E-CVE-2022-22965", "TH-H24-E-CVE-2018-7600", "TH-H12-S-MC1"):
        assert by_id[tid]["status"] == "conditional"
    flat = {t["threat_id"]: t for t in STRIDE.run(flat_model).threats}
    assert flat["TH-H23-E-CVE-2022-22965"]["status"] == "supported"
    assert flat["TH-H12-S-MC1"]["status"] == "supported"


def test_network_preconditions_checked(engine):
    by_id = {t["threat_id"]: t for t in engine.threats}
    assert by_id["TH-H19-E-CVE-2021-44228"]["status"] == "conditional"
    assert "egress" in by_id["TH-H19-E-CVE-2021-44228"]["condition"]
    assert by_id["TH-H05-E-CVE-2011-2523"]["status"] == "conditional"
    assert "6200" in by_id["TH-H05-E-CVE-2011-2523"]["condition"]


def test_encrypted_flows_have_no_transport_threats(engine):
    flows = {t["element_id"] for t in engine.threats if t["element_type"] == "data_flow"}
    assert not flows & {"DF:F1", "DF:F5", "DF:F6", "DF:F7", "DF:F9"}
    assert {"DF:F2", "DF:F8", "DF:F10"} <= flows


def test_goal_hosts_have_supported_threats(engine):
    for host in ("H13", "H20", "H21"):
        assert any(t["host_id"] == host and t["status"] == "supported" for t in engine.threats)


def test_top5_shortlist(engine):
    top = engine.shortlist()[:5]
    assert [r["root_cause"] for r in top] == [
        "CVE-2020-1472@H13", "CVE-2021-26855@H03", "CVE-2017-5638@H17", "MC2@H26", "CVE-2012-2122@H20"]
    assert len({r["root_cause"] for r in top}) == 5


def test_strict_mode_downgrades_ssh_trusts(strict_model):
    by_id = {t["threat_id"]: t for t in STRIDE.run(strict_model).threats}
    assert by_id["TH-H20-S-T2"]["status"] == "conditional"
    assert by_id["TH-H21-S-T3"]["status"] == "conditional"


def test_missing_knowledge_entry_is_an_error(model):
    kb = copy.deepcopy(STRIDE.load_kb())
    del kb["cve_kb"]["cves"]["CVE-2020-1472"]
    with pytest.raises(STRIDE.KnowledgeError, match="CVE-2020-1472"):
        STRIDE.StrideEngine(model, kb)


def test_cve_versions_consistent_with_declared_software(model):
    rows = STRIDE.cve_applicability(model, STRIDE.load_kb())
    assert len(rows) == 24 and all(r["result"] == "consistent" for r in rows)
