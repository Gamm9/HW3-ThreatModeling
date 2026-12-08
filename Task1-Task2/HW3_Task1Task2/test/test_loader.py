"""Sanity checks for LOADER (Task 1). Run: python -m pytest -v test/"""
import csv
import json

import pytest

import LOADER
from LOADER import INTERNET, ValidationError
from conftest import ASSUMPTIONS, NETWORK


def build(path, **kw):
    return LOADER.build_model(path, ASSUMPTIONS, **kw)


# --------------------------------------------------------------------------- #
# The original file is loaded, complete and never modified
# --------------------------------------------------------------------------- #
def test_original_loads_with_expected_counts(model):
    c = LOADER.model_to_dict(model)["counts"]
    assert c["zones"] == 7 and c["business_zones"] == 6          # 6 company zones + Internet
    assert c["hosts"] == 27
    assert c["unique_cves"] == 22 and c["host_cve_associations"] == 24
    assert c["misconfigurations"] == 2
    assert c["firewall_rules"] == 28 and c["trust_relations"] == 9 and c["data_flows"] == 10
    assert c["attacker_scenarios"] == 2 and c["goals"] == 3 and c["mitigations"] == 18
    assert c["total_mitigation_cost"] == 246700
    assert c["data_stores"] == 33


def test_original_file_is_not_modified(model):
    expected = json.loads(ASSUMPTIONS.read_text())["applies_to"]["sha256"]
    assert LOADER.sha256_of(NETWORK) == expected == model.source_sha256


def test_services_ports_criticality_and_assets_preserved(model, raw):
    for h in raw["network"]["hosts"]:
        mh = model.hosts[h["id"]]
        assert mh["criticality"] == h["criticality"]
        declared = {(s["name"], s["port"]) for s in h["services"]}
        assert declared <= {(s["name"], s["port"]) for s in mh["services"]}
        assert [d["name"] for d in mh["data_assets"]] == h["data_assets"]


# --------------------------------------------------------------------------- #
# Malformed input is rejected with a clear message
# --------------------------------------------------------------------------- #
def test_malformed_json_rejected(write_variant):
    path = write_variant(text='{"metadata": {"name": "x"}, "network": [')
    with pytest.raises(ValidationError) as exc:
        build(path)
    assert "Malformed JSON" in str(exc.value) and "line" in str(exc.value)


def test_missing_section_rejected(write_variant):
    path = write_variant(lambda d: d.pop("goals"))
    with pytest.raises(ValidationError, match="missing required key 'goals'"):
        build(path)


def test_unknown_host_in_firewall_rule_rejected(write_variant):
    def mutate(d):
        d["network"]["firewall_rules"][0]["dst_host"] = "H99"
    with pytest.raises(ValidationError, match=r"Firewall rule FW01: destination host 'H99' not found"):
        build(write_variant(mutate))


def test_host_in_wrong_zone_rejected(write_variant):
    def mutate(d):
        d["network"]["firewall_rules"][6]["src_zone"] = "corp-lan"   # FW07 src H01 is in the DMZ
    with pytest.raises(ValidationError, match="is in zone 'dmz', not 'corp-lan'"):
        build(write_variant(mutate))


def test_duplicate_host_id_rejected(write_variant):
    def mutate(d):
        d["network"]["hosts"][1]["id"] = "H01"
    with pytest.raises(ValidationError, match="Duplicate host id 'H01'"):
        build(write_variant(mutate))


@pytest.mark.parametrize("where,value,message", [
    ("service", 70000, "outside 0..65535"),
    ("rule", 0, "port 0 denotes a local service"),
    ("rule", "443", "is not an integer"),
])
def test_invalid_ports_rejected(write_variant, where, value, message):
    def mutate(d):
        if where == "service":
            d["network"]["hosts"][0]["services"][0]["port"] = value
        else:
            d["network"]["firewall_rules"][0]["ports"] = [value]
    with pytest.raises(ValidationError, match=message):
        build(write_variant(mutate))


def test_invalid_privilege_rejected(write_variant):
    def mutate(d):
        d["network"]["hosts"][0]["accounts"][0]["privilege"] = "admin"
    with pytest.raises(ValidationError, match="privilege 'admin'"):
        build(write_variant(mutate))


def test_vulnerability_on_unknown_service_rejected(write_variant):
    def mutate(d):
        d["network"]["hosts"][0]["vulnerabilities"][0]["service"] = "ftp"
    with pytest.raises(ValidationError, match="references unknown service 'ftp'"):
        build(write_variant(mutate))


def test_bad_cve_identifier_rejected(write_variant):
    def mutate(d):
        d["network"]["hosts"][0]["vulnerabilities"][0]["cve"] = "CVE-21-41773"
    with pytest.raises(ValidationError, match="not a valid CVE identifier"):
        build(write_variant(mutate))


def test_data_flow_unknown_endpoint_rejected(write_variant):
    def mutate(d):
        d["network"]["data_flows"][1]["dst"] = "H77"
    with pytest.raises(ValidationError, match="Data flow F2: dst 'H77'"):
        build(write_variant(mutate))


def test_trust_relation_unknown_host_rejected(write_variant):
    def mutate(d):
        d["network"]["trust_relations"][0]["to_host"] = "H55"
    with pytest.raises(ValidationError, match="Trust relation T1: to_host 'H55' not found"):
        build(write_variant(mutate))


def test_mitigation_reference_checked(write_variant):
    def mutate(d):
        d["mitigations"][0]["targets"] = [["H01", "CVE-2017-0144"]]
    with pytest.raises(ValidationError, match="CVE-2017-0144 is not a vulnerability of host H01"):
        build(write_variant(mutate))


def test_total_cost_checked(write_variant):
    with pytest.raises(ValidationError, match="total_mitigation_cost"):
        build(write_variant(lambda d: d.update(total_mitigation_cost=1)))


def test_cli_rejects_bad_input_with_exit_code_2(write_variant, capsys, tmp_path):
    path = write_variant(text="not json at all")
    code = LOADER.main(["--input", str(path), "--out", str(tmp_path / "out"), "--quiet"])
    assert code == 2
    assert "input rejected" in capsys.readouterr().err


# --------------------------------------------------------------------------- #
# Graph model: 27 hosts, directed flows, separate relation types
# --------------------------------------------------------------------------- #
def test_graph_contains_all_elements(model):
    kinds = {}
    for _, a in model.graph.nodes(data=True):
        kinds[a["kind"]] = kinds.get(a["kind"], 0) + 1
    assert kinds["host"] == 27 and kinds["data_store"] == 33 and kinds["external_entity"] == 3
    assert kinds["zone"] == 7


def test_flows_trusts_and_permissions_are_distinct_directed_edges(model):
    flows = [(u, v, a["id"]) for u, v, a in model.graph.edges(data=True) if a["kind"] == "data_flow"]
    trusts = [(u, v, a["id"]) for u, v, a in model.graph.edges(data=True) if a["kind"] == "trust_relation"]
    assert len(flows) == 10 and len(trusts) == 9
    assert ("H01", "H17", "F2") in flows and ("H17", "H01", "F2") not in flows
    assert ("H26", "H18", "T1") in trusts
    for f in model.flows.values():
        assert f["src_node"] and f["dst_node"] and f["boundary"]


# --------------------------------------------------------------------------- #
# Reachability: wildcards, local ports, direction, permission vs exposure
# --------------------------------------------------------------------------- #
def test_wildcards_expanded(model):
    fw = {r["rule_id"]: r for r in model.rules}
    assert fw["FW11"]["permissions"] == 6 * 3            # H04 -> 6 corp-lan hosts x 3 ports
    assert fw["FW12"]["permissions"] == 6 * 7 * 5        # corp-lan -> server-lan
    assert fw["FW19"]["permissions"] == 6                # server-lan * -> H19, excluding H19 itself
    assert fw["FW01"]["expanded_sources"] == [INTERNET]


def test_local_ports_never_become_remote_access(model):
    assert all(p != 0 for (_s, _d, p) in model.permissions)
    for h in model.hosts.values():
        for s in h["services"]:
            if s["port"] == 0:
                assert s["scope"] == "local"
    assert model.network_ports("H09") == []
    rows = LOADER.reachability_rows(model)
    assert all(r["port"] != 0 for r in rows)
    assert not [r for r in rows if r["dst_host"] == "H09" and r["service_exposed"]]


def test_rules_are_not_bidirectional(model):
    assert model.allowed("H01", "H17", 8080)
    assert not model.allowed("H17", "H01", 8080)
    assert model.allowed(INTERNET, "H01", 443) and not model.allowed("H01", INTERNET, 443)


def test_permission_is_not_exposure(model):
    rows = {(r["src_host"], r["dst_host"], r["port"]): r for r in LOADER.reachability_rows(model)}
    r = rows[("H07", "H18", 445)]                          # FW12 opens 445 to H18, nothing listens
    assert r["allowed"] and not r["service_exposed"]
    r = rows[("H07", "H14", 445)]
    assert r["allowed"] and r["service_exposed"] and r["service_id"] == "H14:smb"


def test_intra_zone_policy_and_variant(model, flat_model):
    assert not model.allowed("H10", "H07", 445)
    assert flat_model.allowed("H10", "H07", 445)
    assert flat_model.permissions[("H10", "H07", 445)]["basis"] == "intra-zone variant"


def test_inconsistencies_are_reported_not_fixed_silently(model):
    codes = {(f["code"], tuple(f["refs"][:1])) for f in model.findings}
    for flow in ("F5", "F6", "F7"):
        assert ("FLOW_SERVICE_MISSING", (flow,)) in codes
    assert ("TRUST_CHANNEL_UNKNOWN", ("T4",)) in codes
    assert ("TRUST_NO_DIRECT_PATH", ("T7",)) in codes and ("TRUST_NO_DIRECT_PATH", ("T8",)) in codes
    for flow in ("F4", "F5", "F7"):
        assert ("IMPLICIT_CREDENTIAL", (flow,)) in codes
    unreachable = {f["refs"][0] for f in model.findings if f["code"] == "WEAKNESS_UNREACHABLE"}
    assert unreachable == {"H12", "H23", "H24"}
    assert [c["assumption"] for c in model.changes] == ["A1-H20", "A1-H21", "A1-H22"]


def test_strict_mode_adds_no_service(strict_model):
    assert strict_model.changes == []
    assert strict_model.flows["F5"]["service_id"] is None
    assert not any(s["inferred"] for h in strict_model.hosts.values() for s in h["services"])


def test_trust_boundaries_visible(model):
    assert {z: v["trusted"] for z, v in model.zones.items()} == {
        "internet": False, "dmz": False, "corp-lan": True, "server-lan": True, "dev-lan": True,
        "db-zone": True, "mgmt": True}
    assert all(f["crosses_boundary"] for f in model.flows.values())
    assert model.flows["F2"]["boundary"] == "dmz->server-lan"
    assert model.flows["F2"]["transition"] == "untrusted->trusted"


# --------------------------------------------------------------------------- #
# Goals and exports
# --------------------------------------------------------------------------- #
def test_security_goals_recognisable(model):
    sg = LOADER.security_goals(model)
    got = {g["id"]: (g["host"], g["privilege"], g["property"]) for g in sg["goals"]}
    assert got == {"G1": ("H20", "root", "confidentiality"), "G2": ("H13", "root", "integrity"),
                   "G3": ("H21", "user", "confidentiality")}
    assert all(g["business_value"] and g["threshold_rationale"] for g in sg["goals"])
    assert all(p["status"].startswith("proposed") for p in sg["proposed_goals"])


def test_exports_are_importable(model, tmp_path):
    LOADER.export_all(model, tmp_path)
    with (tmp_path / "reachability.csv").open() as fh:
        header = next(csv.reader(fh))
    for col in ("src_host", "dst_host", "port", "allowed", "service_id"):
        assert col in header
    sm = json.loads((tmp_path / "system_model.json").read_text())
    assert len(sm["hosts"]) == 27 and sm["model_version"].startswith("network.json v1.0")
    import networkx as nx
    g = nx.read_graphml(tmp_path / "system_model.graphml")
    assert g.number_of_nodes() == model.graph.number_of_nodes()
