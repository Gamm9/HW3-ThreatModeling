#!/usr/bin/env python3
"""
LOADER - Task 1 (System model), HW3 Threat Modeling, Security Governance 2026-27.

Owner: Stefano Sagripanti.

What it does
  1. reads network.json and rejects malformed input with explicit messages;
  2. validates structure, unique IDs, references, ports, privileges and
     mitigation references (fail-fast per stage, all errors of a stage listed);
  3. applies the documented assumption overlay (data/assumptions.json) in memory,
     never touching the original file, and records every change;
  4. builds the system model (NetworkX MultiDiGraph: zones, hosts, services,
     data stores, external entities, firewall permissions, trust relations,
     data flows - each edge keeps id, type and direction);
  5. expands firewall wildcards and computes host-level reachability
     (network permission vs. service actually listening);
  6. reports inconsistencies of the input as findings (warnings / info);
  7. exports the artefacts consumed by DFD.py, STRIDE.py and by Tasks 3-5.

Usage
  python script/LOADER.py                         # baseline: overlay A1-A10, default-deny
  python script/LOADER.py --strict                # no inferred services (A1 off)
  python script/LOADER.py --intra-zone allow --out output/variants/flat_zones
  python script/LOADER.py --input other.json      # any file with the same schema

Exit codes: 0 ok, 2 invalid input (message on stderr), 1 unexpected error.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import networkx as nx

SCHEMA_VERSION = "1.0"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = REPO_ROOT / "data" / "network.json"
DEFAULT_ASSUMPTIONS = REPO_ROOT / "data" / "assumptions.json"
DEFAULT_GOALS_RATIONALE = REPO_ROOT / "data" / "security_goals_rationale.json"
DEFAULT_OUT = REPO_ROOT / "output"

INTERNET = "INTERNET"
HOST_PRIVILEGES = ("user", "root")
ALL_PRIVILEGES = ("none", "user", "root")
PRIV_ORDER = {"none": 0, "user": 1, "root": 2}
PROPERTIES = ("confidentiality", "integrity", "availability")
ACTIONS = ("allow", "deny")
MITIGATION_TYPES = ("patch", "block_flow", "remove_trust", "scale_time",
                    "fix_misconfig", "detect_only")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
EXT_RE = re.compile(r"^ext-[A-Za-z0-9][A-Za-z0-9_-]*$")
REQUIRES_RE = re.compile(r"^(user|root) on source$")


# --------------------------------------------------------------------------- #
# Errors                                                                       #
# --------------------------------------------------------------------------- #
class ValidationError(Exception):
    """The input (or the overlay) cannot be accepted. `errors` lists every problem."""

    def __init__(self, errors):
        if isinstance(errors, str):
            errors = [errors]
        self.errors = list(errors)
        super().__init__("\n".join(self.errors))


class _Stage:
    """Collects the errors of one validation stage and raises them together."""

    def __init__(self, name: str):
        self.name = name
        self.errors: list[str] = []

    def err(self, msg: str) -> None:
        self.errors.append(msg)

    def done(self) -> None:
        if self.errors:
            raise ValidationError([f"[{self.name}] {e}" for e in self.errors])


def _is_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _is_num(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def _is_str(x) -> bool:
    return isinstance(x, str) and x.strip() != ""


def _need(st: _Stage, where: str, obj: dict, key: str, pred, desc: str) -> bool:
    if key not in obj:
        st.err(f"{where}: missing required field '{key}'")
        return False
    if not pred(obj[key]):
        st.err(f"{where}: field '{key}' must be {desc} (got {obj[key]!r})")
        return False
    return True


def sha256_of(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_json(path) -> dict:
    """Read a JSON file; malformed content raises ValidationError with line/column."""
    path = Path(path)
    if not path.exists():
        raise ValidationError(f"Input file not found: {path}")
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError(f"Input file is not valid UTF-8: {path} ({exc})") from None
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValidationError(
            f"Malformed JSON in {path.name}: line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from None


# --------------------------------------------------------------------------- #
# Stage 1 - structure and types                                                #
# --------------------------------------------------------------------------- #
def _check_structure(raw) -> None:
    st = _Stage("structure")
    if not isinstance(raw, dict):
        st.err("Top level: expected a JSON object")
        st.done()
    for key, typ in (("metadata", dict), ("network", dict), ("attacker_scenarios", list),
                     ("goals", list), ("mitigations", list)):
        if key not in raw:
            st.err(f"Top level: missing required key '{key}'")
        elif not isinstance(raw[key], typ):
            st.err(f"Top level: '{key}' must be a {'object' if typ is dict else 'list'}")
    net = raw.get("network")
    if isinstance(net, dict):
        for key in ("zones", "hosts", "firewall_rules", "trust_relations", "data_flows"):
            if key not in net:
                st.err(f"network: missing required key '{key}'")
            elif not isinstance(net[key], list):
                st.err(f"network.{key}: must be a list")
    st.done()  # the record checks below need the containers

    lst = lambda v: isinstance(v, list)  # noqa: E731

    for i, z in enumerate(net["zones"]):
        where = f"Zone #{i + 1}"
        if not isinstance(z, dict):
            st.err(f"{where}: must be an object")
            continue
        where = f"Zone {z.get('id', '#' + str(i + 1))}"
        _need(st, where, z, "id", _is_str, "a non-empty string")
        _need(st, where, z, "trusted", lambda v: isinstance(v, bool), "a boolean")

    for i, h in enumerate(net["hosts"]):
        if not isinstance(h, dict):
            st.err(f"Host #{i + 1}: must be an object")
            continue
        where = f"Host {h.get('id', '#' + str(i + 1))}"
        for key in ("id", "name", "zone", "os", "role"):
            _need(st, where, h, key, _is_str, "a non-empty string")
        _need(st, where, h, "criticality", _is_int, "an integer")
        for key in ("services", "vulnerabilities", "accounts", "data_assets"):
            _need(st, where, h, key, lst, "a list")
        for j, s in enumerate(h.get("services", []) if lst(h.get("services")) else []):
            w = f"{where} service #{j + 1}"
            if not isinstance(s, dict):
                st.err(f"{w}: must be an object")
                continue
            for key in ("name", "product", "version"):
                _need(st, w, s, key, _is_str, "a non-empty string")
            _need(st, w, s, "port", _is_int, "an integer")
        for j, v in enumerate(h.get("vulnerabilities", []) if lst(h.get("vulnerabilities")) else []):
            w = f"{where} vulnerability #{j + 1}"
            if not isinstance(v, dict):
                st.err(f"{w}: must be an object")
                continue
            _need(st, w, v, "cve", _is_str, "a non-empty string")
            _need(st, w, v, "service", _is_str, "a non-empty string")
        for j, a in enumerate(h.get("accounts", []) if lst(h.get("accounts")) else []):
            w = f"{where} account #{j + 1}"
            if not isinstance(a, dict):
                st.err(f"{w}: must be an object")
                continue
            _need(st, w, a, "user", _is_str, "a non-empty string")
            _need(st, w, a, "privilege", _is_str, "a non-empty string")
        for j, d in enumerate(h.get("data_assets", []) if lst(h.get("data_assets")) else []):
            if not _is_str(d):
                st.err(f"{where} data asset #{j + 1}: must be a non-empty string")
        if "misconfigurations" in h:
            if not lst(h["misconfigurations"]):
                st.err(f"{where}: field 'misconfigurations' must be a list")
            else:
                for j, m in enumerate(h["misconfigurations"]):
                    w = f"{where} misconfiguration #{j + 1}"
                    if not isinstance(m, dict):
                        st.err(f"{w}: must be an object")
                        continue
                    for key in ("id", "description", "service", "grants"):
                        _need(st, w, m, key, _is_str, "a non-empty string")

    for i, r in enumerate(net["firewall_rules"]):
        where = f"Firewall rule FW{i + 1:02d}"
        if not isinstance(r, dict):
            st.err(f"{where}: must be an object")
            continue
        for key in ("src_zone", "src_host", "dst_zone", "dst_host", "action"):
            _need(st, where, r, key, _is_str, "a non-empty string")
        if _need(st, where, r, "ports", lambda v: lst(v) and len(v) > 0, "a non-empty list"):
            for p in r["ports"]:
                if not _is_int(p):
                    st.err(f"{where}: port {p!r} is not an integer")

    for i, t in enumerate(net["trust_relations"]):
        if not isinstance(t, dict):
            st.err(f"Trust relation #{i + 1}: must be an object")
            continue
        where = f"Trust relation {t.get('id', '#' + str(i + 1))}"
        for key in ("id", "from_host", "to_host", "type", "grants"):
            _need(st, where, t, key, _is_str, "a non-empty string")
        if "requires" in t and not _is_str(t["requires"]):
            st.err(f"{where}: field 'requires' must be a non-empty string")

    for i, f in enumerate(net["data_flows"]):
        if not isinstance(f, dict):
            st.err(f"Data flow #{i + 1}: must be an object")
            continue
        where = f"Data flow {f.get('id', '#' + str(i + 1))}"
        for key in ("id", "src", "dst", "protocol", "data"):
            _need(st, where, f, key, _is_str, "a non-empty string")

    for i, s in enumerate(raw["attacker_scenarios"]):
        if not isinstance(s, dict):
            st.err(f"Attacker scenario #{i + 1}: must be an object")
            continue
        where = f"Attacker scenario {s.get('id', '#' + str(i + 1))}"
        for key in ("id", "name", "initial_privilege"):
            _need(st, where, s, key, _is_str, "a non-empty string")
        has_zone, has_host = "entry_zone" in s, "entry_host" in s
        if has_zone == has_host:
            st.err(f"{where}: exactly one of 'entry_zone' or 'entry_host' is required")
        for key in ("entry_zone", "entry_host"):
            if key in s and not _is_str(s[key]):
                st.err(f"{where}: field '{key}' must be a non-empty string")

    for i, g in enumerate(raw["goals"]):
        if not isinstance(g, dict):
            st.err(f"Goal #{i + 1}: must be an object")
            continue
        where = f"Goal {g.get('id', '#' + str(i + 1))}"
        for key in ("id", "host", "privilege", "property", "description"):
            _need(st, where, g, key, _is_str, "a non-empty string")

    for i, m in enumerate(raw["mitigations"]):
        if not isinstance(m, dict):
            st.err(f"Mitigation #{i + 1}: must be an object")
            continue
        where = f"Mitigation {m.get('id', '#' + str(i + 1))}"
        for key in ("id", "name", "type"):
            _need(st, where, m, key, _is_str, "a non-empty string")
        _need(st, where, m, "cost", _is_num, "a number")
        mtype = m.get("type")
        if mtype not in MITIGATION_TYPES:
            st.err(f"{where}: unknown type {mtype!r} (allowed: {', '.join(MITIGATION_TYPES)})")
            continue
        if mtype == "patch":
            ok = lambda v: lst(v) and len(v) > 0 and all(  # noqa: E731
                lst(x) and len(x) == 2 and all(_is_str(y) for y in x) for x in v)
            _need(st, where, m, "targets", ok, "a non-empty list of [host, cve] pairs")
        elif mtype == "block_flow":
            ok = lambda v: lst(v) and len(v) > 0 and all(  # noqa: E731
                lst(x) and len(x) == 3 and _is_str(x[0]) and _is_str(x[1]) and _is_int(x[2])
                for x in v)
            _need(st, where, m, "flows", ok, "a non-empty list of [src, dst, port] triples")
        elif mtype == "remove_trust":
            _need(st, where, m, "trusts", lambda v: lst(v) and len(v) > 0 and all(_is_str(x) for x in v),
                  "a non-empty list of trust ids")
        elif mtype == "fix_misconfig":
            _need(st, where, m, "targets", lambda v: lst(v) and len(v) > 0 and all(_is_str(x) for x in v),
                  "a non-empty list of misconfiguration ids")
        elif mtype == "scale_time":
            _need(st, where, m, "factor", _is_num, "a number")
            _need(st, where, m, "scope", _is_str, "a non-empty string")

    if "total_mitigation_cost" in raw and not _is_num(raw["total_mitigation_cost"]):
        st.err("Top level: 'total_mitigation_cost' must be a number")
    st.done()


# --------------------------------------------------------------------------- #
# Stage 2 - identifiers                                                        #
# --------------------------------------------------------------------------- #
def _dupes(values):
    seen, dup = set(), []
    for v in values:
        if v in seen and v not in dup:
            dup.append(v)
        seen.add(v)
    return dup


def _check_identifiers(raw) -> list[str]:
    """Returns non-fatal remarks (duplicate host names); raises on duplicate IDs."""
    st = _Stage("identifiers")
    net = raw["network"]
    remarks = []
    for label, items in (("zone", net["zones"]), ("host", net["hosts"]),
                         ("trust relation", net["trust_relations"]),
                         ("data flow", net["data_flows"]),
                         ("attacker scenario", raw["attacker_scenarios"]),
                         ("goal", raw["goals"]), ("mitigation", raw["mitigations"])):
        for d in _dupes([x["id"] for x in items]):
            st.err(f"Duplicate {label} id '{d}'")
    for h in net["hosts"]:
        if h["id"] == INTERNET or EXT_RE.match(h["id"]):
            st.err(f"Host {h['id']}: id is reserved (INTERNET and ext-* denote external nodes)")
        for d in _dupes([s["name"] for s in h["services"]]):
            st.err(f"Host {h['id']}: duplicate service name '{d}'")
        for d in _dupes(h["data_assets"]):
            st.err(f"Host {h['id']}: duplicate data asset '{d}'")
        for d in _dupes([(v["cve"], v["service"]) for v in h["vulnerabilities"]]):
            st.err(f"Host {h['id']}: duplicate vulnerability {d[0]} on service '{d[1]}'")
    mc_ids = [m["id"] for h in net["hosts"] for m in h.get("misconfigurations", [])]
    for d in _dupes(mc_ids):
        st.err(f"Duplicate misconfiguration id '{d}'")
    for d in _dupes([h["name"] for h in net["hosts"]]):
        remarks.append(f"Host name '{d}' is used by more than one host")
    st.done()
    return remarks


# --------------------------------------------------------------------------- #
# Stage 3 - references and allowed values                                      #
# --------------------------------------------------------------------------- #
def _check_references(raw) -> None:
    st = _Stage("references")
    net = raw["network"]
    zones = {z["id"]: z for z in net["zones"]}
    hosts = {h["id"]: h for h in net["hosts"]}
    trusts = {t["id"] for t in net["trust_relations"]}
    cves_by_host = {h["id"]: {v["cve"] for v in h["vulnerabilities"]} for h in net["hosts"]}
    mc_ids = {m["id"] for h in net["hosts"] for m in h.get("misconfigurations", [])}

    for h in net["hosts"]:
        where = f"Host {h['id']}"
        if h["zone"] not in zones:
            st.err(f"{where}: zone '{h['zone']}' not found")
        if not 1 <= h["criticality"] <= 5:
            st.err(f"{where}: criticality {h['criticality']} outside 1..5")
        svc_names = {s["name"] for s in h["services"]}
        for s in h["services"]:
            if not 0 <= s["port"] <= 65535:
                st.err(f"{where} service '{s['name']}': port {s['port']} outside 0..65535")
        for v in h["vulnerabilities"]:
            if not CVE_RE.match(v["cve"]):
                st.err(f"{where}: '{v['cve']}' is not a valid CVE identifier")
            if v["service"] not in svc_names:
                st.err(f"{where}: vulnerability {v['cve']} references unknown service '{v['service']}'")
        for a in h["accounts"]:
            if a["privilege"] not in HOST_PRIVILEGES:
                st.err(f"{where}: account '{a['user']}' has privilege '{a['privilege']}' "
                       f"(allowed: {', '.join(HOST_PRIVILEGES)})")
        for m in h.get("misconfigurations", []):
            if m["service"] not in svc_names:
                st.err(f"{where}: misconfiguration {m['id']} references unknown service '{m['service']}'")
            if m["grants"] not in HOST_PRIVILEGES:
                st.err(f"{where}: misconfiguration {m['id']} grants '{m['grants']}' "
                       f"(allowed: {', '.join(HOST_PRIVILEGES)})")

    for i, r in enumerate(net["firewall_rules"]):
        where = f"Firewall rule FW{i + 1:02d}"
        for side in ("src", "dst"):
            zone, host = r[f"{side}_zone"], r[f"{side}_host"]
            label = "source" if side == "src" else "destination"
            if zone not in zones:
                st.err(f"{where}: {label} zone '{zone}' not found")
                continue
            if host != "*":
                if host not in hosts:
                    st.err(f"{where}: {label} host '{host}' not found")
                elif hosts[host]["zone"] != zone:
                    st.err(f"{where}: {label} host '{host}' is in zone '{hosts[host]['zone']}', not '{zone}'")
        for p in r["ports"]:
            if p == 0:
                st.err(f"{where}: port 0 denotes a local service and cannot appear in a firewall rule")
            elif not 1 <= p <= 65535:
                st.err(f"{where}: port {p} outside 1..65535")
        if r["action"] not in ACTIONS:
            st.err(f"{where}: action '{r['action']}' not allowed (use allow or deny)")

    for t in net["trust_relations"]:
        where = f"Trust relation {t['id']}"
        for key in ("from_host", "to_host"):
            if t[key] not in hosts:
                st.err(f"{where}: {key} '{t[key]}' not found")
        if t["from_host"] == t["to_host"]:
            st.err(f"{where}: source and target are the same host")
        if t["grants"] not in HOST_PRIVILEGES:
            st.err(f"{where}: grants '{t['grants']}' (allowed: {', '.join(HOST_PRIVILEGES)})")
        if "requires" in t and not REQUIRES_RE.match(t["requires"]):
            st.err(f"{where}: requires '{t['requires']}' (expected 'user on source' or 'root on source')")

    for f in net["data_flows"]:
        where = f"Data flow {f['id']}"
        for key in ("src", "dst"):
            if f[key] not in hosts and not EXT_RE.match(f[key]):
                st.err(f"{where}: {key} '{f[key]}' is neither a host nor an external entity (ext-*)")
        if f["src"] == f["dst"]:
            st.err(f"{where}: source and destination are the same")
        if EXT_RE.match(f["src"]) and EXT_RE.match(f["dst"]):
            st.err(f"{where}: both ends are external entities (flow outside the system)")

    for s in raw["attacker_scenarios"]:
        where = f"Attacker scenario {s['id']}"
        if "entry_zone" in s and s["entry_zone"] not in zones:
            st.err(f"{where}: entry zone '{s['entry_zone']}' not found")
        if "entry_host" in s and s["entry_host"] not in hosts:
            st.err(f"{where}: entry host '{s['entry_host']}' not found")
        if s["initial_privilege"] not in ALL_PRIVILEGES:
            st.err(f"{where}: initial privilege '{s['initial_privilege']}' "
                   f"(allowed: {', '.join(ALL_PRIVILEGES)})")

    for g in raw["goals"]:
        where = f"Goal {g['id']}"
        if g["host"] not in hosts:
            st.err(f"{where}: host '{g['host']}' not found")
        if g["privilege"] not in HOST_PRIVILEGES:
            st.err(f"{where}: privilege '{g['privilege']}' (allowed: {', '.join(HOST_PRIVILEGES)})")
        if g["property"] not in PROPERTIES:
            st.err(f"{where}: property '{g['property']}' (allowed: {', '.join(PROPERTIES)})")

    endpoints = set(zones) | set(hosts)
    for m in raw["mitigations"]:
        where = f"Mitigation {m['id']}"
        if m["cost"] < 0:
            st.err(f"{where}: negative cost {m['cost']}")
        if m["type"] == "patch":
            for host, cve in m["targets"]:
                if host not in hosts:
                    st.err(f"{where}: target host '{host}' not found")
                elif cve not in cves_by_host[host]:
                    st.err(f"{where}: target {cve} is not a vulnerability of host {host}")
        elif m["type"] == "block_flow":
            for src, dst, port in m["flows"]:
                for label, ep in (("source", src), ("destination", dst)):
                    if ep not in endpoints:
                        st.err(f"{where}: flow {label} '{ep}' is neither a host nor a zone")
                if not 1 <= port <= 65535:
                    st.err(f"{where}: flow port {port} outside 1..65535")
        elif m["type"] == "remove_trust":
            for tid in m["trusts"]:
                if tid not in trusts:
                    st.err(f"{where}: trust relation '{tid}' not found")
        elif m["type"] == "fix_misconfig":
            for mc in m["targets"]:
                if mc not in mc_ids:
                    st.err(f"{where}: misconfiguration '{mc}' not found")
        elif m["type"] == "scale_time":
            if m["factor"] <= 0:
                st.err(f"{where}: factor must be > 0")
            if m["scope"] not in ("all-hosts",) and m["scope"] not in endpoints:
                st.err(f"{where}: scope '{m['scope']}' (use all-hosts, a zone or a host)")

    meta = raw["metadata"]
    if "hosts" in meta and meta["hosts"] != len(hosts):
        st.err(f"metadata.hosts = {meta['hosts']} but {len(hosts)} hosts are defined")
    if "total_mitigation_cost" in raw:
        total = sum(m["cost"] for m in raw["mitigations"])
        if abs(total - raw["total_mitigation_cost"]) > 1e-6:
            st.err(f"total_mitigation_cost = {raw['total_mitigation_cost']} but the mitigations sum to {total}")
    st.done()


def validate_raw(raw) -> list[str]:
    """Stages 1-3. Raises ValidationError; returns non-fatal remarks."""
    _check_structure(raw)
    remarks = _check_identifiers(raw)
    _check_references(raw)
    return remarks


# --------------------------------------------------------------------------- #
# Assumption overlay                                                           #
# --------------------------------------------------------------------------- #
def load_assumptions(path, raw) -> dict:
    data = load_json(path)
    st = _Stage("assumptions")
    hosts = {h["id"]: h for h in raw["network"]["hosts"]}
    zones = {z["id"] for z in raw["network"]["zones"]}
    for key in ("version", "policy", "external_entities", "interpretation_tables", "inferred_services"):
        if key not in data:
            st.err(f"missing key '{key}'")
    st.done()
    pol = data["policy"]
    if pol.get("default_action") != "deny":
        st.err("policy.default_action must be 'deny' (an allow-list is assumed)")
    if pol.get("intra_zone") not in ("deny", "allow"):
        st.err("policy.intra_zone must be 'deny' or 'allow'")
    ext_zone = data["external_entities"].get("zone")
    if ext_zone not in zones:
        st.err(f"external_entities.zone '{ext_zone}' not found")
    for s in data["inferred_services"]:
        where = f"inferred service {s.get('id', '?')}"
        host = s.get("host")
        if host not in hosts:
            st.err(f"{where}: host '{host}' not found")
            continue
        if not _is_int(s.get("port")) or not 1 <= s["port"] <= 65535:
            st.err(f"{where}: invalid port {s.get('port')!r}")
        if any(x["name"] == s.get("name") for x in hosts[host]["services"]):
            st.err(f"{where}: host {host} already declares service '{s.get('name')}'")
    tables = data["interpretation_tables"]
    for key in ("protocol_service", "protocol_default_port", "trust_channel_services"):
        if key not in tables:
            st.err(f"interpretation_tables.{key} missing")
    st.done()
    return data


# --------------------------------------------------------------------------- #
# Model                                                                        #
# --------------------------------------------------------------------------- #
@dataclass
class NetworkModel:
    source_path: str
    source_sha256: str
    raw: dict
    options: dict
    assumptions: dict
    zones: dict = field(default_factory=dict)
    hosts: dict = field(default_factory=dict)
    external_entities: dict = field(default_factory=dict)
    rules: list = field(default_factory=list)
    trusts: dict = field(default_factory=dict)
    flows: dict = field(default_factory=dict)
    scenarios: dict = field(default_factory=dict)
    goals: dict = field(default_factory=dict)
    mitigations: dict = field(default_factory=dict)
    changes: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    permissions: dict = field(default_factory=dict)
    graph: nx.MultiDiGraph | None = None
    external_zone: str = "internet"

    # ---- convenience ---------------------------------------------------- #
    @property
    def model_version(self) -> str:
        base = f"network.json v{self.raw['metadata'].get('version', '?')}"
        if self.options.get("assumptions_applied"):
            applied = "A1 applied" if not self.options.get("strict") else "A1 not applied (strict)"
            return f"{base} + assumptions v{self.assumptions.get('version', '?')} ({applied})"
        return base

    def zone_of(self, node: str) -> str:
        if node == INTERNET or EXT_RE.match(node):
            return self.external_zone
        return self.hosts[node]["zone"]

    def service(self, host: str, name: str):
        for s in self.hosts[host]["services"]:
            if s["name"] == name:
                return s
        return None

    def services_on_port(self, host: str, port: int) -> list:
        return [s for s in self.hosts[host]["services"] if s["port"] == port and port > 0]

    def network_ports(self, host: str) -> list:
        return sorted({s["port"] for s in self.hosts[host]["services"] if s["port"] > 0})

    def allowed(self, src: str, dst: str, port: int) -> bool:
        return (src, dst, port) in self.permissions

    def sources_to(self, dst: str, port: int) -> list:
        """Nodes allowed to open a connection to dst:port (one hop, no transitivity)."""
        return sorted({s for (s, d, p) in self.permissions if d == dst and p == port},
                      key=node_sort_key)

    def trust_rank(self, zone: str) -> int:
        return self.zones[zone]["trust_rank"]

    def boundary(self, src_zone: str, dst_zone: str) -> str:
        return "none" if src_zone == dst_zone else f"{src_zone}->{dst_zone}"


def node_sort_key(node: str):
    if node == INTERNET:
        return (0, 0, node)
    m = re.match(r"^H(\d+)$", node)
    if m:
        return (1, int(m.group(1)), node)
    return (2, 0, node)


def _finding(model: NetworkModel, level: str, code: str, message: str, refs=()) -> None:
    model.findings.append({"id": f"W{len(model.findings) + 1:02d}", "level": level,
                           "code": code, "message": message, "refs": list(refs)})


def _display_path(path) -> str:
    """Path relative to the repository (no machine-specific absolute paths in the outputs)."""
    p = Path(path).resolve()
    try:
        return p.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return p.name


def build_model(input_path=DEFAULT_INPUT, assumptions_path=DEFAULT_ASSUMPTIONS,
                strict: bool = False, intra_zone: str | None = None,
                goals_rationale_path=DEFAULT_GOALS_RATIONALE) -> NetworkModel:
    """Load, validate and model network.json. Raises ValidationError on bad input."""
    input_path = Path(input_path)
    raw = load_json(input_path)
    remarks = validate_raw(raw)
    digest = sha256_of(input_path)

    if assumptions_path is not None:
        assumptions = load_assumptions(assumptions_path, raw)
        assumptions_applied = True
    else:
        assumptions = _minimal_assumptions()
        assumptions_applied = False
    policy = dict(assumptions["policy"])
    if intra_zone is not None:
        if intra_zone not in ("deny", "allow"):
            raise ValidationError(f"--intra-zone must be 'deny' or 'allow' (got {intra_zone!r})")
        policy["intra_zone"] = intra_zone

    model = NetworkModel(
        source_path=str(input_path), source_sha256=digest, raw=raw,
        options={"strict": strict, "intra_zone": policy["intra_zone"],
                 "assumptions_applied": assumptions_applied,
                 "assumptions_path": _display_path(assumptions_path) if assumptions_path else None},
        assumptions=assumptions,
        external_zone=assumptions["external_entities"]["zone"],
    )
    model.options["policy"] = policy
    for r in remarks:
        _finding(model, "info", "DUPLICATE_HOST_NAME", r)
    expected = assumptions.get("applies_to", {}).get("sha256")
    if assumptions_applied and expected and expected != digest:
        _finding(model, "warning", "OVERLAY_VERSION",
                 "The assumption overlay was written for a different network.json "
                 f"(sha256 {expected[:12]}...); review every assumption before use.")

    _normalise(model)
    if assumptions_applied and not strict:
        _apply_inferred_services(model)
    _compute_permissions(model)
    _rank_zones(model)
    _enrich_relations(model)
    _consistency_findings(model)
    model.graph = build_graph(model)
    if goals_rationale_path is not None and Path(goals_rationale_path).exists():
        model.options["goals_rationale"] = load_json(goals_rationale_path)
    return model


def _minimal_assumptions() -> dict:
    """Used only when the caller passes assumptions_path=None (tests, raw mode)."""
    data = json.loads(DEFAULT_ASSUMPTIONS.read_text(encoding="utf-8"))
    data["inferred_services"] = []
    data["version"] = "none"
    return data


def _normalise(model: NetworkModel) -> None:
    raw = model.raw
    net = raw["network"]
    for z in net["zones"]:
        model.zones[z["id"]] = {"id": z["id"], "trusted": z["trusted"], "hosts": [],
                                "external": z["id"] == model.external_zone}
    for h in net["hosts"]:
        services = []
        for s in h["services"]:
            services.append({
                "service_id": f"{h['id']}:{s['name']}", "name": s["name"],
                "product": s["product"], "version": s["version"], "port": s["port"],
                "scope": "local" if s["port"] == 0 else "network",
                "inferred": False, "assumption": None, "cves": [], "misconfigurations": [],
            })
        by_name = {s["name"]: s for s in services}
        vulns = []
        for v in h["vulnerabilities"]:
            svc = by_name[v["service"]]
            svc["cves"].append(v["cve"])
            vulns.append({"cve": v["cve"], "service": v["service"], "service_id": svc["service_id"],
                          "port": svc["port"], "scope": svc["scope"]})
        mcs = []
        for m in h.get("misconfigurations", []):
            svc = by_name[m["service"]]
            svc["misconfigurations"].append(m["id"])
            mcs.append({"id": m["id"], "description": m["description"], "service": m["service"],
                        "service_id": svc["service_id"], "port": svc["port"], "grants": m["grants"]})
        model.hosts[h["id"]] = {
            "id": h["id"], "name": h["name"], "zone": h["zone"], "os": h["os"], "role": h["role"],
            "criticality": h["criticality"], "services": services, "vulnerabilities": vulns,
            "misconfigurations": mcs, "accounts": [dict(a) for a in h["accounts"]],
            "data_assets": [{"store_id": f"DS:{h['id']}:{d}", "name": d} for d in h["data_assets"]],
        }
        model.zones[h["zone"]]["hosts"].append(h["id"])
    for i, r in enumerate(net["firewall_rules"]):
        model.rules.append({"rule_id": f"FW{i + 1:02d}", **{k: r[k] for k in (
            "src_zone", "src_host", "dst_zone", "dst_host", "ports", "action")}})
    for t in net["trust_relations"]:
        explicit = "requires" in t
        req = t["requires"] if explicit else model.assumptions["trust_requires_default"]["value"]
        model.trusts[t["id"]] = {
            "id": t["id"], "from_host": t["from_host"], "to_host": t["to_host"], "type": t["type"],
            "grants": t["grants"], "requires": req, "requires_privilege": req.split()[0],
            "requires_explicit": explicit,
        }
    for f in net["data_flows"]:
        model.flows[f["id"]] = {k: f[k] for k in ("id", "src", "dst", "protocol", "data")}
        for end in ("src", "dst"):
            if EXT_RE.match(f[end]):
                ee = model.external_entities.setdefault(f[end], {
                    "id": f[end], "zone": model.external_zone, "flows": []})
                ee["flows"].append(f["id"])
    for s in raw["attacker_scenarios"]:
        entry = [INTERNET] if s.get("entry_zone") == model.external_zone else (
            [s["entry_host"]] if "entry_host" in s else list(model.zones[s["entry_zone"]]["hosts"]))
        model.scenarios[s["id"]] = {**s, "entry_nodes": entry}
    for g in raw["goals"]:
        h = model.hosts[g["host"]]
        model.goals[g["id"]] = {**g, "host_name": h["name"], "zone": h["zone"],
                                "criticality": h["criticality"]}
    for m in raw["mitigations"]:
        model.mitigations[m["id"]] = json.loads(json.dumps(m))


def _apply_inferred_services(model: NetworkModel) -> None:
    for s in model.assumptions["inferred_services"]:
        host = model.hosts[s["host"]]
        svc = {"service_id": f"{s['host']}:{s['name']}", "name": s["name"], "product": s["product"],
               "version": s["version"], "port": s["port"], "scope": "network", "inferred": True,
               "assumption": s["id"], "cves": [], "misconfigurations": []}
        host["services"].append(svc)
        model.changes.append({
            "assumption": s["id"], "type": "add_service", "host": s["host"],
            "service": {k: s[k] for k in ("name", "product", "version", "port")},
            "evidence": s["evidence"], "rationale": s["rationale"],
        })


# ---- reachability --------------------------------------------------------- #
def _expand(model: NetworkModel, zone: str, host: str) -> list:
    if host != "*":
        return [host]
    if zone == model.external_zone:
        return [INTERNET]
    return list(model.zones[zone]["hosts"])


def _compute_permissions(model: NetworkModel) -> None:
    perms: dict = {}
    denied = set()
    for r in model.rules:
        srcs = _expand(model, r["src_zone"], r["src_host"])
        dsts = _expand(model, r["dst_zone"], r["dst_host"])
        r["expanded_sources"] = srcs
        r["expanded_destinations"] = dsts
        count = 0
        for s in srcs:
            for d in dsts:
                if s == d:
                    continue
                for p in r["ports"]:
                    if r["action"] == "deny":
                        denied.add((s, d, p))
                        continue
                    entry = perms.setdefault((s, d, p), {"rules": [], "basis": "rule"})
                    entry["rules"].append(r["rule_id"])
                    count += 1
        r["permissions"] = count
    for key in denied:
        perms.pop(key, None)
    if model.options["policy"]["intra_zone"] == "allow":
        for z in model.zones.values():
            for s in z["hosts"]:
                for d in z["hosts"]:
                    if s == d:
                        continue
                    for p in model.network_ports(d):
                        if (s, d, p) not in perms and (s, d, p) not in denied:
                            perms[(s, d, p)] = {"rules": ["IZ"], "basis": "intra-zone variant"}
    model.permissions = perms


def _rank_zones(model: NetworkModel) -> None:
    """0 external, 1 untrusted (trusted=false), 2 trusted with Internet egress, 3 other trusted."""
    egress = {model.hosts[s]["zone"] for (s, d, _p) in model.permissions
              if d == INTERNET and s != INTERNET}
    for zid, z in model.zones.items():
        if z["external"]:
            rank, why = 0, "external network (attacker scenario S1 entry)"
        elif not z["trusted"]:
            rank, why = 1, "trusted=false in network.json, directly reachable from the Internet"
        elif zid in egress:
            rank, why = 2, "trusted, but user zone with outbound Internet access (phishing, drive-by)"
        else:
            rank, why = 3, "trusted infrastructure zone, no Internet access"
        z["trust_rank"], z["trust_rank_reason"] = rank, why


def _enrich_relations(model: NetworkModel) -> None:
    tables = model.assumptions["interpretation_tables"]
    for f in model.flows.values():
        src_node = INTERNET if EXT_RE.match(f["src"]) else f["src"]
        dst_node = INTERNET if EXT_RE.match(f["dst"]) else f["dst"]
        f["src_node"], f["dst_node"] = src_node, dst_node
        f["src_zone"], f["dst_zone"] = model.zone_of(f["src"]), model.zone_of(f["dst"])
        f["boundary"] = model.boundary(f["src_zone"], f["dst_zone"])
        f["crosses_boundary"] = f["src_zone"] != f["dst_zone"]
        t = lambda z: "trusted" if model.zones[z]["trusted"] else "untrusted"  # noqa: E731
        f["transition"] = f"{t(f['src_zone'])}->{t(f['dst_zone'])}"
        svc_name = tables["protocol_service"].get(f["protocol"])
        svc = model.service(dst_node, svc_name) if (svc_name and dst_node != INTERNET) else None
        f["service_id"] = svc["service_id"] if svc else None
        f["service_inferred"] = bool(svc and svc["inferred"])
        f["port"] = svc["port"] if svc else tables["protocol_default_port"].get(f["protocol"])
        f["service_declared"] = svc is not None and not svc["inferred"]
        key = (src_node, dst_node, f["port"])
        f["firewall_rules"] = list(model.permissions.get(key, {}).get("rules", []))
        f["permitted"] = key in model.permissions

    for t in model.trusts.values():
        src, dst = t["from_host"], t["to_host"]
        t["from_zone"], t["to_zone"] = model.zone_of(src), model.zone_of(dst)
        t["boundary"] = model.boundary(t["from_zone"], t["to_zone"])
        wanted = tables["trust_channel_services"].get(t["type"])
        channel = []
        if wanted:
            for name in wanted:
                s = model.service(dst, name)
                if s and s["scope"] == "network":
                    channel.append(s)
        t["channel_services"] = [s["service_id"] for s in channel]
        t["channel_ports"] = sorted({s["port"] for s in channel})
        t["channel_inferred"] = any(s["inferred"] for s in channel)
        t["channel_known"] = bool(wanted)
        direct = sorted({r for p in t["channel_ports"]
                         for r in model.permissions.get((src, dst, p), {}).get("rules", [])})
        t["direct_path"] = bool(direct)
        t["direct_rules"] = direct
        reach = set()
        for p in t["channel_ports"]:
            reach.update(model.sources_to(dst, p))
        reach.discard(dst)
        t["channel_reachable_from"] = sorted(reach, key=node_sort_key)


# ---- consistency findings -------------------------------------------------- #
def _consistency_findings(model: NetworkModel) -> None:
    tables = model.assumptions["interpretation_tables"]
    for f in model.flows.values():
        if f["dst_node"] == INTERNET:
            continue
        if f["service_id"] is None or f["service_inferred"]:
            name = tables["protocol_service"].get(f["protocol"], f["protocol"])
            fixed = " (service added by assumption A1)" if f["service_inferred"] else ""
            _finding(model, "warning", "FLOW_SERVICE_MISSING",
                     f"{f['id']} uses {f['protocol']} to {f['dst']}, but {f['dst']} declares no "
                     f"'{name}' service in network.json{fixed}.", [f["id"], f["dst"]])
        if not f["permitted"]:
            _finding(model, "warning", "FLOW_NOT_PERMITTED",
                     f"{f['id']} ({f['src']} -> {f['dst']}:{f['port']}) is not allowed by any firewall rule.",
                     [f["id"]])
    for t in model.trusts.values():
        if not t["channel_known"]:
            _finding(model, "warning", "TRUST_CHANNEL_UNKNOWN",
                     f"{t['id']} ({t['type']}, {t['from_host']} -> {t['to_host']}): {t['to_host']} exposes "
                     f"no service through which this credential could be used.", [t["id"]])
        elif not t["channel_services"]:
            _finding(model, "warning", "TRUST_CHANNEL_MISSING",
                     f"{t['id']} ({t['type']}) targets {t['to_host']}, which declares none of "
                     f"{tables['trust_channel_services'][t['type']]}.", [t["id"]])
        elif t["channel_inferred"]:
            _finding(model, "warning", "TRUST_CHANNEL_MISSING",
                     f"{t['id']} ({t['type']}) needs SSH on {t['to_host']}, which network.json does not "
                     f"declare (service added by assumption A1).", [t["id"]])
        if t["channel_services"] and not t["direct_path"]:
            where = ", ".join(_summarise_nodes(model, t["channel_reachable_from"])) or "no host"
            _finding(model, "warning", "TRUST_NO_DIRECT_PATH",
                     f"{t['id']}: no firewall rule lets {t['from_host']} reach {t['to_host']} on "
                     f"{'/'.join(map(str, t['channel_ports']))}; the credential is usable only from "
                     f"{where}.", [t["id"]])
        if not t["requires_explicit"]:
            _finding(model, "info", "TRUST_REQUIRES_DEFAULT",
                     f"{t['id']} has no 'requires' field: assumed '{t['requires']}' (A5).", [t["id"]])

    for h in model.hosts.values():
        groups = defaultdict(list)
        for s in h["services"]:
            groups[(s["product"], s["version"])].append(s)
        for (product, version), svcs in groups.items():
            if len(svcs) > 1:
                with_cve = [s for s in svcs if s["cves"]]
                without = [s for s in svcs if not s["cves"]]
                if with_cve and without:
                    cves = sorted({c for s in with_cve for c in s["cves"]})
                    _finding(model, "info", "SAME_SOFTWARE_PARTIAL_CVE",
                             f"{h['id']}: '{product} {version}' runs on "
                             f"{', '.join(s['name'] + ':' + str(s['port']) for s in svcs)} but "
                             f"{', '.join(cves)} is attached only to "
                             f"{', '.join(s['name'] for s in with_cve)}. Kept as declared.", [h["id"]])
        ports = defaultdict(list)
        for s in h["services"]:
            if s["port"] > 0:
                ports[s["port"]].append(s["name"])
        for p, names in ports.items():
            if len(names) > 1:
                _finding(model, "info", "SHARED_PORT",
                         f"{h['id']}: services {', '.join(names)} share port {p} "
                         f"(one transport endpoint, several RPC interfaces).", [h["id"]])

    # DMZ -> internal permissions not backed by any declared data flow
    flow_pairs = {(f["src_node"], f["dst_node"]) for f in model.flows.values()}
    for r in model.rules:
        src_untrusted = not model.zones[r["src_zone"]]["trusted"] and not model.zones[r["src_zone"]]["external"]
        if src_untrusted and model.zones[r["dst_zone"]]["trusted"]:
            pairs = {(s, d) for s in r["expanded_sources"] for d in r["expanded_destinations"]}
            if not pairs & flow_pairs:
                _finding(model, "warning", "PERMISSION_WITHOUT_FLOW",
                         f"{r['rule_id']} lets untrusted {r['src_zone']} ({r['src_host']}) reach "
                         f"{r['dst_zone']} ({r['dst_host']}) on {'/'.join(map(str, r['ports']))}, but no "
                         f"declared data flow uses this permission.", [r["rule_id"]])

    # permissions towards ports where nothing listens
    empty = [(s, d, p) for (s, d, p) in model.permissions
             if d != INTERNET and not model.services_on_port(d, p)]
    _finding(model, "info", "PERMISSION_NO_SERVICE",
             f"{len(empty)} of {sum(1 for k in model.permissions if k[1] != INTERNET)} host-level "
             f"permissions point to a port where the destination declares no service "
             f"(network permission does not mean exposure).", [])

    # vulnerable or misconfigured services nobody can reach
    for h in model.hosts.values():
        for s in h["services"]:
            if s["scope"] != "network" or not (s["cves"] or s["misconfigurations"]):
                continue
            if not model.sources_to(h["id"], s["port"]):
                weak = ", ".join(s["cves"] + s["misconfigurations"])
                _finding(model, "warning", "WEAKNESS_UNREACHABLE",
                         f"{s['service_id']} ({weak}) is not reachable from any host under the "
                         f"'{model.options['intra_zone']}' intra-zone policy.", [h["id"]] + s["cves"]
                         + s["misconfigurations"])
    no_net = [h["id"] for h in model.hosts.values() if not model.network_ports(h["id"])]
    if no_net:
        _finding(model, "info", "NO_NETWORK_SERVICE",
                 f"{', '.join(no_net)} declare(s) only local services (port 0): not reachable over the network.",
                 no_net)

    # zones without Internet egress (relevant for reverse shells, JNDI callbacks, C2)
    egress = {model.hosts[s]["zone"] for (s, d, _p) in model.permissions if d == INTERNET and s != INTERNET}
    no_egress = [z for z, v in model.zones.items() if not v["external"] and z not in egress]
    _finding(model, "info", "NO_EGRESS",
             f"No outbound Internet access from: {', '.join(no_egress)}. Egress is allowed only from "
             f"{', '.join(sorted(egress)) or 'no zone'}.", no_egress)

    # data flows with authenticated protocols but no declared trust relation
    trust_pairs = {(t["from_host"], t["to_host"]) for t in model.trusts.values()}
    for f in model.flows.values():
        if f["protocol"] in ("SSH", "MySQL", "PostgreSQL") and f["src_node"] != INTERNET:
            if (f["src"], f["dst"]) not in trust_pairs:
                _finding(model, "warning", "IMPLICIT_CREDENTIAL",
                         f"{f['id']} ({f['src']} -> {f['dst']}, {f['protocol']}) implies that {f['src']} "
                         f"stores credentials for {f['dst']}, but no trust relation declares it.",
                         [f["id"]])

    # mitigation checks
    for m in model.mitigations.values():
        if m["type"] == "block_flow":
            removed = _block_flow_matches(model, m)
            m["_removed_permissions"] = len(removed)
            if not removed:
                _finding(model, "warning", "MITIGATION_NO_EFFECT",
                         f"{m['id']} blocks flows that no firewall rule permits (no effect).", [m["id"]])
            for r in model.rules:
                rule_keys = {(s, d, p) for s in r["expanded_sources"] for d in r["expanded_destinations"]
                             for p in r["ports"] if s != d}
                if rule_keys and rule_keys <= removed:
                    _finding(model, "info", "MITIGATION_REMOVES_RULE",
                             f"{m['id']} ('{m['name']}') removes every permission of {r['rule_id']} "
                             f"({r['src_zone']}:{r['src_host']} -> {r['dst_zone']}:{r['dst_host']}).",
                             [m["id"], r["rule_id"]])
        if m["type"] == "remove_trust":
            named = set(re.findall(r"\bH\d{2}\b", m["name"]))
            extra = [t for t in m["trusts"] if named and not (
                {model.trusts[t]["from_host"], model.trusts[t]["to_host"]} & named)]
            if extra:
                hosts = {model.trusts[t][k] for t in extra for k in ("from_host", "to_host")}
                desc = ", ".join(f"{t} ({model.trusts[t]['from_host']}->{model.trusts[t]['to_host']}, "
                                 f"{model.trusts[t]['type']})" for t in extra)
                _finding(model, "warning", "MITIGATION_SCOPE",
                         f"{m['id']} ('{m['name']}') also removes {desc}; hosts "
                         f"{', '.join(sorted(hosts, key=node_sort_key))} are not mentioned in its name.",
                         [m["id"]] + extra)
    for ee in model.external_entities.values():
        _finding(model, "info", "EXTERNAL_ENTITY",
                 f"{ee['id']} appears only in data flows ({', '.join(ee['flows'])}); modelled as an "
                 f"external entity in zone '{ee['zone']}' (A3).", [ee["id"]])


def _endpoint_nodes(model: NetworkModel, ep: str) -> list:
    if ep in model.hosts:
        return [ep]
    if ep == model.external_zone:
        return [INTERNET]
    return list(model.zones[ep]["hosts"])


def _block_flow_matches(model: NetworkModel, mitigation: dict) -> set:
    removed = set()
    for src, dst, port in mitigation["flows"]:
        for s in _endpoint_nodes(model, src):
            for d in _endpoint_nodes(model, dst):
                if (s, d, port) in model.permissions:
                    removed.add((s, d, port))
    return removed


def _summarise_nodes(model: NetworkModel, nodes) -> list:
    by_zone = defaultdict(list)
    for n in nodes:
        by_zone[model.zone_of(n)].append(n)
    out = []
    for z in sorted(by_zone, key=lambda z: (model.zones[z].get("trust_rank", 9), z)):
        members = by_zone[z]
        if members == [INTERNET]:
            out.append("internet")
        else:
            out.append(f"{z}:{','.join(sorted(members, key=node_sort_key))}")
    return out


# --------------------------------------------------------------------------- #
# Graph                                                                        #
# --------------------------------------------------------------------------- #
def build_graph(model: NetworkModel) -> nx.MultiDiGraph:
    g = nx.MultiDiGraph(name=model.raw["metadata"].get("name", "network"),
                        model_version=model.model_version)
    for zid, z in model.zones.items():
        g.add_node(f"zone:{zid}", kind="zone", trusted=z["trusted"], trust_rank=z["trust_rank"])
    g.add_node(INTERNET, kind="internet", zone=model.external_zone)
    g.add_edge(INTERNET, f"zone:{model.external_zone}", key="in_zone", kind="in_zone")
    for ee in model.external_entities.values():
        g.add_node(ee["id"], kind="external_entity", zone=ee["zone"])
        g.add_edge(ee["id"], f"zone:{ee['zone']}", key="in_zone", kind="in_zone")
    for h in model.hosts.values():
        g.add_node(h["id"], kind="host", name=h["name"], zone=h["zone"], os=h["os"], role=h["role"],
                   criticality=h["criticality"], accounts=h["accounts"])
        g.add_edge(h["id"], f"zone:{h['zone']}", key="in_zone", kind="in_zone")
        for s in h["services"]:
            g.add_node(s["service_id"], kind="service", host=h["id"], name=s["name"],
                       product=s["product"], version=s["version"], port=s["port"], scope=s["scope"],
                       inferred=s["inferred"], cves=s["cves"], misconfigurations=s["misconfigurations"])
            g.add_edge(h["id"], s["service_id"], key="runs", kind="runs")
        for d in h["data_assets"]:
            g.add_node(d["store_id"], kind="data_store", host=h["id"], asset=d["name"])
            g.add_edge(h["id"], d["store_id"], key="stores", kind="stores")
    for (s, d, p), info in sorted(model.permissions.items(),
                                  key=lambda kv: (node_sort_key(kv[0][0]), node_sort_key(kv[0][1]), kv[0][2])):
        g.add_edge(s, d, key=f"fw:{p}", kind="firewall_permission", port=p, rules=info["rules"],
                   basis=info["basis"])
    for t in model.trusts.values():
        g.add_edge(t["from_host"], t["to_host"], key=t["id"], kind="trust_relation", id=t["id"],
                   type=t["type"], grants=t["grants"], requires=t["requires"])
    for f in model.flows.values():
        g.add_edge(f["src"], f["dst"], key=f["id"], kind="data_flow", id=f["id"],
                   protocol=f["protocol"], data=f["data"], boundary=f["boundary"])
    return g


# --------------------------------------------------------------------------- #
# Reachability tables                                                          #
# --------------------------------------------------------------------------- #
REACH_FIELDS = ["src_host", "src_zone", "dst_host", "dst_zone", "port", "allowed", "service_id",
                "service_exposed", "service_inferred", "rule_ids", "basis", "note"]


def reachability_rows(model: NetworkModel) -> list[dict]:
    """Full one-hop matrix in long form (no transitivity, no implicit bidirectionality)."""
    nodes = [INTERNET] + sorted(model.hosts, key=node_sort_key)
    rows = []
    for src in nodes:
        for dst in sorted(model.hosts, key=node_sort_key):
            if src == dst:
                continue
            ports = set(model.network_ports(dst))
            ports |= {p for (s, d, p) in model.permissions if s == src and d == dst}
            for p in sorted(ports):
                perm = model.permissions.get((src, dst, p))
                svcs = model.services_on_port(dst, p)
                exposed = bool(perm and svcs)
                note = ""
                if perm and not svcs:
                    note = "permitted, but no declared service listens on this port"
                elif svcs and not perm:
                    note = "service declared, but no rule permits this source"
                rows.append({
                    "src_host": src, "src_zone": model.zone_of(src), "dst_host": dst,
                    "dst_zone": model.zone_of(dst), "port": p, "allowed": bool(perm),
                    "service_id": ";".join(s["service_id"] for s in svcs),
                    "service_exposed": exposed,
                    "service_inferred": any(s["inferred"] for s in svcs),
                    "rule_ids": ";".join(perm["rules"]) if perm else "",
                    "basis": perm["basis"] if perm else "",
                    "note": note,
                })
        for (s, d, p), perm in sorted(model.permissions.items(), key=lambda kv: kv[0][2]):
            if s == src and d == INTERNET:
                rows.append({"src_host": src, "src_zone": model.zone_of(src), "dst_host": INTERNET,
                             "dst_zone": model.external_zone, "port": p, "allowed": True,
                             "service_id": "", "service_exposed": False, "service_inferred": False,
                             "rule_ids": ";".join(perm["rules"]), "basis": perm["basis"],
                             "note": "egress to the Internet"})
    return rows


def exposed_service_rows(model: NetworkModel) -> list[dict]:
    rows = []
    for r in reachability_rows(model):
        if not r["service_exposed"]:
            continue
        for sid in r["service_id"].split(";"):
            host, name = sid.split(":", 1)
            s = model.service(host, name)
            rows.append({
                "src_host": r["src_host"], "src_zone": r["src_zone"], "dst_host": r["dst_host"],
                "dst_zone": r["dst_zone"], "port": r["port"], "service_id": sid,
                "product": s["product"], "version": s["version"], "inferred": s["inferred"],
                "cves": ";".join(s["cves"]), "misconfigurations": ";".join(s["misconfigurations"]),
                "rule_ids": r["rule_ids"], "basis": r["basis"],
                "boundary": model.boundary(r["src_zone"], r["dst_zone"]),
            })
    return rows


def matrix_rows(model: NetworkModel) -> tuple[list, list]:
    cols = sorted(model.hosts, key=node_sort_key) + [INTERNET]
    rows = []
    for src in [INTERNET] + sorted(model.hosts, key=node_sort_key):
        row = {"src \\ dst": src}
        for dst in cols:
            ports = sorted(p for (s, d, p) in model.permissions if s == src and d == dst)
            row[dst] = "/".join(map(str, ports))
        rows.append(row)
    return ["src \\ dst"] + cols, rows


# --------------------------------------------------------------------------- #
# Exports                                                                      #
# --------------------------------------------------------------------------- #
def security_goals(model: NetworkModel) -> dict:
    rationale = model.options.get("goals_rationale") or {"official": {}, "proposed": []}
    goals = []
    for g in model.goals.values():
        h = model.hosts[g["host"]]
        r = rationale["official"].get(g["id"], {})
        goals.append({
            "id": g["id"], "host": g["host"], "host_name": h["name"], "zone": h["zone"],
            "criticality": h["criticality"], "privilege": g["privilege"], "property": g["property"],
            "description": g["description"],
            "assets": r.get("assets", [d["name"] for d in h["data_assets"]]),
            "business_value": r.get("business_value", ""),
            "property_rationale": r.get("property_rationale", ""),
            "threshold_rationale": r.get("threshold_rationale", ""),
            "attacker_view": r.get("attacker_view", ""),
            "source": "network.json", "status": "official (used by AG)",
        })
    unknown = set(rationale["official"]) - set(model.goals)
    if unknown:
        raise ValidationError(f"security_goals_rationale.json describes unknown goals: {sorted(unknown)}")
    for p in rationale.get("proposed", []):
        if p["host"] not in model.hosts:
            raise ValidationError(f"Proposed goal {p['id']}: host '{p['host']}' not found")
    return {
        "schema_version": SCHEMA_VERSION, "model_version": model.model_version,
        "goals": goals, "proposed_goals": rationale.get("proposed", []),
        "notes": [
            "Privilege thresholds are host-level (none < user < root), as in network.json.",
            "G1 (root) and G3 (user) express analogous confidentiality objectives with different thresholds; "
            "P1 lets AG test G1 at user level.",
            "No official goal covers availability (see P5).",
        ],
    }


def _plain(value):
    """GraphML accepts only scalars: lists and dicts become JSON strings."""
    if isinstance(value, (list, dict, tuple)):
        return json.dumps(value, ensure_ascii=False)
    if value is None:
        return ""
    return value


def model_to_dict(model: NetworkModel) -> dict:
    zones = [{**z, "hosts": sorted(z["hosts"], key=node_sort_key)} for z in model.zones.values()]
    mitig = []
    for m in model.mitigations.values():
        clean = {k: v for k, v in m.items() if not k.startswith("_")}
        if "_removed_permissions" in m:
            clean["removed_permissions"] = m["_removed_permissions"]
        mitig.append(clean)
    counts = {
        "zones": len(model.zones), "business_zones": sum(1 for z in model.zones.values() if not z["external"]),
        "hosts": len(model.hosts),
        "services": sum(len(h["services"]) for h in model.hosts.values()),
        "services_network": sum(1 for h in model.hosts.values() for s in h["services"] if s["scope"] == "network"),
        "services_local": sum(1 for h in model.hosts.values() for s in h["services"] if s["scope"] == "local"),
        "services_inferred": sum(1 for h in model.hosts.values() for s in h["services"] if s["inferred"]),
        "data_stores": sum(len(h["data_assets"]) for h in model.hosts.values()),
        "host_cve_associations": sum(len(h["vulnerabilities"]) for h in model.hosts.values()),
        "unique_cves": len({v["cve"] for h in model.hosts.values() for v in h["vulnerabilities"]}),
        "misconfigurations": sum(len(h["misconfigurations"]) for h in model.hosts.values()),
        "firewall_rules": len(model.rules), "trust_relations": len(model.trusts),
        "data_flows": len(model.flows), "external_entities": len(model.external_entities),
        "attacker_scenarios": len(model.scenarios), "goals": len(model.goals),
        "mitigations": len(model.mitigations),
        "total_mitigation_cost": sum(m["cost"] for m in model.mitigations.values()),
        "host_permissions": sum(1 for k in model.permissions if k[1] != INTERNET),
        "egress_permissions": sum(1 for k in model.permissions if k[1] == INTERNET),
        "exposed_service_pairs": len(exposed_service_rows(model)),
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "model_version": model.model_version,
        "source": {"file": Path(model.source_path).name, "sha256": model.source_sha256,
                   "metadata": model.raw["metadata"]},
        "options": {k: v for k, v in model.options.items() if k not in ("goals_rationale",)},
        "assumptions": {k: v for k, v in model.assumptions.items() if k != "inferred_services"}
        | {"inferred_services": model.assumptions.get("inferred_services", [])},
        "model_changes": model.changes,
        "counts": counts,
        "zones": zones,
        "external_entities": list(model.external_entities.values()),
        "hosts": [model.hosts[h] for h in sorted(model.hosts, key=node_sort_key)],
        "firewall_rules": model.rules,
        "trust_relations": list(model.trusts.values()),
        "data_flows": list(model.flows.values()),
        "attacker_scenarios": list(model.scenarios.values()),
        "goals": list(model.goals.values()),
        "mitigations": mitig,
        "findings": model.findings,
    }


def _write_csv(path: Path, fields: list, rows: list) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: (str(v).lower() if isinstance(v, bool) else v) for k, v in r.items()})


def validation_report(model: NetworkModel) -> str:
    c = model_to_dict(model)["counts"]
    lines = [
        f"LOADER validation report - {Path(model.source_path).name} (sha256 {model.source_sha256[:16]}...)",
        f"Model version : {model.model_version}",
        f"Policy        : default deny, intra-zone {model.options['intra_zone']}, "
        f"strict={model.options['strict']}",
        "",
        "Structure, identifiers, references: OK (stages 1-3 passed)",
        f"  zones {c['zones']} ({c['business_zones']} business + external), hosts {c['hosts']}, "
        f"services {c['services']} ({c['services_network']} network, {c['services_local']} local, "
        f"{c['services_inferred']} inferred)",
        f"  data stores {c['data_stores']}, host-CVE associations {c['host_cve_associations']}, "
        f"unique CVEs {c['unique_cves']}, misconfigurations {c['misconfigurations']}",
        f"  firewall rules {c['firewall_rules']}, trust relations {c['trust_relations']}, "
        f"data flows {c['data_flows']}, external entities {c['external_entities']}",
        f"  attacker scenarios {c['attacker_scenarios']}, goals {c['goals']}, mitigations "
        f"{c['mitigations']} (total cost {c['total_mitigation_cost']})",
        f"  permissions host->host {c['host_permissions']}, egress {c['egress_permissions']}, "
        f"exposed (source, service) pairs {c['exposed_service_pairs']}",
        "",
        "Model changes (assumption overlay):",
    ]
    if model.changes:
        for ch in model.changes:
            s = ch["service"]
            lines.append(f"  {ch['assumption']}: add {s['name']}/{s['port']} on {ch['host']} "
                         f"(evidence {', '.join(ch['evidence'])})")
    else:
        lines.append("  none")
    lines += ["", "Findings:"]
    for f in model.findings:
        lines.append(f"  {f['id']} [{f['level']}] {f['code']}: {f['message']}")
    return "\n".join(lines) + "\n"


def export_all(model: NetworkModel, out_dir) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []

    p = out / "system_model.json"
    p.write_text(json.dumps(model_to_dict(model), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    written.append(p)

    g = nx.MultiDiGraph()
    g.graph.update({k: _plain(v) for k, v in model.graph.graph.items()})
    for n, attrs in model.graph.nodes(data=True):
        g.add_node(n, **{k: _plain(v) for k, v in attrs.items()})
    for u, v, k, attrs in model.graph.edges(keys=True, data=True):
        g.add_edge(u, v, key=k, **{a: _plain(b) for a, b in attrs.items()})
    p = out / "system_model.graphml"
    nx.write_graphml(g, p)
    written.append(p)

    p = out / "reachability.csv"
    _write_csv(p, REACH_FIELDS, reachability_rows(model))
    written.append(p)

    p = out / "reachable_services.csv"
    _write_csv(p, ["src_host", "src_zone", "dst_host", "dst_zone", "port", "service_id", "product",
                   "version", "inferred", "cves", "misconfigurations", "rule_ids", "basis", "boundary"],
               exposed_service_rows(model))
    written.append(p)

    fields, rows = matrix_rows(model)
    p = out / "reachability_matrix.csv"
    _write_csv(p, fields, rows)
    written.append(p)

    p = out / "security_goals.json"
    p.write_text(json.dumps(security_goals(model), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    written.append(p)

    p = out / "validation_report.txt"
    p.write_text(validation_report(model), encoding="utf-8")
    written.append(p)
    return written


# --------------------------------------------------------------------------- #
# CLI                                                                          #
# --------------------------------------------------------------------------- #
def add_model_arguments(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--input", default=str(DEFAULT_INPUT), help="network JSON file (default: data/network.json)")
    ap.add_argument("--assumptions", default=str(DEFAULT_ASSUMPTIONS),
                    help="assumption overlay (default: data/assumptions.json)")
    ap.add_argument("--strict", action="store_true",
                    help="do not add inferred services (assumption A1 off)")
    ap.add_argument("--intra-zone", choices=["deny", "allow"], default=None,
                    help="override the intra-zone policy (sensitivity variant)")


def model_from_args(args) -> NetworkModel:
    return build_model(args.input, args.assumptions, strict=args.strict, intra_zone=args.intra_zone)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="LOADER: validate network.json and build the system model")
    add_model_arguments(ap)
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="output directory (default: output)")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    try:
        model = model_from_args(args)
        written = export_all(model, args.out)
    except ValidationError as exc:
        print("LOADER: input rejected", file=sys.stderr)
        for e in exc.errors:
            print(f"  - {e}", file=sys.stderr)
        return 2
    if not args.quiet:
        c = model_to_dict(model)["counts"]
        print(f"LOADER ok: {c['hosts']} hosts, {c['zones']} zones, {c['firewall_rules']} rules, "
              f"{c['trust_relations']} trusts, {c['data_flows']} flows, {c['unique_cves']} unique CVEs "
              f"({c['host_cve_associations']} host-CVE), {c['misconfigurations']} misconfigurations")
        print(f"  model: {model.model_version}; intra-zone {model.options['intra_zone']}")
        print(f"  findings: {sum(1 for f in model.findings if f['level'] == 'warning')} warnings, "
              f"{sum(1 for f in model.findings if f['level'] == 'info')} info")
        for p in written:
            print(f"  wrote {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
