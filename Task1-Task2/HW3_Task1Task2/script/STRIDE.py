#!/usr/bin/env python3
"""
STRIDE - Task 2 (Threat elicitation), HW3 Threat Modeling, Security Governance 2026-27.

Owner: Stefano Sagripanti.

Method
  STRIDE-per-element on the DFD Level 1 built by LOADER: external entities (S, R), processes
  (S, T, R, I, D, E), data stores (T, I, D, plus R for audit logs), data flows (T, I, D).
  A category is generated for an element ONLY when an explicit rule fires on evidence found in
  network.json (CVE, misconfiguration, trust relation, data flow, firewall permission, attacker
  scenario) interpreted through small, documented knowledge files in data/knowledge/.
  Every threat carries: a stable id, the evidence, the trust boundary crossed ("none" if none),
  the attacker origin, and a status:
     supported    - every condition is evidenced in network.json (+ applied assumptions);
     conditional  - needs a precondition that the JSON does not establish (non-default
                    configuration, a port no rule opens, a foothold with no evidenced vector);
     hypothetical - depends on a control that network.json does not document at all.
  Threats that cannot occur in the modelled network are not listed (see threats_excluded.csv).

Outputs (in --out, default output/): threat_table.csv/.json, threats_excluded.csv,
stride_coverage.csv, stride_rules.csv, top_threats_shortlist.csv, cve_applicability.csv,
stride_summary.json, stride_summary.png

Usage: python script/STRIDE.py [--strict] [--intra-zone allow] [--out DIR]
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import LOADER  # noqa: E402
from LOADER import INTERNET, PRIV_ORDER, node_sort_key  # noqa: E402

KB_DIR = LOADER.REPO_ROOT / "data" / "knowledge"
CATEGORY = {"S": "Spoofing", "T": "Tampering", "R": "Repudiation", "I": "Information disclosure",
            "D": "Denial of service", "E": "Elevation of privilege"}
PROPERTY = {"S": "authenticity", "T": "integrity", "R": "non-repudiation", "I": "confidentiality",
            "D": "availability", "E": "authorization"}
BASE = {"external_entity": "SR", "process": "STRIDE", "data_store": "TIDR", "data_flow": "TID"}
STATUS_RANK = {"supported": 0, "conditional": 1, "hypothetical": 2}
LEVEL = {"low": 0, "medium": 1, "high": 2}
PRIV_EFFECTS = {"rce", "backdoor", "remote_privilege", "admin_takeover", "lpe"}
READ_EFFECTS = PRIV_EFFECTS | {"file_read", "credential_disclosure", "auth_bypass", "ssrf"}
CAT_PRIORITY = "ESITDR"
CLASS_ORDER = {"A": 0, "B": 1, "C": 2, "D": 3}

RULES = [
    ("P-S1", "process", "S", "A misconfiguration weakens authentication of a reachable service "
     "(default credentials, password login without lockout).", "misconfigurations + misconfig_kb"),
    ("P-S2", "process", "S", "A CVE on a service bypasses authentication (effect auth_bypass or ssrf).",
     "vulnerabilities + cve_kb + reachability"),
    ("P-S3", "process", "S", "A trust relation lets whoever controls the source (with the required "
     "privilege) log into the target as a legitimate principal.", "trust_relations"),
    ("P-S4", "process", "S", "The host is the entry point of an attacker scenario with user privilege "
     "(phished user). Scenario premise: not ranked.", "attacker_scenarios"),
    ("P-S5", "process", "S", "An authenticated data flow (SSH, MySQL, PostgreSQL) implies stored credentials "
     "that no trust relation declares (hypothetical).", "data_flows minus trust_relations"),
    ("P-T1", "process", "T", "The host holds a deployment credential (ci-deploy-key, runner-token) and can "
     "push tampered code or jobs to another system.", "trust_relations + protocol_kb"),
    ("P-R1", "process", "R", "A misconfiguration makes actions non-attributable (shared default credentials).",
     "misconfig_kb"),
    ("P-R2", "process", "R", "Criticality >= 4 and no firewall path to the central log collector "
     "(hypothetical: logging is undocumented).", "firewall_rules + log-server role"),
    ("P-R3", "process", "R", "The central log collector has a code-execution vector: audit trails of "
     "other hosts can be erased.", "vulnerabilities + log-server role"),
    ("P-I1", "process", "I", "A CVE on a reachable service discloses files, credentials or account names.",
     "cve_kb effects file_read, credential_disclosure, user_enum"),
    ("P-D1", "process", "D", "A CVE has a documented availability side effect and criticality >= 2.",
     "cve_kb effect dos_side_effect"),
    ("P-D2", "process", "D", "The host is reachable from the Internet and criticality >= 2 "
     "(hypothetical: DoS protection undocumented).", "reachability from INTERNET"),
    ("P-E1", "process", "E", "A CVE on a network service gives code execution or privileges remotely.",
     "cve_kb effects rce, backdoor, remote_privilege, admin_takeover + reachability"),
    ("P-E2", "process", "E", "A local CVE (port 0 service) gives root to a local user; supported only if "
     "another evidenced vector gives the local foothold.", "cve_kb effect lpe"),
    ("P-E3", "process", "E", "A trust relation grants root on the target.", "trust_relations.grants = root"),
    ("DS-I1", "data_store", "I", "Asset confidentiality >= medium and the host has a read vector.",
     "asset_kb.C + host vectors"),
    ("DS-T1", "data_store", "T", "Asset integrity = high and the host has a write vector (user or root).",
     "asset_kb.I + host vectors"),
    ("DS-D1", "data_store", "D", "Asset availability = high and the host has a write vector.",
     "asset_kb.A + host vectors"),
    ("DS-R1", "data_store", "R", "The store is an audit log and the host has a write vector.",
     "asset_kb.class = logs"),
    ("DF-T1", "data_flow", "T", "The flow crosses a trust boundary without transport integrity protection "
     "(supported for HTTP/FTP, hypothetical where TLS is optional and undocumented).", "protocol_kb"),
    ("DF-I1", "data_flow", "I", "The flow crosses a trust boundary without transport confidentiality.",
     "protocol_kb"),
    ("EE-S1", "external_entity", "S", "The entity authenticates over a cleartext protocol.",
     "protocol_kb.credentials_in_clear"),
    ("EE-S2", "external_entity", "S", "A CVE on the host the entity talks to discloses the entity's "
     "credentials or sessions.", "cve_kb effect credential_disclosure"),
    ("EE-S3", "external_entity", "S", "Entity authentication is not documented (hypothetical).", "-"),
    ("EE-R1", "external_entity", "R", "The entity submits transactions or files: denial is possible if "
     "evidence of origin is not kept (hypothetical), or certain when its credentials can be stolen.",
     "data_flows + EE-S2"),
]

TT_FIELDS = ["threat_id", "element_id", "element_type", "element_name", "host_id", "stride",
             "stride_category", "violated_property", "description", "trust_boundary_crossed", "source",
             "destination", "evidence", "evidence_type", "status", "condition", "rule_id", "criticality",
             "goal_link", "candidate_mitigations", "impact_level", "exposure_level", "triage_class",
             "root_cause", "scenario_premise"]


class KnowledgeError(Exception):
    pass


def load_kb(kb_dir=KB_DIR) -> dict:
    kb_dir = Path(kb_dir)
    out = {}
    for name in ("cve_kb", "misconfig_kb", "asset_kb", "protocol_kb"):
        out[name] = LOADER.load_json(kb_dir / f"{name}.json")
    return out


def _join(*parts) -> str:
    return " ".join(p.strip() for p in parts if p and p.strip())


def _best_status(statuses) -> str:
    statuses = list(statuses)
    return min(statuses, key=lambda s: STATUS_RANK[s]) if statuses else "hypothetical"


@dataclass
class Vector:
    """One evidenced way for an attacker to act on a host."""
    kind: str                 # remote_cve | local_cve | misconfig | trust | scenario | implicit_credential
    ref: str                  # CVE / MC / trust / scenario / flow id
    host: str
    effects: tuple = ()
    privilege: str = "none"
    status: str = "supported"
    condition: str = ""
    sources: list = field(default_factory=list)
    perm_keys: set = field(default_factory=set)
    service_id: str | None = None
    port: int | None = None
    effect_status: dict = field(default_factory=dict)
    note: str = ""

    @property
    def key(self) -> str:
        return self.ref if self.kind in ("trust", "scenario", "implicit_credential") else f"{self.ref}@{self.host}"

    def status_for(self, effects) -> tuple[str, str]:
        rel = [self.effect_status[e] for e in effects if e in self.effect_status]
        if not rel:
            return self.status, self.condition
        return min(rel, key=lambda sc: STATUS_RANK[sc[0]])


class StrideEngine:
    def __init__(self, model: LOADER.NetworkModel, kb: dict):
        self.m = model
        self.cve = kb["cve_kb"]["cves"]
        self.mc = kb["misconfig_kb"]["misconfigurations"]
        self.assets = kb["asset_kb"]["assets"]
        self.proto = kb["protocol_kb"]["protocols"]
        self.deploy_types = set(kb["protocol_kb"].get("deployment_trust_types", []))
        self._check_kb()
        self.vectors: dict[str, list[Vector]] = defaultdict(list)
        self.threats: list[dict] = []
        self.excluded: list[dict] = []
        self.goal_by_host = defaultdict(list)
        for gid, g in model.goals.items():
            self.goal_by_host[g["host"]].append(gid)
        self.entry_hosts = {h for s in model.scenarios.values() if "entry_host" in s for h in s["entry_nodes"]}
        self.collectors = [h["id"] for h in model.hosts.values()
                           if "logging" in h["role"].lower() or any(d["name"] == "audit-logs"
                                                                     for d in h["data_assets"])]
        self.block_sets = {m["id"]: LOADER._block_flow_matches(model, m)
                           for m in model.mitigations.values() if m["type"] == "block_flow"}
        self.foot, self.cfoot, self.best, self.cbest = {}, {}, {}, {}

    # ------------------------------------------------------------------ #
    def _check_kb(self) -> None:
        missing = []
        for h in self.m.hosts.values():
            for v in h["vulnerabilities"]:
                if v["cve"] not in self.cve:
                    missing.append(f"{v['cve']} (host {h['id']}) missing in data/knowledge/cve_kb.json")
            for mc in h["misconfigurations"]:
                if mc["id"] not in self.mc:
                    missing.append(f"{mc['id']} (host {h['id']}) missing in data/knowledge/misconfig_kb.json")
            for d in h["data_assets"]:
                if d["name"] not in self.assets:
                    missing.append(f"data asset '{d['name']}' (host {h['id']}) missing in asset_kb.json")
        for f in self.m.flows.values():
            if f["protocol"] not in self.proto:
                missing.append(f"protocol {f['protocol']} ({f['id']}) missing in protocol_kb.json")
        if missing:
            raise KnowledgeError("Knowledge base incomplete:\n  - " + "\n  - ".join(missing))

    # ---- helpers -------------------------------------------------------- #
    def rank_of(self, node) -> int:
        return self.m.zones[self.m.zone_of(node)]["trust_rank"]

    def least_trusted(self, nodes) -> tuple[int, list]:
        if not nodes:
            return 9, []
        ranks = {(self.rank_of(n), self.m.zone_of(n)) for n in nodes}
        best = min(r for r, _ in ranks)
        return best, sorted(z for r, z in ranks if r == best)

    def boundary_from(self, nodes, dst_zone) -> str:
        _, zones = self.least_trusted(nodes)
        if not zones:
            return "none"
        parts = sorted({self.m.boundary(z, dst_zone) for z in zones})
        crossing = [p for p in parts if p != "none"]
        return "; ".join(crossing) if crossing else "none"

    def fmt_nodes(self, nodes) -> str:
        if not nodes:
            return "local"
        return " | ".join(LOADER._summarise_nodes(self.m, nodes))

    def hname(self, h) -> str:
        return f"{h} {self.m.hosts[h]['name']}"

    # ---- vectors -------------------------------------------------------- #
    def build_vectors(self) -> None:
        m = self.m
        policy = m.options["intra_zone"]
        for hid, h in m.hosts.items():
            for v in h["vulnerabilities"]:
                kb = self.cve[v["cve"]]
                svc = m.service(hid, v["service"])
                if svc["scope"] == "local" or kb["attack_vector"] == "local":
                    self.vectors[hid].append(Vector("local_cve", v["cve"], hid, tuple(kb["effects"]),
                                                    kb["privilege"], service_id=svc["service_id"], port=0))
                    continue
                srcs = m.sources_to(hid, svc["port"])
                status, cond = "supported", ""
                if not srcs:
                    status = "conditional"
                    cond = (f"No rule lets any host reach {svc['service_id']}:{svc['port']} "
                            f"(default deny, intra-zone {policy}); reachable only if intra-zone traffic is open.")
                req = kb.get("requirements", {})
                if "inbound_port" in req and not m.sources_to(hid, req["inbound_port"]):
                    status = "conditional"
                    cond = _join(cond, f"The exploit opens a shell on {req['inbound_port']}/tcp, which no rule "
                                       f"permits, and {h['zone']} has no Internet egress for a reverse shell.")
                if req.get("egress_callback"):
                    out = sorted({f"{d}:{p}" for (s, d, p) in m.permissions if s == hid},
                                 key=lambda x: node_sort_key(x.split(":")[0]))
                    if not any(s == hid and d == INTERNET for (s, d, _p) in m.permissions):
                        status = "conditional"
                        cond = _join(cond, f"The exploit needs an outbound callback (JNDI over LDAP/RMI/HTTP) "
                                           f"to an attacker-controlled server; {hid} has no Internet egress "
                                           f"and may only connect to {', '.join(out) or 'nothing'}.")
                vec = Vector("remote_cve", v["cve"], hid, tuple(kb["effects"]), kb["privilege"], status, cond,
                             sources=srcs, perm_keys={(s, hid, svc["port"]) for s in srcs},
                             service_id=svc["service_id"], port=svc["port"])
                for eff in kb["effects"]:
                    if eff in kb.get("conditional", {}):
                        vec.effect_status[eff] = ("conditional" if status == "supported" else status,
                                                  _join(cond, kb["conditional"][eff]))
                    else:
                        vec.effect_status[eff] = (status, cond)
                self.vectors[hid].append(vec)
            for mc in h["misconfigurations"]:
                srcs = m.sources_to(hid, mc["port"])
                status, cond = ("supported", "") if srcs else (
                    "conditional", f"No rule lets any host reach {mc['service_id']}:{mc['port']} (default deny, "
                                   f"intra-zone {policy}); only a host on the same segment could use it.")
                self.vectors[hid].append(Vector("misconfig", mc["id"], hid, tuple(self.mc[mc["id"]]["effects"]),
                                                mc["grants"], status, cond, sources=srcs,
                                                perm_keys={(s, hid, mc["port"]) for s in srcs},
                                                service_id=mc["service_id"], port=mc["port"]))
        for t in m.trusts.values():
            keys = {(t["from_host"], t["to_host"], p) for p in t["channel_ports"]
                    if (t["from_host"], t["to_host"], p) in m.permissions}
            self.vectors[t["to_host"]].append(Vector("trust", t["id"], t["to_host"], ("credential",), t["grants"],
                                                     sources=[t["from_host"]], perm_keys=keys))
        for s in m.scenarios.values():
            if "entry_host" in s:
                for h in s["entry_nodes"]:
                    self.vectors[h].append(Vector("scenario", s["id"], h, ("phished_user",),
                                                  s["initial_privilege"], "supported", "", sources=[INTERNET]))
        pairs = {(t["from_host"], t["to_host"]) for t in m.trusts.values()}
        for f in m.flows.values():
            p = self.proto[f["protocol"]]
            if p["authenticated"] and f["src"] in m.hosts and f["dst"] in m.hosts and (f["src"], f["dst"]) not in pairs:
                self.vectors[f["dst"]].append(Vector(
                    "implicit_credential", f["id"], f["dst"], ("credential",), "user", "hypothetical",
                    f"{f['src']} must hold credentials for {f['dst']} to run {f['id']}, but no trust relation "
                    f"declares them (finding IMPLICIT_CREDENTIAL).", sources=[f["src"]]))

    def _gain(self, vec: Vector) -> tuple[str, str]:
        """(supported privilege, conditional privilege) given by a non-trust, non-LPE vector."""
        if vec.kind in ("misconfig", "scenario"):
            return (vec.privilege if vec.status == "supported" else "none",
                    vec.privilege if vec.status in ("supported", "conditional") else "none")
        if vec.kind == "remote_cve":
            sup, con = "none", "none"
            for eff in set(vec.effects) & (PRIV_EFFECTS - {"lpe"}):
                st = vec.effect_status[eff][0]
                if st == "supported":
                    sup = max(sup, vec.privilege, key=PRIV_ORDER.get)
                if st in ("supported", "conditional"):
                    con = max(con, vec.privilege, key=PRIV_ORDER.get)
            return sup, con
        return "none", "none"

    def propagate(self) -> None:
        m = self.m
        hosts = list(m.hosts)
        foot = {h: "none" for h in hosts}
        cfoot = {h: "none" for h in hosts}
        has_lpe = {h: any("lpe" in v.effects for v in self.vectors[h]) for h in hosts}
        for h in hosts:
            for v in self.vectors[h]:
                s, c = self._gain(v)
                foot[h] = max(foot[h], s, key=PRIV_ORDER.get)
                cfoot[h] = max(cfoot[h], c, key=PRIV_ORDER.get)

        def lift(f, h):
            if has_lpe[h] and PRIV_ORDER[f[h]] >= PRIV_ORDER["user"]:
                return "root"
            return f[h]

        while True:
            best = {h: lift(foot, h) for h in hosts}
            cbest = {h: lift(cfoot, h) for h in hosts}
            changed = False
            for t in m.trusts.values():
                need = PRIV_ORDER[t["requires_privilege"]]
                channel_ok = t["channel_known"] and bool(t["channel_services"])
                if channel_ok and PRIV_ORDER[best[t["from_host"]]] >= need and \
                        PRIV_ORDER[t["grants"]] > PRIV_ORDER[foot[t["to_host"]]]:
                    foot[t["to_host"]] = t["grants"]
                    changed = True
                if PRIV_ORDER[cbest[t["from_host"]]] >= need and \
                        PRIV_ORDER[t["grants"]] > PRIV_ORDER[cfoot[t["to_host"]]]:
                    cfoot[t["to_host"]] = t["grants"]
                    changed = True
            if not changed:
                break
        self.foot, self.cfoot, self.best, self.cbest = foot, cfoot, best, cbest

        # statuses of trust and local vectors
        for h in hosts:
            for v in self.vectors[h]:
                if v.kind == "trust":
                    t = m.trusts[v.ref]
                    need = PRIV_ORDER[t["requires_privilege"]]
                    reasons = []
                    if not t["channel_known"]:
                        reasons.append(f"{t['to_host']} exposes no service through which a {t['type']} could be "
                                       f"used (deployment channel not modelled).")
                    elif not t["channel_services"]:
                        reasons.append(f"{t['to_host']} declares no "
                                       f"{'/'.join(m.assumptions['interpretation_tables']['trust_channel_services'][t['type']])} "
                                       f"service (strict mode: inferred services off).")
                    if PRIV_ORDER[best[t["from_host"]]] < need:
                        extra = " (only conditional vectors would)" if PRIV_ORDER[cbest[t['from_host']]] >= need else ""
                        reasons.append(f"Needs {t['requires_privilege']} on {t['from_host']}, and no evidenced vector "
                                       f"gives it{extra}.")
                    v.status = "conditional" if reasons else "supported"
                    v.condition = " ".join(reasons)
                    notes = []
                    if t["channel_services"] and not t["direct_path"]:
                        notes.append(f"No rule lets {t['from_host']} reach {t['to_host']} directly: the stolen "
                                     f"credential is usable from {self.fmt_nodes(t['channel_reachable_from'])}.")
                    if t["channel_inferred"]:
                        notes.append("Channel = SSH inferred by assumption A1.")
                    if not t["requires_explicit"]:
                        notes.append(f"'requires' not in network.json: '{t['requires']}' assumed (A5).")
                    v.note = " ".join(notes)
                    v.effect_status = {"credential": (v.status, v.condition)}
                elif v.kind == "local_cve":
                    if PRIV_ORDER[foot[h]] >= PRIV_ORDER["user"]:
                        v.status, v.condition = "supported", ""
                    elif PRIV_ORDER[cfoot[h]] >= PRIV_ORDER["user"]:
                        v.status = "conditional"
                        v.condition = f"Needs a local user foothold on {h}; only conditional vectors provide one."
                    else:
                        v.status = "conditional"
                        v.condition = (f"Needs a local user foothold on {h}; no evidenced vector in network.json "
                                       f"gives one (no exposed vulnerable service, trust relation or scenario).")
                    v.effect_status = {e: (v.status, v.condition) for e in v.effects}

    # ---- threat construction --------------------------------------------- #
    def _goal_link(self, host, element_type, category, asset=None) -> tuple[str, str]:
        """(text, level) where level is direct | data | pivot | none."""
        m = self.m
        if host in self.goal_by_host:
            return "; ".join(f"{g} (goal host)" for g in self.goal_by_host[host]), "direct"
        parts = []
        if element_type == "data_store" and asset is not None:
            cls = self.assets[asset]["class"]
            if cls == "credential":
                for t in m.trusts.values():
                    if t["from_host"] == host and t["to_host"] in self.goal_by_host:
                        parts += [f"{g} (credential for {t['to_host']}, {t['id']})" for g in self.goal_by_host[t["to_host"]]]
            if cls == "backup":
                for f in m.flows.values():
                    if f["src"] == host and f["dst"] in self.goal_by_host and "backup" in f["data"]:
                        parts += [f"{g} (backup copy of {f['dst']}, {f['id']})" for g in self.goal_by_host[f["dst"]]]
            return ("; ".join(parts), "data") if parts else ("", "none")
        if element_type == "process" and category in ("S", "E"):
            for t in m.trusts.values():
                if t["from_host"] == host and t["to_host"] in self.goal_by_host:
                    parts += [f"{g} (trust {t['id']} to {t['to_host']})" for g in self.goal_by_host[t["to_host"]]]
            for gh, gids in self.goal_by_host.items():
                for s in m.hosts[gh]["services"]:
                    weak = s["cves"] + s["misconfigurations"]
                    if s["scope"] == "network" and weak and (host, gh, s["port"]) in m.permissions:
                        parts += [f"{g} (reaches {gh}:{s['port']} {'/'.join(weak)})" for g in gids]
            return ("; ".join(sorted(set(parts))), "pivot") if parts else ("", "none")
        return "", "none"

    def _mitigations(self, vectors, category) -> str:
        out = []
        for mid in sorted(self.m.mitigations, key=lambda x: int(re.sub(r"\D", "", x) or 0)):
            mt = self.m.mitigations[mid]
            label = None
            if mt["type"] == "patch":
                if any(v.kind in ("remote_cve", "local_cve") and [v.host, v.ref] in mt["targets"] for v in vectors):
                    label = mid
            elif mt["type"] == "fix_misconfig":
                if any(v.kind == "misconfig" and v.ref in mt["targets"] for v in vectors):
                    label = mid
            elif mt["type"] == "remove_trust":
                if any(v.kind == "trust" and v.ref in mt["trusts"] for v in vectors):
                    label = mid
            elif mt["type"] == "block_flow":
                removed = self.block_sets[mid]
                for v in vectors:
                    hit = v.perm_keys & removed
                    if hit:
                        label = mid if hit == v.perm_keys else f"{mid} (partial)"
                        break
            elif mt["type"] == "detect_only" and category == "R":
                label = f"{mid} (detection only)"
            if label:
                out.append(label)
        return "; ".join(out)

    def add(self, *, element_id, element_type, element_name, host, cat, desc, boundary, source, dest,
            evidence, evidence_type, status, condition, rule, tid, vectors=(), asset=None, root=None,
            premise=False):
        crit = self.m.hosts[host]["criticality"] if host in self.m.hosts else ""
        goal_text, goal_level = self._goal_link(host, element_type, cat, asset) if host in self.m.hosts else ("", "none")
        self.threats.append({
            "threat_id": tid, "element_id": element_id, "element_type": element_type,
            "element_name": element_name, "host_id": host, "stride": cat, "stride_category": CATEGORY[cat],
            "violated_property": PROPERTY[cat], "description": desc, "trust_boundary_crossed": boundary or "none",
            "source": source, "destination": dest, "evidence": evidence, "evidence_type": evidence_type,
            "status": status, "condition": condition, "rule_id": rule, "criticality": crit,
            "goal_link": goal_text, "candidate_mitigations": self._mitigations(vectors, cat),
            "root_cause": root or (vectors[0].key if vectors else tid), "scenario_premise": premise,
            "_goal_level": goal_level, "_sources": sorted({s for v in vectors for s in v.sources}, key=node_sort_key)
            if vectors else [], "_vectors": list(vectors),
        })

    def exclude(self, element_id, cat, rule, reason):
        self.excluded.append({"element_id": element_id, "stride": cat, "rule_id": rule, "reason": reason})

    # ---- processes -------------------------------------------------------- #
    def process_threats(self) -> None:
        m = self.m
        for hid in sorted(m.hosts, key=node_sort_key):
            h = m.hosts[hid]
            eid, ename = f"P:{hid}", f"{hid} {h['name']}"
            for v in self.vectors[hid]:
                if v.kind == "remote_cve":
                    self._remote_cve_threats(h, v, eid, ename)
                elif v.kind == "local_cve":
                    kb = self.cve[v.ref]
                    self.add(element_id=eid, element_type="process", element_name=ename, host=hid, cat="E",
                             desc=_join(kb["text"]["E"], f"On {self.hname(hid)} it turns any user-level foothold "
                                                         f"into full control of the host."),
                             boundary="none", source="local user on the host", dest=v.service_id,
                             evidence=f"{v.ref} @ {v.service_id} (port 0, local service, A4)",
                             evidence_type="cve", status=v.status, condition=v.condition, rule="P-E2",
                             tid=f"TH-{hid}-E-{v.ref}", vectors=[v])
                    self.exclude(eid, "E", "P-E1", f"{v.ref} is on {v.service_id}, a local service (port 0): "
                                                   f"remote exploitation is not applicable; modelled as local "
                                                   f"privilege escalation (P-E2).")
                elif v.kind == "misconfig":
                    mkb = self.mc[v.ref]
                    mc = next(x for x in h["misconfigurations"] if x["id"] == v.ref)
                    amp = [c for c in mkb.get("amplified_by", []) if any(x["cve"] == c for x in h["vulnerabilities"])]
                    amp_txt = f" Username enumeration ({', '.join(amp)}) on the same service shortens the guessing." if amp else ""
                    ev = (f"{v.ref} '{mc['description']}' @ {v.service_id}:{v.port}; reachable from "
                          f"{self.fmt_nodes(v.sources) if v.sources else 'no host (default deny)'}")
                    for cat in mkb["stride"]:
                        rule = "P-S1" if cat == "S" else "P-R1"
                        self.add(element_id=eid, element_type="process", element_name=ename, host=hid, cat=cat,
                                 desc=_join(mkb["text"][cat], amp_txt if cat == "S" else "",
                                            f"Grants {v.privilege}-level access to {self.hname(hid)}." if cat == "S" else ""),
                                 boundary=self.boundary_from(v.sources, h["zone"]) if v.sources else "none",
                                 source=self.fmt_nodes(v.sources) if v.sources else "same-segment host (variant only)",
                                 dest=v.service_id, evidence=ev, evidence_type="misconfiguration",
                                 status=v.status, condition=v.condition, rule=rule, tid=f"TH-{hid}-{cat}-{v.ref}",
                                 vectors=[v])
                elif v.kind == "trust":
                    t = m.trusts[v.ref]
                    chan = ", ".join(t["channel_services"]) or "no declared channel"
                    ev = (f"{t['id']} {t['type']} {t['from_host']} -> {t['to_host']}, grants {t['grants']}, "
                          f"requires {t['requires']}; channel {chan}; direct rule "
                          f"{', '.join(t['direct_rules']) or 'none'}")
                    desc = _join(f"{t['id']} ({t['type']}): the credential held by {self.hname(t['from_host'])} "
                                 f"lets whoever controls that host with {t['requires_privilege']} privilege log into "
                                 f"{self.hname(t['to_host'])} as a legitimate {t['grants']}-level principal; the target "
                                 f"cannot tell the attacker from the real owner.", v.note)
                    self.add(element_id=eid, element_type="process", element_name=ename, host=hid, cat="S",
                             desc=desc, boundary=t["boundary"], source=f"{t['from_host']} ({t['from_zone']})",
                             dest=chan, evidence=ev, evidence_type="trust", status=v.status,
                             condition=v.condition, rule="P-S3", tid=f"TH-{hid}-S-{t['id']}", vectors=[v])
                    if t["grants"] == "root":
                        self.add(element_id=eid, element_type="process", element_name=ename, host=hid, cat="E",
                                 desc=_join(f"{t['id']} grants root/administrator on {self.hname(hid)}: an attacker "
                                            f"with {t['requires_privilege']} on {t['from_host']} obtains full control "
                                            f"of {hid} without exploiting any vulnerability on it.", v.note),
                                 boundary=t["boundary"], source=f"{t['from_host']} ({t['from_zone']})", dest=chan,
                                 evidence=ev, evidence_type="trust", status=v.status, condition=v.condition,
                                 rule="P-E3", tid=f"TH-{hid}-E-{t['id']}", vectors=[v])
                elif v.kind == "scenario":
                    s = m.scenarios[v.ref]
                    self.add(element_id=eid, element_type="process", element_name=ename, host=hid, cat="S",
                             desc=(f"Scenario {s['id']} ({s['name']}): the attacker controls the session and "
                                   f"credentials of the user of {self.hname(hid)} and acts as that legitimate user "
                                   f"(initial privilege {s['initial_privilege']})."),
                             boundary=f"internet->{h['zone']}", source="internet (phishing)", dest=hid,
                             evidence=f"attacker_scenarios.{s['id']} entry_host {hid}", evidence_type="scenario",
                             status="supported", condition="", rule="P-S4", tid=f"TH-{hid}-S-{s['id']}",
                             vectors=[v], premise=True)
                elif v.kind == "implicit_credential":
                    f = m.flows[v.ref]
                    self.add(element_id=eid, element_type="process", element_name=ename, host=hid, cat="S",
                             desc=(f"{f['id']} ({f['src']} -> {f['dst']}, {f['protocol']}, {f['data']}) implies that "
                                   f"{self.hname(f['src'])} stores credentials for {hid}. If so, whoever controls "
                                   f"{f['src']} logs into {hid} as that service account."),
                             boundary=f["boundary"], source=f"{f['src']} ({f['src_zone']})", dest=f["service_id"] or hid,
                             evidence=f"{f['id']} {f['protocol']} {f['src']}->{f['dst']}; no trust relation "
                                      f"{f['src']}->{f['dst']}", evidence_type="flow", status="hypothetical",
                             condition=v.condition, rule="P-S5", tid=f"TH-{hid}-S-{f['id']}", vectors=[v])
            self._deployment_tampering(h, eid, ename)
            self._repudiation(h, eid, ename)
            self._internet_dos(h, eid, ename)

    def _remote_cve_threats(self, h, v: Vector, eid, ename) -> None:
        hid = h["id"]
        kb = self.cve[v.ref]
        reach = self.fmt_nodes(v.sources) if v.sources else "no host (default deny)"
        bnd = self.boundary_from(v.sources, h["zone"]) if v.sources else "none"
        ev = f"{v.ref} ({kb['name']}) @ {v.service_id}:{v.port}; reachable from {reach}"
        common = dict(element_id=eid, element_type="process", element_name=ename, host=hid, boundary=bnd,
                      source=reach, dest=f"{v.service_id}:{v.port}", evidence=ev, evidence_type="cve", vectors=[v])
        effs = set(v.effects)
        if effs & {"auth_bypass", "ssrf"}:
            st, cond = v.status_for(effs & {"auth_bypass", "ssrf"})
            self.add(cat="S", desc=_join(kb["text"]["S"], f"Target: {self.hname(hid)}, reachable from {reach}."),
                     status=st, condition=cond, rule="P-S2", tid=f"TH-{hid}-S-{v.ref}", **common)
        if effs & {"file_read", "credential_disclosure", "user_enum"}:
            st, cond = v.status_for(effs & {"file_read", "credential_disclosure", "user_enum"})
            self.add(cat="I", desc=_join(kb["text"]["I"], f"Target: {self.hname(hid)}, reachable from {reach}."),
                     status=st, condition=cond, rule="P-I1", tid=f"TH-{hid}-I-{v.ref}", **common)
        e_effects = effs & {"rce", "backdoor", "remote_privilege", "admin_takeover"}
        if e_effects:
            st, cond = v.status_for(e_effects)
            local = " A local user of the host (for example a phished user) can use it as well." if "lpe" in effs else ""
            auth = kb["authentication"]
            if auth not in ("none",) and st == "supported":
                if hid in self.entry_hosts:
                    cond = _join(cond, f"Precondition: {auth}; met by scenario S2 (the phished user is a "
                                       f"domain user logged on this host).")
                elif any(s in self.entry_hosts for s in v.sources):
                    eh = ", ".join(sorted(s for s in v.sources if s in self.entry_hosts))
                    cond = _join(cond, f"Precondition: {auth}; met by scenario S2 (the phished domain user on "
                                       f"{eh} can reach the service).")
                else:
                    st = "conditional"
                    cond = _join(cond, f"Precondition not evidenced: {auth}.")
            self.add(cat="E", desc=_join(kb["text"]["E"], f"Gives {v.privilege} on {self.hname(hid)}; reachable "
                                                           f"from {reach}.{local}"),
                     status=st, condition=cond, rule="P-E1", tid=f"TH-{hid}-E-{v.ref}", **common)
        if "dos_side_effect" in effs:
            if h["criticality"] >= 2:
                st, cond = v.status_for({"dos_side_effect"})
                self.add(cat="D", desc=_join(kb["text"]["D"], f"Host: {self.hname(hid)} (criticality "
                                                              f"{h['criticality']})."),
                         status=st, condition=cond, rule="P-D1", tid=f"TH-{hid}-D-{v.ref}", **common)
            else:
                self.exclude(eid, "D", "P-D1", f"{v.ref} can crash {hid}, but its criticality is "
                                               f"{h['criticality']} (< 2): no relevant availability impact.")

    def _deployment_tampering(self, h, eid, ename) -> None:
        hid = h["id"]
        for t in self.m.trusts.values():
            if t["from_host"] != hid or t["type"] not in self.deploy_types:
                continue
            host_status = "supported" if PRIV_ORDER[self.best[hid]] >= PRIV_ORDER[t["requires_privilege"]] else "conditional"
            reasons = []
            if host_status != "supported":
                reasons.append(f"Needs control of {hid}; no evidenced vector gives it.")
            if not t["channel_known"] or not t["channel_services"]:
                reasons.append(f"The deployment channel from {hid} to {t['to_host']} is not modelled "
                               f"({t['to_host']} exposes no deployment service).")
            status = "conditional" if reasons else "supported"
            vecs = [v for v in self.vectors[hid] if v.kind in ("remote_cve", "misconfig", "trust", "scenario")]
            best_vec = self._best_vector(vecs) if vecs else None
            self.add(element_id=eid, element_type="process", element_name=ename, host=hid, cat="T",
                     desc=(f"An attacker controlling {self.hname(hid)} can abuse {t['id']} ({t['type']} towards "
                           f"{self.hname(t['to_host'])}) to push tampered code, builds or jobs that the target "
                           f"trusts (supply-chain tampering)."),
                     boundary=t["boundary"], source=f"{hid} ({h['zone']})", dest=t["to_host"],
                     evidence=f"{t['id']} {t['type']} {hid} -> {t['to_host']}; host compromise via "
                              f"{best_vec.key if best_vec else 'no evidenced vector'}",
                     evidence_type="trust", status=status, condition=" ".join(reasons), rule="P-T1",
                     tid=f"TH-{hid}-T-{t['id']}",
                     vectors=[next(v for v in self.vectors[t['to_host']] if v.kind == 'trust' and v.ref == t['id'])]
                     + ([best_vec] if best_vec else []))

    def _repudiation(self, h, eid, ename) -> None:
        m, hid = self.m, h["id"]
        if hid in self.collectors:
            senders = sorted({s for (s, d, p) in m.permissions if d == hid and s != hid
                              and m.services_on_port(hid, p)}, key=node_sort_key)
            for v in self.vectors[hid]:
                if v.kind == "remote_cve" and set(v.effects) & {"rce", "backdoor"}:
                    st, cond = v.status_for({"rce", "backdoor"})
                    self.add(element_id=eid, element_type="process", element_name=ename, host=hid, cat="R",
                             desc=(f"{v.ref} on the central log server lets an attacker delete or forge the audit "
                                   f"trail of every host that ships logs to it ({', '.join(senders)}), so their "
                                   f"actions can no longer be proven."),
                             boundary=self.boundary_from(v.sources, h["zone"]), source=self.fmt_nodes(v.sources),
                             dest=f"{v.service_id}:{v.port}", evidence=f"{v.ref} @ {v.service_id}; role '{h['role']}'",
                             evidence_type="cve", status=st, condition=cond, rule="P-R3",
                             tid=f"TH-{hid}-R-{v.ref}", vectors=[v])
            return
        if h["criticality"] < 4:
            return
        paths = [(c, p) for c in self.collectors for p in m.network_ports(c) if (hid, c, p) in m.permissions]
        if paths:
            self.exclude(eid, "R", "P-R2", f"{hid} (criticality {h['criticality']}) can ship logs to the central "
                                           f"collector ({', '.join(f'{c}:{p}' for c, p in paths)}).")
            return
        coll = ", ".join(f"{c}:{'/'.join(map(str, m.network_ports(c)))}" for c in self.collectors)
        self.add(element_id=eid, element_type="process", element_name=ename, host=hid, cat="R",
                 desc=(f"{self.hname(hid)} (criticality {h['criticality']}) has no firewall path to the central log "
                       f"collector ({coll}): its logins and admin actions are not collected centrally, so an attacker "
                       f"with privileges on it can erase local evidence and the actions cannot be attributed."),
                 boundary="none", source="attacker with privileges on the host", dest=hid,
                 evidence=f"no permission {hid} -> {coll}; collector port reachable only from "
                          f"{self.fmt_nodes(sorted({s for c in self.collectors for p in m.network_ports(c) for s in m.sources_to(c, p)}, key=node_sort_key))}",
                 evidence_type="firewall", status="hypothetical",
                 condition="Logging configuration is not documented in network.json; local logs or an agent "
                           "using another channel may exist.",
                 rule="P-R2", tid=f"TH-{hid}-R-NOLOG", root=f"NOLOG@{hid}")

    def _internet_dos(self, h, eid, ename) -> None:
        m, hid = self.m, h["id"]
        ports = sorted({p for (s, d, p) in m.permissions if s == INTERNET and d == hid and m.services_on_port(hid, p)})
        if not ports:
            return
        if h["criticality"] < 2:
            self.exclude(eid, "D", "P-D2", f"{hid} is reachable from the Internet on {ports}, but its criticality is "
                                           f"{h['criticality']} (< 2): an outage has negligible business impact.")
            return
        rules = sorted({r for p in ports for r in m.permissions[(INTERNET, hid, p)]["rules"]})
        self.add(element_id=eid, element_type="process", element_name=ename, host=hid, cat="D",
                 desc=(f"{self.hname(hid)} ({h['role']}, criticality {h['criticality']}) accepts connections from "
                       f"the Internet on {', '.join(map(str, ports))}; a volumetric or application-layer flood would "
                       f"stop the service."),
                 boundary=f"internet->{h['zone']}", source="internet", dest=f"{hid}:{','.join(map(str, ports))}",
                 evidence=f"{', '.join(rules)} internet -> {hid}:{','.join(map(str, ports))}",
                 evidence_type="firewall", status="hypothetical",
                 condition="No rate limiting, DDoS protection or redundancy is documented in network.json.",
                 rule="P-D2", tid=f"TH-{hid}-D-EXPOSED", root=f"EXPOSED@{hid}")

    # ---- data stores ------------------------------------------------------ #
    def _capable(self, hid, mode) -> list[tuple[Vector, str, str]]:
        """Vectors that let an attacker read (mode='read') or write ('write') the host's data."""
        out = []
        for v in self.vectors[hid]:
            if v.kind == "remote_cve":
                effs = set(v.effects) & (READ_EFFECTS if mode == "read" else PRIV_EFFECTS)
                if mode == "read" and not effs:
                    continue
                if mode == "write" and not effs:
                    continue
                st, cond = v.status_for(effs)
                out.append((v, st, cond))
            elif v.kind in ("misconfig", "trust", "scenario", "implicit_credential", "local_cve"):
                if v.kind != "local_cve" and PRIV_ORDER[v.privilege] < PRIV_ORDER["user"]:
                    continue
                out.append((v, v.status, v.condition))
        return out

    def _best_vector(self, vecs):
        return min(vecs, key=lambda v: (STATUS_RANK[v.status], self.least_trusted(v.sources)[0]))

    def data_store_threats(self) -> None:
        m = self.m
        for hid in sorted(m.hosts, key=node_sort_key):
            h = m.hosts[hid]
            for d in h["data_assets"]:
                a = self.assets[d["name"]]
                eid, ename = d["store_id"], f"{d['name']} on {hid} {h['name']}"
                copies = [f for f in m.flows.values() if f["src"] == hid and "backup" in f["data"]]
                copy_txt = ""
                if copies and a["class"] == "backup":
                    copy_txt = (" It contains copies of " + "; ".join(
                        f"{f['dst']} ({', '.join(x['name'] for x in m.hosts[f['dst']]['data_assets'])}) via {f['id']}"
                        for f in copies) + ".")
                for cat, rule, wanted, mode in (("I", "DS-I1", LEVEL[a["C"]] >= LEVEL["medium"], "read"),
                                                ("T", "DS-T1", a["I"] == "high", "write"),
                                                ("D", "DS-D1", a["A"] == "high", "write"),
                                                ("R", "DS-R1", a["class"] == "logs", "write")):
                    if not wanted:
                        if cat in ("I", "T", "D"):
                            lvl = {"I": a["C"], "T": a["I"], "D": a["A"]}[cat]
                            self.exclude(eid, cat, rule, f"{d['name']}: {PROPERTY[cat]} sensitivity is {lvl} "
                                                         f"(asset_kb), below the rule threshold.")
                        continue
                    cap = self._capable(hid, mode)
                    if not cap:
                        self.exclude(eid, cat, rule, f"No evidenced vector gives access to {hid} "
                                                     f"(no exposed weakness, trust relation or scenario).")
                        continue
                    status = _best_status(s for _, s, _ in cap)
                    best = min((x for x in cap if x[1] == status),
                               key=lambda x: (self.least_trusted(x[0].sources)[0], x[0].key))
                    bv = best[0]
                    vec_txt = "; ".join(
                        f"{v.ref}" + (f" from {self.fmt_nodes(v.sources)}" if v.sources and v.kind == 'remote_cve'
                                      else f" via {v.sources[0]}" if v.sources else " (local)") + f" [{s}]"
                        for v, s, _ in sorted(cap, key=lambda x: (STATUS_RANK[x[1]], x[0].key)))
                    verb = {"I": f"Disclosure of {a['what']} ({d['name']}) stored on {self.hname(hid)}.",
                            "T": f"Unauthorised modification of {d['name']} on {self.hname(hid)}: {a['tamper']}.",
                            "D": f"Deletion or encryption (ransomware) of {d['name']} on {self.hname(hid)}: {a['loss']}.",
                            "R": f"Alteration or deletion of {d['name']} on {self.hname(hid)}: actions recorded there "
                                 f"could no longer be proven."}[cat]
                    bnd = self.boundary_from(bv.sources, h["zone"]) if bv.sources and bv.kind != "local_cve" else "none"
                    if bv.kind == "trust":
                        bnd = m.trusts[bv.ref]["boundary"]
                    if bv.kind == "scenario":
                        bnd = f"internet->{h['zone']}"
                    self.add(element_id=eid, element_type="data_store", element_name=ename, host=hid, cat=cat,
                             desc=_join(verb, copy_txt if cat == "I" else "",
                                        f"Access vectors: {', '.join(v.ref for v, _, _ in cap)}."),
                             boundary=bnd, source=self.fmt_nodes(bv.sources) if bv.kind == "remote_cve"
                             else (f"{bv.sources[0]}" if bv.sources else "local"),
                             dest=eid, evidence=vec_txt, evidence_type="asset+" + bv.kind,
                             status=status, condition=best[2] if status != "supported" else "",
                             rule=rule, tid=f"TH-DS-{hid}.{d['name']}-{cat}",
                             vectors=[v for v, _, _ in cap], asset=d["name"], root=bv.key)

    # ---- data flows -------------------------------------------------------- #
    def data_flow_threats(self) -> None:
        m = self.m
        for f in sorted(m.flows.values(), key=lambda x: int(re.sub(r"\D", "", x["id"]) or 0)):
            p = self.proto[f["protocol"]]
            eid = f"DF:{f['id']}"
            ename = f"{f['id']} {f['src']} -> {f['dst']} ({f['protocol']}, {f['data']})"
            host = f["dst"] if f["dst"] in m.hosts else f["src"]
            if p["protection"] == "built-in":
                for cat in ("T", "I"):
                    self.exclude(eid, cat, f"DF-{cat}1", f"{f['protocol']} encrypts and integrity-protects the "
                                                         f"channel; threats to {f['id']} are endpoint threats.")
                self.exclude(eid, "D", "DF-D", "No evidence of flow-specific disruption; availability is covered "
                                               "by the endpoint processes.")
                continue
            if not f["crosses_boundary"]:
                for cat in ("T", "I"):
                    self.exclude(eid, cat, f"DF-{cat}1", "The flow stays inside one zone.")
                continue
            status = "supported" if p["protection"] == "none" else "hypothetical"
            cond = "" if status == "supported" else f"{p['note']}."
            creds = " and the FTP user name and password" if p["credentials_in_clear"] else ""
            texts = {
                "T": (f"{f['id']} carries {f['data']} from {f['src']} to {f['dst']} over {f['protocol']} without "
                      f"integrity protection: an attacker positioned between {f['src_zone']} and {f['dst_zone']} "
                      f"can alter it in transit."),
                "I": (f"{f['id']} carries {f['data']} from {f['src']} to {f['dst']} over {f['protocol']} without "
                      f"encryption: an attacker on the path can read the {f['data']}{creds}."),
            }
            for cat in ("T", "I"):
                self.add(element_id=eid, element_type="data_flow", element_name=ename, host=host, cat=cat,
                         desc=texts[cat], boundary=f["boundary"], source=f"{f['src']} ({f['src_zone']})",
                         dest=f"{f['dst']} ({f['dst_zone']})",
                         evidence=f"{f['id']} protocol {f['protocol']} ({p['note']}); boundary {f['boundary']}; "
                                  f"rule {', '.join(f['firewall_rules'])}",
                         evidence_type="flow+protocol", status=status, condition=cond, rule=f"DF-{cat}1",
                         tid=f"TH-DF-{f['id']}-{cat}", root=f"flow:{f['id']}")
            self.exclude(eid, "D", "DF-D", "No evidence of flow-specific disruption; availability is covered by "
                                           "the endpoint processes.")

    # ---- external entities -------------------------------------------------- #
    def external_entity_threats(self) -> None:
        m = self.m
        for ee in sorted(m.external_entities.values(), key=lambda x: x["id"]):
            eid, name = f"EE:{ee['id']}", ee["id"]
            flows = [m.flows[x] for x in ee["flows"]]
            fl = flows[0]
            host = fl["dst"] if fl["src"] == ee["id"] else fl["src"]
            s_fired = False
            for f in flows:
                if self.proto[f["protocol"]]["credentials_in_clear"]:
                    s_fired = True
                    self.add(element_id=eid, element_type="external_entity", element_name=name, host=host, cat="S",
                             desc=(f"{ee['id']} logs in over {f['protocol']} ({f['id']}), which sends the user name "
                                   f"and password in clear across the Internet: anyone who captures them can act "
                                   f"as {ee['id']} on {self.hname(host)}."),
                             boundary=f["boundary"], source="internet path", dest=host,
                             evidence=f"{f['id']} {f['protocol']} (credentials in clear)", evidence_type="flow+protocol",
                             status="supported", condition="", rule="EE-S1", tid=f"TH-EE-{ee['id']}-S",
                             root=f"EE:{ee['id']}")
            disclosing = [v for v in self.vectors.get(host, []) if v.kind == "remote_cve"
                          and "credential_disclosure" in v.effects]
            if not s_fired and disclosing:
                v = disclosing[0]
                st, cond = v.status_for({"credential_disclosure"})
                s_fired = True
                self.add(element_id=eid, element_type="external_entity", element_name=name, host=host, cat="S",
                         desc=(f"{v.ref} on {self.hname(host)} exposes cached credentials and session data of "
                               f"{ee['id']} users: an attacker logs in through {fl['id']} as a legitimate "
                               f"{ee['id'].replace('ext-', '')}."),
                         boundary=fl["boundary"], source="internet", dest=host,
                         evidence=f"{v.ref} @ {v.service_id} (credential_disclosure); {fl['id']} {fl['protocol']}",
                         evidence_type="cve", status=st, condition=cond, rule="EE-S2", tid=f"TH-EE-{ee['id']}-S",
                         vectors=[v], root=v.key)
            if not s_fired:
                self.add(element_id=eid, element_type="external_entity", element_name=name, host=host, cat="S",
                         desc=(f"An attacker could impersonate {ee['id']} towards {self.hname(host)} ({fl['id']}, "
                               f"{fl['data']}), e.g. with stolen or guessed account credentials."),
                         boundary=fl["boundary"], source="internet", dest=host,
                         evidence=f"{fl['id']} {fl['protocol']} {fl['data']}", evidence_type="flow",
                         status="hypothetical",
                         condition=f"Authentication of {ee['id']} is not documented in network.json.",
                         rule="EE-S3", tid=f"TH-EE-{ee['id']}-S", root=f"EE:{ee['id']}")
            if disclosing:
                v = disclosing[0]
                st, cond = v.status_for({"credential_disclosure"})
                self.add(element_id=eid, element_type="external_entity", element_name=name, host=host, cat="R",
                         desc=(f"Actions performed with credentials stolen through {v.ref} are logged as actions of "
                               f"the legitimate {ee['id']}: the real user can deny them and the company cannot prove "
                               f"who acted."),
                         boundary=fl["boundary"], source="internet", dest=host,
                         evidence=f"{v.ref} credential disclosure; {fl['id']}", evidence_type="cve",
                         status=st, condition=cond, rule="EE-R1", tid=f"TH-EE-{ee['id']}-R", vectors=[v], root=v.key)
            else:
                self.add(element_id=eid, element_type="external_entity", element_name=name, host=host, cat="R",
                         desc=(f"{ee['id']} could deny having sent {fl['data']} ({fl['id']}) if no evidence of origin "
                               f"(signed transaction, logged and time-stamped session) is kept."),
                         boundary=fl["boundary"], source="internet", dest=host,
                         evidence=f"{fl['id']} {fl['protocol']} {fl['data']}", evidence_type="flow",
                         status="hypothetical",
                         condition="Transaction logging and non-repudiation controls are not documented.",
                         rule="EE-R1", tid=f"TH-EE-{ee['id']}-R", root=f"EE:{ee['id']}")

    # ---- triage ---------------------------------------------------------- #
    def triage(self) -> None:
        for t in self.threats:
            level = t["_goal_level"]
            crit = t["criticality"] if isinstance(t["criticality"], int) else 0
            if level in ("direct", "data", "pivot"):
                impact = "high"
            elif crit >= 3:
                impact = "medium"
            else:
                impact = "low"
            srcs = t["_sources"]
            if t["status"] != "supported":
                exposure = "low"
            elif t["element_type"] == "external_entity" or t["scenario_premise"]:
                exposure = "high"
            elif t["element_type"] == "data_flow":
                exposure = "high" if t["source"].startswith("ext-") or "internet" in t["trust_boundary_crossed"].split("->")[0] else "medium"
            elif any(s == INTERNET or (s in self.entry_hosts and s != t["host_id"]) for s in srcs):
                exposure = "high"
            elif srcs:
                exposure = "medium"
            else:
                exposure = "low"
            pair = {impact, exposure}
            if impact == "high" and exposure == "high":
                cls = "A"
            elif "high" in pair and "medium" in pair:
                cls = "B"
            elif pair == {"medium"} or "high" in pair:
                cls = "C"
            else:
                cls = "D"
            t["impact_level"], t["exposure_level"], t["triage_class"] = impact, exposure, cls

    def shortlist(self, n=10) -> list[dict]:
        groups = defaultdict(list)
        for t in self.threats:
            if t["status"] == "supported" and not t["scenario_premise"]:
                groups[t["root_cause"]].append(t)
        rows = []
        link_rank = {"direct": 0, "data": 1, "pivot": 1, "none": 2}  # data and pivot = one step from a goal
        for root, members in groups.items():
            rep = min(members, key=lambda t: (t["element_type"] != "process", CLASS_ORDER[t["triage_class"]],
                                              link_rank[t["_goal_level"]], CAT_PRIORITY.index(t["stride"])))
            best_link = min((t["_goal_level"] for t in members), key=link_rank.get)
            best_class = min((t["triage_class"] for t in members), key=CLASS_ORDER.get)
            exp_rank = min((self.least_trusted(t["_sources"])[0] for t in members if t["_sources"]), default=9)
            rows.append({
                "root_cause": root, "representative_threat": rep["threat_id"], "triage_class": best_class,
                "goal_link_level": best_link,
                "goal_link": "; ".join(sorted({t["goal_link"] for t in members if t["goal_link"]})),
                "least_trusted_origin_rank": exp_rank, "host_id": rep["host_id"], "criticality": rep["criticality"],
                "stride": "".join(sorted({t["stride"] for t in members}, key=CAT_PRIORITY.index)),
                "threats_in_group": len(members), "member_ids": "; ".join(t["threat_id"] for t in members),
                "description": rep["description"], "candidate_mitigations": rep["candidate_mitigations"],
            })
        rows.sort(key=lambda r: (CLASS_ORDER[r["triage_class"]], link_rank[r["goal_link_level"]],
                                 r["least_trusted_origin_rank"], -(r["criticality"] or 0), r["root_cause"]))
        for i, r in enumerate(rows, 1):
            r["rank"] = i
        return rows[:n]

    # ---- run -------------------------------------------------------------- #
    def run(self) -> None:
        self.build_vectors()
        self.propagate()
        self.process_threats()
        self.data_store_threats()
        self.data_flow_threats()
        self.external_entity_threats()
        self.triage()
        ids = [t["threat_id"] for t in self.threats]
        dup = {i for i in ids if ids.count(i) > 1}
        if dup:
            raise RuntimeError(f"Duplicate threat ids: {sorted(dup)}")
        order = {"external_entity": 0, "process": 1, "data_store": 2, "data_flow": 3}
        self.threats.sort(key=lambda t: (order[t["element_type"]], node_sort_key(t["host_id"]) if t["host_id"] else (9,),
                                         t["element_id"], CAT_PRIORITY.index(t["stride"]), t["threat_id"]))


# --------------------------------------------------------------------------- #
# CVE applicability check (declared product/OS version within the affected range)
# --------------------------------------------------------------------------- #
def vtuple(text: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", text))


def _in_range(version, lo, hi) -> bool:
    v, a, b = vtuple(version), vtuple(lo), vtuple(hi)
    n = max(len(v), len(a), len(b))
    pad = lambda t: t + (0,) * (n - len(t))  # noqa: E731
    return pad(a) <= pad(v) < pad(b)


def cve_applicability(model, kb) -> list[dict]:
    rows = []
    for h in sorted(model.hosts.values(), key=lambda x: node_sort_key(x["id"])):
        for v in h["vulnerabilities"]:
            svc = model.service(h["id"], v["service"])
            aff = kb["cve_kb"]["cves"][v["cve"]]["affected"]
            if aff["match"] == "os":
                ok = aff["os"].lower() in h["os"].lower()
                check = f"host OS '{h['os']}' contains '{aff['os']}'"
            elif aff["match"] == "product_version":
                ok = aff["product"].lower() in svc["product"].lower() and aff["version_contains"] in svc["version"]
                check = f"'{svc['product']} {svc['version']}' matches '{aff['product']} {aff['version_contains']}'"
            else:
                prod_ok = aff["product"].lower() in svc["product"].lower()
                rng = [r for r in aff["ranges"] if _in_range(svc["version"], *r)]
                ok = prod_ok and bool(rng)
                check = (f"'{svc['product']}' ~ '{aff['product']}', version {svc['version']} in "
                         f"{'[' + ', '.join(rng[0]) + ')' if rng else 'no affected range'}")
            rows.append({"host_id": h["id"], "cve": v["cve"], "service_id": svc["service_id"],
                         "product": svc["product"], "version": svc["version"], "check": check,
                         "result": "consistent" if ok else "INCONSISTENT"})
    return rows


# --------------------------------------------------------------------------- #
# Exports                                                                      #
# --------------------------------------------------------------------------- #
def _csv(path: Path, fields, rows) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: (str(v).lower() if isinstance(v, bool) else v) for k, v in r.items()})


def coverage_rows(engine: StrideEngine) -> list[dict]:
    m = engine.m
    elements = []
    for ee in sorted(m.external_entities):
        elements.append((f"EE:{ee}", "external_entity", ee))
    for h in sorted(m.hosts, key=node_sort_key):
        elements.append((f"P:{h}", "process", f"{h} {m.hosts[h]['name']}"))
    for h in sorted(m.hosts, key=node_sort_key):
        for d in m.hosts[h]["data_assets"]:
            elements.append((d["store_id"], "data_store", f"{d['name']} on {h}"))
    for f in sorted(m.flows, key=lambda x: int(re.sub(r"\D", "", x))):
        elements.append((f"DF:{f}", "data_flow", f"{f} {m.flows[f]['src']}->{m.flows[f]['dst']}"))
    by = defaultdict(list)
    for t in engine.threats:
        by[(t["element_id"], t["stride"])].append(t["status"][0].upper())
    rows = []
    for eid, etype, name in elements:
        row = {"element_id": eid, "element_type": etype, "element_name": name}
        total = 0
        for c in "STRIDE":
            if c not in BASE[etype]:
                row[c] = "n/a"
            elif by.get((eid, c)):
                row[c] = "".join(sorted(by[(eid, c)]))
                total += len(by[(eid, c)])
            else:
                row[c] = "-"
        row["threats"] = total
        rows.append(row)
    return rows


def summary(engine: StrideEngine, shortlist) -> dict:
    th = engine.threats
    return {
        "model_version": engine.m.model_version,
        "policy": {"intra_zone": engine.m.options["intra_zone"], "strict": engine.m.options["strict"]},
        "threats": len(th),
        "by_category": {c: sum(1 for t in th if t["stride"] == c) for c in "STRIDE"},
        "by_status": {s: sum(1 for t in th if t["status"] == s) for s in STATUS_RANK},
        "by_category_status": {c: {s: sum(1 for t in th if t["stride"] == c and t["status"] == s)
                                   for s in STATUS_RANK} for c in "STRIDE"},
        "by_element_type": dict(Counter(t["element_type"] for t in th)),
        "by_triage_class": {k: sum(1 for t in th if t["triage_class"] == k) for k in "ABCD"},
        "by_boundary_crossed": dict(Counter(t["trust_boundary_crossed"] for t in th).most_common()),
        "excluded_candidates": len(engine.excluded),
        "without_candidate_mitigation": sum(1 for t in th if not t["candidate_mitigations"]),
        "top5": [r["representative_threat"] for r in shortlist[:5]],
    }


def stride_chart(summ: dict, path: Path) -> Path:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    cats = list("STRIDE")
    names = [f"{c}  {CATEGORY[c]}" for c in cats]
    colors = {"supported": "#0f4a96", "conditional": "#257de0", "hypothetical": "#84b9f3"}
    fig, ax = plt.subplots(figsize=(9.5, 4.6), dpi=200)
    left = [0] * len(cats)
    for s in ("supported", "conditional", "hypothetical"):
        vals = [summ["by_category_status"][c][s] for c in cats]
        bars = ax.barh(names, vals, left=left, color=colors[s], edgecolor="#ffffff", linewidth=2, label=s,
                       height=0.62)
        for b, v in zip(bars, vals):
            if v >= 1:
                ax.text(b.get_x() + b.get_width() / 2, b.get_y() + b.get_height() / 2, str(v), ha="center",
                        va="center", fontsize=8.5 if v >= 3 else 7.5,
                        color="#ffffff" if s != "hypothetical" else "#191919")
        left = [a + b for a, b in zip(left, vals)]
    for y, tot in enumerate(left):
        ax.text(tot + 0.6, y, f"{tot}", va="center", fontsize=9.5, color="#191919", fontweight="bold")
    ax.invert_yaxis()
    ax.set_xlabel("number of threats", fontsize=9, color="#666666")
    ax.set_title(f"STRIDE threats by category and evidence status ({summ['threats']} threats; "
                 f"intra-zone {summ['policy']['intra_zone']})", fontsize=11, color="#191919", loc="left")
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    ax.spines["left"].set_color("#c2c2c2")
    ax.spines["bottom"].set_color("#c2c2c2")
    ax.tick_params(colors="#666666", labelsize=9)
    ax.grid(axis="x", color="#e7e7e7", linewidth=0.6)
    ax.set_axisbelow(True)
    ax.set_xlim(0, max(left) + 6)
    ax.legend(title="status", fontsize=8.5, title_fontsize=8.5, frameon=False, loc="lower right")
    fig.tight_layout()
    fig.savefig(path, facecolor="#ffffff")
    plt.close(fig)
    return path


def export(engine: StrideEngine, kb: dict, out_dir) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    clean = [{k: v for k, v in t.items() if not k.startswith("_")} for t in engine.threats]
    p = out / "threat_table.csv"
    _csv(p, TT_FIELDS, clean)
    written.append(p)
    p = out / "threat_table.json"
    p.write_text(json.dumps({"model_version": engine.m.model_version, "fields": TT_FIELDS, "threats": clean},
                            indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    written.append(p)
    p = out / "threats_excluded.csv"
    _csv(p, ["element_id", "stride", "rule_id", "reason"], engine.excluded)
    written.append(p)
    p = out / "stride_coverage.csv"
    _csv(p, ["element_id", "element_type", "element_name", "S", "T", "R", "I", "D", "E", "threats"],
         coverage_rows(engine))
    written.append(p)
    p = out / "stride_rules.csv"
    _csv(p, ["rule_id", "element_type", "stride", "condition", "evidence_source"],
         [dict(zip(["rule_id", "element_type", "stride", "condition", "evidence_source"], r)) for r in RULES])
    written.append(p)
    short = engine.shortlist()
    p = out / "top_threats_shortlist.csv"
    _csv(p, ["rank", "root_cause", "representative_threat", "triage_class", "goal_link_level", "goal_link",
             "least_trusted_origin_rank", "host_id", "criticality", "stride", "threats_in_group", "member_ids",
             "description", "candidate_mitigations"], short)
    written.append(p)
    p = out / "cve_applicability.csv"
    _csv(p, ["host_id", "cve", "service_id", "product", "version", "check", "result"], cve_applicability(engine.m, kb))
    written.append(p)
    summ = summary(engine, short)
    p = out / "stride_summary.json"
    p.write_text(json.dumps(summ, indent=2) + "\n", encoding="utf-8")
    written.append(p)
    written.append(stride_chart(summ, out / "stride_summary.png"))
    return written


def run(model, kb=None) -> StrideEngine:
    kb = kb or load_kb()
    eng = StrideEngine(model, kb)
    eng.run()
    return eng


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="STRIDE: rule-based threat elicitation per DFD element")
    LOADER.add_model_arguments(ap)
    ap.add_argument("--kb", default=str(KB_DIR), help="knowledge directory (default: data/knowledge)")
    ap.add_argument("--out", default=str(LOADER.DEFAULT_OUT))
    args = ap.parse_args(argv)
    try:
        model = LOADER.model_from_args(args)
        kb = load_kb(args.kb)
        eng = run(model, kb)
        written = export(eng, kb, args.out)
    except LOADER.ValidationError as exc:
        print("STRIDE: input rejected", file=sys.stderr)
        for e in exc.errors:
            print(f"  - {e}", file=sys.stderr)
        return 2
    except KnowledgeError as exc:
        print(f"STRIDE: {exc}", file=sys.stderr)
        return 2
    s = json.loads((Path(args.out) / "stride_summary.json").read_text())
    print(f"STRIDE ok: {s['threats']} threats {s['by_category']} status {s['by_status']}; "
          f"{s['excluded_candidates']} excluded candidates")
    print(f"  top-5 root causes: {', '.join(s['top5'])}")
    for p in written:
        print(f"  wrote {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
