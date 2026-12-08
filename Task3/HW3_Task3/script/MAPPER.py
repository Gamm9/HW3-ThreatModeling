#!/usr/bin/env python3
"""MAPPER (Task 3): CVE -> CWE -> CAPEC -> ATT&CK technique -> tactic, plus STRIDE.

Usage: python script/MAPPER.py --network input/network.json
Downloaded sources are cached in cache/; delete it to refresh.
"""
import argparse, csv, datetime, hashlib, io, json, re, time, urllib.request, zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ATTACK_VERSION = "20.1"
URLS = {
    "attack": f"https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-{ATTACK_VERSION}.json",
    "capec": "https://raw.githubusercontent.com/mitre/cti/master/capec/2.1/stix-capec.json",
    "cwe": "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
    "nvd_api": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}",
    "nvd_mirror": "https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main/CVE-{year}/CVE-{year}-{group}xx/{cve}.json",
}
STRIDE_ORDER = "STRIDE"


def fetch(url, path, meta):
    """Download once, keep a cached copy and record provenance."""
    info = path.with_name(path.name + ".meta")
    if not path.exists():
        req = urllib.request.Request(url, headers={"User-Agent": "HW3-MAPPER"})
        with urllib.request.urlopen(req, timeout=90) as r:
            data = r.read()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        info.write_text(json.dumps({"url": url, "retrieved": datetime.date.today().isoformat(),
                                    "sha256": hashlib.sha256(data).hexdigest()}))
    meta.update(json.loads(info.read_text()))
    return path.read_bytes()


def load_nvd(cve, cache, use_api, meta):
    """Return (record, source). Official NVD API first, public GitHub mirror as fallback."""
    path = cache / "nvd" / f"{cve}.json"
    year, num = cve.split("-")[1:]
    if not path.exists() and use_api:
        try:
            fetch(URLS["nvd_api"].format(cve=cve), path, {})
            time.sleep(6.5)  # public rate limit: 5 requests / 30 s
        except Exception as e:
            print(f"NVD API failed for {cve} ({e}); using mirror")
    if not path.exists():
        fetch(URLS["nvd_mirror"].format(cve=cve, year=year, group=num[:-2]), path, {})
    m = {}
    raw = json.loads(fetch("", path, m))
    if "vulnerabilities" in raw:
        raw = raw["vulnerabilities"][0]["cve"]
    if raw.get("id") != cve:
        raise ValueError(f"wrong or empty record for {cve}")
    meta[cve] = {**m, "lastModified": raw.get("lastModified")}
    return raw


def parse_nvd(rec):
    desc = next((d["value"] for d in rec.get("descriptions", []) if d["lang"] == "en"), None)
    metrics = rec.get("metrics", {}).get("cvssMetricV31", [])
    metrics = sorted(metrics, key=lambda m: (m.get("source") != "nvd@nist.gov", m.get("type") != "Primary"))
    cvss = metrics[0]["cvssData"] if metrics else {}
    cwes, other = {}, []
    for w in rec.get("weaknesses", []):
        for d in w["description"]:
            if re.fullmatch(r"CWE-\d+", d["value"]):
                cwes.setdefault(d["value"], []).append(f'{w["source"]} ({w["type"]})')
            else:
                other.append(d["value"])
    return {"description": desc, "cvss_score": cvss.get("baseScore"),
            "cvss_vector": cvss.get("vectorString"), "cwes": cwes, "non_specific_cwe": sorted(set(other)),
            "references": [r["url"] for r in rec.get("references", [])][:10]}


def ext_ids(obj, source):
    return [r["external_id"] for r in obj.get("external_references", [])
            if r.get("source_name") == source and "external_id" in r]


def index_capec(bundle):
    capec, by_cwe = {}, {}
    for o in bundle["objects"]:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_capec_status") == "Deprecated":
            continue
        cid = ext_ids(o, "capec")[0]
        capec[cid] = {"name": o["name"], "techniques": ext_ids(o, "ATTACK"),
                      "consequences": o.get("x_capec_consequences", {})}
        for cwe in ext_ids(o, "cwe"):
            by_cwe.setdefault(cwe, []).append(cid)
    return capec, by_cwe


def index_attack(bundle):
    objs = bundle["objects"]
    by_id = {o["id"]: o for o in objs}
    matrix = next(o for o in objs if o["type"] == "x-mitre-matrix")
    tactics = [(by_id[r]["x_mitre_shortname"], by_id[r]["name"]) for r in matrix["tactic_refs"]]
    revoked = {o["source_ref"]: o["target_ref"] for o in objs
               if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by"}
    tech = {}
    for o in objs:
        if o["type"] != "attack-pattern":
            continue
        tid = ext_ids(o, "mitre-attack")[0]
        cur, hops = o, 0
        while cur.get("revoked") and cur["id"] in revoked and hops < 5:
            cur, hops = by_id[revoked[cur["id"]]], hops + 1
        if cur.get("revoked") or cur.get("x_mitre_deprecated"):
            continue
        tech[tid] = {"id": ext_ids(cur, "mitre-attack")[0], "name": cur["name"],
                     "tactics": [p["phase_name"] for p in cur.get("kill_chain_phases", [])
                                 if p["kill_chain_name"] == "mitre-attack"]}
    return tech, tactics


def stride_from_consequences(cons):
    """Rule: derive STRIDE from the security effects CAPEC documents for the pattern."""
    tags = set()
    for scope, impacts in cons.items():
        for imp in impacts:
            if imp == "Read Data":
                tags.add("I")
            if imp == "Modify Data":
                tags.add("T")
            if imp in ("Gain Privileges", "Bypass Protection Mechanism") and scope in ("Access_Control", "Authorization"):
                tags.add("E")
            if imp == "Execute Unauthorized Commands":
                tags.update("TE")
            if imp in ("Resource Consumption", "Unreliable Execution") or (scope == "Availability" and imp != "Other"):
                tags.add("D")
            if imp == "Hide Activities" or scope in ("Accountability", "Non-Repudiation"):
                tags.add("R")
        if scope == "Authentication":
            tags.add("S")
    return "".join(t for t in STRIDE_ORDER if t in tags)


def weaknesses(network):
    """Yield one entry per host-CVE association and per misconfiguration."""
    net = network.get("network", network)
    for h in net["hosts"]:
        for v in h.get("vulnerabilities", []):
            yield h["id"], v["service"], v["cve"], None
        for m in h.get("misconfigurations", []):
            yield h["id"], m["service"], m["id"], m

def load_threats(path):
    """Load Task 2 threats and index them by host and weakness."""

    indexed = {}

    with open(path, encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)

        required = {"threat_id", "host_id", "stride", "evidence", "status"}
        missing = required - set(reader.fieldnames or [])

        if missing:
            raise ValueError(f"Missing threat CSV columns: {missing}")

        for threat in reader:
            host = threat["host_id"].strip()
            evidence = threat.get("evidence", "")

            weakness_ids = set(re.findall(
                r"CVE-\d{4}-\d{4,}|MC\d+",
                evidence
            ))

            for weakness_id in weakness_ids:
                key = (host, weakness_id)
                indexed.setdefault(key, []).append(threat)

    return indexed


def explicit_chains(info, capec, by_cwe, tech):
    chains = []
    for cwe in info["cwes"]:
        ids = by_cwe.get(cwe, [])
        if not ids:
            chains.append((cwe, None, None, "no CAPEC pattern references this CWE"))
        for cid in ids:
            valid = [t for t in capec[cid]["techniques"] if "T" + t.lstrip("T") in tech]
            for t in valid:
                chains.append((cwe, cid, "T" + t.lstrip("T"), ""))
            if not valid:
                chains.append((cwe, cid, None, "CAPEC pattern has no valid ATT&CK cross-reference"))
    return chains


def status_of(chains, info):
    if any(c[2] for c in chains):
        return "complete", ""
    if any(c[1] for c in chains):
        return "partial", "CAPEC reached, but no linked pattern has an ATT&CK cross-reference"
    if info["cwes"]:
        return "unmapped", "no CAPEC pattern references " + ", ".join(info["cwes"])
    return "unmapped", "NVD gives no specific CWE (" + (", ".join(info["non_specific_cwe"]) or "none") + ")"


FIELDS = ["host_id", "service", "weakness_id", "cwe_id", "capec_id", "capec_name", "technique_id",
          "technique_name", "tactic", "stride", "threat_ids", "task2_stride", "threat_status", "mapping_status", "method", "source",
          "rationale", "cvss_score", "cvss_vector", "description"]


def build(network, nvd, capec, by_cwe, tech, analyst, threats_by_key):
    rows, enriched, status = [], {}, {}

    def row(base, cwe=None, cid=None, tid=None, **kw):
        t = tech.get(tid) if tid else None
        for tactic in (t["tactics"] if t else [None]):
            linked_threats = threats_by_key.get(
                (base["host_id"], base["weakness_id"]), []
                )
            threat_ids = ";".join(sorted({
                t["threat_id"] for t in linked_threats
                })) or None
            threat_stride = ";".join(sorted({
                t["stride"] for t in linked_threats if t["stride"]
            })) or None
            
            threat_status = ";".join(sorted({
                t["status"] for t in linked_threats if t["status"]
            })) or None

            
            rows.append({**base, "cwe_id": cwe, "capec_id": cid,
                         "capec_name": capec[cid]["name"] if cid else None,
                         "technique_id": t["id"] if t else None, "technique_name": t["name"] if t else None,
                         "tactic": tactic, "threat_ids": threat_ids, "task2_stride": threat_stride, "threat_status": threat_status, **kw})

    for host, service, wid, misc in weaknesses(network):
        base = {"host_id": host, "service": service, "weakness_id": wid}
        if misc:
            a = analyst["misconfigurations"][wid]
            cid = a["capec"]
            base.update(cvss_score=None, cvss_vector=None, description=misc["description"])
            ids = [x for x in ("T" + t.lstrip("T") for t in capec[cid]["techniques"]) if x in tech]
            for tid in ids:
                row(base, None, cid, tid, stride=a["stride"], mapping_status="alternative",
                    method="inferred", source="CAPEC cross-reference; pattern chosen by analyst",
                    rationale=a["rationale"])
            e = enriched.setdefault(wid, {"type": "misconfiguration", "description": misc["description"],
                                          "grants": misc.get("grants"), "hosts": [], "capec": cid,
                                          "techniques": ids, "status": "alternative"})
            e["hosts"].append({"host_id": host, "service": service})
            continue
        info = nvd[wid]
        chains = explicit_chains(info, capec, by_cwe, tech)
        st, why = status_of(chains, info)
        status[wid] = (st, why)
        base.update({k: info[k] for k in ("cvss_score", "cvss_vector", "description")})
        if not chains:
            row(base, stride=None, mapping_status=st, method="explicit", source="NVD", rationale=why)
        for cwe, cid, tid, note in chains:
            row(base, cwe, cid, tid,
                stride=(stride_from_consequences(capec[cid]["consequences"]) or None) if tid else None,
                mapping_status=st, method="explicit",
                source="NVD CWE; CAPEC Related Weaknesses; CAPEC ATT&CK reference" if cid else "NVD",
                rationale=note or "documented cross-references")
        a = analyst["cves"].get(wid)
        if a:
            if a["technique"] not in tech:
                raise ValueError(f'{wid}: technique {a["technique"]} is not valid in this ATT&CK version')
            row(base, None, None, a["technique"], stride=a["stride"], mapping_status=st, method="inferred",
                source="analyst reading of the NVD description and network.json", rationale=a["rationale"])
        e = enriched.setdefault(wid, {"type": "cve", **info, "status": st, "status_reason": why,
                                      "explicit_techniques": sorted({tech[c[2]]["id"] for c in chains if c[2]}),
                                      "inferred_technique": a["technique"] if a else None, "hosts": []})
        e["hosts"].append({"host_id": host, "service": service})
    unique = list({tuple(r.get(f) for f in FIELDS): r for r in rows}.values())
    return unique, enriched, status


def coverage(rows, status):
    total = len(status)
    explicit = {c for c, (s, _) in status.items() if s == "complete"}
    any_map = {r["weakness_id"] for r in rows if r["technique_id"] and r["weakness_id"] in status}
    out = [["metric", "count", "total", "percentage", "detail"]]
    for name, ids in (("explicit complete chain", explicit), ("explicit or inferred technique", any_map)):
        out.append([name, len(ids), total, round(100 * len(ids) / total, 1), " ".join(sorted(ids))])
    for c, (s, why) in sorted(status.items()):
        if s != "complete":
            out.append([f"{s}: {c}", 1, total, "", why])
    return out


def tactic_counts(rows, tactics, methods):
    return [len({r["technique_id"] for r in rows if r["tactic"] == short and r["method"] in methods})
            for short, _ in tactics]


def heatmap(rows, tactics, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    data = [tactic_counts(rows, tactics, {"explicit"}),
            tactic_counts([r for r in rows if r["method"] == "inferred"], tactics, {"inferred"}),
            tactic_counts(rows, tactics, {"explicit", "inferred"})]
    labels = ["Explicit CVE chains", "Inferred (incl. MC1, MC2)", "All (distinct union)"]
    fig, axes = plt.subplots(3, 1, figsize=(14, 6), sharex=True)
    for ax, d, label in zip(axes, data, labels):
        top = max(d) or 1
        ax.imshow([d], cmap="OrRd", vmin=0, vmax=top, aspect="auto")
        for i, n in enumerate(d):
            ax.text(i, 0, n, ha="center", va="center", color="white" if n > .6 * top else "black")
        ax.set_yticks([0], [label])
    axes[-1].set_xticks(range(len(tactics)), [n for _, n in tactics], rotation=40, ha="right")
    axes[0].set_title(f"ATT&CK Enterprise v{ATTACK_VERSION}: distinct techniques per tactic (colour scaled per row)")
    fig.tight_layout()
    fig.savefig(path, dpi=180)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--network", default=ROOT / "input/network.json", type=Path)
    p.add_argument("--cache", default=ROOT / "cache", type=Path)
    p.add_argument("--out", default=ROOT / "output", type=Path)
    p.add_argument("--no-nvd-api", action="store_true", help="use the GitHub mirror of NVD directly")
    args = p.parse_args()
    network = json.loads(args.network.read_text(encoding="utf-8"))
    analyst = json.loads((ROOT / "script/analyst_mappings.json").read_text(encoding="utf-8"))
    threats_by_key = load_threats(ROOT / "input/threat_table.csv")
    versions = {k: {} for k in ("attack", "capec", "cwe", "nvd")}
    att = json.loads(fetch(URLS["attack"], args.cache / "attack.json", versions["attack"]))
    cap = json.loads(fetch(URLS["capec"], args.cache / "capec.json", versions["capec"]))
    versions["attack"]["version"] = ATTACK_VERSION
    versions["capec"]["version"] = sorted({o["x_capec_version"] for o in cap["objects"] if "x_capec_version" in o})
    try:
        z = zipfile.ZipFile(io.BytesIO(fetch(URLS["cwe"], args.cache / "cwe.zip", versions["cwe"])))
        xml = ET.fromstring(z.read(z.namelist()[0]))
        versions["cwe"].update(version=xml.get("Version"), date=xml.get("Date"))
    except Exception as e:
        versions["cwe"] = {"status": f"CWE catalogue not retrieved: {e}. CWE IDs come from NVD records."}
    cves = sorted({w for _, _, w, m in weaknesses(network) if not m})
    nvd = {c: parse_nvd(load_nvd(c, args.cache, not args.no_nvd_api, versions["nvd"])) for c in cves}
    capec, by_cwe = index_capec(cap)
    tech, tactics = index_attack(att)
    rows, enriched, status = build(network, nvd, capec, by_cwe, tech, analyst, threats_by_key)

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "cve_enriched.json").write_text(json.dumps(enriched, indent=2), encoding="utf-8")
    (args.out / "library_versions.json").write_text(json.dumps(versions, indent=2), encoding="utf-8")
    with open(args.out / "mapping_table.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, FIELDS)
        w.writeheader()
        w.writerows(rows)
    cov = coverage(rows, status)
    with open(args.out / "mapping_coverage.csv", "w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows(cov)
    heatmap(rows, tactics, args.out / "attack_tactic_heatmap.png")
    for line in cov:
        print(line)
    for m in (("explicit",), ("inferred",), ("explicit", "inferred")):
        print(m, dict(zip((n for _, n in tactics), tactic_counts(rows, tactics, set(m)))))
    for c, e in enriched.items():
        print(c, e.get("cvss_score"), list(e.get("cwes", {})), e["status"], e.get("explicit_techniques", e.get("techniques")))
    print("rows", len(rows), "distinct techniques", len({r["technique_id"] for r in rows if r["technique_id"]}),
          "explicit rows with technique but no STRIDE", sum(1 for r in rows if r["technique_id"] and not r["stride"]))


if __name__ == "__main__":
    main()
