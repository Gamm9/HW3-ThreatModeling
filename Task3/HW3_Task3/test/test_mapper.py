"""Sanity checks. Run MAPPER.py first, then: python -m unittest discover test"""
import csv, json, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class TestMapper(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(ROOT / "output/mapping_table.csv", encoding="utf-8") as f:
            cls.rows = list(csv.DictReader(f))
        cls.cves = [r for r in cls.rows if r["weakness_id"].startswith("CVE-")]

    def test_all_cves_and_associations_kept(self):
        self.assertEqual(len({r["weakness_id"] for r in self.cves}), 22)
        self.assertEqual(len({(r["host_id"], r["weakness_id"]) for r in self.cves}), 24)

    def test_misconfigurations_handled_without_invented_cve(self):
        mc = {(r["weakness_id"], r["technique_id"]) for r in self.rows if r["weakness_id"].startswith("MC")}
        self.assertEqual(mc, {("MC1", "T1078.001"), ("MC2", "T1110.001")})

    def test_ids_exist_in_catalogues(self):
        att = json.loads((ROOT / "cache/attack.json").read_text(encoding="utf-8"))
        known = {r["external_id"] for o in att["objects"] if o["type"] == "attack-pattern" and not o.get("revoked")
                 for r in o["external_references"] if r["source_name"] == "mitre-attack"}
        self.assertTrue({r["technique_id"] for r in self.rows if r["technique_id"]} <= known)

    def test_incomplete_mappings_explained(self):
        for r in self.cves:
            if not r["technique_id"]:
                self.assertTrue(r["rationale"])

    def test_techniques_have_tactic_and_stride_value_valid(self):
        for r in self.rows:
            if r["technique_id"]:
                self.assertTrue(r["tactic"])
            self.assertTrue(set(r["stride"]) <= set("STRIDE"))

    def test_coverage_bounded(self):
        with open(ROOT / "output/mapping_coverage.csv", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                self.assertLessEqual(int(r["count"]), 22)
    
    def test_task2_threats_are_linked(self):
        threats = {
            threat_id
            for row in self.rows
            for threat_id in (row["threat_ids"] or "").split(";")
            if threat_id
        }

        self.assertIn("TH-H12-S-MC1", threats)
        self.assertIn("TH-H26-S-MC2", threats)
        self.assertIn("TH-H04-I-CVE-2019-11510", threats)


    def test_task2_stride_is_separate(self):
        for row in self.rows:
            self.assertTrue(
                set(row["stride"] or "") <= set("STRIDE")
            )

            for tag in (row.get("task2_stride") or "").split(";"):
                if tag:
                    self.assertIn(tag, "STRIDE")
    

if __name__ == "__main__":
    unittest.main()
