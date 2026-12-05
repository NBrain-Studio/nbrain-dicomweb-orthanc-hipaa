import sys, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from nbrain_dicomweb_orthanc_hipaa import lookup_cxr14_ontology, sanitize_dicomweb_json


class TestDicomwebHipaa(unittest.TestCase):
    def test_qido_json_deid_longitudinal_consistency_and_private_tags(self):
        study1 = {
            "00100010": {"vr": "PN", "Value": [{"Alphabetic": "Hassan^Mohamed"}]},
            "00100020": {"vr": "LO", "Value": ["MRN-998811"]},
            "00080080": {"vr": "LO", "Value": ["Cairo General Hospital"]},
            "00080020": {"vr": "DA", "Value": ["20261010"]},
            "00080020_next": {},
            "0020000D": {"vr": "UI", "Value": ["1.2.840.113619.2.55.3.12345"]},
            "00080060": {"vr": "CS", "Value": ["DX"]},
            "00190010": {"vr": "LO", "Value": ["GE_PRIVATE_CREATOR"]},
        }
        study2 = dict(study1)
        study2["00080020"] = {"vr": "DA", "Value": ["20261020"]}  # 10 days later

        r1 = sanitize_dicomweb_json(study1, "hospital-hmac-key")
        r2 = sanitize_dicomweb_json(study2, "hospital-hmac-key")

        self.assertNotIn("00100010", r1["dicomweb_json"])
        self.assertNotIn("00080080", r1["dicomweb_json"])
        self.assertNotIn("00190010", r1["dicomweb_json"])  # odd private group stripped!
        self.assertEqual(r1["pseudonym_patient_id"], r2["pseudonym_patient_id"])
        self.assertFalse(r1["burned_in_pixel_phi_risk"])

        # Longitudinal interval of exactly 10 days must be preserved!
        from datetime import datetime
        d1 = datetime.strptime(r1["dicomweb_json"]["00080020"]["Value"][0], "%Y%m%d")
        d2 = datetime.strptime(r2["dicomweb_json"]["00080020"]["Value"][0], "%Y%m%d")
        self.assertEqual((d2 - d1).days, 10)

    def test_burned_in_risk_and_bilingual_ontology(self):
        us_study = {"00100020": {"vr": "LO", "Value": ["P1"]}, "00080060": {"vr": "CS", "Value": ["US"]}}
        res = sanitize_dicomweb_json(us_study, "key")
        self.assertTrue(res["burned_in_pixel_phi_risk"])
        pneu = lookup_cxr14_ontology("pneumothorax")
        self.assertEqual(pneu["radlex"], "RID5352")
        self.assertEqual(pneu["ar"], "استرواح الصدر")


if __name__ == "__main__":
    unittest.main()
