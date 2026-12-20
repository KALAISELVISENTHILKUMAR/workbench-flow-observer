import base64
import json
import unittest
from lab import run

class FlowTests(unittest.TestCase):
    def test_csv_window_direction_and_rate(self):
        text = ("timestamp,source,destination,bytes,action\n"
                "2026-02-01T01:00:00+01:00,api,db,36,allow\n"
                "2026-02-01T00:00:02Z,api,db,24,deny\n"
                "2026-02-01T00:00:03Z,db,api,6,allow\n")
        result = run({"text": text, "options": {"top": 1}})
        self.assertEqual(result["top_links"], [
            {"source": "api", "destination": "db", "bytes": 60, "events": 2}])
        self.assertEqual(result["observed_bytes_per_second"], 22)
        self.assertEqual(result["actions"], {"allow": 2, "deny": 1})
        self.assertTrue(result["recent_minutes"][0]["minute_utc"].startswith("2026-02-01T00:00:"))

    def test_jsonl_upload_and_zeek_fields(self):
        obj = {"ts": 10.3, "id.orig_h": "192.0.2.1", "id.resp_h": "192.0.2.2",
               "orig_bytes": 50, "resp_bytes": 10}
        data = base64.b64encode(json.dumps(obj).encode()).decode()
        result = run({"text": "", "files": [{"name": "conn.jsonl", "base64": data}]})
        self.assertEqual(result["total_bytes"], 60)
        self.assertIsNone(result["observed_bytes_per_second"])

    def test_reject_bad_records(self):
        for raw in ("timestamp,source,destination,bytes\n2026-02-01,a,b,1\n",
                    "timestamp,source,destination,bytes\n12,a,b,-9\n"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                run({"text": raw})

    def test_reject_bad_upload(self):
        with self.assertRaises(ValueError):
            run({"text": "", "files": [{"base64": "no%"}]})
