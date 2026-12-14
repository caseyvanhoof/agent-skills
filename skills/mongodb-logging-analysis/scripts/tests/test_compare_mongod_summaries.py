"""Tests for compare_mongod_summaries.py (synthetic fixtures only)."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
SUMMARIZER = SCRIPTS / "summarize_mongod_logs.py"
SANITIZER = SCRIPTS / "sanitize_mongod_logs.py"
COMPARE = SCRIPTS / "compare_mongod_summaries.py"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
BASE = FIXTURES / "synthetic_perf_baseline.jsonl"
INCIDENT = FIXTURES / "synthetic_perf_incident.jsonl"


def run(script, *args):
    return subprocess.run([sys.executable, str(script), *map(str, args)], text=True, capture_output=True, check=False)


def summarize(out, *args):
    result = run(SUMMARIZER, "--slow-ms", "100", "--top-shapes", "500", "-o", out, *args)
    assert result.returncode == 0, result.stderr
    return out


class CompareSummariesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def batch(self):
        out = self.root / "batch"
        result = run(SANITIZER, BASE, INCIDENT, "--output-dir", out)
        self.assertEqual(result.returncode, 0, result.stderr)
        return out / "input-001.cleansed.jsonl", out / "input-002.cleansed.jsonl"

    def compare(self, base_json, inc_json, *extra):
        result = run(COMPARE, "--baseline", base_json, "--incident", inc_json, *extra)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_same_batch_windows_detect_changes(self):
        files = self.batch()
        b = summarize(self.root / "b.json", "--start", "2026-01-15T13:00:00Z", "--end", "2026-01-15T13:10:00Z", *files)
        i = summarize(self.root / "i.json", "--start", "2026-01-15T14:00:00Z", "--end", "2026-01-15T14:10:00Z", *files)
        result = self.compare(b, i)
        self.assertTrue(result["windows"]["same_sanitizer_batch"])
        self.assertEqual(result["windows"]["baseline"]["minutes"], 10.0)
        top = result["shapes"]["changed"][0]
        self.assertEqual(top["plan_types"]["new_plan_types_in_incident"], ["COLLSCAN"])
        self.assertGreater(top["p95_ms"]["ratio"], 10)
        self.assertEqual(top["replanned_count"], {"baseline": 0, "incident": 6})
        self.assertEqual(len(result["shapes"]["appeared"]), 4)
        self.assertTrue(any(a["key_kind"] == "weak_fallback" for a in result["shapes"]["appeared"]))
        writes = result["write_latency"]
        self.assertEqual(writes["baseline"]["avg_flow_control_ms"], 0.0)
        self.assertEqual(writes["incident"]["avg_flow_control_ms"], 120.0)
        self.assertEqual(result["contention_breadth"]["incident_minutes_flagged"], 1)
        self.assertEqual(result["event_signal_rates"]["replication_or_election"]["incident_per_min"], 0.1)

    def test_different_batches_match_only_server_hashes(self):
        b_clean, i_clean = self.root / "b.jsonl", self.root / "i.jsonl"
        self.assertEqual(run(SANITIZER, BASE, "--output", b_clean).returncode, 0)
        self.assertEqual(run(SANITIZER, INCIDENT, "--output", i_clean).returncode, 0)
        result = self.compare(summarize(self.root / "b.json", b_clean), summarize(self.root / "i.json", i_clean))
        self.assertFalse(result["windows"]["same_sanitizer_batch"])
        self.assertEqual(result["shapes"]["incident_shapes_not_comparable_across_batches"], 1)
        self.assertFalse(any(s["key_kind"] == "weak_fallback" for s in result["shapes"]["appeared"]))
        self.assertTrue(any("different sanitizer batches" in c for c in result["caveats"]))
        self.assertEqual(result["shapes"]["changed"][0]["plan_types"]["new_plan_types_in_incident"], ["COLLSCAN"])

    def test_threshold_mismatch_is_flagged(self):
        files = self.batch()
        b = summarize(self.root / "b.json", files[0])
        i = self.root / "i.json"
        self.assertEqual(run(SUMMARIZER, "--slow-ms", "50", "-o", i, files[1]).returncode, 0)
        self.assertTrue(any("different --slow-ms" in c for c in self.compare(b, i)["caveats"]))

    def test_rejects_unsanitized_or_old_schema(self):
        bad = self.root / "bad.json"
        bad.write_text(json.dumps({"summary_schema_version": 2, "summary": {"sanitization_watermark_verified": False}}), encoding="utf-8")
        old = self.root / "old.json"
        old.write_text(json.dumps({"schema_version": 1, "summary": {}}), encoding="utf-8")
        r1 = run(COMPARE, "--baseline", bad, "--incident", bad)
        self.assertEqual(r1.returncode, 2)
        self.assertIn("please run the sanitized script", r1.stderr.lower())
        r2 = run(COMPARE, "--baseline", old, "--incident", old)
        self.assertEqual(r2.returncode, 2)
        self.assertIn("unsupported schema", r2.stderr)

    def test_rejects_raw_log_as_summary(self):
        result = run(COMPARE, "--baseline", BASE, "--incident", INCIDENT)
        self.assertEqual(result.returncode, 2)

    def test_output_file_no_clobber_and_help(self):
        files = self.batch()
        b = summarize(self.root / "b.json", files[0])
        i = summarize(self.root / "i.json", files[1])
        out = self.root / "cmp.json"
        self.assertEqual(run(COMPARE, "--baseline", b, "--incident", i, "-o", out).returncode, 0)
        self.assertNotEqual(run(COMPARE, "--baseline", b, "--incident", i, "-o", out).returncode, 0)
        self.assertNotEqual(run(COMPARE, "--baseline", b, "--incident", i, "-o", b).returncode, 0)
        help_text = run(COMPARE, "--help").stdout.lower()
        self.assertIn("offline", help_text)
        self.assertIn("never raw logs", help_text)


if __name__ == "__main__":
    unittest.main()
