"""Tests for shape, plan-change, wait-time and write-latency analysis (synthetic fixtures only)."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
SUMMARIZER = SCRIPTS / "summarize_mongod_logs.py"
SANITIZER = SCRIPTS / "sanitize_mongod_logs.py"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
INCIDENT = FIXTURES / "synthetic_perf_incident.jsonl"


def run(script, *args):
    return subprocess.run([sys.executable, str(script), *map(str, args)], text=True, capture_output=True, check=False)


class PerformancePatternTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.clean = Path(cls.tmp.name) / "incident.cleansed.jsonl"
        result = run(SANITIZER, INCIDENT, "--output", cls.clean)
        assert result.returncode == 0, result.stderr
        cls.text = cls.clean.read_text(encoding="utf-8")
        out = run(SUMMARIZER, "--slow-ms", "100", cls.clean)
        assert out.returncode == 0, out.stderr
        cls.raw_output = out.stdout
        cls.data = json.loads(out.stdout)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def summary(self):
        return self.data["summary"]

    def test_schema_version_and_sanitization_provenance(self):
        self.assertEqual(self.data["summary_schema_version"], 2)
        prov = self.summary()["sanitization"]
        self.assertRegex(prov["batch_id"], r"^[0-9a-f]{32}$")
        self.assertEqual(prov["sanitizer_versions"], ["2.1.0"])
        self.assertEqual(prov["warnings"], [])

    def test_sanitizer_keeps_server_shape_hash_and_aliases_app(self):
        self.assertIn('"queryShapeHash":"', self.text)
        self.assertNotIn("SYNTHETIC_OPAQUE_VALUE", self.text)
        self.assertNotIn("synthetic-checkout-api", self.text)
        self.assertNotIn("synthetic-reporting-job", self.text)
        self.assertIn("synthetic-app-0001", self.text)

    def test_top_shape_ranked_by_total_time_with_collscan_and_ratio(self):
        top = self.summary()["shape_analysis"]["top_shapes"][0]
        self.assertEqual(top["rank_by_total_ms"], 1)
        self.assertEqual(top["key_kind"], "query_shape_hash")
        self.assertEqual(top["count"], 7)
        self.assertAlmostEqual(top["total_ms"], 3025.0)
        self.assertEqual(top["collscan_count"], 6)
        self.assertGreater(top["docs_examined_per_returned"], 1000)
        self.assertEqual(list(top["app_aliases"]), ["synthetic-app-0001"])
        totals = [s["total_ms"] for s in self.summary()["shape_analysis"]["top_shapes"]]
        self.assertEqual(totals, sorted(totals, reverse=True))

    def test_weak_fallback_shape_is_labelled(self):
        kinds = self.summary()["shape_analysis"]["shape_key_kinds"]
        self.assertEqual(kinds.get("weak_fallback"), 1)
        weak = [s for s in self.summary()["shape_analysis"]["top_shapes"] if s["key_kind"] == "weak_fallback"]
        self.assertTrue(weak[0]["shape_id"].startswith("weak-"))

    def test_plan_change_and_replans_detected(self):
        changes = self.summary()["plan_changes"]
        self.assertEqual(changes["replanned_operations"], 6)
        flagged = changes["shapes_with_multiple_plan_types"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0]["plan_types_in_first_seen_order"], ["IXSCAN", "COLLSCAN"])
        self.assertTrue(flagged[0]["latency_differs_heuristic"])
        top = self.summary()["shape_analysis"]["top_shapes"][0]
        self.assertEqual(top["replan_reason_categories"], {"cached_plan_less_efficient_than_expected": 6})

    def test_replan_reason_and_index_keys_not_echoed_by_default(self):
        self.assertNotIn("expected trial execution", self.raw_output)
        self.assertNotIn("customerId", self.raw_output)
        self.assertNotIn("SYNTHETIC-LITERAL", self.raw_output)
        self.assertNotIn("plan_summaries_opt_in", self.raw_output)

    def test_include_plan_keys_is_opt_in(self):
        out = run(SUMMARIZER, "--include-plan-keys", self.clean)
        self.assertEqual(out.returncode, 0, out.stderr)
        top = json.loads(out.stdout)["summary"]["shape_analysis"]["top_shapes"][0]
        self.assertIn("IXSCAN { customerId: 1 }", top["plan_summaries_opt_in"])

    def test_lock_queue_waits_and_multi_shape_minute(self):
        waits = self.summary()["wait_breakdown"]["fields"]
        self.assertEqual(waits["lock_wait_ms"]["ops_with_field"], 4)
        self.assertAlmostEqual(waits["lock_wait_ms"]["sum_ms"], 1000.0)
        self.assertAlmostEqual(waits["queue_ms"]["sum_ms"], 600.0)
        self.assertIsNone(waits["storage_read_ms"]["sum_ms"])  # absent field is not zero
        breadth = self.summary()["contention_breadth"]
        self.assertEqual(breadth["minutes_flagged"], 1)
        minute = breadth["minutes_with_multi_shape_slowdown"][0]
        self.assertEqual(minute["minute_utc"], "2026-01-15T14:05:00Z")
        self.assertEqual(minute["distinct_shapes_over_threshold"], 5)
        self.assertEqual(self.summary()["wait_breakdown"]["duration_minus_working_ms"]["count"], 2)

    def test_breadth_threshold_is_tunable(self):
        out = run(SUMMARIZER, "--slow-ms", "100", "--breadth-min", "6", self.clean)
        self.assertEqual(json.loads(out.stdout)["summary"]["contention_breadth"]["minutes_flagged"], 0)
        bad = run(SUMMARIZER, "--breadth-min", "1", self.clean)
        self.assertNotEqual(bad.returncode, 0)

    def test_write_latency_breakdown(self):
        writes = self.summary()["write_latency_breakdown"]
        self.assertEqual(writes["write_operations_with_duration"], 3)
        self.assertAlmostEqual(writes["flow_control_ms_sum"], 360.0)
        self.assertAlmostEqual(writes["write_concern_wait_ms_sum"], 300.0)
        self.assertAlmostEqual(writes["execution_ms_estimate"], 90.0)
        self.assertEqual(writes["write_concern_w_values"], {"majority": 3})

    def test_timeline_has_breadth_and_waits(self):
        minute = [m for m in self.summary()["time_buckets_utc_minute"] if m["minute_utc"] == "2026-01-15T14:05:00Z"][0]
        self.assertEqual(minute["distinct_shapes_over_threshold"], 5)
        self.assertIn("lock_wait_ms", minute["wait_ms_sums"])

    def test_top_shapes_limit_and_validation(self):
        out = run(SUMMARIZER, "--top-shapes", "2", self.clean)
        shape = json.loads(out.stdout)["summary"]["shape_analysis"]
        self.assertEqual(shape["shapes_reported"], 2)
        self.assertTrue(shape["shapes_truncated"])
        self.assertNotEqual(run(SUMMARIZER, "--top-shapes", "0", self.clean).returncode, 0)


class TimeWindowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.clean = Path(self.tmp.name) / "incident.cleansed.jsonl"
        self.assertEqual(run(SANITIZER, INCIDENT, "--output", self.clean).returncode, 0)

    def tearDown(self):
        self.tmp.cleanup()

    def test_window_with_offset_is_converted_to_utc(self):
        out = run(SUMMARIZER, "--start", "2026-01-15T09:05:00-05:00", "--end", "2026-01-15T14:06:00Z", self.clean)
        self.assertEqual(out.returncode, 0, out.stderr)
        window = json.loads(out.stdout)["summary"]["time_window"]
        self.assertEqual(window["start_utc_inclusive"], "2026-01-15T14:05:00Z")
        self.assertEqual(window["records_in_window"], 5)
        self.assertEqual(window["records_outside_window"], 11)

    def test_naive_window_time_is_refused(self):
        out = run(SUMMARIZER, "--start", "2026-01-15T14:00:00", self.clean)
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("refusing to assume a timezone", out.stderr)

    def test_start_must_precede_end(self):
        out = run(SUMMARIZER, "--start", "2026-01-15T15:00:00Z", "--end", "2026-01-15T14:00:00Z", self.clean)
        self.assertNotEqual(out.returncode, 0)

    def test_naive_record_timestamps_are_excluded_and_counted(self):
        naive = Path(self.tmp.name) / "naive.jsonl"
        naive.write_text('{"t":"2026-01-15T14:05:00","msg":"Slow query","attr":{"durationMillis":500}}\n', encoding="utf-8")
        cleansed = Path(self.tmp.name) / "naive.cleansed.jsonl"
        self.assertEqual(run(SANITIZER, naive, "--output", cleansed).returncode, 0)
        out = run(SUMMARIZER, "--start", "2026-01-15T14:00:00Z", cleansed)
        window = json.loads(out.stdout)["summary"]["time_window"]
        self.assertEqual(window["records_excluded_without_offset_aware_timestamp"], 1)
        self.assertEqual(window["records_in_window"], 0)


class LegacySanitizerTests(unittest.TestCase):
    def test_v2_0_0_output_accepted_with_shape_warning(self):
        with tempfile.TemporaryDirectory() as td:
            clean = Path(td) / "c.jsonl"
            self.assertEqual(run(SANITIZER, INCIDENT, "--output", clean).returncode, 0)
            Path(str(clean) + ".stamp.json").unlink()
            lines = clean.read_text(encoding="utf-8").splitlines(keepends=True)
            header = json.loads(lines[0])
            header["atlasLogCleansingWatermark"]["sanitizer_version"] = "2.0.0"
            legacy = Path(td) / "legacy.jsonl"
            legacy.write_text(json.dumps(header, separators=(",", ":")) + "\n" + "".join(lines[1:]), encoding="utf-8")
            verify = run(SANITIZER, "--verify", legacy)
            self.assertEqual(verify.returncode, 0, verify.stderr)
            self.assertIn("WARNING", verify.stdout)
            out = run(SUMMARIZER, legacy)
            self.assertEqual(out.returncode, 0, out.stderr)
            warnings = json.loads(out.stdout)["summary"]["sanitization"]["warnings"]
            self.assertEqual(len(warnings), 1)
            self.assertIn("re-sanitize", warnings[0])

    def test_unknown_version_still_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            clean = Path(td) / "c.jsonl"
            self.assertEqual(run(SANITIZER, INCIDENT, "--output", clean).returncode, 0)
            Path(str(clean) + ".stamp.json").unlink()
            lines = clean.read_text(encoding="utf-8").splitlines(keepends=True)
            header = json.loads(lines[0])
            header["atlasLogCleansingWatermark"]["sanitizer_version"] = "9.9.9"
            clean.write_text(json.dumps(header) + "\n" + "".join(lines[1:]), encoding="utf-8")
            self.assertEqual(run(SANITIZER, "--verify", clean).returncode, 2)


if __name__ == "__main__":
    unittest.main()
