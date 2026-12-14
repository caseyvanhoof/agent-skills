import gzip
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "summarize_mongod_logs.py"
SANITIZER = Path(__file__).resolve().parents[1] / "sanitize_mongod_logs.py"
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def run_parser(*args):
    return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)], text=True, capture_output=True, check=False)


def cleanse(source, output):
    return subprocess.run([sys.executable, str(SANITIZER), str(source), "--output", str(output)], text=True, capture_output=True, check=False)


class SummarizeMongodLogsTests(unittest.TestCase):
    def parse_fixture(self, fixture="synthetic_mongod.jsonl", *options):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "cleansed.jsonl"
            clean_result = cleanse(FIXTURES / fixture, output)
            self.assertEqual(clean_result.returncode, 0, clean_result.stderr)
            result = run_parser(*options, output)
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)

    def test_plain_jsonl_counts_and_timezones(self):
        summary = self.parse_fixture()
        data = summary["summary"]
        self.assertTrue(data["cleansing_stamp_verified"])
        self.assertEqual(data["total_records"], 5)
        self.assertEqual(data["valid_records"], 5)
        self.assertEqual(data["malformed_records"], 0)
        self.assertEqual(data["time_coverage_utc"]["start"], "2026-01-15T14:03:12.400000Z")
        self.assertEqual(data["time_coverage_utc"]["end"], "2026-01-15T14:08:00Z")
        self.assertEqual(data["timestamp_records_by_source_timezone_or_status"]["naive"], 1)
        offsets = data["observed_source_utc_offsets"]
        self.assertEqual(offsets["+00:00"], 3)
        self.assertEqual(offsets["-05:00"], 1)

    def test_gzip_input(self):
        with tempfile.TemporaryDirectory() as td:
            compressed = Path(td) / "bundle.log.gz"
            with gzip.open(compressed, "wb") as stream:
                stream.write((FIXTURES / "synthetic_mongod.jsonl").read_bytes())
            cleansed = Path(td) / "bundle.cleansed.log.gz"
            clean_result = cleanse(compressed, cleansed)
            self.assertEqual(clean_result.returncode, 0, clean_result.stderr)
            result = run_parser("--slow-ms", "100", cleansed)
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)["summary"]
        self.assertEqual(summary["total_records"], 5)
        self.assertEqual(summary["slow_operations"]["threshold_kind"], "user-selected heuristic")

    def test_malformed_and_blank_lines_are_counted(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / "mixed.jsonl"
            source.write_text('{"msg":"ok"}\nnot-json\n\n[1,2]\n', encoding="utf-8")
            path = Path(td) / "mixed.cleansed.jsonl"
            clean_result = cleanse(source, path)
            self.assertEqual(clean_result.returncode, 0, clean_result.stderr)
            result = run_parser(path)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)["summary"]
        self.assertEqual(data["total_records"], 4)
        self.assertEqual(data["valid_records"], 1)
        self.assertEqual(data["malformed_records"], 3)
        self.assertEqual(data["per_file"][0]["total_records"], 4)
        self.assertEqual(data["per_file"][0]["malformed_records"], 3)

    def test_empty_file(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / "empty.log"
            source.touch()
            path = Path(td) / "empty.cleansed.log"
            self.assertEqual(cleanse(source, path).returncode, 0)
            result = run_parser(path)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)["summary"]
        self.assertEqual(data["total_records"], 0)
        self.assertIsNone(data["time_coverage_utc"]["start"])

    def test_absent_fields_do_not_crash(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / "sparse.jsonl"
            source.write_text('{}\n{"msg":"only a message"}\n', encoding="utf-8")
            path = Path(td) / "sparse.cleansed.jsonl"
            self.assertEqual(cleanse(source, path).returncode, 0)
            result = run_parser(path)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)["summary"]
        self.assertEqual(data["valid_records"], 2)
        self.assertEqual(data["counts_by_severity"]["__unknown__"], 2)
        self.assertEqual(data["counts_by_process"], {})
        self.assertEqual(data["slow_operations"]["candidate_records_with_duration"], 0)

    def test_multiple_processes_and_host_aliases(self):
        data = self.parse_fixture()["summary"]
        self.assertEqual(data["counts_by_process"]["mongod"], 3)
        self.assertEqual(data["counts_by_process"]["mongos"], 2)
        self.assertEqual(sorted(data["counts_by_host"].values()), [2, 2])
        self.assertNotIn("synthetic-host-a.invalid", json.dumps(data))

    def test_duration_field_variants_and_metrics(self):
        data = self.parse_fixture("synthetic_mongod.jsonl", "--slow-ms", "100")["summary"]
        slow = data["slow_operations"]
        self.assertEqual(slow["candidate_records_with_duration"], 3)
        self.assertEqual(slow["candidate_records_over_threshold"], 2)
        self.assertEqual(slow["duration_fields"]["durationMillis"]["p50_ms"], 187.0)
        self.assertEqual(slow["duration_fields"]["millis"]["p95_ms"], 251.0)
        self.assertEqual(slow["duration_fields"]["workingMillis"]["p50_ms"], 88.0)
        self.assertEqual(slow["duration_fields"]["workingMillis"]["over_threshold_count"], 0)
        self.assertEqual(slow["duration_fields"]["durationMillis"]["operation_metrics"]["docs_examined"]["sum"], 1200.0)
        self.assertGreaterEqual(len(data["time_buckets_utc_minute"]), 2)
        self.assertEqual(sum(x["slow_candidate_records"] for x in data["time_buckets_utc_minute"]), 3)

    def test_audit_fixture_and_default_redaction(self):
        data = self.parse_fixture("synthetic_audit.jsonl")["summary"]
        rendered = json.dumps(data)
        for sensitive in ("synthetic_audit_user", "198.51.100.27", "admin", "44001"):
            self.assertNotIn(sensitive, rendered)
        self.assertEqual(data["valid_records"], 2)

    def test_security_and_operational_signal_counts_are_heuristic_and_redacted(self):
        data = self.parse_fixture("synthetic_security_ops.jsonl")["summary"]
        signals = data["event_signals"]["counts_by_heuristic_category"]
        self.assertTrue(data["event_signals"]["categories_can_overlap"])
        for category in ("warning_error_fatal", "authentication_authorization", "client_connection_activity", "tls_transport_security", "memory_limit_or_allocation", "query_disk_spill", "storage_engine_or_disk", "replication_or_election", "startup_shutdown_or_recovery"):
            self.assertGreaterEqual(signals.get(category, 0), 1, category)
        rendered = json.dumps(data)
        for sensitive in ("synthetic_user", "203.0.113.22", "198.51.100.44", "synthetic_sensitive.collection", "4096"):
            self.assertNotIn(sensitive, rendered)

    def test_default_summary_never_includes_query_body_or_sensitive_values(self):
        rendered = json.dumps(self.parse_fixture()["summary"])
        for sensitive in ("SYNTHETIC-LITERAL-DO-NOT-LEAK", "SYNTHETIC-QUERY-BODY-DO-NOT-LEAK", "synthetic_user", "192.0.2.42", "sample.orders", "customerId"):
            self.assertNotIn(sensitive, rendered)
        self.assertIn("top_repeated_messages_redacted", rendered)

    def test_namespace_opt_in_contains_only_synthetic_aliases(self):
        default = json.dumps(self.parse_fixture()["summary"])
        opted_in = json.dumps(self.parse_fixture("synthetic_mongod.jsonl", "--include-namespaces")["summary"])
        self.assertNotIn("sample.orders", default)
        self.assertNotIn("sample.orders", opted_in)
        self.assertTrue("synthetic_db_" in opted_in or "__unknown__" in opted_in)

    def test_output_file_and_refuse_overwrite(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            cleaned = Path(temp_dir) / "input.cleansed.jsonl"
            self.assertEqual(cleanse(FIXTURES / "synthetic_mongod.jsonl", cleaned).returncode,0)
            output = Path(temp_dir) / "summary.json"
            result = run_parser("--output", output, cleaned)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["summary"]["valid_records"], 5)
            again = run_parser("-o", output, cleaned)
            self.assertNotEqual(again.returncode, 0)
            self.assertIn("refusing to overwrite", again.stderr)
            same_path = run_parser("-o", cleaned, cleaned)
            self.assertNotEqual(same_path.returncode, 0)
            self.assertIn("also an input", same_path.stderr)

    def test_unstamped_input_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            raw = Path(td) / "raw.jsonl"
            raw.write_text('{"msg":"synthetic example"}\n', encoding="utf-8")
            result = run_parser(raw)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("please run the sanitized script", result.stderr.lower())
        self.assertIn("sanitization-watermark gate", result.stderr)

    def test_multi_file_analysis_requires_complete_shared_batch(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            first = root / "first.jsonl"
            second = root / "second.jsonl"
            first.write_text('{"msg":"synthetic first"}\n', encoding="utf-8")
            second.write_text('{"msg":"synthetic second"}\n', encoding="utf-8")
            output_dir = root / "batch"
            batch = subprocess.run([sys.executable, str(SANITIZER), str(first), str(second), "--output-dir", str(output_dir)], text=True, capture_output=True)
            self.assertEqual(batch.returncode, 0, batch.stderr)
            outputs = [output_dir / "input-001.cleansed.jsonl", output_dir / "input-002.cleansed.jsonl"]
            accepted = run_parser(*outputs)
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            self.assertEqual(json.loads(accepted.stdout)["summary"]["valid_records"], 2)

            separate = []
            for index, source in enumerate((first, second), 1):
                target = root / f"separate-{index}.jsonl"
                clean_result = cleanse(source, target)
                self.assertEqual(clean_result.returncode, 0, clean_result.stderr)
                separate.append(target)
            rejected = run_parser(*separate)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("shared sanitizer batch", rejected.stderr)

    def test_invalid_input_has_nonzero_status(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            invalid = Path(temp_dir) / "bundle.data"
            invalid.write_text("{}\n", encoding="utf-8")
            result = run_parser(invalid)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unsupported input extension", result.stderr)

    def test_help_is_available(self):
        result = run_parser("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("--slow-ms", result.stdout)
        self.assertIn("stamp", result.stdout.lower())
        self.assertIn("offline", result.stdout.lower())


if __name__ == "__main__":
    unittest.main()
