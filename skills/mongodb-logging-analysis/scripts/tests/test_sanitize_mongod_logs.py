import gzip
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "sanitize_mongod_logs.py"
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "synthetic_unsanitized.jsonl"


def run_tool(*args):
    return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)], text=True, capture_output=True, check=False)


class SanitizeMongodLogsTests(unittest.TestCase):
    def cleanse(self, source, output):
        result = run_tool(source, "--output", output)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(Path(output).is_file())
        self.assertTrue(Path(str(output) + ".stamp.json").is_file())
        return result

    def test_structured_fields_query_literals_and_metrics(self):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "clean.jsonl"
            self.cleanse(FIXTURE, output)
            text = output.read_text(encoding="utf-8")
            for original in ("synthetic-person@example.com", "203.0.113.27", "db-prod-7.internal", "SYNTHETIC-KEY-DO-NOT-LEAK", "SYNTHETIC-QUERY-LITERAL-DO-NOT-LEAK", "85000"):
                self.assertNotIn(original, text)
            record = json.loads(text.splitlines()[1])
            self.assertEqual(record["t"]["$date"], "2026-01-15T14:03:12.400Z")
            self.assertEqual(record["attr"]["durationMillis"], 187)
            self.assertEqual(record["attr"]["docsExamined"], 1200)
            self.assertEqual(record["attr"]["nreturned"], 8)
            self.assertIn("synthetic_db_", record["attr"]["ns"])
            self.assertIn("SYNTHETIC_QUERY", text)

    def test_plain_text_scrubs_identity_address_secret_and_query_tail(self):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "clean.log"
            self.cleanse(FIXTURE, output)
            text = output.read_text(encoding="utf-8")
            self.assertNotIn("username=synthetic-person@example.com", text)
            self.assertNotIn("198.51.100.41", text)
            self.assertNotIn("SYNTHETIC-PASSWORD-DO-NOT-LEAK", text)
            self.assertNotIn('filter: { email: "synthetic-person@example.com" }', text)
            self.assertIn('"docsExamined":1200', text)
            self.assertIn("SYNTHETIC_QUERY_REDACTED", text)

    def test_gzip_input_and_gzip_output(self):
        with tempfile.TemporaryDirectory() as td:
            compressed_input = Path(td) / "input.jsonl.gz"
            with gzip.open(compressed_input, "wb") as stream:
                stream.write(FIXTURE.read_bytes())
            output = Path(td) / "clean.jsonl.gz"
            self.cleanse(compressed_input, output)
            result = run_tool("--verify", output)
            self.assertEqual(result.returncode, 0, result.stderr)
            with gzip.open(output, "rt", encoding="utf-8") as stream:
                cleaned = stream.read()
            self.assertNotIn("SYNTHETIC-KEY-DO-NOT-LEAK", cleaned)

    def test_stamp_hash_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "clean.jsonl"
            self.cleanse(FIXTURE, output)
            stamp = json.loads(Path(str(output) + ".stamp.json").read_text(encoding="utf-8"))
            digest = hashlib.sha256(output.read_bytes()).hexdigest()
            self.assertEqual(stamp["stamp"], "ATLAS_LOGS_CLEANSED_V2")
            self.assertEqual(stamp["output_sha256"], digest)
            self.assertEqual(run_tool("--verify", output).returncode, 0)
            with output.open("a", encoding="utf-8") as stream:
                stream.write("tampered\n")
            verified = run_tool("--verify", output)
            self.assertNotEqual(verified.returncode, 0)
            self.assertIn("does not match", verified.stderr)

    def test_empty_input_can_be_stamped_but_has_zero_lines(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / "empty.log"
            source.touch()
            output = Path(td) / "clean.log"
            self.cleanse(source, output)
            manifest = json.loads(Path(str(output) + ".stamp.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["lines_processed"], 0)
            self.assertEqual(run_tool("--verify", output).returncode, 0)

    def test_refuses_overwrite_and_same_input_output(self):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "clean.jsonl"
            self.cleanse(FIXTURE, output)
            again = run_tool(FIXTURE, "--output", output)
            self.assertNotEqual(again.returncode, 0)
            self.assertIn("refusing to overwrite", again.stderr)
            same = run_tool(FIXTURE, "--output", FIXTURE)
            self.assertNotEqual(same.returncode, 0)
            self.assertIn("paths must be distinct", same.stderr)

    def test_batch_keeps_aliases_consistent_and_stamps_each_output(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            first = root / "first.jsonl"
            second = root / "second.jsonl"
            record = {"host": "db-east.customer.invalid", "user": "synthetic-operator", "remote": "203.0.113.18", "msg": "synthetic event"}
            first.write_text(json.dumps(record) + "\n", encoding="utf-8")
            second.write_text(json.dumps(record) + "\n", encoding="utf-8")
            output_dir = root / "cleaned"
            result = run_tool(first, second, "--output-dir", output_dir)
            self.assertEqual(result.returncode, 0, result.stderr)
            outputs = [output_dir / "input-001.cleansed.jsonl", output_dir / "input-002.cleansed.jsonl"]
            records = [json.loads(path.read_text(encoding="utf-8").splitlines()[1]) for path in outputs]
            self.assertEqual(records[0], records[1])
            stamps = [json.loads(Path(str(path) + ".stamp.json").read_text(encoding="utf-8")) for path in outputs]
            self.assertEqual(stamps[0]["batch_id"], stamps[1]["batch_id"])
            self.assertEqual([stamp["batch_index"] for stamp in stamps], [1, 2])
            self.assertTrue(all(stamp["batch_count"] == 2 for stamp in stamps))
            self.assertEqual(run_tool("--verify", outputs[0]).returncode, 0)
            self.assertEqual(run_tool("--verify", outputs[1]).returncode, 0)

    def test_help_documents_offline_use_and_sidecar(self):
        result = run_tool("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("offline", result.stdout.lower())
        self.assertIn("stamp sidecar", result.stdout.lower())


    def test_watermark_header_is_first_line_and_verifies_without_sidecar(self):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "clean.jsonl"
            self.cleanse(FIXTURE, output)
            header = json.loads(output.read_text(encoding="utf-8").splitlines()[0])
            mark = header["atlasLogCleansingWatermark"]
            self.assertEqual(mark["stamp"], "ATLAS_LOGS_CLEANSED_V2")
            self.assertEqual(mark["known_pattern_scan"], "passed")
            Path(str(output) + ".stamp.json").unlink()
            result = run_tool("--verify", output)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("SANITIZED", result.stdout)

    def test_unsanitized_file_gets_run_the_script_message(self):
        result = run_tool("--verify", FIXTURE)
        self.assertEqual(result.returncode, 2)
        self.assertIn("please run the sanitized script", result.stderr.lower())
        self.assertIn("no sanitization watermark", result.stderr)

    def test_edited_or_appended_body_invalidates_watermark(self):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "clean.jsonl"
            self.cleanse(FIXTURE, output)
            Path(str(output) + ".stamp.json").unlink()
            with output.open("a", encoding="utf-8") as stream:
                stream.write('{"msg":"raw line appended after sanitizing"}\n')
            result = run_tool("--verify", output)
            self.assertEqual(result.returncode, 2)
            self.assertIn("body hash does not match", result.stderr)

    def test_copied_header_onto_raw_log_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "clean.jsonl"
            self.cleanse(FIXTURE, output)
            header = output.read_text(encoding="utf-8").splitlines()[0]
            forged = Path(td) / "forged.jsonl"
            forged.write_text(header + "\n" + FIXTURE.read_text(encoding="utf-8"), encoding="utf-8")
            result = run_tool("--verify", forged)
            self.assertEqual(result.returncode, 2)

    def test_pasted_copy_with_crlf_and_trailing_space_still_verifies(self):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "clean.jsonl"
            self.cleanse(FIXTURE, output)
            lines = output.read_text(encoding="utf-8").splitlines()
            pasted = Path(td) / "pasted.txt"
            pasted.write_text("\r\n".join(line + "  " for line in lines) + "\r\n\r\n", encoding="utf-8")
            result = run_tool("--verify", pasted)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_legacy_v1_or_foreign_watermark_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "fake.jsonl"
            fake.write_text('{"atlasLogCleansingWatermark":{"stamp":"ATLAS_LOGS_CLEANSED_V1"}}\n{"msg":"x"}\n', encoding="utf-8")
            result = run_tool("--verify", fake)
            self.assertEqual(result.returncode, 2)
            self.assertIn("not recognized", result.stderr)

    def test_resanitizing_replaces_old_watermark(self):
        with tempfile.TemporaryDirectory() as td:
            first = Path(td) / "a.jsonl"
            second = Path(td) / "b.jsonl"
            self.cleanse(FIXTURE, first)
            self.cleanse(first, second)
            text = second.read_text(encoding="utf-8")
            self.assertEqual(text.count("atlasLogCleansingWatermark"), 1)
            self.assertEqual(run_tool("--verify", second).returncode, 0)

    def test_gzip_output_carries_watermark(self):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "clean.jsonl.gz"
            self.cleanse(FIXTURE, output)
            with gzip.open(output, "rt", encoding="utf-8") as stream:
                self.assertIn("atlasLogCleansingWatermark", stream.readline())
            self.assertEqual(run_tool("--verify", output).returncode, 0)


    def test_server_shape_hashes_kept_and_non_hex_hash_values_scrubbed(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / "in.jsonl"
            long_hash = "AB" * 32
            source.write_text(json.dumps({"attr": {"queryShapeHash": long_hash, "planCacheShapeHash": "8D5A1B2C",
                                                    "queryHash": "secret-literal user@example.com"}}) + "\n", encoding="utf-8")
            output = Path(td) / "out.jsonl"
            self.cleanse(source, output)
            attr = json.loads(output.read_text(encoding="utf-8").splitlines()[1])["attr"]
            self.assertEqual(attr["queryShapeHash"], long_hash)
            self.assertEqual(attr["planCacheShapeHash"], "8D5A1B2C")
            self.assertNotIn("user@example.com", attr["queryHash"])

    def test_app_names_are_aliased_consistently(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / "in.jsonl"
            rows = [{"attr": {"appName": "synthetic-orders-svc"}},
                    {"attr": {"doc": {"application": {"name": "synthetic-orders-svc"}, "driver": {"name": "nodejs"}}}}]
            source.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            output = Path(td) / "out.jsonl"
            self.cleanse(source, output)
            lines = output.read_text(encoding="utf-8").splitlines()[1:]
            self.assertNotIn("synthetic-orders-svc", "\n".join(lines))
            first = json.loads(lines[0])["attr"]["appName"]
            second = json.loads(lines[1])["attr"]["doc"]["application"]["name"]
            self.assertEqual(first, "synthetic-app-0001")
            self.assertEqual(first, second)
            self.assertEqual(json.loads(lines[1])["attr"]["doc"]["driver"]["name"], "nodejs")


if __name__ == "__main__":
    unittest.main()
