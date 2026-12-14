"""Offline tests for run_pipeline.py using synthetic fixtures only."""
from __future__ import annotations

import contextlib
import gzip
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
PIPELINE = SCRIPTS / "run_pipeline.py"
sys.path.insert(0, str(SCRIPTS))
import run_pipeline  # noqa: E402

RAW_LITERALS = (
    "SYNTHETIC-LITERAL", "SYNTHETIC-QUERY", "SYNTHETIC-KEY", "SYNTHETIC-PASSWORD", "203.0.113.", "198.51.100.",
    "192.0.2.42", "synthetic-checkout-api", "synthetic_user", "synthetic-person@example.com", "sample.orders",
    "customerRecords", "synthetic_sensitive", "db-prod-7", "synthetic-host-a", "customerId", "errmsg", "Connection refused",
)


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(PIPELINE), *args], text=True, capture_output=True)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class PipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def assert_no_raw(self, text: str) -> None:
        for literal in RAW_LITERALS:
            self.assertFalse(literal in text, f"raw literal leaked: {literal}")

    def test_single_run_writes_brief_with_gap_sections(self):
        out = self.root / "out"
        sources = [FIXTURES / "synthetic_pipeline_ops.jsonl", FIXTURES / "synthetic_security_ops.jsonl", FIXTURES / "synthetic_mongod.jsonl"]
        before = [digest(p) for p in sources]
        result = run_cli(*map(str, sources), "--out", str(out))
        self.assertEqual(result.returncode, 0, result.stderr)
        status = json.loads(result.stdout)
        self.assertEqual(status["status"], "ok")
        brief = (out / "brief.md").read_text(encoding="utf-8")
        for heading in ("Sanitization gate", "Coverage notes", "Server version", "Top query shapes", "Plan changes",
                        "Anomalous periods", "Error codeNames", "Warning/error/fatal message IDs", "Evidence excerpts",
                        "Per-file breakdown"):
            self.assertIn(heading, brief)
        self.assertIn("| 7.0.14 |", brief)
        self.assertIn("| HostUnreachable | 2 |", brief)
        self.assertIn("2026-01-15T14:00:10.000Z | 2026-01-15T14:00:40.000Z", brief)  # first/last seen
        self.assertIn("ExceededMemoryLimit", brief)
        self.assertIn("| 4615618 |", brief)
        self.assertIn("input-003", brief)
        self.assertIn("shutdown", brief)
        self.assertEqual(before, [digest(p) for p in sources])  # inputs untouched
        manifest = json.loads((out / "pipeline-manifest.json").read_text())
        self.assertEqual(manifest["mode"], "single")
        self.assertEqual(len(list((out / "summaries" / "per-file").glob("*.json"))), 3)

    def test_brief_and_status_never_contain_raw_literals(self):
        out = self.root / "out"
        sources = [FIXTURES / name for name in ("synthetic_pipeline_ops.jsonl", "synthetic_security_ops.jsonl",
                                                "synthetic_mongod.jsonl", "synthetic_unsanitized.jsonl", "synthetic_perf_incident.jsonl")]
        result = run_cli(*map(str, sources), "--out", str(out))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_no_raw((out / "brief.md").read_text(encoding="utf-8"))
        self.assert_no_raw(result.stdout + result.stderr)
        for summary in (out / "summaries").rglob("*.json"):
            self.assert_no_raw(summary.read_text(encoding="utf-8"))

    def test_comparison_run_with_baseline_files(self):
        out = self.root / "cmp"
        result = run_cli(str(FIXTURES / "synthetic_perf_incident.jsonl"), "--baseline", str(FIXTURES / "synthetic_perf_baseline.jsonl"),
                         "--slow-ms", "100", "--out", str(out))
        self.assertEqual(result.returncode, 0, result.stderr)
        brief = (out / "brief.md").read_text(encoding="utf-8")
        self.assertIn("## Baseline vs. incident", brief)
        self.assertIn("## Baseline window", brief)
        self.assertIn("same sanitizer batch: yes", brief)
        self.assertIn("COLLSCAN", brief.split("### Changed shapes")[1].split("###")[0])
        self.assertIn("user-selected", brief)
        comparison = json.loads((out / "comparison.json").read_text())
        self.assertTrue(comparison["windows"]["same_sanitizer_batch"])
        self.assertTrue(comparison["shapes"]["changed"])
        self.assertEqual(json.loads((out / "pipeline-manifest.json").read_text())["mode"], "comparison")
        self.assert_no_raw(brief)

    def test_same_file_window_comparison(self):
        merged = self.root / "day.jsonl"
        merged.write_text((FIXTURES / "synthetic_perf_baseline.jsonl").read_text() + (FIXTURES / "synthetic_perf_incident.jsonl").read_text())
        out = self.root / "win"
        result = run_cli(str(merged), "--baseline-start", "2026-01-15T13:00:00Z", "--baseline-end", "2026-01-15T13:30:00Z",
                         "--start", "2026-01-15T14:00:00Z", "--end", "2026-01-15T14:30:00Z", "--out", str(out))
        self.assertEqual(result.returncode, 0, result.stderr)
        brief = (out / "brief.md").read_text(encoding="utf-8")
        self.assertIn("## Baseline vs. incident", brief)
        self.assertIn("Window [2026-01-15T14:00:00Z, 2026-01-15T14:30:00Z) applied", brief)
        missing_incident_window = run_cli(str(merged), "--baseline-start", "2026-01-15T13:00:00Z", "--out", str(self.root / "x"))
        self.assertEqual(missing_incident_window.returncode, 2)

    def test_gzip_input(self):
        gz = self.root / "mongod.log.gz"
        with gzip.open(gz, "wt", encoding="utf-8") as stream:
            stream.write((FIXTURES / "synthetic_pipeline_ops.jsonl").read_text())
        out = self.root / "gz"
        result = run_cli(str(gz), "--out", str(out))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((out / "cleansed" / "input-001.cleansed.gz").is_file())
        self.assertIn("HostUnreachable", (out / "brief.md").read_text(encoding="utf-8"))

    def test_brief_respects_size_budget_on_large_input(self):
        big = self.root / "big.jsonl"
        lines = []
        for i in range(6000):
            minute, second = divmod(i // 10, 60)
            stamp = f"2026-01-15T{10 + minute // 60:02d}:{minute % 60:02d}:{second:02d}.000Z"
            if i % 3 == 0:
                lines.append({"t": {"$date": stamp}, "s": "W", "c": "NETWORK", "id": 4615000 + i % 400, "msg": "Failed to connect",
                              "attr": {"error": {"code": 6, "codeName": f"SyntheticCode{i % 150}", "errmsg": "SYNTHETIC-LITERAL"}}})
            else:
                lines.append({"t": {"$date": stamp}, "s": "I", "c": "COMMAND", "id": 51803, "msg": "Slow query",
                              "attr": {"type": "command", "ns": "sample.orders", "durationMillis": 100 + i % 900,
                                       "queryShapeHash": f"{i % 300:064X}", "planSummary": "COLLSCAN" if i % 2 else "IXSCAN { a: 1 }",
                                       "docsExamined": i, "nreturned": 1}})
        big.write_text("\n".join(json.dumps(x) for x in lines) + "\n")
        out = self.root / "budget"
        result = run_cli(str(big), "--max-brief-chars", "12000", "--out", str(out))
        self.assertEqual(result.returncode, 0, result.stderr)
        brief = (out / "brief.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(brief), 12000)
        self.assertIn("Coverage notes", brief)
        self.assert_no_raw(brief)
        default = self.root / "default"
        self.assertEqual(run_cli(str(big), "--out", str(default)).returncode, 0)
        self.assertLessEqual(len((default / "brief.md").read_text(encoding="utf-8")), run_pipeline.DEFAULT_MAX_BRIEF_CHARS)

    def test_refuses_existing_output_and_never_overwrites(self):
        out = self.root / "exists"
        out.mkdir()
        (out / "keep.txt").write_text("keep")
        result = run_cli(str(FIXTURES / "synthetic_mongod.jsonl"), "--out", str(out))
        self.assertEqual(result.returncode, 2)
        self.assertIn("refusing to overwrite", result.stderr)
        self.assertEqual((out / "keep.txt").read_text(), "keep")
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["keep.txt"])
        inside = run_cli(str(FIXTURES / "synthetic_mongod.jsonl"), "--out", str(FIXTURES / "synthetic_mongod.jsonl"))
        self.assertEqual(inside.returncode, 2)

    def test_errors_never_print_log_content_or_names(self):
        secret_name = self.root / "SYNTHETIC-LITERAL-customer.jsonl"
        secret_name.write_text((FIXTURES / "synthetic_unsanitized.jsonl").read_text())
        cases = [
            run_cli(str(self.root / "missing.jsonl"), "--out", str(self.root / "a")),
            run_cli(str(self.root / "notes.csv"), "--out", str(self.root / "b")),
            run_cli(str(secret_name), "--start", "not-a-time", "--out", str(self.root / "c")),
            run_cli(str(secret_name), "--start", "2026-01-15T14:00:00", "--out", str(self.root / "d")),
            run_cli(str(secret_name), str(secret_name), "--out", str(self.root / "e")),
        ]
        bad_gz = self.root / "SYNTHETIC-LITERAL-broken.log.gz"
        bad_gz.write_bytes(b"\x1f\x8b\x08\x00" + b"SYNTHETIC-LITERAL 203.0.113.27 " * 20)
        cases.append(run_cli(str(bad_gz), "--out", str(self.root / "f")))
        for result in cases:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("run_pipeline:", result.stderr)
            self.assert_no_raw(result.stdout + result.stderr)
            self.assertNotIn("Traceback", result.stderr)
        self.assertFalse((self.root / "f").exists())  # failed run removes only its own new directory

    def test_exception_text_from_stages_is_not_echoed(self):
        leaking = ValueError("SYNTHETIC-LITERAL 203.0.113.27 filter: {customerId: 'x'}")
        for target in ("sanitize_batch", "run_role"):
            err = io.StringIO()
            with mock.patch.object(run_pipeline, target, side_effect=leaking), contextlib.redirect_stderr(err), \
                    contextlib.redirect_stdout(io.StringIO()):
                code = run_pipeline.main([str(FIXTURES / "synthetic_mongod.jsonl"), "--out", str(self.root / target)])
            self.assertEqual(code, 2)
            self.assertIn("ValueError", err.getvalue())
            self.assert_no_raw(err.getvalue())
            self.assertFalse((self.root / target).exists())

    def test_gate_failure_refuses_with_standard_message(self):
        err = io.StringIO()
        with mock.patch.object(run_pipeline, "verify_cleansed", return_value=(False, "no sanitization watermark found on the first line", None)), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = run_pipeline.main([str(FIXTURES / "synthetic_mongod.jsonl"), "--out", str(self.root / "gate")])
        self.assertEqual(code, 3)
        self.assertIn("Please run the sanitized script", err.getvalue())
        self.assertFalse((self.root / "gate").exists())

    def test_brief_residual_scan_blocks_write(self):
        err = io.StringIO()
        with mock.patch.object(run_pipeline, "residual_findings", return_value=1), contextlib.redirect_stderr(err), \
                contextlib.redirect_stdout(io.StringIO()):
            code = run_pipeline.main([str(FIXTURES / "synthetic_mongod.jsonl"), "--out", str(self.root / "scan")])
        self.assertEqual(code, 4)
        self.assertFalse((self.root / "scan" / "brief.md").exists())

    def test_unsanitized_atlas_download_is_sanitized_automatically(self):
        # Atlas download naming: <host>_<start>_<end>_mongodb.gz, raw (no watermark).
        raw = self.root / "atlas-synth-shard-02-00.example.invalid_2026-05-14T12_02_00_2026-05-14T16_02_00_mongodb.gz"
        with gzip.open(raw, "wt", encoding="utf-8") as stream:
            stream.write((FIXTURES / "synthetic_pipeline_ops.jsonl").read_text())
            stream.write((FIXTURES / "synthetic_perf_incident.jsonl").read_text())
        verify = subprocess.run([sys.executable, str(SCRIPTS / "sanitize_atlas_logs.py"), "--verify", str(raw)], text=True, capture_output=True)
        self.assertEqual(verify.returncode, 2)  # it really is unsanitized
        before = digest(raw)
        out = self.root / "auto"
        result = run_cli(str(raw), "--out", str(out))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(digest(raw), before)
        brief = (out / "brief.md").read_text(encoding="utf-8")
        self.assertIn("| input-001 | incident | verified |", brief)
        self.assertIn("HostUnreachable", brief)
        self.assert_no_raw(brief + result.stdout + result.stderr)
        self.assertNotIn("atlas-synth-shard", brief + result.stdout)
        cleansed = out / "cleansed" / "input-001.cleansed.gz"
        ok = subprocess.run([sys.executable, str(SCRIPTS / "sanitize_atlas_logs.py"), "--verify", str(cleansed)], text=True, capture_output=True)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        progress = json.loads((out / "progress.json").read_text())
        self.assertEqual(progress["status"], "done")
        self.assertGreater(progress["lines_sanitized"], 0)
        self.assertEqual(set(progress) - {"status", "stage", "files_total", "started_utc", "updated_utc", "lines_sanitized",
                                          "file_index", "brief_chars"}, set())

    def test_already_watermarked_input_is_resanitized_and_accepted(self):
        cleansed = self.root / "pre.cleansed.jsonl"
        made = subprocess.run([sys.executable, str(SCRIPTS / "sanitize_atlas_logs.py"), str(FIXTURES / "synthetic_mongod.jsonl"),
                               "--output", str(cleansed)], text=True, capture_output=True)
        self.assertEqual(made.returncode, 0, made.stderr)
        result = run_cli(str(cleansed), "--out", str(self.root / "pre"))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_txt_extension_accepted(self):
        txt = self.root / "mongod.txt"
        txt.write_text((FIXTURES / "synthetic_mongod.jsonl").read_text())
        self.assertEqual(run_cli(str(txt), "--out", str(self.root / "txt")).returncode, 0)

    def test_sanitizer_residual_scan_failure_is_exit_4_without_content(self):
        err = io.StringIO()
        failure = ValueError("known-pattern residual scan found 2 possible sensitive value(s); no output or stamp was published")
        with mock.patch.object(run_pipeline, "sanitize_batch", side_effect=failure), contextlib.redirect_stderr(err), \
                contextlib.redirect_stdout(io.StringIO()):
            code = run_pipeline.main([str(FIXTURES / "synthetic_mongod.jsonl"), "--out", str(self.root / "resid")])
        self.assertEqual(code, 4)
        self.assertIn("residual scan found 2", err.getvalue())
        self.assertFalse((self.root / "resid").exists())

    def test_pipeline_is_offline_and_standard_library_only(self):
        source = PIPELINE.read_text(encoding="utf-8")
        for banned in ("import socket", "import urllib", "import http", "import requests", "subprocess", "pymongo"):
            self.assertNotIn(banned, source)


if __name__ == "__main__":
    unittest.main()
