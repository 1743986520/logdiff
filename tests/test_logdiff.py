"""Tests for logdiff. Run from the repo root: python3 -m unittest discover -s tests"""

import gzip
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import logdiff  # noqa: E402

COMBINED = ('203.0.113.7 - frank [18/Dec/2026:01:02:03 +0000] '
            '"GET /api/users/4815 HTTP/1.1" 200 1234 "https://example.com/" '
            '"Mozilla/5.0" %s')


def window_of(specs, label="before"):
    """Build a Window from (method, path, count, errors, latency_ms) tuples."""
    window = logdiff.Window(label)
    for method, path, count, errors, latency in specs:
        for i in range(count):
            status = 502 if i < errors else 200
            window.add(logdiff._clean(method, path, status, 500, latency, None))
    return window


class NormalizeTests(unittest.TestCase):
    def test_numeric_and_hex_ids_collapse(self):
        self.assertEqual(logdiff.normalize_path("/users/4815/orders/9f2c1a2b3c4d5e6f"),
                         "/users/:id/orders/:id")

    def test_uuid_and_token_collapse(self):
        self.assertEqual(
            logdiff.normalize_path("/x/550e8400-e29b-41d4-a716-446655440000"),
            "/x/:id")
        self.assertEqual(logdiff.normalize_path("/s/Ab3dEf6hIjKlMnOpQrStUvWx"),
                         "/s/:id")

    def test_query_keys_kept_values_dropped(self):
        self.assertEqual(logdiff.normalize_path("/search?q=shoes&page=2&q=hats"),
                         "/search?page,q")

    def test_extension_kept_and_trailing_slash(self):
        self.assertEqual(logdiff.normalize_path("/files/123.json/"), "/files/:id.json")

    def test_absolute_url_and_double_slash(self):
        self.assertEqual(logdiff.normalize_path("https://example.com//a//42?x=1"),
                         "/a/:id?x")

    def test_plain_names_untouched(self):
        self.assertEqual(logdiff.normalize_path("/api/users/profile"),
                         "/api/users/profile")


class ParseTests(unittest.TestCase):
    def test_combined_with_decimal_seconds_latency(self):
        record = logdiff.parse_line(COMBINED % "0.123")
        self.assertEqual(record.endpoint, "GET /api/users/:id")
        self.assertEqual(record.status, 200)
        self.assertEqual(record.nbytes, 1234)
        self.assertAlmostEqual(record.latency_ms, 123.0)
        self.assertIsNotNone(record.ts)

    def test_trailing_latency_units(self):
        self.assertAlmostEqual(logdiff.parse_line(COMBINED % "250000").latency_ms, 250.0)
        self.assertAlmostEqual(logdiff.parse_line(COMBINED % "250").latency_ms, 250.0)

    def test_common_log_without_referer_or_latency(self):
        line = '10.0.0.1 - - [18/Dec/2026:01:00:00 +0000] "GET /health HTTP/1.1" 200 -'
        record = logdiff.parse_line(line)
        self.assertEqual(record.endpoint, "GET /health")
        self.assertEqual(record.nbytes, 0)
        self.assertIsNone(record.latency_ms)

    def test_json_variants(self):
        record = logdiff.parse_line(
            '{"method":"POST","path":"/checkout","status_code":502,'
            '"body_bytes_sent":87,"request_time":0.94,"ts":1766000000}')
        self.assertEqual((record.endpoint, record.status), ("POST /checkout", 502))
        self.assertAlmostEqual(record.latency_ms, 940.0)
        record = logdiff.parse_line(
            '{"request":"GET /a/9 HTTP/1.1","status":200,"duration_ms":42}')
        self.assertEqual(record.endpoint, "GET /a/:id")
        self.assertEqual(record.latency_ms, 42.0)
        record = logdiff.parse_line(
            '{"verb":"PUT","uri":"/b","code":201,"latency":250}')
        self.assertEqual(record.latency_ms, 250.0)  # bare large number = ms
        record = logdiff.parse_line(
            '{"verb":"PUT","uri":"/b","code":201,"latency":0.25}')
        self.assertEqual(record.latency_ms, 250.0)  # bare small number = seconds

    def test_bad_lines_return_none(self):
        for line in ["", "   ", "garbage", "{not json", "[1,2,3]",
                     '{"method":"GET","path":"/x","status":999}',
                     '{"method":"G3T","path":"/x","status":200}',
                     '10.0.0.1 - - [18/Dec/2026:01:00:00 +0000] "-" 400 0',
                     '10.0.0.1 - - [18/Dec/2026:01:00:00 +0000] "GET /truncated']:
            self.assertIsNone(logdiff.parse_line(line), line)

    def test_absurd_latency_dropped_not_record(self):
        record = logdiff.parse_line(COMBINED % "99999.0")
        self.assertIsNotNone(record)
        self.assertIsNone(record.latency_ms)

    def test_parse_ts_formats(self):
        self.assertEqual(logdiff.parse_ts("2026-12-19T02:00:00Z"),
                         logdiff.parse_ts(1797645600))
        self.assertEqual(logdiff.parse_ts(1797645600000), 1797645600.0)
        self.assertIsNone(logdiff.parse_ts("not a date"))
        self.assertIsNone(logdiff.parse_ts(None))


class CompareTests(unittest.TestCase):
    def test_percentile(self):
        self.assertIsNone(logdiff.percentile([], 95))
        self.assertEqual(logdiff.percentile([10], 95), 10)
        self.assertAlmostEqual(logdiff.percentile(list(range(101)), 95), 95.0)

    def test_regression_verdict_and_ranking(self):
        before = window_of([("POST", "/checkout", 200, 2, 200),
                            ("GET", "/home", 800, 0, 50)])
        after = window_of([("POST", "/checkout", 200, 40, 600),
                           ("GET", "/home", 900, 0, 55)], "after")
        result = logdiff.compare(before, after)
        self.assertEqual(result["verdict"], "REGRESSION")
        self.assertEqual(result["movers"][0]["endpoint"], "POST /checkout")
        self.assertIn("5xx up", result["movers"][0]["flags"])
        self.assertIn("slower", result["movers"][0]["flags"])

    def test_new_and_gone_endpoints_and_signatures(self):
        before = window_of([("GET", "/old", 50, 0, 50), ("GET", "/keep", 50, 0, 50)])
        after = window_of([("GET", "/new", 50, 10, 50), ("GET", "/keep", 50, 0, 50)],
                          "after")
        result = logdiff.compare(before, after)
        self.assertEqual([r["endpoint"] for r in result["new_endpoints"]], ["GET /new"])
        self.assertEqual([r["endpoint"] for r in result["gone_endpoints"]], ["GET /old"])
        self.assertEqual(result["new_error_signatures"][0]["status"], 502)

    def test_improvement_and_no_change_and_empty(self):
        bad = window_of([("GET", "/x", 200, 40, 500)])
        good = window_of([("GET", "/x", 200, 0, 100)], "after")
        self.assertEqual(logdiff.compare(bad, good)["verdict"], "IMPROVEMENT")
        self.assertEqual(logdiff.compare(good, good)["verdict"], "NO MATERIAL CHANGE")
        empty = logdiff.Window("before")
        self.assertEqual(logdiff.compare(empty, good)["verdict"], "INSUFFICIENT DATA")

    def test_min_count_filters_noise(self):
        before = window_of([("GET", "/keep", 100, 0, 50)])
        after = window_of([("GET", "/keep", 100, 0, 50), ("GET", "/rare", 2, 2, 50)],
                          "after")
        result = logdiff.compare(before, after, min_count=3)
        self.assertEqual(result["new_endpoints"], [])


class LoadTests(unittest.TestCase):
    def write(self, directory, name, content, mode="w"):
        path = os.path.join(directory, name)
        with open(path, mode) as handle:
            handle.write(content)
        return path

    def test_mixed_formats_garbage_and_long_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "mixed.log", "\n".join([
                COMBINED % "0.05",
                '{"method":"GET","path":"/json","status":200,"latency_ms":10}',
                "total garbage \x00\x01\x02",
                "x" * (logdiff.MAX_LINE + 1),
                "",
            ]))
            window = logdiff.load(path, [])
            self.assertEqual(window.total, 2)
            self.assertEqual(window.skipped, 2)  # garbage + over-long; blank not counted

    def test_gzip_and_corrupt_gzip(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = os.path.join(tmp, "a.log.gz")
            with gzip.open(good, "wt") as handle:
                handle.write((COMBINED % "0.05") + "\n")
            self.assertEqual(logdiff.load(good, []).total, 1)
            corrupt = self.write(tmp, "b.log.gz", b"\x1f\x8b not really gzip", "wb")
            window = logdiff.load(corrupt, [])
            self.assertEqual(window.total, 0)
            self.assertTrue(window.warnings)  # warned, did not crash

    def test_empty_file_and_ignore_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = self.write(tmp, "empty.log", "")
            self.assertEqual(logdiff.load(empty, []).total, 0)
            path = self.write(tmp, "h.log", (COMBINED % "0.05") + "\n")
            import re
            window = logdiff.load(path, [re.compile("users")])
            self.assertEqual((window.total, window.filtered), (0, 1))

    def test_split_at_timestamp(self):
        lines = [
            '10.0.0.1 - - [18/Dec/2026:01:00:00 +0000] "GET /a HTTP/1.1" 200 10 "-" "x" 0.01',
            '10.0.0.1 - - [18/Dec/2026:03:00:00 +0000] "GET /a HTTP/1.1" 500 10 "-" "x" 0.01',
            '{"method":"GET","path":"/a","status":200}',  # no timestamp: unplaceable
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "one.log", "\n".join(lines))
            before, after = logdiff.load(path, [], logdiff.parse_ts("2026-12-18T02:00:00Z"))
            self.assertEqual((before.total, after.total), (1, 1))
            self.assertEqual(before.skipped, 1)
            self.assertTrue(before.warnings)


class CliTests(unittest.TestCase):
    def run_cli(self, argv, stdin_text=None):
        out, err = io.StringIO(), io.StringIO()
        old_stdin = sys.stdin
        if stdin_text is not None:
            sys.stdin = io.StringIO(stdin_text)
        try:
            with redirect_stdout(out), redirect_stderr(err):
                code = logdiff.main(argv)
        finally:
            sys.stdin = old_stdin
        return code, out.getvalue(), err.getvalue()

    def test_demo_runs_and_shows_regression(self):
        code, out, _ = self.run_cli(["--demo"])
        self.assertEqual(code, 0)
        self.assertIn("VERDICT: REGRESSION", out)
        self.assertIn("POST /api/checkout", out)

    def test_json_output_is_valid(self):
        code, out, _ = self.run_cli(["--demo", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["verdict"], "REGRESSION")
        self.assertTrue(data["movers"])

    def test_fail_on_regression_gate(self):
        code, _, _ = self.run_cli(["--demo", "--fail-on-regression"])
        self.assertEqual(code, 1)

    def test_missing_file_is_clean_error(self):
        code, _, err = self.run_cli(["/no/such/before.log", "/no/such/after.log"])
        self.assertEqual(code, 2)
        self.assertIn("logdiff:", err)
        self.assertNotIn("Traceback", err)

    def test_stdin_as_one_side(self):
        with tempfile.TemporaryDirectory() as tmp:
            after = os.path.join(tmp, "after.log")
            with open(after, "w") as handle:
                handle.write((COMBINED % "0.05") + "\n")
            code, out, _ = self.run_cli(["-", after], stdin_text=(COMBINED % "0.05") + "\n")
            self.assertEqual(code, 0)
            self.assertIn("VERDICT:", out)

    def test_bad_arguments_exit_2(self):
        for argv in [[], ["only-one.log"], ["--demo", "extra.log"],
                     ["--ignore", "[unclosed", "a", "b"],
                     ["--split-at", "whenever", "a.log"], ["--top", "0", "a", "b"]]:
            with self.assertRaises(SystemExit) as ctx:
                with redirect_stderr(io.StringIO()):
                    logdiff.main(argv)
            self.assertEqual(ctx.exception.code, 2, argv)


if __name__ == "__main__":
    unittest.main()
