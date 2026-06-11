#!/usr/bin/env python3
"""Tests for log_analyzer.py (run with: python3 -m unittest -v)."""

import json
import unittest
from datetime import datetime
from io import StringIO

import log_analyzer as la


SAMPLE_LINES = [
    "2026-06-11 08:00:01,123 INFO  [main] Application starting up, version 2.4.1",
    "2026-06-11 08:00:07,003 WARN  [worker-1] Job 1001 took longer than expected: 2150 ms",
    "2026-06-11 08:15:11,005 ERROR [worker-2] Failed to connect to service at 10.0.0.9:8080: connection refused",
    "2026-06-11 08:15:12,006 ERROR [worker-2] Failed to connect to service at 10.0.0.8:8080: connection refused",
    "2026-06-11 09:30:17,011 CRITICAL [main] Out of memory: heap usage 0x7fffffff exceeded limit",
    "line without timestamp or level",
    "",
]


class TimestampTests(unittest.TestCase):
    def test_iso_with_comma_millis(self):
        ts = la.parse_timestamp("2026-06-11 08:00:01,123 INFO hello")
        self.assertEqual(ts, datetime(2026, 6, 11, 8, 0, 1, 123000))

    def test_iso_t_separator(self):
        ts = la.parse_timestamp("2026-06-11T08:00:01 INFO hello")
        self.assertEqual(ts, datetime(2026, 6, 11, 8, 0, 1))

    def test_apache_format(self):
        ts = la.parse_timestamp('1.2.3.4 - - [11/Jun/2026:09:30:00 +0000] "GET / HTTP/1.1" 200')
        self.assertEqual(ts, datetime(2026, 6, 11, 9, 30, 0))

    def test_syslog_format_gets_current_year(self):
        ts = la.parse_timestamp("Jun 11 09:30:00 host sshd[123]: message")
        self.assertIsNotNone(ts)
        self.assertEqual((ts.month, ts.day, ts.hour), (6, 11, 9))
        self.assertNotEqual(ts.year, 1900)

    def test_no_timestamp(self):
        self.assertIsNone(la.parse_timestamp("no time here"))


class LevelTests(unittest.TestCase):
    def test_basic_levels(self):
        self.assertEqual(la.parse_level("2026-01-01 INFO hi"), "INFO")
        self.assertEqual(la.parse_level("something ERROR happened"), "ERROR")

    def test_aliases(self):
        self.assertEqual(la.parse_level("WARN: disk almost full"), "WARNING")
        self.assertEqual(la.parse_level("FATAL: cannot continue"), "CRITICAL")

    def test_case_insensitive(self):
        self.assertEqual(la.parse_level("level=error msg=oops"), "ERROR")

    def test_no_level(self):
        self.assertIsNone(la.parse_level("just a plain line"))


class NormalizeTests(unittest.TestCase):
    def test_groups_similar_messages(self):
        a = la.normalize_message(SAMPLE_LINES[2])
        b = la.normalize_message(SAMPLE_LINES[3])
        self.assertEqual(a, b)
        self.assertIn("<ip>", a)

    def test_replaces_uuid_and_hex(self):
        msg = la.normalize_message("retry 7f3a2b1c-1234-4abc-9def-0123456789ab at 0xdeadbeef")
        self.assertIn("<uuid>", msg)
        self.assertIn("<hex>", msg)


class AnalyzeTests(unittest.TestCase):
    def test_level_counts(self):
        stats = la.analyze(SAMPLE_LINES)
        self.assertEqual(stats.level_counts["INFO"], 1)
        self.assertEqual(stats.level_counts["WARNING"], 1)
        self.assertEqual(stats.level_counts["ERROR"], 2)
        self.assertEqual(stats.level_counts["CRITICAL"], 1)
        self.assertEqual(stats.level_counts["UNKNOWN"], 1)

    def test_error_grouping(self):
        stats = la.analyze(SAMPLE_LINES)
        self.assertEqual(max(stats.error_groups.values()), 2)

    def test_time_range(self):
        stats = la.analyze(SAMPLE_LINES)
        self.assertEqual(stats.first_ts, datetime(2026, 6, 11, 8, 0, 1, 123000))
        self.assertEqual(stats.last_ts, datetime(2026, 6, 11, 9, 30, 17, 11000))

    def test_level_filter(self):
        stats = la.analyze(SAMPLE_LINES, level_filter="ERROR")
        self.assertEqual(stats.matched_lines, 2)
        self.assertEqual(set(stats.level_counts), {"ERROR"})

    def test_grep_filter(self):
        import re
        stats = la.analyze(SAMPLE_LINES, grep=re.compile("memory", re.IGNORECASE))
        self.assertEqual(stats.matched_lines, 1)

    def test_since_until(self):
        stats = la.analyze(
            SAMPLE_LINES,
            since=datetime(2026, 6, 11, 8, 10),
            until=datetime(2026, 6, 11, 9, 0),
        )
        self.assertEqual(stats.level_counts.get("ERROR"), 2)
        self.assertNotIn("CRITICAL", stats.level_counts)


class OutputTests(unittest.TestCase):
    def test_text_report_renders(self):
        stats = la.analyze(SAMPLE_LINES)
        out = StringIO()
        la.print_report(stats, top=5, out=out)
        text = out.getvalue()
        self.assertIn("LOG ANALYSIS REPORT", text)
        self.assertIn("ERROR", text)
        self.assertIn("Top error messages", text)

    def test_json_output_is_serializable(self):
        stats = la.analyze(SAMPLE_LINES)
        payload = la.to_json(stats, top=5)
        text = json.dumps(payload)
        data = json.loads(text)
        self.assertEqual(data["level_counts"]["ERROR"], 2)
        self.assertEqual(len(data["top_errors"]), 2)


if __name__ == "__main__":
    unittest.main()
