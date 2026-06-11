#!/usr/bin/env python3
"""
log_analyzer.py - A command-line tool to analyze log files.

Features:
  * Auto-detects timestamps in common formats (ISO 8601, syslog, Apache, etc.)
  * Counts log entries per level (DEBUG / INFO / WARNING / ERROR / CRITICAL ...)
  * Groups similar error messages together (numbers/ids are normalized)
  * Shows a time histogram of log activity
  * Filters by level, keyword (regex), and time range
  * Reads plain text or .gz files, multiple files, or stdin
  * Plain-text report or JSON output for further processing

Usage examples:
  python3 log_analyzer.py app.log
  python3 log_analyzer.py app.log --level ERROR --top 20
  python3 log_analyzer.py app.log --grep "timeout|refused"
  python3 log_analyzer.py app.log --since "2026-06-01 00:00" --until "2026-06-02"
  python3 log_analyzer.py app.log --json > report.json
  cat app.log | python3 log_analyzer.py -

Only the Python standard library is required (Python 3.8+).
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Iterator, List, Optional, TextIO

# ---------------------------------------------------------------------------
# Timestamp detection
# ---------------------------------------------------------------------------

# Each entry: (compiled regex, list of strptime formats to try on the match)
TIMESTAMP_PATTERNS = [
    # ISO 8601: 2026-06-11T09:30:00,123 / 2026-06-11 09:30:00.123456
    (
        re.compile(r"\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?)"),
        [
            "%Y-%m-%dT%H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%S,%f",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%d %H:%M:%S,%f",
            "%Y-%m-%d %H:%M:%S",
        ],
    ),
    # Apache/nginx access log: 11/Jun/2026:09:30:00
    (
        re.compile(r"\b(\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2})"),
        ["%d/%b/%Y:%H:%M:%S"],
    ),
    # Syslog: Jun 11 09:30:00  (no year -> current year assumed)
    (
        re.compile(r"\b([A-Z][a-z]{2}\s{1,2}\d{1,2} \d{2}:\d{2}:\d{2})\b"),
        ["%b %d %H:%M:%S"],
    ),
    # US style: 06/11/2026 09:30:00
    (
        re.compile(r"\b(\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2})"),
        ["%m/%d/%Y %H:%M:%S"],
    ),
]

LEVEL_PATTERN = re.compile(
    r"\b(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|SEVERE|CRITICAL|FATAL|PANIC)\b",
    re.IGNORECASE,
)

LEVEL_ALIASES = {
    "WARN": "WARNING",
    "SEVERE": "ERROR",
    "FATAL": "CRITICAL",
    "PANIC": "CRITICAL",
}

ERROR_LEVELS = {"ERROR", "CRITICAL"}

# Used to group similar messages: replace volatile tokens with placeholders.
NORMALIZERS = [
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<uuid>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"), "<ip>"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<hex>"),
    (re.compile(r"\b\d+\b"), "<n>"),
    (re.compile(r"\s+"), " "),
]


def parse_timestamp(line: str) -> Optional[datetime]:
    """Try to extract a timestamp from a log line."""
    for pattern, formats in TIMESTAMP_PATTERNS:
        match = pattern.search(line)
        if not match:
            continue
        raw = match.group(1)
        for fmt in formats:
            try:
                ts = datetime.strptime(raw, fmt)
                if ts.year == 1900:  # syslog format has no year
                    ts = ts.replace(year=datetime.now().year)
                return ts
            except ValueError:
                continue
    return None


def parse_level(line: str) -> Optional[str]:
    """Extract and canonicalize the log level from a line."""
    match = LEVEL_PATTERN.search(line)
    if not match:
        return None
    level = match.group(1).upper()
    return LEVEL_ALIASES.get(level, level)


def normalize_message(line: str) -> str:
    """Collapse volatile tokens so similar messages group together."""
    msg = line.strip()
    # Drop a leading timestamp if present
    for pattern, _ in TIMESTAMP_PATTERNS:
        msg = pattern.sub("", msg, count=1)
    for pattern, repl in NORMALIZERS:
        msg = pattern.sub(repl, msg)
    return msg.strip(" -[]:")[:200]


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------


@dataclass
class Stats:
    total_lines: int = 0
    matched_lines: int = 0
    level_counts: Counter = field(default_factory=Counter)
    message_groups: Counter = field(default_factory=Counter)
    error_groups: Counter = field(default_factory=Counter)
    hourly: "defaultdict[str, int]" = field(default_factory=lambda: defaultdict(int))
    hourly_errors: "defaultdict[str, int]" = field(default_factory=lambda: defaultdict(int))
    first_ts: Optional[datetime] = None
    last_ts: Optional[datetime] = None
    sample_errors: List[str] = field(default_factory=list)


def iter_lines(paths: List[str]) -> Iterator[str]:
    """Yield lines from each input path ('-' = stdin, .gz supported)."""
    for path in paths:
        if path == "-":
            yield from sys.stdin
            continue
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", errors="replace") as fh:  # type: ignore[arg-type]
            yield from fh


def analyze(
    lines: Iterable[str],
    level_filter: Optional[str] = None,
    grep: Optional[re.Pattern] = None,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    max_samples: int = 5,
) -> Stats:
    stats = Stats()
    for line in lines:
        stats.total_lines += 1
        line = line.rstrip("\n")
        if not line.strip():
            continue

        ts = parse_timestamp(line)
        level = parse_level(line)

        if since and ts and ts < since:
            continue
        if until and ts and ts > until:
            continue
        if level_filter and level != level_filter:
            continue
        if grep and not grep.search(line):
            continue

        stats.matched_lines += 1
        stats.level_counts[level or "UNKNOWN"] += 1

        if ts:
            if stats.first_ts is None or ts < stats.first_ts:
                stats.first_ts = ts
            if stats.last_ts is None or ts > stats.last_ts:
                stats.last_ts = ts
            bucket = ts.strftime("%Y-%m-%d %H:00")
            stats.hourly[bucket] += 1
            if level in ERROR_LEVELS:
                stats.hourly_errors[bucket] += 1

        norm = normalize_message(line)
        if norm:
            stats.message_groups[norm] += 1
            if level in ERROR_LEVELS:
                stats.error_groups[norm] += 1
                if len(stats.sample_errors) < max_samples:
                    stats.sample_errors.append(line.strip()[:300])

    return stats


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

BAR_WIDTH = 40


def render_bar(count: int, max_count: int) -> str:
    if max_count <= 0:
        return ""
    filled = max(1, round(count / max_count * BAR_WIDTH)) if count else 0
    return "#" * filled


def print_report(stats: Stats, top: int, out: TextIO) -> None:
    w = out.write
    w("=" * 64 + "\n")
    w("LOG ANALYSIS REPORT\n")
    w("=" * 64 + "\n\n")

    w(f"Total lines read     : {stats.total_lines}\n")
    w(f"Lines analyzed       : {stats.matched_lines}\n")
    if stats.first_ts and stats.last_ts:
        duration = stats.last_ts - stats.first_ts
        w(f"Time range           : {stats.first_ts} -> {stats.last_ts} ({duration})\n")
    w("\n")

    # --- levels ---
    w("-- Log levels " + "-" * 50 + "\n")
    if stats.level_counts:
        max_count = max(stats.level_counts.values())
        order = ["TRACE", "DEBUG", "INFO", "NOTICE", "WARNING", "ERROR", "CRITICAL", "UNKNOWN"]
        for level in sorted(stats.level_counts, key=lambda l: order.index(l) if l in order else 99):
            count = stats.level_counts[level]
            pct = 100.0 * count / stats.matched_lines if stats.matched_lines else 0
            w(f"  {level:<9} {count:>8}  ({pct:5.1f}%)  {render_bar(count, max_count)}\n")
    else:
        w("  (no entries)\n")
    w("\n")

    # --- top errors ---
    errors_total = sum(stats.error_groups.values())
    w(f"-- Top error messages (total errors: {errors_total}) " + "-" * 20 + "\n")
    if stats.error_groups:
        for msg, count in stats.error_groups.most_common(top):
            w(f"  {count:>6}x  {msg}\n")
    else:
        w("  (no errors found)\n")
    w("\n")

    # --- top messages ---
    w(f"-- Top messages (all levels) " + "-" * 35 + "\n")
    for msg, count in stats.message_groups.most_common(top):
        w(f"  {count:>6}x  {msg}\n")
    w("\n")

    # --- activity histogram ---
    if stats.hourly:
        w("-- Activity per hour (# = lines, e marks hours with errors) " + "-" * 3 + "\n")
        max_count = max(stats.hourly.values())
        for bucket in sorted(stats.hourly):
            count = stats.hourly[bucket]
            err = stats.hourly_errors.get(bucket, 0)
            marker = f"  [{err} err]" if err else ""
            w(f"  {bucket}  {count:>8}  {render_bar(count, max_count)}{marker}\n")
        w("\n")

    # --- samples ---
    if stats.sample_errors:
        w("-- Sample error lines " + "-" * 42 + "\n")
        for line in stats.sample_errors:
            w(f"  {line}\n")
        w("\n")


def to_json(stats: Stats, top: int) -> dict:
    return {
        "total_lines": stats.total_lines,
        "matched_lines": stats.matched_lines,
        "time_range": {
            "first": stats.first_ts.isoformat() if stats.first_ts else None,
            "last": stats.last_ts.isoformat() if stats.last_ts else None,
        },
        "level_counts": dict(stats.level_counts),
        "top_errors": [
            {"count": c, "message": m} for m, c in stats.error_groups.most_common(top)
        ],
        "top_messages": [
            {"count": c, "message": m} for m, c in stats.message_groups.most_common(top)
        ],
        "activity_per_hour": dict(sorted(stats.hourly.items())),
        "errors_per_hour": dict(sorted(stats.hourly_errors.items())),
        "sample_errors": stats.sample_errors,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_user_datetime(value: str) -> datetime:
    formats = ["%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"]
    for fmt in formats:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    raise argparse.ArgumentTypeError(
        f"invalid datetime {value!r}; expected e.g. '2026-06-11' or '2026-06-11 09:30'"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log_analyzer",
        description="Analyze log files: levels, top errors, time histogram.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("files", nargs="+", help="log file(s) to analyze ('-' for stdin, .gz supported)")
    parser.add_argument("--level", help="only analyze lines with this level (e.g. ERROR)")
    parser.add_argument("--grep", help="only analyze lines matching this regex (case-insensitive)")
    parser.add_argument("--since", type=parse_user_datetime, help="ignore lines before this time")
    parser.add_argument("--until", type=parse_user_datetime, help="ignore lines after this time")
    parser.add_argument("--top", type=int, default=10, help="number of top messages to show")
    parser.add_argument("--samples", type=int, default=5, help="number of raw error lines to sample")
    parser.add_argument("--json", action="store_true", help="output the report as JSON")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    level_filter = None
    if args.level:
        level_filter = args.level.upper()
        level_filter = LEVEL_ALIASES.get(level_filter, level_filter)

    grep = re.compile(args.grep, re.IGNORECASE) if args.grep else None

    try:
        stats = analyze(
            iter_lines(args.files),
            level_filter=level_filter,
            grep=grep,
            since=args.since,
            until=args.until,
            max_samples=args.samples,
        )
    except FileNotFoundError as exc:
        print(f"error: {exc.filename}: no such file", file=sys.stderr)
        return 2

    if args.json:
        json.dump(to_json(stats, args.top), sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        print_report(stats, args.top, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
