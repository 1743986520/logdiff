#!/usr/bin/env python3
"""Logdiff: compare two access-log windows and rank what changed.

A log summariser tells you what one window looked like. After a deploy
the useful question is different: which endpoints appeared or vanished,
which error signatures are new, and where did latency or the status
mix actually move? Logdiff diffs a "before" window against an "after"
window and ranks the movers by impact.

Input: Apache/Nginx common or combined logs, or JSON-lines logs,
plain or gzipped, mixed formats in one file are fine. Bad lines are
skipped and counted, never fatal.
"""

import argparse
import collections
import datetime
import gzip
import json
import math
import re
import sys
import urllib.parse

Record = collections.namedtuple("Record", "endpoint method status nbytes latency_ms ts")

COMBINED = re.compile(
    r'^\S+ \S+ \S+ \[([^\]]+)\] "(\S+) ([^" ]+)[^"]*" (\d{3}) (\S+)'
    r'(?: "[^"]*" "[^"]*")?(?:\s+"?([\d.]+)"?)?\s*$'
)
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX_ID = re.compile(r"^[0-9a-fA-F]{16,}$")
NUMBER = re.compile(r"^-?\d+(\.\d+)?$")
DATE_SEG = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# Long opaque tokens (session ids, signed slugs) explode cardinality if
# kept verbatim, so anything long that mixes letters and digits is an id.
TOKEN = re.compile(r"^(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9._~+=-]{24,}$")
MAX_LINE = 1_000_000  # longer lines are counted as skipped, not parsed
MAX_LATENCY_MS = 3_600_000  # beyond an hour it is a unit error, not latency


def _is_id(segment):
    """True when a path segment looks like an identifier, not a name."""
    return bool(
        UUID.match(segment)
        or HEX_ID.match(segment)
        or NUMBER.match(segment)
        or DATE_SEG.match(segment)
        or TOKEN.match(segment)
        or "@" in segment
    )


def normalize_path(raw):
    """Collapse /users/4815/orders/9f2c... to /users/:id/orders/:id.

    Query values are dropped but query *keys* are kept (sorted), so
    /search?q and /search?page stay distinct without cardinality blow-up.
    """
    path = raw.strip()
    if "://" in path:  # absolute-form request target from proxies
        path = urllib.parse.urlsplit(path).path or "/"
    path, _, query = path.partition("?")
    path = re.sub(r"/+", "/", urllib.parse.unquote(path))
    if len(path) > 1:
        path = path.rstrip("/")
    out = []
    for segment in path.split("/"):
        stem, dot, suffix = segment.rpartition(".")
        if dot and stem and _is_id(stem) and suffix.isalpha() and len(suffix) <= 5:
            out.append(":id." + suffix)  # keep /files/:id.json recognisable
        else:
            out.append(":id" if _is_id(segment) else segment)
    result = "/".join(out) or "/"
    if query:
        keys = sorted({pair.split("=", 1)[0] for pair in query.split("&") if pair})
        if keys:
            result += "?" + ",".join(keys)
    return result


def parse_ts(value):
    """Best-effort epoch seconds from epoch, ISO 8601, or combined-log dates."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return value / 1000.0 if value > 1e12 else float(value)  # epoch ms vs s
    text = str(value).strip()
    if NUMBER.match(text):
        return parse_ts(float(text))
    try:
        return datetime.datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        pass
    try:
        parsed = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.timestamp()


def _clean(method, path, status, nbytes, latency_ms, ts):
    """Validate raw fields into a Record, or None when unusable."""
    try:
        status = int(status)
    except (TypeError, ValueError):
        return None
    method = str(method or "").upper()
    if not (100 <= status <= 599) or not method.isalpha() or not path:
        return None
    try:
        nbytes = max(0, int(nbytes))
    except (TypeError, ValueError):
        nbytes = 0  # "-" and friends mean "no body recorded", not an error
    if latency_ms is not None and not (0 <= latency_ms <= MAX_LATENCY_MS):
        latency_ms = None
    endpoint = method + " " + normalize_path(str(path))
    return Record(endpoint, method, status, nbytes, latency_ms, ts)


def _trailing_latency(token):
    """Latency from a trailing combined-log field, in milliseconds.

    Nginx $request_time is decimal seconds ("0.123"); Apache %D is
    integer microseconds; hand-rolled formats often append integer ms.
    The shape of the token is the only signal available, so: decimal
    means seconds, a large integer means microseconds, else ms.
    """
    if not token:
        return None
    try:
        value = float(token)
    except ValueError:
        return None
    if "." in token:
        return value * 1000.0
    return value / 1000.0 if value >= 10_000 else value


def parse_combined(line):
    """Parse one common/combined log line, or return None."""
    match = COMBINED.match(line)
    if not match:
        return None
    when, method, path, status, nbytes, latency = match.groups()
    return _clean(method, path, status, nbytes, _trailing_latency(latency), parse_ts(when))


def _first(obj, names):
    for name in names:
        if obj.get(name) is not None:
            return obj[name]
    return None


def _json_latency(obj):
    """Latency in ms from the many key/unit conventions JSON loggers use."""
    for name in ("latency_ms", "duration_ms", "response_time_ms", "time_taken_ms", "elapsed_ms"):
        if isinstance(obj.get(name), (int, float)):
            return float(obj[name])
    for name in ("request_time", "response_time"):  # nginx-style seconds
        if isinstance(obj.get(name), (int, float)):
            return float(obj[name]) * 1000.0
    for name in ("duration", "latency", "elapsed", "time_taken"):
        if isinstance(obj.get(name), (int, float)):
            value = float(obj[name])
            return value * 1000.0 if value <= 60 else value  # bare numbers: s if small
    return None


def parse_json(line):
    """Parse one JSON-lines log record, or return None."""
    try:
        obj = json.loads(line)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    method = _first(obj, ("method", "request_method", "verb"))
    path = _first(obj, ("path", "uri", "url", "request_uri", "request_path"))
    request = obj.get("request")
    if (method is None or path is None) and isinstance(request, str):
        parts = request.split()
        if len(parts) >= 2:
            method, path = parts[0], parts[1]
    status = _first(obj, ("status", "status_code", "code", "response_status"))
    nbytes = _first(obj, ("bytes", "body_bytes_sent", "bytes_sent", "size", "content_length"))
    ts = parse_ts(_first(obj, ("timestamp", "ts", "time", "@timestamp", "date")))
    return _clean(method, path, status, nbytes, _json_latency(obj), ts)


def parse_line(line):
    """Auto-detect format per line, so mixed files still parse."""
    text = line.strip()
    if not text:
        return None
    return parse_json(text) if text.startswith("{") else parse_combined(text)


def percentile(values, q):
    """Linear-interpolated percentile, or None when there is no data."""
    if not values:
        return None
    ordered = sorted(values)
    pos = (q / 100.0) * (len(ordered) - 1)
    low, high = math.floor(pos), math.ceil(pos)
    if low == high:
        return ordered[int(pos)]
    return ordered[low] + (ordered[high] - ordered[low]) * (pos - low)


def _new_endpoint():
    return {
        "count": 0,
        "err5": 0,
        "err4": 0,
        "nbytes": 0,
        "latencies": [],
        "status": collections.Counter(),
    }


class Window:
    """Aggregates for one side of the comparison (before or after)."""

    def __init__(self, label):
        self.label = label
        self.total = 0
        self.skipped = 0  # unparseable or over-long lines
        self.filtered = 0  # dropped by --ignore
        self.warnings = []
        self.nbytes = 0
        self.latencies = []
        self.endpoints = {}
        self.status = collections.Counter()
        self.methods = collections.Counter()
        self.signatures = collections.Counter()  # (endpoint, status) for 4xx/5xx
        self.first_ts = None
        self.last_ts = None

    def add(self, record):
        self.total += 1
        self.nbytes += record.nbytes
        self.status[record.status] += 1
        self.methods[record.method] += 1
        if record.latency_ms is not None:
            self.latencies.append(record.latency_ms)
        if record.ts is not None:
            self.first_ts = record.ts if self.first_ts is None else min(self.first_ts, record.ts)
            self.last_ts = record.ts if self.last_ts is None else max(self.last_ts, record.ts)
        ep = self.endpoints.setdefault(record.endpoint, _new_endpoint())
        ep["count"] += 1
        ep["nbytes"] += record.nbytes
        ep["status"][record.status] += 1
        if record.status >= 500:
            ep["err5"] += 1
        elif record.status >= 400:
            ep["err4"] += 1
        if record.status >= 400:
            self.signatures[(record.endpoint, record.status)] += 1
        if record.latency_ms is not None:
            ep["latencies"].append(record.latency_ms)

    def rate(self, count):
        return count / self.total if self.total else 0.0

    def summary(self):
        """Window-level numbers for the report header and JSON output."""
        classes = collections.Counter()
        for status, count in self.status.items():
            classes["%dxx" % (status // 100)] += count
        span = None
        if self.first_ts is not None and self.last_ts and self.last_ts > self.first_ts:
            span = self.last_ts - self.first_ts
        err5 = sum(c for s, c in self.status.items() if s >= 500)
        err4 = sum(c for s, c in self.status.items() if 400 <= s < 500)
        return {
            "label": self.label,
            "requests": self.total,
            "skipped_lines": self.skipped,
            "filtered_lines": self.filtered,
            "warnings": self.warnings,
            "endpoints": len(self.endpoints),
            "bytes": self.nbytes,
            "avg_bytes": self.nbytes / self.total if self.total else 0.0,
            "err5_rate": self.rate(err5),
            "err4_rate": self.rate(err4),
            "status_classes": {k: self.rate(classes[k]) for k in sorted(classes)},
            "methods": dict(self.methods.most_common()),
            "p50_ms": percentile(self.latencies, 50),
            "p95_ms": percentile(self.latencies, 95),
            "p99_ms": percentile(self.latencies, 99),
            "latency_samples": len(self.latencies),
            "span_seconds": span,
            "requests_per_second": self.total / span if span else None,
        }


def _open_log(path):
    """Text stream for a plain, gzipped, or stdin ('-') log source."""
    if path == "-":
        return sys.stdin
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def _feed(window, record, ignore):
    if record is None:
        window.skipped += 1
    elif any(pattern.search(record.endpoint) for pattern in ignore):
        window.filtered += 1
    else:
        window.add(record)


def _read_lines(path, warn_window):
    """Yield lines; a corrupt .gz mid-stream warns instead of crashing,
    so whatever was readable before the damage still gets compared."""
    stream = _open_log(path)
    try:
        for line in stream:
            yield line
    except (OSError, EOFError) as exc:
        warn_window.warnings.append("%s: read stopped early (%s)" % (path, exc))
    finally:
        if stream is not sys.stdin:
            stream.close()


def load_window(path, label, ignore):
    """Read one log file into a Window."""
    window = Window(label)
    for line in _read_lines(path, window):
        if len(line) > MAX_LINE:
            window.skipped += 1
            continue
        _feed(window, parse_line(line), ignore)
    return window


def load_split(path, split_ts, ignore):
    """Read one log file and split it into before/after at a timestamp.

    Records without a usable timestamp cannot be placed, so they are
    counted as skipped on the before side and noted in its warnings.
    """
    before, after = Window("before"), Window("after")
    unplaced = 0
    for line in _read_lines(path, before):
        if len(line) > MAX_LINE:
            before.skipped += 1
            continue
        record = parse_line(line)
        if record is None:
            before.skipped += 1
        elif record.ts is None:
            unplaced += 1
            before.skipped += 1
        else:
            _feed(before if record.ts < split_ts else after, record, ignore)
    if unplaced:
        before.warnings.append("%d record(s) had no timestamp and were skipped" % unplaced)
    return before, after
