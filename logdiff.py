#!/usr/bin/env python3
"""Logdiff: compare two access-log windows and rank what changed.

A log summariser tells you what one window looked like. After a deploy
the useful question is different: which endpoints appeared or vanished,
which error signatures are new, and where did latency or the status
mix actually move? Logdiff diffs a "before" window against an "after"
window and ranks the movers by impact.

Input: Apache/Nginx common or combined logs, or JSON-lines logs,
plain or gzipped; mixed formats in one file are fine. Bad lines are
skipped and counted, never fatal.
"""

import argparse, collections, datetime, gzip, json, math, re, sys
import urllib.parse

Record = collections.namedtuple("Record", "endpoint method status nbytes latency_ms ts")
COMBINED = re.compile(
    r'^\S+ \S+ \S+ \[([^\]]+)\] "(\S+) ([^" ]+)[^"]*" (\d{3}) (\S+)'
    r'(?: "[^"]*" "[^"]*")?(?:\s+"?([\d.]+)"?)?\s*$')
# Identifier-looking path segments: UUID, long hex, number, ISO date, or a
# long opaque token mixing letters and digits (session ids, signed slugs).
ID_SEG = re.compile(
    r"^([0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}|[0-9a-fA-F]{16,}|-?\d+(\.\d+)?|"
    r"\d{4}-\d{2}-\d{2}|(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9._~+=-]{24,})$")
MAX_LINE, MAX_LATENCY_MS = 1_000_000, 3_600_000  # over-long line / unit-error guards


def _segment(segment):
    """Collapse one path segment to :id when it looks like an identifier."""
    stem, dot, suffix = segment.rpartition(".")
    if dot and stem and suffix.isalpha() and len(suffix) <= 5 and _is_id(stem):
        return ":id." + suffix  # keep /files/:id.json recognisable
    return ":id" if _is_id(segment) else segment


def _is_id(segment):
    return bool(ID_SEG.match(segment)) or "@" in segment


def normalize_path(raw):
    """Collapse /users/4815/orders/<hex> to /users/:id/orders/:id.

    Query values are dropped but query *keys* are kept (sorted), so
    /search?q and /search?page stay distinct without cardinality blow-up.
    """
    path = raw.strip()
    if "://" in path:  # absolute-form request target from proxies
        path = urllib.parse.urlsplit(path).path or "/"
    path, _, query = path.partition("?")
    path = re.sub(r"/+", "/", urllib.parse.unquote(path)).rstrip("/") or "/"
    result = "/".join(_segment(seg) for seg in path.split("/")) or "/"
    keys = sorted({pair.split("=", 1)[0] for pair in query.split("&") if pair})
    return result + ("?" + ",".join(keys) if keys else "")


def parse_ts(value):
    """Best-effort epoch seconds from epoch, ISO 8601, or combined-log dates."""
    if isinstance(value, (int, float)):
        return value / 1000.0 if value > 1e12 else float(value)  # epoch ms vs s
    text = str(value or "").strip()
    if re.fullmatch(r"-?\d+(\.\d+)?", text):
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


def _int(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _clean(method, path, status, nbytes, latency_ms, ts):
    """Validate raw fields into a Record, or None when unusable."""
    status, method = _int(status, -1), str(method or "").upper()
    if not (100 <= status <= 599) or not method.isalpha() or not path:
        return None
    if latency_ms is not None and not (0 <= latency_ms <= MAX_LATENCY_MS):
        latency_ms = None  # beyond an hour it is a unit error, not latency
    endpoint = method + " " + normalize_path(str(path))
    return Record(endpoint, method, status, max(0, _int(nbytes, 0)), latency_ms, ts)


def _trailing_latency(token):
    """Latency from a trailing combined-log field, in milliseconds.

    Nginx $request_time is decimal seconds ("0.123"), Apache %D is
    integer microseconds, hand-rolled formats often append integer ms.
    Token shape is the only signal: decimal means seconds, a large
    integer means microseconds, anything else is milliseconds.
    """
    if not token:
        return None
    value = float(token)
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
    return next((obj[name] for name in names if obj.get(name) is not None), None)


# (key names, multiplier to ms); bare duration/latency handled separately
# because loggers disagree: small values are seconds, large ones are ms.
LATENCY_KEYS = [
    (("latency_ms", "duration_ms", "response_time_ms", "time_taken_ms", "elapsed_ms"), 1.0),
    (("request_time", "response_time"), 1000.0),  # nginx-style seconds
]


def _json_latency(obj):
    for names, factor in LATENCY_KEYS:
        value = _first(obj, names)
        if isinstance(value, (int, float)):
            return float(value) * factor
    value = _first(obj, ("duration", "latency", "elapsed", "time_taken"))
    if isinstance(value, (int, float)):
        return float(value) * 1000.0 if value <= 60 else float(value)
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
    parts = str(obj.get("request") or "").split()
    if (method is None or path is None) and len(parts) >= 2:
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


class Window:
    """Aggregates for one side of the comparison (before or after)."""

    def __init__(self, label):
        self.label = label
        self.total = self.skipped = self.filtered = self.nbytes = 0
        self.warnings, self.latencies, self.endpoints = [], [], {}
        self.status, self.methods = collections.Counter(), collections.Counter()
        self.signatures = collections.Counter()  # (endpoint, status) for 4xx/5xx

    def add(self, record):
        self.total += 1
        self.nbytes += record.nbytes
        self.status[record.status] += 1
        self.methods[record.method] += 1
        if record.latency_ms is not None:
            self.latencies.append(record.latency_ms)
        ep = self.endpoints.setdefault(record.endpoint, {
            "count": 0, "err5": 0, "err4": 0, "nbytes": 0, "latencies": []})
        ep["count"] += 1
        ep["nbytes"] += record.nbytes
        ep["err5"] += record.status >= 500
        ep["err4"] += 400 <= record.status < 500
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
        err5 = sum(c for s, c in self.status.items() if s >= 500)
        err4 = sum(c for s, c in self.status.items() if 400 <= s < 500)
        return {
            "label": self.label, "requests": self.total, "endpoints": len(self.endpoints),
            "skipped_lines": self.skipped, "filtered_lines": self.filtered,
            "warnings": self.warnings, "bytes": self.nbytes,
            "avg_bytes": self.nbytes / self.total if self.total else 0.0,
            "err5_rate": self.rate(err5), "err4_rate": self.rate(err4),
            "status_classes": {k: self.rate(classes[k]) for k in sorted(classes)},
            "methods": dict(self.methods.most_common()),
            "p50_ms": percentile(self.latencies, 50), "p95_ms": percentile(self.latencies, 95),
            "p99_ms": percentile(self.latencies, 99), "latency_samples": len(self.latencies)}


def _feed(window, record, ignore):
    if record is None:
        window.skipped += 1
    elif any(pattern.search(record.endpoint) for pattern in ignore):
        window.filtered += 1
    else:
        window.add(record)


def load(path, ignore, split_ts=None):
    """Read a plain/.gz/stdin log into one Window, or two split at split_ts.

    A corrupt .gz mid-stream warns and keeps whatever was readable,
    instead of losing the whole comparison to one damaged tail.
    """
    before, after = Window("before"), Window("after")
    stream = sys.stdin if path == "-" else (
        gzip.open(path, "rt", encoding="utf-8", errors="replace") if path.endswith(".gz")
        else open(path, encoding="utf-8", errors="replace"))
    unplaced = 0
    try:
        for line in stream:
            record = None if len(line) > MAX_LINE else parse_line(line)
            if split_ts is None:
                _feed(before, record, ignore)
            elif record is None or record.ts is None:
                unplaced += record is not None
                before.skipped += 1
            else:
                _feed(before if record.ts < split_ts else after, record, ignore)
    except (OSError, EOFError) as exc:
        before.warnings.append("%s: read stopped early (%s)" % (path, exc))
    finally:
        if stream is not sys.stdin:
            stream.close()
    if unplaced:
        before.warnings.append("%d record(s) had no timestamp and were skipped" % unplaced)
    return (before, after) if split_ts is not None else before


def _ep_view(window, name):
    """Per-endpoint numbers on one side; absent endpoints read as zero."""
    ep = window.endpoints.get(name)
    if ep is None:
        return {"count": 0, "share": 0.0, "err5_rate": 0.0, "err4_rate": 0.0,
                "p50_ms": None, "p95_ms": None, "avg_bytes": 0.0}
    return {"count": ep["count"], "share": window.rate(ep["count"]),
            "err5_rate": ep["err5"] / ep["count"], "err4_rate": ep["err4"] / ep["count"],
            "p50_ms": percentile(ep["latencies"], 50),
            "p95_ms": percentile(ep["latencies"], 95),
            "avg_bytes": ep["nbytes"] / ep["count"]}


def _mover(name, before, after):
    """Impact-ranked change for an endpoint present in both windows.

    Impact adds three explainable terms: traffic-share shift in
    percentage points; 5xx-rate shift weighted by sqrt(volume), so a
    busy endpoint breaking outranks a quiet one; and p95 movement in
    doublings, damped for low-volume endpoints where p95 is noise.
    """
    b, a = _ep_view(before, name), _ep_view(after, name)
    share_pp = (a["share"] - b["share"]) * 100.0
    err_pp = (a["err5_rate"] - b["err5_rate"]) * 100.0
    err4_pp = (a["err4_rate"] - b["err4_rate"]) * 100.0
    ratio = a["p95_ms"] / b["p95_ms"] if a["p95_ms"] is not None and b["p95_ms"] else None
    p95_delta = (a["p95_ms"] - b["p95_ms"]) if ratio else 0.0
    traffic = abs(share_pp)
    errors = abs(a["err5_rate"] - b["err5_rate"]) * math.sqrt(max(a["count"], b["count"])) * 2
    latency = abs(math.log2(ratio)) * min(1.0, a["count"] / 100.0) * 4 if ratio else 0.0
    checks = [
        (err_pp >= 1.0, "5xx up"), (err_pp <= -1.0, "5xx down"), (err4_pp >= 2.0, "4xx up"),
        (ratio and ratio >= 1.25 and p95_delta >= 20, "slower"),
        (ratio and ratio <= 0.8 and p95_delta <= -20, "faster"),
        (b["share"] and a["share"] / b["share"] >= 1.5 and share_pp >= 0.5, "traffic up"),
        (b["share"] and a["share"] / b["share"] <= 0.67 and share_pp <= -0.5, "traffic down")]
    flags = [label for hit, label in checks if hit]
    bad = any(f in flags for f in ("5xx up", "4xx up", "slower"))
    good = any(f in flags for f in ("5xx down", "faster"))
    return {"endpoint": name, "impact": round(traffic + errors + latency, 2),
            "direction": "bad" if bad else "good" if good else "neutral", "flags": flags,
            "before": b, "after": a, "share_delta_pp": round(share_pp, 2),
            "err5_delta_pp": round(err_pp, 2), "p95_ratio": round(ratio, 2) if ratio else None}


def _rows(window, names, min_count, signature=False):
    """New/gone endpoint or error-signature rows, busiest first."""
    rows = []
    for item in names:
        if signature:
            count = window.signatures[item]
            row = {"endpoint": item[0], "status": item[1], "count": count,
                   "share": window.rate(count)}
        else:
            row = {"endpoint": item, **_ep_view(window, item)}
        if row["count"] >= min_count:
            rows.append(row)
    return sorted(rows, key=lambda row: -row["count"])


def compare(before, after, min_count=3):
    """Full before/after diff as plain data (text and JSON render this)."""
    b_sum, a_sum = before.summary(), after.summary()
    common = set(before.endpoints) & set(after.endpoints)
    movers = [_mover(name, before, after) for name in common
              if max(before.endpoints[name]["count"],
                     after.endpoints[name]["count"]) >= min_count]
    movers = sorted((m for m in movers if m["impact"] >= 0.5 or m["flags"]),
                    key=lambda m: -m["impact"])
    new_eps = _rows(after, set(after.endpoints) - set(before.endpoints), min_count)
    gone_eps = _rows(before, set(before.endpoints) - set(after.endpoints), min_count)
    new_sigs = _rows(after, set(after.signatures) - set(before.signatures), min_count, True)
    gone_sigs = _rows(before, set(before.signatures) - set(after.signatures), min_count, True)
    classes = sorted(set(b_sum["status_classes"]) | set(a_sum["status_classes"]))
    class_delta = {cls: round((a_sum["status_classes"].get(cls, 0)
                               - b_sum["status_classes"].get(cls, 0)) * 100, 2)
                   for cls in classes}
    bad, good = [], []
    if not before.total or not after.total:
        verdict = "INSUFFICIENT DATA"
        bad.append("one window has no parseable requests")
    else:
        err_pp = (a_sum["err5_rate"] - b_sum["err5_rate"]) * 100.0
        if err_pp >= 0.5:
            bad.append("overall 5xx rate up %.2f pp" % err_pp)
        elif err_pp <= -0.5:
            good.append("overall 5xx rate down %.2f pp" % -err_pp)
        if a_sum["p95_ms"] and b_sum["p95_ms"]:
            ratio = a_sum["p95_ms"] / b_sum["p95_ms"]
            delta = a_sum["p95_ms"] - b_sum["p95_ms"]
            if ratio >= 1.25 and delta >= 50:
                bad.append("overall p95 latency up %.0f%%" % ((ratio - 1) * 100))
            elif ratio <= 0.8 and delta <= -50:
                good.append("overall p95 latency down %.0f%%" % ((1 - ratio) * 100))
        new_total = sum(row["count"] for row in new_sigs)
        if new_total >= max(5, after.total * 0.005):
            bad.append("%d requests hit brand-new error signatures" % new_total)
        gone_total = sum(row["count"] for row in gone_sigs)
        if gone_total >= max(5, before.total * 0.005):
            good.append("%d requests' worth of error signatures disappeared" % gone_total)
        verdict = ("MIXED" if bad and good else "REGRESSION" if bad
                   else "IMPROVEMENT" if good else "NO MATERIAL CHANGE")
    return {"verdict": verdict, "regressions": bad, "improvements": good,
            "before": b_sum, "after": a_sum, "status_class_delta_pp": class_delta,
            "movers": movers, "new_endpoints": new_eps, "gone_endpoints": gone_eps,
            "new_error_signatures": new_sigs, "gone_error_signatures": gone_sigs}
