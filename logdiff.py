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

import argparse, collections, datetime, gzip, json, math, os, re, sys, urllib.parse

Record = collections.namedtuple("Record", "endpoint method status nbytes latency_ms ts")
COMBINED = re.compile(r'^\S+ \S+ \S+ \[([^\]]+)\] "(\S+) ([^" ]+)[^"]*" (\d{3}) (\S+)'
                      r'(?: "[^"]*" "[^"]*")?(?:\s+"?([\d.]+)"?)?\s*$')
# Identifier-looking segments: UUID, long hex, number, ISO date, or a long
# opaque token mixing letters and digits (session ids, signed slugs).
ID_SEG = re.compile(r"^([0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}|[0-9a-fA-F]{16,}|-?\d+(\.\d+)?|"
                    r"\d{4}-\d{2}-\d{2}|(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9._~+=-]{24,})$")
MAX_LINE, MAX_LATENCY_MS = 1_000_000, 3_600_000  # over-long line / unit-error guards


def _is_id(segment):
    return bool(ID_SEG.match(segment)) or "@" in segment


def normalize_path(raw):
    """Collapse /users/4815/orders/<hex> to /users/:id/orders/:id.

    Query values are dropped but query *keys* are kept (sorted), so
    /search?q and /search?page stay distinct without cardinality blow-up.
    """
    path, query = raw.strip(), ""
    if "://" in path:  # absolute-form request target from proxies
        parts = urllib.parse.urlsplit(path)
        path, query = parts.path or "/", parts.query
    path, _, inline_query = path.partition("?")
    query = query or inline_query
    path = re.sub(r"/+", "/", urllib.parse.unquote(path)).rstrip("/") or "/"
    segments = []
    for segment in path.split("/"):
        stem, dot, suffix = segment.rpartition(".")
        if dot and stem and suffix.isalpha() and len(suffix) <= 5 and _is_id(stem):
            segments.append(":id." + suffix)  # keep /files/:id.json recognisable
        else:
            segments.append(":id" if _is_id(segment) else segment)
    keys = sorted({pair.split("=", 1)[0] for pair in query.split("&") if pair})
    return "/".join(segments) + ("?" + ",".join(keys) if keys else "")


def parse_ts(value):
    """Best-effort epoch seconds from epoch, ISO 8601, or combined-log dates."""
    if isinstance(value, (int, float)): return value / 1000.0 if value > 1e12 else float(value)
    text = str(value or "").strip()
    if re.fullmatch(r"-?\d+(\.\d+)?", text): return parse_ts(float(text))
    try:
        parsed = datetime.datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        try:
            parsed = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    if parsed.tzinfo is None: parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.timestamp()


def _int(value, default):
    try: return int(value)
    except (TypeError, ValueError): return default


def _clean(method, path, status, nbytes, latency_ms, ts):
    """Validate raw fields into a Record, or None when unusable."""
    status, method = _int(status, -1), str(method or "").upper()
    if not (100 <= status <= 599) or not method.isalpha() or not path: return None
    if latency_ms is not None and not (0 <= latency_ms <= MAX_LATENCY_MS): latency_ms = None
    return Record(method + " " + normalize_path(str(path)), method, status,
                  max(0, _int(nbytes, 0)), latency_ms, ts)


def _trailing_latency(token):
    """Latency from a trailing combined-log field, in milliseconds.

    Nginx $request_time is decimal seconds ("0.123"), Apache %D is
    integer microseconds, hand-rolled formats often append integer ms.
    Token shape is the only signal: decimal means seconds, a large
    integer means microseconds, anything else is milliseconds.
    """
    if not token: return None
    value = float(token)
    return value * 1000.0 if "." in token else value / 1000.0 if value >= 10_000 else value


def parse_combined(line):
    """Parse one common/combined log line, or return None."""
    match = COMBINED.match(line)
    if not match: return None
    when, method, path, status, nbytes, latency = match.groups()
    return _clean(method, path, status, nbytes, _trailing_latency(latency), parse_ts(when))


_first = lambda obj, names: next((obj[n] for n in names if obj.get(n) is not None), None)


def _json_latency(obj):
    """Latency in ms across the key/unit conventions JSON loggers use.

    Explicit *_ms keys win, then nginx-style *_time seconds; a bare
    duration/latency is seconds when small, milliseconds when large,
    because loggers genuinely disagree and magnitude is the only clue.
    """
    pairs = [(n, 1.0) for n in ("latency_ms", "duration_ms", "response_time_ms",
                                "time_taken_ms", "elapsed_ms")]
    pairs += [(n, 1000.0) for n in ("request_time", "response_time")]
    for name, factor in pairs:
        if isinstance(obj.get(name), (int, float)): return float(obj[name]) * factor
    value = _first(obj, ("duration", "latency", "elapsed", "time_taken"))
    return (float(value) * 1000.0 if value <= 60 else float(value)
            ) if isinstance(value, (int, float)) else None


def parse_json(line):
    """Parse one JSON-lines log record, or return None."""
    try: obj = json.loads(line)
    except ValueError: return None
    if not isinstance(obj, dict): return None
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
    return parse_json(text) if text.startswith("{") else parse_combined(text) if text else None


def percentile(values, q):
    """Linear-interpolated percentile, or None when there is no data."""
    if not values: return None
    ordered, pos = sorted(values), (q / 100.0) * (len(values) - 1)
    low, high = math.floor(pos), math.ceil(pos)
    return ordered[low] + (ordered[high] - ordered[low]) * (pos - low)


class Window:
    """Aggregates for one side of the comparison (before or after)."""

    def __init__(self, label):
        self.label, self.warnings, self.latencies, self.endpoints = label, [], [], {}
        self.total = self.skipped = self.filtered = self.nbytes = 0
        self.status, self.signatures = collections.Counter(), collections.Counter()

    def add(self, record):
        self.total, self.nbytes = self.total + 1, self.nbytes + record.nbytes
        self.status[record.status] += 1
        ep = self.endpoints.setdefault(record.endpoint,
                                       {"count": 0, "err5": 0, "latencies": []})
        ep["count"], ep["err5"] = ep["count"] + 1, ep["err5"] + (record.status >= 500)
        if record.status >= 400: self.signatures[(record.endpoint, record.status)] += 1
        if record.latency_ms is not None:
            for samples in (self.latencies, ep["latencies"]):
                samples.append(record.latency_ms)

    def rate(self, count):
        return count / self.total if self.total else 0.0

    def summary(self):
        """Window-level numbers for the report header and JSON output."""
        share = lambda lo, hi: self.rate(sum(c for s, c in self.status.items() if lo <= s < hi))
        return {"label": self.label, "requests": self.total, "endpoints": len(self.endpoints),
                "skipped_lines": self.skipped, "filtered_lines": self.filtered,
                "warnings": self.warnings, "bytes": self.nbytes,
                "err5_rate": share(500, 600), "err4_rate": share(400, 500),
                "status_classes": {"%dxx" % d: v for d in range(1, 6)
                                   if (v := share(d * 100, d * 100 + 100))},
                "p50_ms": percentile(self.latencies, 50), "p95_ms": percentile(self.latencies, 95),
                "latency_samples": len(self.latencies)}


def load(path, ignore, split_ts=None):
    """Read a plain/.gz/stdin log into one Window, or two split at split_ts.

    A corrupt .gz mid-stream warns and keeps whatever was readable,
    instead of losing the whole comparison to one damaged tail.
    """
    before, after, unplaced = Window("before"), Window("after"), 0
    opener = gzip.open if path.endswith(".gz") else open
    stream = sys.stdin if path == "-" else opener(path, "rt", encoding="utf-8",
                                                   errors="replace")
    try:
        for line in stream:
            record = None if len(line) > MAX_LINE else parse_line(line)
            unplaceable = split_ts is not None and record is not None and record.ts is None
            window = after if (split_ts is not None and record is not None
                               and record.ts is not None and record.ts >= split_ts) else before
            unplaced += unplaceable
            if record is None or unplaceable:
                window.skipped += 1
            elif any(pattern.search(record.endpoint) for pattern in ignore):
                window.filtered += 1
            else:
                window.add(record)
    except (OSError, EOFError) as exc: before.warnings.append("%s: read stopped (%s)" % (path, exc))
    finally:
        if stream is not sys.stdin: stream.close()
    if unplaced: before.warnings.append("%d record(s) had no timestamp, skipped" % unplaced)
    return (before, after) if split_ts is not None else before


def _ep_view(window, name):
    """Per-endpoint numbers on one side; absent endpoints read as zero."""
    ep = window.endpoints.get(name)
    if ep is None: return {"count": 0, "share": 0.0, "err5_rate": 0.0, "p50_ms": None, "p95_ms": None}
    return {"count": ep["count"], "share": window.rate(ep["count"]),
            "err5_rate": ep["err5"] / ep["count"],
            "p50_ms": percentile(ep["latencies"], 50), "p95_ms": percentile(ep["latencies"], 95)}


def _mover(name, before, after):
    """Impact-ranked change for an endpoint present in both windows.

    Impact adds three explainable terms: traffic-share shift in
    percentage points; 5xx-rate shift weighted by sqrt(volume), so a
    busy endpoint breaking outranks a quiet one; and p95 movement in
    doublings, damped for low-volume endpoints where p95 is noise.
    """
    b, a = _ep_view(before, name), _ep_view(after, name)
    share_pp, err_pp = (a["share"] - b["share"]) * 100, (a["err5_rate"] - b["err5_rate"]) * 100
    ratio = a["p95_ms"] / b["p95_ms"] if a["p95_ms"] is not None and b["p95_ms"] else None
    p95_delta = a["p95_ms"] - b["p95_ms"] if ratio else 0.0
    impact = (abs(share_pp) + abs(a["err5_rate"] - b["err5_rate"])
              * math.sqrt(max(a["count"], b["count"])) * 2
              + (abs(math.log2(ratio)) * min(1.0, a["count"] / 100.0) * 4 if ratio else 0))
    checks = [(err_pp >= 1, "5xx up"), (err_pp <= -1, "5xx down"),
              (ratio and ratio >= 1.25 and p95_delta >= 20, "slower"),
              (ratio and ratio <= 0.8 and p95_delta <= -20, "faster"),
              (b["share"] and a["share"] / b["share"] >= 1.5 and share_pp >= 0.5, "traffic up"),
              (b["share"] and a["share"] / b["share"] <= 0.67 and share_pp <= -0.5, "traffic down")]
    flags = [label for hit, label in checks if hit]
    bad = any(f in flags for f in ("5xx up", "slower"))
    good = any(f in flags for f in ("5xx down", "faster"))
    return {"endpoint": name, "impact": round(impact, 2), "flags": flags,
            "direction": "bad" if bad else "good" if good else "neutral",
            "before": b, "after": a, "share_delta_pp": round(share_pp, 2),
            "err5_delta_pp": round(err_pp, 2), "p95_ratio": round(ratio, 2) if ratio else None}


def _rows(window, names, min_count, signature=False):
    """New/gone endpoint or error-signature rows, busiest first."""
    rows = [({"endpoint": item[0], "status": item[1], "count": window.signatures[item],
              "share": window.rate(window.signatures[item])} if signature
             else {"endpoint": item, **_ep_view(window, item)}) for item in names]
    return sorted((r for r in rows if r["count"] >= min_count), key=lambda r: -r["count"])


def compare(before, after, min_count=3):
    """Full before/after diff as plain data (text and JSON render this)."""
    b_sum, a_sum = before.summary(), after.summary()
    movers = [_mover(name, before, after) for name in set(before.endpoints) & set(after.endpoints)
              if max(before.endpoints[name]["count"], after.endpoints[name]["count"]) >= min_count]
    movers = sorted((m for m in movers if m["impact"] >= 0.5 or m["flags"]), key=lambda m: -m["impact"])
    new_eps, gone_eps = (_rows(after, set(after.endpoints) - set(before.endpoints), min_count),
                         _rows(before, set(before.endpoints) - set(after.endpoints), min_count))
    new_sigs, gone_sigs = (_rows(after, set(after.signatures) - set(before.signatures), min_count, True),
                           _rows(before, set(before.signatures) - set(after.signatures), min_count, True))
    class_delta = {c: round((a_sum["status_classes"].get(c, 0) - b_sum["status_classes"].get(c, 0)) * 100, 2)
                   for c in sorted(set(b_sum["status_classes"]) | set(a_sum["status_classes"]))}
    bad, good = [], []
    if not before.total or not after.total:
        verdict, bad = "INSUFFICIENT DATA", ["one window has no parseable requests"]
    else:
        err_pp = (a_sum["err5_rate"] - b_sum["err5_rate"]) * 100
        ratio = a_sum["p95_ms"] / b_sum["p95_ms"] if a_sum["p95_ms"] and b_sum["p95_ms"] else 1.0
        delta = (a_sum["p95_ms"] - b_sum["p95_ms"]) if ratio != 1.0 else 0.0
        new_total, gone_total = (sum(r["count"] for r in new_sigs),
                                 sum(r["count"] for r in gone_sigs))
        checks = [(err_pp >= 0.5, bad, "overall 5xx rate up %.2f pp" % err_pp),
                  (err_pp <= -0.5, good, "overall 5xx rate down %.2f pp" % -err_pp),
                  (ratio >= 1.25 and delta >= 50, bad, "overall p95 up %.0f%%" % ((ratio - 1) * 100)),
                  (ratio <= 0.8 and delta <= -50, good, "overall p95 down %.0f%%" % ((1 - ratio) * 100)),
                  (new_total >= max(5, after.total * 0.005), bad,
                   "%d requests hit brand-new error signatures" % new_total),
                  (gone_total >= max(5, before.total * 0.005), good,
                   "%d requests' worth of error signatures disappeared" % gone_total)]
        for hit, bucket, message in checks:
            if hit: bucket.append(message)
        verdict = ("MIXED" if bad and good else "REGRESSION" if bad
                   else "IMPROVEMENT" if good else "NO MATERIAL CHANGE")
    return {"verdict": verdict, "regressions": bad, "improvements": good,
            "before": b_sum, "after": a_sum, "status_class_delta_pp": class_delta,
            "movers": movers, "new_endpoints": new_eps, "gone_endpoints": gone_eps,
            "new_error_signatures": new_sigs, "gone_error_signatures": gone_sigs}


def _ms(value):
    return "-" if value is None else "%.0fms" % value


def render(result, top=10):
    """Human-readable diff report; --json emits the same data raw."""
    b, a = result["before"], result["after"]
    lines = (["VERDICT: " + result["verdict"]]
             + ["  ! " + m for m in result["regressions"]]
             + ["  + " + m for m in result["improvements"]])
    rows = [("requests", b["requests"], a["requests"]), ("endpoints", b["endpoints"], a["endpoints"]),
            ("5xx rate", "%.2f%%" % (b["err5_rate"] * 100), "%.2f%%" % (a["err5_rate"] * 100)),
            ("4xx rate", "%.2f%%" % (b["err4_rate"] * 100), "%.2f%%" % (a["err4_rate"] * 100)),
            ("p50 latency", _ms(b["p50_ms"]), _ms(a["p50_ms"])),
            ("p95 latency", _ms(b["p95_ms"]), _ms(a["p95_ms"])),
            ("skipped lines", b["skipped_lines"], a["skipped_lines"])]
    lines += ["", "%-22s%12s%12s" % ("", "before", "after")] + ["%-22s%12s%12s" % r for r in rows]
    mix = "  ".join("%s %+.2fpp" % item for item in result["status_class_delta_pp"].items())
    lines += ["status mix shift: " + (mix or "-"), "",
              "Top movers by impact (! bad, + good, ~ neutral)"]
    movers = result["movers"][:top]
    if not movers: lines.append("  (no material endpoint changes)")
    peak = max((m["impact"] for m in movers), default=1.0) or 1.0
    for m in movers:
        mark = {"bad": "!", "good": "+"}.get(m["direction"], "~")
        bar = "█" * max(1, round(12 * m["impact"] / peak))
        lines.append(" %s %-44s %-12s %5.1f" % (mark, m["endpoint"][:44], bar, m["impact"]))
        lines.append("     %d->%d req  share %+.2fpp  5xx %.2f%%->%.2f%%  p95 %s->%s  %s" % (
            m["before"]["count"], m["after"]["count"], m["share_delta_pp"],
            m["before"]["err5_rate"] * 100, m["after"]["err5_rate"] * 100,
            _ms(m["before"]["p95_ms"]), _ms(m["after"]["p95_ms"]), ", ".join(m["flags"])))
    sections = [("New endpoints", result["new_endpoints"], "+", False),
                ("Gone endpoints", result["gone_endpoints"], "-", False),
                ("New error signatures", result["new_error_signatures"], "!", True),
                ("Gone error signatures", result["gone_error_signatures"], "+", True)]
    for title, section_rows, sign, signature in sections:
        if not section_rows: continue
        lines += ["", title]
        for r in section_rows[:top]:
            lines.append("  %s %d %-42s %d req (%.2f%%)" % (sign, r["status"],
                         r["endpoint"][:42], r["count"], r["share"] * 100) if signature else
                         "  %s %-44s %d req (%.1f%%)  5xx %.2f%%  p95 %s" % (sign,
                         r["endpoint"][:44], r["count"], r["share"] * 100,
                         r["err5_rate"] * 100, _ms(r["p95_ms"])))
    lines += ["warning: " + w for w in b["warnings"] + a["warnings"]]
    return "\n".join(lines)


def main(argv=None):
    """CLI entry point. Exit 0 ok, 1 regression gate tripped, 2 bad input."""
    parser = argparse.ArgumentParser(prog="logdiff", description="Diff two access-log windows.")
    parser.add_argument("paths", nargs="*", help="before and after logs (.gz ok, - is stdin)")
    parser.add_argument("--split-at", help="one log file, split at this ISO/epoch timestamp")
    parser.add_argument("--json", action="store_true", help="emit the diff as JSON")
    parser.add_argument("--top", type=int, default=10, help="rows per section (default 10)")
    parser.add_argument("--min-count", type=int, default=3, help="ignore endpoints below this")
    parser.add_argument("--ignore", action="append", default=[], help="endpoint regex to drop")
    parser.add_argument("--demo", action="store_true", help="run on the bundled example logs")
    parser.add_argument("--fail-on-regression", action="store_true", help="exit 1 on regression")
    args = parser.parse_args(argv)
    if args.top < 1 or args.min_count < 1: parser.error("--top/--min-count must be positive")
    try: ignore = [re.compile(pattern) for pattern in args.ignore]
    except re.error as exc: parser.error("bad --ignore regex: %s" % exc)
    split_ts = parse_ts(args.split_at) if args.split_at else None
    if args.split_at and split_ts is None: parser.error("cannot parse --split-at timestamp")
    if ((args.demo and args.paths) or (split_ts is not None and len(args.paths) != 1)
            or (not args.demo and split_ts is None and len(args.paths) != 2)
            or args.paths.count("-") > 1):
        parser.error("give BEFORE and AFTER logs, or one log with --split-at, or --demo")
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "examples")
    paths = [os.path.join(here, name) for name in ("before.log", "after.log")] \
        if args.demo else args.paths
    try:
        if split_ts is not None:
            before, after = load(paths[0], ignore, split_ts)
        else:
            before, after = load(paths[0], ignore), load(paths[1], ignore)
    except OSError as exc:
        print("logdiff: %s" % exc, file=sys.stderr)
        return 2
    result = compare(before, after, args.min_count)
    print(json.dumps(result, indent=2) if args.json else render(result, args.top))
    return 1 if args.fail_on_regression and result["verdict"] in ("REGRESSION", "MIXED") else 0


if __name__ == "__main__": sys.exit(main())
