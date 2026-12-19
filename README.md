# Logdiff

**Code Olympics Winter Championship 2026 — Sprint discipline**
(300 lines, standard library only; this entry is 283 counted lines.)

## The problem

After a deploy, the on-call question is never "summarise this log".
It is: **"What changed?"**

Logdiff compares two windows of access logs — before and after a
deploy, yesterday vs. today, canary vs. stable — and answers with a
ranked diff: which endpoints appeared or vanished, which error
signatures are new, where latency regressed, and how the status-code
mix shifted. Movers are ranked by impact, not raw volume, so a small
endpoint that started returning 502s outranks a huge endpoint that
merely got a few percent more traffic.

A single-log summariser cannot answer this: it has no baseline, so
"p95 is 950ms" and "5xx is 18%" carry no signal about whether the
deploy caused them. The diff is the product.

## See it

Short demo video: [`demo.mp4`](demo.mp4) (11 seconds), or run it:

```sh
python3 logdiff.py --demo
```

Output on the bundled example logs (`examples/before.log`,
`examples/after.log` — a deploy where checkout broke, search got
busier and slower, products got faster, a legacy endpoint was
removed and a recommendations endpoint appeared):

```text
VERDICT: REGRESSION
  ! overall 5xx rate up 1.65 pp
  ! overall p95 up 137%
  ! 27 requests hit brand-new error signatures

                            before       after
requests                      1215        1340
endpoints                        9           9
5xx rate                     0.74%       2.39%
4xx rate                     2.88%       4.48%
p50 latency                   85ms        82ms
p95 latency                  275ms       651ms
skipped lines                    0           2
status mix shift: 2xx -3.24pp  4xx +1.60pp  5xx +1.65pp

Top movers by impact (! bad, + good, ~ neutral)
 ! POST /api/checkout                           ████████████  10.4
     120->130 req  share -0.18pp  5xx 1.67%->18.46%  p95 314ms->950ms  5xx up, slower
 ! GET /api/search?page,q                       ████████       6.9
     150->230 req  share +4.82pp  5xx 0.00%->1.30%  p95 187ms->251ms  5xx up, slower
 + GET /api/products/:id                        ██████         5.2
     200->190 req  share -2.28pp  5xx 1.00%->0.00%  p95 153ms->97ms  5xx down, faster
 ~ GET /                                        █████          4.4
     300->280 req  share -3.80pp  5xx 0.00%->0.00%  p95 81ms->90ms  
 ~ GET /wp-login.php                            ███            2.2
     15->42 req  share +1.90pp  5xx 0.00%->0.00%  p95 10ms->11ms  traffic up
 ~ GET /api/users/:id                           ██             1.4
     250->260 req  share -1.17pp  5xx 1.20%->1.15%  p95 115ms->119ms  
 ~ GET /health                                  █              0.8
     100->100 req  share -0.77pp  5xx 0.00%->0.00%  p95 7ms->7ms  

New endpoints
  + GET /api/recommendations                     90 req (6.7%)  5xx 2.22%  p95 184ms

Gone endpoints
  - GET /api/legacy/report                       60 req (4.9%)  5xx 3.33%  p95 433ms

New error signatures
  ! 502 POST /api/checkout                         24 req (1.79%)
  ! 500 GET /api/search?page,q                     3 req (0.22%)
```


## Usage

Python 3, standard library only, no installation step.

```sh
# Two windows (plain or .gz; "-" reads stdin for one side)
python3 logdiff.py before.log after.log
python3 logdiff.py before.log.gz after.log.gz --json

# One file, split at the deploy moment (ISO 8601 or epoch)
python3 logdiff.py access.log --split-at 2026-12-19T02:00:00Z

# Drop health checks and other noise; show more rows
python3 logdiff.py before.log after.log --ignore '/health' --top 20

# CI gate: exit 1 when the verdict is REGRESSION or MIXED
python3 logdiff.py before.log after.log --fail-on-regression
```

Exit codes: `0` ok, `1` regression gate tripped, `2` bad input
(missing file, bad flags) with a one-line error, never a traceback.

## Input formats

Auto-detected per line, so mixed files parse:

- **Apache/Nginx common and combined** logs, with an optional
  trailing latency field. Unit is inferred from token shape:
  decimal = seconds (nginx `$request_time`), large integer =
  microseconds (Apache `%D`), small integer = milliseconds.
- **JSON lines** with any of the usual key spellings
  (`method`/`verb`, `path`/`uri`/`url`/`request_uri`, `status`/
  `status_code`/`code`, `bytes`/`body_bytes_sent`/…, timestamps as
  epoch s/ms or ISO 8601). Latency: explicit `*_ms` keys win, then
  `request_time`/`response_time` seconds, then a bare
  `duration`/`latency` read as seconds when small, ms when large —
  loggers genuinely disagree, and magnitude is the only clue.

Endpoints are normalised before comparison: numeric, UUID, long-hex,
date and long opaque-token path segments collapse to `:id`
(`/users/4815` → `/users/:id`, `/files/123.json` → `/files/:id.json`),
and query values are dropped while query *keys* are kept
(`/search?page,q`), so cardinality stays bounded without merging
genuinely different routes.

Bad input never crashes the run: truncated lines, garbage, binary
junk, empty files and over-long lines are skipped and counted in the
report; a corrupt `.gz` warns and compares whatever was readable
before the damage.

## How ranking and the verdict work

Each endpoint present in both windows gets an **impact score** with
three explainable terms:

1. traffic-share shift, in percentage points;
2. 5xx-rate shift × √volume × 2 — a busy endpoint breaking outranks
   a quiet one, but volume alone does not dominate;
3. p95 movement in doublings × 4, damped below 100 requests where
   p95 is mostly noise.

Flags (`5xx up`, `slower`, `traffic up`, …) use materiality
thresholds (e.g. p95 must move ≥25% *and* ≥20ms), and endpoints
below `--min-count` requests (default 3) are ignored as noise.

The **verdict** (`REGRESSION` / `IMPROVEMENT` / `MIXED` /
`NO MATERIAL CHANGE` / `INSUFFICIENT DATA`) fires on overall 5xx
rate moving ≥0.5pp, overall p95 moving ≥25% and ≥50ms, or
brand-new / vanished error signatures covering a material share of
requests. Every reason is printed under the verdict, so the call is
auditable rather than a black box.

## Design decisions

- **One file, standard library only.** A judge (or an on-call at
  3am) runs `python3 logdiff.py` on a clean machine; nothing to
  install, nothing to build.
- **Streaming aggregation.** Lines are parsed and folded into
  per-endpoint counters one at a time; the only per-request data
  kept is latency samples (needed for exact percentiles). Memory
  grows with distinct endpoints, not with log size.
- **Exact percentiles over sketches.** At access-log scale, keeping
  latency samples is cheap and removes a whole class of "is that
  p95 real?" doubt. A reservoir would be the next step for
  multi-gigabyte windows.
- **Heuristics are documented, not hidden.** Latency-unit inference
  and id-segment detection will occasionally guess wrong; the rules
  are stated above and in code comments so a surprising result can
  be traced to a specific rule.
- **JSON is the same diff, raw.** `--json` emits exactly the data
  the text report renders, for piping into other tooling.

Known limits: no log-format customisation beyond the conventions
above (a bespoke format with latency in the middle will parse
without latency); timestamps are only used for `--split-at`, so
windows are whatever files you hand it; user-agent/referrer
breakdowns are out of scope for the line budget.

## Tests and line count

```sh
python3 -m unittest discover -s tests   # 28 tests
python3 sprint_count.py                 # official counter: 283 / 300
```

Tests cover parsing (combined, common, JSON variants, latency
units), normalisation, comparison ranking and verdicts, and hostile
input: garbage, truncated lines, corrupt gzip, empty files,
over-long lines, mixed formats, stdin, and bad CLI arguments.

`sprint_count.py` is the organisers' official counter, vendored
unchanged; it excludes itself and the test suite.

## AI use (R7)

Built with Muse (Meta AI) as the coding assistant: Di chose the
problem (comparing log windows around a deploy, from running his
own monitored servers), set the constraints, and reviewed the
result; Muse wrote the code, tests and this README inside the
contest window, one feature per commit. The design is deliberately
small enough to explain end to end: parse → aggregate → compare →
render, each a single function or class in one file.
