# Logdiff

**Code Olympics Winter Championship 2026 — Sprint discipline**
(300 lines, standard library only.)

## The problem

After a deploy, the on-call question is never "summarise this log".
It is: **"What changed?"**

Logdiff compares two windows of access logs — before and after a
deploy, yesterday vs. today, canary vs. stable — and answers with a
ranked diff: which endpoints appeared or vanished, which error
signatures are new, where latency regressed, and how the status-code
mix shifted. Movers are ranked by impact, not by raw volume, so a
small endpoint that started returning 500s outranks a huge endpoint
that merely got 2% more traffic.

## Planned usage

```sh
python3 logdiff.py before.log after.log
python3 logdiff.py before.log.gz after.log.gz --json
python3 logdiff.py access.log --split-at 2026-12-19T02:00:00Z
python3 logdiff.py --demo
```

Python 3, standard library only, no installation step.

## Status

Being built during the contest window
(18 Dec 2026 18:00 UTC – 21 Dec 2026 18:00 UTC), one feature per
commit: parsing, aggregation, comparison, reporting, hardening, tests.
