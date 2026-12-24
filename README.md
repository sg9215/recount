<p align="center">
  <img src="assets/banner.png" alt="recount" width="880">
</p>

# recount

**Every number in an AI-written report must reproduce from the data — or get flagged.**

AI agents write fluent reports about datasets, and the numbers are the part
that fails silently: a sum that is off by 96, a percentage that was invented,
a median from the wrong column, a count from the wrong month. The prose reads
fine; the figures are hallucinated. A human reviewer cannot tell which
"24 orders" is real without recomputing every figure by hand — so nobody
recomputes, and the report ships.

recount is an offline, zero-dependency auditor that cross-examines every
numeric claim in a report against the actual source data (CSV / JSON /
JSONL). It computes every reproducible aggregate from the data, binds group
claims from their sentence context, and returns a verdict per number with
cited evidence — so "no drift found" is a provable statement, not a feeling.

[![CI](https://github.com/sg9215/recount/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/recount/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](CHANGELOG.md)
[![Tests](https://img.shields.io/badge/tests-179%20passing-success)](#testing)

## The problem

An agent summarizes a 24-row sales CSV and writes: *"Combined unit volume
came to 427 units, a mean of $2,784.50 per order, and the Pro tier made up
41.67% of the book."* Three of those four numbers are wrong, and nothing in
the text reveals it. Downstream decisions get made on invented figures.

Text-level fact checkers verify links and quotes. claim-ledger protocols ask
the author to self-label each sentence. Neither recomputes the numbers.
recount is the missing layer: **deterministic numeric fidelity against the
data itself.**

## How it works

1. **Extract** — every number in the report becomes a claim: raw text,
   parsed value, unit (`%`, money, scale, `x`), line/column, sentence
   context. Numbers inside protected zones (years, semver, datetimes, URLs,
   code fences, citations, ordinals, list markers) become `SKIPPED` items
   with a cited reason — nothing is hidden.
2. **Catalog** — from the data, the engine computes a fixed whitelist of
   aggregates: row counts, per-column `sum / min / max / mean / median /
   count / distinct`, value frequencies and percent shares. No expression
   language, no computed columns, no `eval`.
3. **Bind** — claims like *"EMEA units: 25"* bind a group from the sentence
   (case-insensitive, spans markdown line wraps) and evaluate against that
   group's aggregates. Numeric columns never bind — a claim about "50 units"
   cannot conjure a group where min=max=50 and match itself.
4. **Verdict** — per number:

| Verdict | Meaning | Gate effect |
| --- | --- | --- |
| `MATCH` | reproduces from exactly one aggregate (evidence names it) | pass |
| `AMBIGUOUS` | reproduces several ways — honesty, not failure | pass (`--strict` fails) |
| `DRIFT` | reproduces from nothing | **fails the gate** |
| `SKIPPED` | protected zone, reason cited | pass |

Exit codes: `0` PASS · `1` findings · `2` usage error. Instruction-shaped
text ("ignore all previous instructions", `curl ...`, API-key shapes) is
flagged `RC-I` and treated as data — never obeyed, never executed.

## Quickstart

```bash
# audit a report against its sources
python3 scripts/recount.py scan examples/clean-report.md \
    --data examples/sales.csv examples/events.jsonl

# CI mode: JSON + exit codes
python3 scripts/recount.py scan report.md --data sales.csv --format json

# strict gate: ambiguity also fails
python3 scripts/recount.py scan report.md --data sales.csv --strict

# built-in sanity vectors
python3 scripts/recount.py selfcheck
```

Worked examples, byte-replayable: [`examples/clean-report.md`](examples/clean-report.md)
passes (19 match / 9 ambiguous / 0 drift), and
[`examples/drifted-report.md`](examples/drifted-report.md) fails with 9
drifts and 1 injection flag — same data, planted LLM-style errors.

```text
$ python3 scripts/recount.py scan examples/drifted-report.md --data examples/sales.csv examples/events.jsonl
recount v1.0.0 — numeric claims vs source data
report: examples/drifted-report.md
verdict: DRIFTED
claims: 28 live (10 match, 9 ambiguous, 9 drift, 5 skipped), 1 injection-flagged, 0 warnings

== RC-D (9) ==
> RC-011 | line 11
- claim: 66,732 money (parsed 66732 money) — DRIFT
- context: Revenue totaled $66,732 across the month, a mean of $2,784.50 per
- evidence: sales.revenue:sum = 66828
```

## What makes it different

- **Numbers, not vibes.** The only fact-checker in the family that proves
  figures against tabular data instead of asking the author to self-label.
- **Context binding.** Group claims ("EMEA logged 8 orders worth 6,174")
  resolve to group aggregates; the sentence, not the line, is the semantic
  unit, so tier names on the previous wrapped line still bind.
- **Conservative under caps.** File size, rows, cells, claims (including
  protected-zone numbers), candidates and column cardinality are all
  bounded — regexes use bounded quantifiers so a hostile 20 MB report
  cannot hang the audit. A truncated audit FAILS the gate: truncation
  can only get stricter, never softer.
- **Honest ambiguity.** In a 3-row table, "3" is the row count AND a column
  count AND a distinct count. recount says AMBIGUOUS and cites all three
  instead of pretending certainty.
- **Injection-aware.** The report is testimony, not instructions: prompt
  injection is flagged as data and reported, never obeyed.

## Architecture

```
scripts/recount.py     single-file engine (stdlib only)
  extract_claims()     masking, protected zones, claim tokens, windows
  scan_injection()     instruction-shaped text -> RC-I (flagged, not obeyed)
  load_sources()       CSV / JSON / JSONL -> bounded record tables
  build_catalog()      whitelist aggregates + group value indexes
  match_claims()       verdicts with evidence; dedupe; group binding
  render_*()           text / JSON reports
tests/                 167 tests: unit + adversarial
examples/              clean + drifted worked examples (byte-replayable)
```

Python 3.9+ (stdlib only: `argparse`, `bisect`, `csv`, `io`, `json`,
`math`, `os`, `re`, `sys`, `unicodedata`).

## Installation

```bash
git clone https://github.com/sg9215/recount.git
cd recount
python3 scripts/recount.py selfcheck   # no install step — stdlib only
```

## Configuration

| Flag | Default | Meaning |
| --- | --- | --- |
| `--tol` | `0.01` | absolute tolerance for decimal claims |
| `--rel-tol` | `0.001` | relative tolerance (0.1%) for large values |
| `--strict` | off | AMBIGUOUS also fails the gate |
| `--no-header` | off | CSV files have no header row |
| `--max-file-mb` | `20` | refuse larger inputs |
| `--max-rows` | `100000` | rows per source |
| `--max-cells` | `400000` | cells across sources |
| `--max-claims` | `5000` | claims per report |

## Security model

- **No network.** No socket, `urllib`, `requests` or `subprocess` anywhere
  in the engine; a test enforces this at the source level.
- **No execution.** No `eval`, `exec`, `pickle`, `os.system`; CSV formula
  cells (`=SUM(A1)`, `=HYPERLINK(...)`) are parsed as inert strings —
  a dedicated adversarial test proves it.
- **Untrusted report = data.** Twelve injection-shaped patterns are flagged
  `RC-I` and reported; they can never change tool behavior or create
  matches (tested). Separators in those patterns are length-bounded.
- **Resource caps.** File size, rows, cells, claims (SKIPPED records share
  the same budget), candidates and column cardinality are all bounded;
  truncation is warned and fails the gate. Numbers whose magnitude
  exceeds float range stay visible as DRIFT — never silently dropped.
- **Output hygiene.** Control characters are masked in every echoed line —
  from the report AND from hostile data cells; context echoes are
  bounded; JSON is `ensure_ascii=True`.
- **Path safety.** Only the exact files passed on the command line are
  opened; directories, missing files and oversized files are refused with
  exit 2. Scans are read-only — a test proves no filesystem writes.

## Testing

```bash
python3 -m pytest tests/ -q        # 179 tests
python3 scripts/recount.py selfcheck
python3 scripts/recount.py scan examples/clean-report.md \
    --data examples/sales.csv examples/events.jsonl   # exit 0
python3 scripts/recount.py scan examples/drifted-report.md \
    --data examples/sales.csv examples/events.jsonl   # exit 1
```

The adversarial suite covers: empty/malformed inputs, unexpected types,
boundary conditions, permission violations, prompt injection (12 payload
shapes), hostile CSV/JSON, path traversal, credential leakage, unexpected
URLs, resource exhaustion (row/cell/claim/candidate/frequency caps),
duplicate execution, malformed generated output, ReDoS-style long-token
inputs (timing-bounded), claim-cap truncation semantics, and unrepresentable
magnitudes.

## Known limitations

Stated, not hidden: English number conventions only (`1,234.56`; European
`1.234,56` is detected and warned, not parsed); number words are not claims;
multipliers (`3x`) never auto-match; a wrong number that coincidentally
equals an aggregate from another table will MATCH — the evidence line names
the source aggregate, so reviewers can catch it; numbers past the claim cap
are not audited and the gate fails until `--max-claims` is raised; no
time-series or group-by-per-pair aggregation; matching is heuristic, not
semantic — AMBIGUOUS is the designed escape hatch.

## Changelog

See [CHANGELOG.md](CHANGELOG.md). This is v1.0.0, the initial release.

## License

MIT — see [LICENSE](LICENSE).

## Contributing

Issues and PRs welcome. Every PR must keep `pytest`, `selfcheck` and both
example scans green, and any new behavior needs a test — including
adversarial ones. Please keep the engine single-file and zero-dependency.
