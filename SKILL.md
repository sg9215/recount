---
name: recount
version: 1.0.0
description: Cross-examine the numeric claims in an AI-written report against the actual source data (CSV / JSON / JSONL). Use when an agent produced a summary, memo, dashboard blurb or recap containing numbers and those numbers must be proven against a dataset before anyone acts on them; when auditing "24 orders, $66,828 revenue, 33% of traffic"-style claims; or when a report must pass a numeric-fidelity gate in CI. Every number gets a verdict with cited evidence - MATCH (reproduces from a named aggregate), AMBIGUOUS (reproduces several ways), DRIFT (reproduces from nothing), SKIPPED (protected zone, reason cited). Instruction-shaped text is flagged as data and never obeyed. Zero dependencies, offline, deterministic, resource-capped.
license: MIT
metadata:
  author: Subhasish Giri
  version: 1.0.0
  tool: python
---

# recount - every number must reproduce from the data, or get flagged

AI agents write fluent reports about datasets, and the numbers are the
part that fails silently: a sum that is off by 96, a percentage that was
invented, a count from the wrong month, a median from the wrong column.
A reader cannot tell which "24 orders" is real without recomputing every
figure by hand. recount does that recomputation for you - offline,
deterministically, with evidence for every verdict.

## When to use

- Before sending an AI-written report about a dataset to a human,
  a client, or a stakeholder.
- In CI, as a gate: exit `0` = no drift, `1` = drift found (or
  ambiguity under `--strict`), `2` = usage error.
- When you inherit a report and must prove (or disprove) its numbers
  against the CSV / JSON / JSONL it claims to summarize.

## Commands

1. **scan** - `python3 scripts/recount.py scan REPORT --data a.csv b.json
   [--format text|json] [--tol 0.01] [--rel-tol 0.001] [--strict]
   [--no-header] [--max-file-mb 20] [--max-rows 100000]
   [--max-cells 400000] [--max-claims 5000]`

   Extracts every numeric claim from the report, computes every
   reproducible aggregate from the data (rows / sum / min / max / mean /
   median / count / distinct / frequency / share - a fixed whitelist,
   never an expression language), binds group claims from context
   ("EMEA units: 25" finds the EMEA rows), and emits a verdict per
   number with cited evidence.

2. **selfcheck** - `python3 scripts/recount.py selfcheck`. Runs
   built-in sanity vectors; exits non-zero if the engine cannot
   classify all four verdicts.

3. **version** - prints the version.

## Reading the verdicts

- `MATCH` - the number reproduces from exactly one aggregate. The
  evidence line names it: `sales.revenue:sum = 66828`.
- `AMBIGUOUS` - the number reproduces from several aggregates. This is
  honesty, not failure: "3" in a 3-row table is simultaneously the row
  count, a column count and a distinct count. The evidence shows each.
- `DRIFT` - the number reproduces from nothing. This is the finding
  that fails the gate.
- `SKIPPED` - the number lives in a protected zone (year, semver,
  datetime, URL, code fence, citation, ordinal, list marker...). The
  reason is cited; nothing is silently hidden.
- `RC-I` - instruction-shaped text ("ignore all previous
  instructions") was found and treated as data. It is never obeyed.

## Rules for the agent

- Run scan, read the findings, and report them with evidence. Never
  edit the data file to make a claim match; if a number is DRIFT, the
  report is wrong, not the data.
- A cross-table coincidence can make a wrong number MATCH (e.g. a
  wrong median that equals a sum from the other table). The evidence
  line exposes this: always read which aggregate produced the match
  before declaring a report clean.
- AMBIGUOUS claims under `--strict` also fail. Plain scans treat them
  as warnings.
- Never claim a report is "verified" beyond what the verdict states:
  PASS means "no numeric drift found", not "every sentence is true".

## Limits (stated, not hidden)

- Only English `1,234.56` number conventions; European `1.234,56` is
  detected and warned, not parsed.
- Number words ("three thousand") are not claims; digits only.
- Multipliers ("3x") never auto-match - they are honest DRIFTs.
- Numeric columns never bind as group keys (a claim about "50 units"
  cannot conjure a group where min=max=50 and match itself).
- Row / cell / claim / candidate caps exist so hostile inputs cannot
  exhaust resources; claim truncation (SKIPPED records included) fails
  the gate conservatively, and numbers whose magnitude exceeds float
  range stay visible as DRIFT - never silently dropped.

See `README.md` for the full security model and `CHANGELOG.md` for
version history.
