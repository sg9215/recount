# Changelog

All notable changes to recount are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
adheres to [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-24

### Added

- `scan` command: cross-examines numeric claims in a Markdown/text report
  against CSV / JSON / JSONL source data, with `text` and `json` output
  and PASS / DRIFTED verdicts driven by exit codes 0 / 1 / 2.
- Claim extraction with protected-zone masking and cited skip reasons:
  fenced code, inline code, URLs, emails, datetimes, times, semver,
  years, ordinals, citations, list markers, section numbers. Every
  number inside a protected zone produces a cited SKIPPED record —
  nothing is hidden.
- Unit handling: percents, currency prefixes/suffixes, scale words
  (million/billion/...) and letters (K/M/B), x-multipliers (never
  auto-match, honest DRIFT).
- Aggregate catalog with a fixed whitelist of operations: rows, count,
  sum, min, max, mean, median, distinct, value frequency, percent
  share. No expression language, no eval.
- Context binding: sentence-window group candidates from string-column
  values, case-insensitive, spanning markdown line wraps; semantic
  dedupe of group rows vs base frequency; numeric columns never bind
  as group keys.
- Verdicts MATCH / AMBIGUOUS / DRIFT / SKIPPED with cited evidence per
  number; `--strict` fails the gate on ambiguity.
- Resource caps on file size, rows, cells, claims (the budget is shared
  with protected-zone SKIPPED records), candidates and column
  cardinality; truncation warnings; a truncated audit fails the gate
  conservatively — truncation can never soften the verdict.
- Numbers whose magnitude exceeds float range stay visible as claims
  with verdict DRIFT and a cited explanation — never silently dropped.
- Injection screening: twelve instruction-shaped patterns flagged RC-I,
  treated as data, never obeyed (separators length-bounded).
- Output hygiene on both surfaces: control characters masked in echoed
  report lines and in evidence quoted from hostile data cells.
- `selfcheck` command: built-in sanity vectors covering all four
  verdict classes and the exit-code contract.
- 179 tests: unit coverage (extraction, catalog, matching, CLI) and an
  adversarial suite (injection payloads, hostile data, caps and
  truncation semantics, ReDoS-style timing bounds, idempotence,
  no-network/no-exec source checks).
- Worked examples: `examples/clean-report.md` (PASS) and
  `examples/drifted-report.md` (9 drifts + 1 injection flag), both
  byte-replayable against `sales.csv` and `events.jsonl`.
