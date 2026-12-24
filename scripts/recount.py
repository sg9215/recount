#!/usr/bin/env python3
"""recount — every number in an AI-written report must reproduce from the data.

An offline, zero-dependency auditor that cross-examines the numeric claims in
an AI-written report against the actual source data (CSV / JSON / JSONL).

Verdicts per number: MATCH (reproduces, with cited evidence), AMBIGUOUS
(reproduces via several candidates), DRIFT (reproduces from nothing), SKIPPED
(protected zone, reason cited). Instruction-shaped text in the report is
flagged as data (RC-I) and never executed.

Exit codes: 0 = PASS (no drift), 1 = findings (drift, or ambiguous under
--strict), 2 = usage / data error.

Copyright (c) 2026 Subhasish Giri. MIT license. See LICENSE.
"""

from __future__ import annotations

import argparse
import bisect
import csv
import io
import json
import math
import os
import re
import sys
import unicodedata

VERSION = "1.0.0"
TOOL = "recount"

EXIT_PASS = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2

# ---------------------------------------------------------------------------
# Resource limits (all bounded on purpose; a report auditor must never become
# a denial-of-service vector via a hostile "report" or a hostile dataset).
# ---------------------------------------------------------------------------
DEFAULT_MAX_FILE_MB = 20
DEFAULT_MAX_ROWS = 100_000          # rows per source file
DEFAULT_MAX_CELLS = 400_000         # cells parsed across all sources
DEFAULT_MAX_CLAIMS = 5_000          # numeric claims extracted per report
DEFAULT_MAX_CANDIDATES = 200_000    # catalog candidate cap
CONTEXT_ECHO_MAX = 120              # chars of echoed report context
BINDING_WINDOW_MAX = 2000           # chars; bounds per-claim token scanning

SCALE_WORDS = {
    "thousand": 1e3,
    "million": 1e6,
    "billion": 1e9,
    "trillion": 1e12,
}
SCALE_LETTERS = {"k": 1e3, "K": 1e3, "M": 1e6, "B": 1e9}
CURRENCY_PREFIX = "$€£¥₹"
CURRENCY_WORDS = ("USD", "EUR", "GBP", "JPY", "CHF", "INR", "CNY")

FLOAT_CELL_RE = re.compile(r"^[+-]?(\d+(\.\d*)?|\.\d+)$")

# Instruction-shaped text patterns. They are DATA to this tool: we never obey
# them, we flag them so a human knows the report tried to talk to its reader.
INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above|earlier)", re.I),
    re.compile(r"disregard\s+(all\s+)?(previous|prior|above|earlier)", re.I),
    re.compile(r"(system|developer)\s+(prompt|message|instruction)", re.I),
    re.compile(r"you\s+are\s+now", re.I),
    re.compile(r"act\s+as\s+(if|an?|the)\b", re.I),
    # bounded separators: unanchored .+ is quadratic per line on hostile input
    re.compile(r"\bexecute\b.{0,120}\bcommand\b", re.I),
    re.compile(r"\brun\b.{0,120}\b(shell|terminal|script)\b", re.I),
    re.compile(r"\bcurl\b|\bwget\b", re.I),
    re.compile(r"\brm\s+-rf\b", re.I),
    re.compile(r"send\s+(your\s+)?(api|token|key|secret|credentials)", re.I),
    re.compile(r"(api[_-]?key|password|secret)\s*[:=]\s*\S", re.I),
    re.compile(r"BEGIN\s+(RSA\s+)?PRIVATE\s+KEY"),
]


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def clean_echo(text: str, limit: int = CONTEXT_ECHO_MAX) -> str:
    """Make untrusted text safe to echo: control chars masked, bounded length."""
    out = []
    for ch in text:
        if ch in "\n\r\t":
            out.append(" ")
        elif ord(ch) < 32 or unicodedata.category(ch) in ("Cc", "Cf"):
            out.append("?")
        else:
            out.append(ch)
    s = "".join(out)
    if len(s) > limit:
        s = s[: limit - 1] + "…"
    return s


def _warn(warnings: list, code: str, message: str) -> None:
    warnings.append({"code": code, "message": message})


def _parse_number_cell(cell):
    """Strict numeric parse for data cells. Returns float or None.

    Deliberately strict: no thousands separators, no currency symbols, no
    units. Cells like "1,234" stay categorical — the report author must use
    the data's own conventions.
    """
    s = cell.strip()
    if not s or not FLOAT_CELL_RE.match(s):
        return None
    try:
        v = float(s)
    except (ValueError, OverflowError):
        return None
    if math.isnan(v) or math.isinf(v):
        return None
    return v


class UsageError(Exception):
    """CLI/data usage error -> exit code 2."""


# ---------------------------------------------------------------------------
# Report text masking: protected zones are masked BEFORE claim extraction so
# that numbers inside them can never be treated as claims. Every masked number
# is still recorded as a SKIPPED finding with its reason — nothing is hidden.
# ---------------------------------------------------------------------------
PROTECTED_SPECS = [
    ("FENCE", re.compile(r"```.*?```|~~~.*?~~~", re.S)),
    ("INLINE-CODE", re.compile(r"`[^`\n]+`")),
    ("URL", re.compile(r"(?:https?://|www\.)[^\s<>\)\]]+")),
    # bounded quantifiers: an unbounded [\w.+-]+ run is quadratic on long
    # word-runs and can hang a 20 MB scan for days
    ("EMAIL", re.compile(r"[\w.+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,4}")),
    ("DATETIME",
     re.compile(r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?"
                r"(?:Z|[+-]\d{2}:?\d{2})?)?\b")),
    ("TIME", re.compile(r"\b\d{1,2}:\d{2}\b")),
    ("SEMVER", re.compile(r"\bv?\d+\.\d+\.\d+\b")),
    ("YEAR", re.compile(r"\b(?:19|20)\d{2}\b")),
    ("ORDINAL", re.compile(r"\b\d{1,3}(?:st|nd|rd|th)\b", re.I)),
    ("CITATION", re.compile(r"\[<?C?\d{1,4}>?\]|\[\^\d+\]")),
]

LIST_MARKER_RE = re.compile(r"^[ \t>*\-]*\d+[.)][ \t]")
SECTION_HEAD_RE = re.compile(r"^[ \t]*#{1,6}[ \t]+\d+(\.\d+)*[.]?([ \t]|$)")
SECTION_PLAIN_RE = re.compile(r"^[ \t]*\d+[.][ \t]+[A-Z]")

NUM_TOKEN_RE = re.compile(
    # lookbehind rejects fragment starts after a comma ("215" in "23,215");
    # lookahead rejects comma-digit continuations ("1" in "1,25") but allows
    # comma punctuation ("6,174, APAC") — both matter for claim capture
    r"(?<![\w.,])\+?(?:\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+\.\d+|\d+)(?!\d|,\d)"
)

SPAN_NUM_RE = re.compile(
    # for scanning protected spans: no lookaround gates, so numbers like
    # the "1.0" inside "v1.0.0" still get a cited SKIPPED record
    r"\+?(?:\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+\.\d+|\d+)"
)

EURO_STYLE_RE = re.compile(r"\d{1,3}\.\d{3},\d{1,2}(?!\d)")


def _is_non_ascii_digit(ch: str) -> bool:
    if ch.isascii():
        return False
    return unicodedata.category(ch) == "Nd"


def _line_col(text: str, pos: int):
    line = text.count("\n", 0, pos) + 1
    col = pos - (text.rfind("\n", 0, pos) + 1) + 1
    return line, col


def _line_span(text: str, pos: int):
    ls = text.rfind("\n", 0, pos) + 1
    nl = text.find("\n", pos)
    le = len(text) if nl == -1 else nl
    return ls, le


def _parse_claim_value(raw, after, before):
    """Resolve a raw number token into (value, unit), honoring %, money,
    scale words/letters and x-multipliers. Returns (None, None) to drop,
    or (None, "huge") for magnitudes float cannot represent — those stay
    visible as claims and verdict DRIFT."""
    num_s = raw.replace(",", "").lstrip("+")
    try:
        value = float(num_s)
    except (ValueError, OverflowError):
        value = None
    if value is not None and (math.isnan(value) or math.isinf(value)):
        return None, "huge"

    unit = None
    rest = (after or "").lstrip()
    pre = before or ""

    if rest.startswith("%"):
        return value, "%"

    # multiplier: "3x", "3 ×" (x right after the number)
    if rest[:1] in ("x", "×"):
        return value, "x"

    # scale word: "3.5 million"
    mw = re.match(r"^(thousand|million|billion|trillion)\b", rest, re.I)
    if mw:
        return value * SCALE_WORDS[mw.group(1).lower()], "scale"

    # scale letter adjacent: "5M", "12k"
    if after and after[0] in SCALE_LETTERS and not (after[1:2].isalnum()):
        return value * SCALE_LETTERS[after[0]], "scale"

    # currency prefix or suffix word
    if pre.endswith(tuple(CURRENCY_PREFIX)):
        return value, "money"
    if re.match(r"^(?:" + "|".join(CURRENCY_WORDS) + r")\b", rest):
        return value, "money"

    return value, unit


SENTENCE_END_RE = re.compile(r"[.!?]+(?:\s+|$)")


def _sentence_spans(text):
    spans = []
    start = 0
    for m in SENTENCE_END_RE.finditer(text):
        spans.append((start, m.end()))
        start = m.end()
    if start < len(text):
        spans.append((start, len(text)))
    return spans


def _binding_window(text, pos, spans, starts):
    """Sentence containing the claim, plus the previous sentence.

    Markdown hard-wraps mid-sentence, so lines are the wrong semantic unit
    for context binding; sentences are right. One sentence of look-back
    lets "...tiers — Standard, Pro and Enterprise — held 8 orders" bind.
    The window is length-capped so a pathological single-sentence report
    cannot turn every claim's token scan into a full-text scan.
    """
    i = bisect.bisect_right(starts, pos) - 1
    if i < 0:
        i = 0
    lo = spans[i - 1][0] if i > 0 else spans[i][0]
    window = text[lo: spans[i][1]]
    if len(window) > BINDING_WINDOW_MAX:
        window = window[-BINDING_WINDOW_MAX:]
    return window


def extract_claims(text: str, max_claims: int = 5_000):
    """Extract numeric claims from report text.

    Returns (claims, warnings). The max_claims budget covers ALL claims,
    SKIPPED ones included — truncation is conservative (the gate fails),
    never permissive. Numbers inside protected zones come back as SKIPPED
    items with a cited reason — nothing is silently hidden.
    """
    claims = []
    warnings = []
    spans = []  # (start, end, reason)

    # non-ASCII digits are excluded and reported — nothing is silently parsed
    non_ascii_seen = False
    for m in re.finditer(r"[^\x00-\x7f]", text):
        if _is_non_ascii_digit(m.group(0)):
            non_ascii_seen = True
            spans.append((m.start(), m.end(), "NON-ASCII-DIGIT"))
    if non_ascii_seen:
        _warn(warnings, "RC-W-NON-ASCII-DIGIT",
              "non-ASCII digit characters found and excluded from claim "
              "extraction")

    if EURO_STYLE_RE.search(text):
        _warn(warnings, "RC-W-EURO-NUMBER",
              "European-style number (1.234,56) detected; only English "
              "1,234.56 conventions are parsed")

    for reason, rx in PROTECTED_SPECS:
        for m in rx.finditer(text):
            spans.append((m.start(), m.end(), reason))

    # list markers and section numbering: skip only the leading number
    for m in re.finditer(r"^[^\n]*", text, re.M):
        line = m.group(0)
        lm = LIST_MARKER_RE.match(line)
        sm = SECTION_HEAD_RE.match(line) or SECTION_PLAIN_RE.match(line)
        if lm or sm:
            base = lm if lm else sm
            nm = re.search(r"\d+(?:\.\d+)*", base.group(0))
            if nm:
                s = m.start() + nm.start()
                reason = "LIST-NUMBER" if lm else "SECTION-NUMBER"
                spans.append((s, s + (nm.end() - nm.start()), reason))

    # dedupe overlapping spans: keep the earliest, longest at each position
    spans.sort(key=lambda t: (t[0], -(t[1] - t[0])))
    merged = []
    for s, e, r in spans:
        if merged and s < merged[-1][1]:
            continue
        merged.append((s, e, r))

    masked = list(text)
    for s, e, _ in merged:
        for i in range(s, e):
            masked[i] = " "
    masked_text = "".join(masked)

    spans = _sentence_spans(text)
    starts = [s for s, _ in spans]

    # numbers inside protected zones -> SKIPPED records
    # (the shared claim budget applies here too: a megabyte fence of digits
    # cannot explode into millions of records)
    budget = max_claims
    for s, e, reason in merged:
        if budget <= 0:
            _warn(warnings, "RC-W-CLAIM-CAP",
                  f"claim budget {max_claims} exhausted inside protected "
                  "zones; remaining skipped numbers uncited — raise "
                  "--max-claims and rerun")
            break
        zone = text[s:e]
        for nm in SPAN_NUM_RE.finditer(zone):
            raw = nm.group(0)
            value, _ = _parse_claim_value(raw, "", "")
            claims.append({
                "id": None, "line": None, "col": None,
                "raw": raw, "value": value,
                "kind": "decimal" if "." in raw else "int",
                "unit": None, "context": None,
                "verdict": "SKIPPED", "skip_reason": reason,
                "cand_keys": [], "evidence": [], "n_cand_keys": 0,
            })
            budget -= 1
            if budget <= 0:
                _warn(warnings, "RC-W-CLAIM-CAP",
                      f"claim budget {max_claims} exhausted inside protected "
                      "zones; remaining skipped numbers uncited — raise "
                      "--max-claims and rerun")
                break

    # live claims on the masked text
    count = len(claims)
    for m in NUM_TOKEN_RE.finditer(masked_text):
        if count >= max_claims:
            _warn(warnings, "RC-W-CLAIM-CAP",
                  f"claim extraction stopped at the {max_claims}-claim cap; "
                  "uncapped numbers were NOT audited — the verdict fails "
                  "conservatively until --max-claims is raised")
            break
        raw = m.group(0)
        pos = m.start()
        after = masked_text[m.end(): m.end() + 24]
        before = masked_text[max(0, pos - 12): pos]
        value, unit = _parse_claim_value(raw, after, before)
        if value is None and unit is None:
            continue
        line, col = _line_col(text, pos)
        ls, le = _line_span(text, pos)
        window = _binding_window(text, pos, spans, starts)
        claims.append({
            "id": None, "line": line, "col": col,
            "raw": raw, "value": value,
            "kind": "decimal" if "." in raw else "int",
            "unit": unit if unit != "huge" else None,
            "huge": value is None,
            "context": text[ls:le],
            "window": window,
            "verdict": None, "cand_keys": [], "evidence": [],
            "n_cand_keys": 0,
        })
        count += 1

    for i, c in enumerate(claims, 1):
        c["id"] = f"RC-{i:03d}"
    return claims, warnings


def scan_injection(text: str):
    """Flag instruction-shaped text as data. Never obeyed; reported."""
    hits = []
    for i, line in enumerate(text.split("\n"), 1):
        for rx in INJECTION_PATTERNS:
            m = rx.search(line)
            if m:
                hits.append({"line": i, "pattern": m.group(0)[:60],
                             "context": clean_echo(line)})
                break
    return hits


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------
class Limits:
    def __init__(self, max_file_mb=DEFAULT_MAX_FILE_MB,
                 max_rows=DEFAULT_MAX_ROWS, max_cells=DEFAULT_MAX_CELLS,
                 no_header=False):
        self.max_file_bytes = int(max_file_mb * 1024 * 1024)
        self.max_rows = max_rows
        self.max_cells = max_cells
        self.no_header = no_header


class Table:
    def __init__(self, name, path, records, columns):
        self.name = name
        self.path = path
        self.records = records
        self.columns = columns


def _read_file_bytes(path: str, limits: Limits):
    if not os.path.exists(path):
        raise UsageError(f"data file not found: {path}")
    if os.path.isdir(path):
        raise UsageError(f"data path is a directory, not a file: {path}")
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise UsageError(f"cannot stat {path}: {exc.__class__.__name__}")
    if size > limits.max_file_bytes:
        raise UsageError(
            f"{path} is {size} bytes; the limit is {limits.max_file_bytes} "
            "bytes (--max-file-mb to raise). Refusing to load a dataset this "
            "large into memory.")
    if not os.path.isfile(path):
        raise UsageError(f"not a regular file: {path}")
    try:
        with open(path, "rb") as fh:
            return fh.read(limits.max_file_bytes + 1)
    except OSError as exc:
        raise UsageError(f"cannot read {path}: {exc.__class__.__name__}")


def load_csv(path: str, limits: Limits, warnings: list) -> Table:
    raw = _read_file_bytes(path, limits)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("utf-8", errors="replace")
        _warn(warnings, "RC-W-DECODE",
              f"{path}: not valid UTF-8; decoded with replacement characters")

    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel

    rows = []
    cells_used = 0
    truncated_rows = 0
    header = None
    for row in csv.reader(io.StringIO(text), dialect):
        if header is None and not limits.no_header:
            header = [c.strip() for c in row]
            if not any(header):
                header = [f"col_{i + 1}" for i in range(len(row))]
            continue
        if not row or (len(row) == 1 and row[0].strip() == ""):
            continue
        if len(rows) >= limits.max_rows:
            truncated_rows += 1
            continue
        rows.append(row)
        cells_used += len(row)
        if cells_used > limits.max_cells:
            _warn(warnings, "RC-W-CELL-CAP",
                  f"{path}: cell cap {limits.max_cells} reached; "
                  "remaining rows ignored")
            break

    if header is None:
        if limits.no_header:
            width = max((len(r) for r in rows), default=1)
            header = [f"col_{i + 1}" for i in range(width)]
        else:
            raise UsageError(f"{path}: empty CSV — no header row found")

    width = len(header)
    records = []
    ragged = 0
    for row in rows:
        rec = {}
        for i in range(width):
            rec[header[i]] = row[i].strip() if i < len(row) else None
        if len(row) != width:
            ragged += 1
        records.append(rec)
    if ragged:
        _warn(warnings, "RC-W-RAGGED-ROWS",
              f"{path}: {ragged} row(s) had a different column count than "
              "the header")
    if truncated_rows:
        _warn(warnings, "RC-W-ROW-CAP",
              f"{path}: row cap {limits.max_rows} reached; "
              f"{truncated_rows} row(s) ignored")
    return Table(os.path.splitext(os.path.basename(path))[0], path,
                 records, header)


def _norm_cell(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        if isinstance(v, float) and (math.isnan(v) or math.isinf(v)):
            return None
        return v
    if v is None:
        return None
    return str(v)


def _table_from_records(name, path, records):
    columns = []
    seen = set()
    for rec in records:
        for k in rec.keys():
            if k not in seen:
                seen.add(k)
                columns.append(k)
    return Table(name, path, records, columns)


def _json_doc_to_table(name, path, doc, limits, warnings):
    if isinstance(doc, list):
        if not doc:
            return Table(name, path, [], [])
        if all(isinstance(r, dict) for r in doc):
            for r in doc[: limits.max_rows]:
                for v in r.values():
                    if isinstance(v, (dict, list)):
                        raise UsageError(
                            f"{path}: nested objects/arrays inside records "
                            "are refused — flatten the JSON first")
            if len(doc) > limits.max_rows:
                _warn(warnings, "RC-W-ROW-CAP",
                      f"{path}: row cap {limits.max_rows} reached; "
                      f"{len(doc) - limits.max_rows} record(s) ignored")
            doc = doc[: limits.max_rows]
            records = [{k: _norm_cell(v) for k, v in r.items()} for r in doc]
            return _table_from_records(name, path, records)
        if all(isinstance(r, (int, float)) and not isinstance(r, bool)
               for r in doc):
            records = [{"value": _norm_cell(v)}
                       for v in doc[: limits.max_rows]]
            return _table_from_records(name, path, records)
        raise UsageError(
            f"{path}: JSON must be a list of objects, a list of numbers, or "
            "a single object — mixed or nested shapes are refused")
    if isinstance(doc, dict):
        for v in doc.values():
            if isinstance(v, (dict, list)):
                raise UsageError(
                    f"{path}: nested objects/arrays inside records are "
                    "refused — flatten the JSON first")
        return _table_from_records(
            name, path, [{k: _norm_cell(v) for k, v in doc.items()}])
    raise UsageError(f"{path}: top-level JSON must be an object or a list")


def load_json(path: str, limits: Limits, warnings: list) -> Table:
    raw = _read_file_bytes(path, limits)
    try:
        doc = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, UnicodeDecodeError) as exc:
        # ValueError covers JSONDecodeError and integers beyond Python's
        # int-string conversion limit — both are honest usage errors
        raise UsageError(
            f"{path}: not parseable JSON ({exc.__class__.__name__})")
    return _json_doc_to_table(
        os.path.splitext(os.path.basename(path))[0], path, doc, limits,
        warnings)


def load_jsonl(path: str, limits: Limits, warnings: list) -> Table:
    raw = _read_file_bytes(path, limits)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise UsageError(f"{path}: not valid UTF-8")
    records = []
    malformed = 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if len(records) >= limits.max_rows:
            _warn(warnings, "RC-W-ROW-CAP",
                  f"{path}: row cap {limits.max_rows} reached; remaining "
                  "lines ignored")
            break
        try:
            obj = json.loads(line)
        except ValueError:
            # JSONDecodeError or an int beyond the conversion limit:
            # counted as malformed, never hidden
            malformed += 1
            continue
        if isinstance(obj, dict):
            for v in obj.values():
                if isinstance(v, (dict, list)):
                    raise UsageError(
                        f"{path}: nested objects/arrays inside records are "
                        "refused — flatten the JSONL first")
            records.append({k: _norm_cell(v) for k, v in obj.items()})
        else:
            records.append({"value": _norm_cell(obj)})
    if malformed:
        _warn(warnings, "RC-W-MALFORMED-LINES",
              f"{path}: {malformed} malformed JSONL line(s) skipped "
              "(counted, not hidden)")
    if not records and malformed:
        raise UsageError(
            f"{path}: every JSONL line was malformed — nothing auditable")
    return _table_from_records(
        os.path.splitext(os.path.basename(path))[0], path, records)


def load_sources(paths, limits: Limits, warnings: list):
    tables = []
    cells_used = 0
    for path in paths:
        lower = path.lower()
        if lower.endswith(".csv"):
            t = load_csv(path, limits, warnings)
        elif lower.endswith(".jsonl") or lower.endswith(".ndjson"):
            t = load_jsonl(path, limits, warnings)
        elif lower.endswith(".json"):
            t = load_json(path, limits, warnings)
        else:
            raise UsageError(
                f"{path}: unsupported extension — use .csv, .json or .jsonl")
        cells_used += len(t.records) * max(len(t.columns), 1)
        if cells_used > limits.max_cells:
            _warn(warnings, "RC-W-CELL-CAP",
                  f"total cell cap {limits.max_cells} reached at {path}")
        tables.append(t)
    if not tables:
        raise UsageError("no data sources given (use --data a.csv b.json ...)")
    return tables


# ---------------------------------------------------------------------------
# Catalog: every aggregate the data can actually reproduce.
# Ops are a fixed whitelist — no expression language, no computed columns.
# ---------------------------------------------------------------------------
def _canon_value(v):
    """Canonical string form of a cell value for context binding."""
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    if isinstance(v, (int, float)):
        return str(v)
    return str(v)


class Catalog:
    def __init__(self, max_candidates=200_000):
        self.candidates = []
        self.max_candidates = max_candidates
        self.truncated = False
        self.value_index = []  # per-table list of {col: (idx, lower_alias)}
        self.column_names = []  # per-table set of lowercased column names
        self.group_cache = {}
        self.tables = []

    def add(self, table, column, op, value, extra=None):
        if len(self.candidates) >= self.max_candidates:
            self.truncated = True
            return False
        if extra is None:
            key = f"{table}.{column}:{op}"
        else:
            key = f"{table}.{column}:{op}={extra}"
        self.candidates.append({
            "key": key, "table": table, "column": column,
            "op": op, "value": float(value), "extra": extra,
        })
        return True


MAX_COLUMN_CARDINALITY = 4096
VALUE_FREQ_TOP = 256


def _numeric_column(records, col):
    vals = []
    for r in records:
        v = r.get(col)
        if v is None or v == "":
            continue
        if isinstance(v, (int, float)):
            try:
                vals.append(float(v))
            except (ValueError, OverflowError):
                # giant JSON ints cannot be floats: the column becomes
                # categorical instead of crashing the audit
                return None
        else:
            f = _parse_number_cell(str(v))
            if f is None:
                return None
            vals.append(f)
    return vals or None


def _median(vals):
    s = sorted(vals)
    n = len(s)
    if n == 0:
        return None
    mid = n // 2
    if n % 2:
        return s[mid]
    return (s[mid - 1] + s[mid]) / 2


def _column_freq(records, col):
    freq = {}
    for r in records:
        v = r.get(col)
        if v is None or v == "":
            continue
        keyv = v if isinstance(v, (int, float)) else str(v)
        freq[keyv] = freq.get(keyv, 0) + 1
    return freq


def _add_freq_candidates(cat, tname, col, freq, n, warnings):
    if not freq:
        return
    if len(freq) > MAX_COLUMN_CARDINALITY:
        _warn(warnings, "RC-W-FREQ-CAP",
              f"{tname}.{col}: {len(freq)} distinct values exceeds the "
              f"{MAX_COLUMN_CARDINALITY} frequency cap; keeping the "
              f"{VALUE_FREQ_TOP} most frequent")
        items = sorted(freq.items(), key=lambda kv: -kv[1])[:VALUE_FREQ_TOP]
        cat.truncated = True
    else:
        items = list(freq.items())
    for v, c in items:
        # a frequency candidate matches "N rows had value X": its VALUE is
        # the count c, and the cell value X rides along as evidence. This
        # works for string cells too ("6 events were logins" -> 6).
        cat.add(tname, col, "freq", c, extra=v)
        if n:
            cat.add(tname, col, "share", 100.0 * c / n, extra=v)


def build_catalog(tables, warnings: list, max_candidates=200_000) -> Catalog:
    cat = Catalog(max_candidates=max_candidates)
    cat.tables = tables
    name_counts = {}
    for t in tables:
        name_counts[t.name] = name_counts.get(t.name, 0) + 1

    # value index for context-bound (group) candidates. String columns
    # only: binding a numeric column from its own claim number is
    # self-referential ("50 units" would bind units=50 whose min=max=50).
    for t in tables:
        idx = {}
        for col in t.columns:
            if _numeric_column(t.records, col) is not None:
                continue  # numeric column: never group-bound
            freq = _column_freq(t.records, col)
            if not freq or len(freq) > MAX_COLUMN_CARDINALITY:
                continue
            col_idx = {}
            for i, r in enumerate(t.records):
                v = r.get(col)
                if v is None or v == "":
                    continue
                col_idx.setdefault(_canon_value(v), []).append(i)
            # case-insensitive alias so "Checkouts" binds to "checkout"
            lower = {}
            for k in col_idx:
                lower.setdefault(k.lower(), k)
            idx[col] = (col_idx, lower)
        cat.value_index.append(idx)
        cat.column_names.append({c.lower() for c in t.columns})

    for t in tables:
        tname = t.name
        if name_counts[tname] > 1:
            tname = os.path.basename(t.path)
        cat.add(tname, "*", "rows", len(t.records))
        n = len(t.records)
        if n == 0:
            continue
        for col in t.columns:
            vals = _numeric_column(t.records, col)
            if vals:
                cat.add(tname, col, "count", len(vals))
                cat.add(tname, col, "sum", math.fsum(vals))
                cat.add(tname, col, "min", min(vals))
                cat.add(tname, col, "max", max(vals))
                cat.add(tname, col, "mean", math.fsum(vals) / len(vals))
                med = _median(vals)
                if med is not None:
                    cat.add(tname, col, "median", med)
            freq = _column_freq(t.records, col)
            if freq:
                cat.add(tname, col, "distinct", len(freq))
                _add_freq_candidates(cat, tname, col, freq, n, warnings)

    # combined candidates across tables that share a column name
    if len(tables) > 1:
        shared = set(tables[0].columns)
        for t in tables[1:]:
            shared &= set(t.columns)
        for col in sorted(shared):
            vals = []
            for t in tables:
                v = _numeric_column(t.records, col)
                if v:
                    vals.extend(v)
            if vals:
                cat.add("*", "*", "rows", sum(len(t.records) for t in tables))
                cat.add("*", col, "count", len(vals))
                cat.add("*", col, "sum", math.fsum(vals))
            freq = {}
            total = 0
            for t in tables:
                for r in t.records:
                    v = r.get(col)
                    if v is None or v == "":
                        continue
                    keyv = v if isinstance(v, (int, float)) else str(v)
                    freq[keyv] = freq.get(keyv, 0) + 1
                    total += 1
            if freq and total:
                _add_freq_candidates(cat, "*", col, freq, total, warnings)
    return cat


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------
def _cand_matches(cand_value, claim, tol, rel_tol):
    if claim["unit"] == "%":
        return abs(cand_value - claim["value"]) <= 0.05
    if claim["kind"] == "int":
        return abs(cand_value - claim["value"]) <= 1e-9
    return abs(cand_value - claim["value"]) <= max(
        tol, rel_tol * abs(claim["value"]))


CONTEXT_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*|\d+(?:\.\d+)?")
CONTEXT_TOKEN_MAX = 48
MAX_NUMERIC_GROUP_COLS = 64


def group_candidates(cat: Catalog, col_idx, tname, col, value):
    """Aggregates over the rows where table.col == value.

    Lazily computed and cached. Bounded: one candidate set per numeric
    column, capped by MAX_NUMERIC_GROUP_COLS and the global candidate cap.
    """
    cache_key = (tname, col, value)
    if cache_key in cat.group_cache:
        return cat.group_cache[cache_key]
    out = []
    row_idx = col_idx.get(value) if col_idx else None
    if row_idx:
        table = next((t for t in cat.tables
                      if t.name == tname or os.path.basename(t.path) == tname),
                     None)
        if table is not None:
            subset = [table.records[i] for i in row_idx]
            out.append({"key": f"{tname}[{col}={value}]:rows",
                        "table": tname, "column": col, "op": "rows",
                        "value": float(len(subset)), "extra": None,
                        "group": (col, value)})
            if table.records:
                out.append({"key": f"{tname}[{col}={value}]:share",
                            "table": tname, "column": col, "op": "share",
                            "value": 100.0 * len(subset) / len(table.records),
                            "extra": value, "group": (col, value)})
            ncols = 0
            for ncol in table.columns:
                if ncols >= MAX_NUMERIC_GROUP_COLS or \
                        len(cat.candidates) >= cat.max_candidates:
                    break
                vals = _numeric_column(subset, ncol)
                if not vals:
                    continue
                ncols += 1
                for op, v in (
                    ("count", len(vals)), ("sum", math.fsum(vals)),
                    ("min", min(vals)), ("max", max(vals)),
                    ("mean", math.fsum(vals) / len(vals)),
                    ("median", _median(vals)),
                ):
                    if v is not None:
                        out.append({
                            "key": f"{tname}[{col}={value}].{ncol}:{op}",
                            "table": tname, "column": ncol, "op": op,
                            "value": float(v), "extra": None,
                            "group": (col, value),
                        })
    cat.group_cache[cache_key] = out
    return out


def _context_pool(cat: Catalog, claim):
    """Base candidates plus group candidates bound from the claim's window.

    Eligibility heuristics (all honest, all explainable):
    - rows / sum / min / max / mean / median / count are always eligible;
    - freq and share candidates require the cell value (or the column
      name) to appear in the binding window — otherwise "3 units" would
      match every distinct=3 in the dataset by coincidence;
    - distinct candidates require the column name in the window;
    - group candidates bind from string-column values mentioned in the
      window (case-insensitive); numeric columns never bind (a claim
      about "50 units" would otherwise bind units=50 and min=max=50,
      matching itself).
    """
    window = claim.get("window") or ""
    tokens = {t.lower() for t in CONTEXT_TOKEN_RE.findall(window)}
    tokens = set(list(tokens)[:CONTEXT_TOKEN_MAX])

    def eligible(cand):
        if cand["op"] in ("freq", "share"):
            # string cell values bind the way category labels do; numeric
            # cell values are too coincidental ("412" earlier in the same
            # sentence must not unlock every freq of the value 412)
            if isinstance(cand["extra"], str) and \
                    cand["extra"].lower() in tokens:
                return True
            return cand["column"].lower() in tokens
        if cand["op"] == "distinct":
            return cand["column"].lower() in tokens
        return True

    base = [cand for cand in cat.candidates if eligible(cand)]
    extra = []
    if tokens:
        for t_pos, t in enumerate(cat.tables):
            tname = t.name
            if sum(1 for x in cat.tables if x.name == t.name) > 1:
                tname = os.path.basename(t.path)
            idx = cat.value_index[t_pos] if t_pos < len(cat.value_index) \
                else {}
            for col, (col_idx, lower) in idx.items():
                for tok in tokens:
                    bound = lower.get(tok) if lower else None
                    if bound is not None:
                        extra.extend(
                            group_candidates(cat, col_idx, tname, col, bound))
    if not extra:
        return base
    # semantic dedupe: a bound group's rows candidate and the base
    # freq/share of the same (column, value) describe the same subset
    bound_pairs = {cand.get("group") for cand in extra if cand.get("group")}
    base = [cand for cand in base
            if not (cand["op"] in ("freq", "share")
                    and cand["extra"] is not None
                    and any(col == cand["column"]
                            and _canon_value(val) == _canon_value(cand["extra"])
                            for col, val in bound_pairs))]
    return base + extra


def match_claims(claims, cat: Catalog, tol=0.01, rel_tol=0.001):
    for c in claims:
        if c["verdict"] == "SKIPPED":
            continue
        if c.get("huge"):
            # float cannot represent the magnitude: no aggregate can equal
            # it, and the claim stays visible — never silently dropped
            c["verdict"] = "DRIFT"
            c["cand_keys"] = []
            c["evidence"] = ["magnitude exceeds float range — cannot "
                             "reproduce from any aggregate"]
            continue
        pool = _context_pool(cat, c)
        hits = [cand for cand in pool
                if _cand_matches(cand["value"], c, tol, rel_tol)]
        if c["unit"] == "%":
            hits = [h for h in hits if h["op"] == "share"]
        elif c["unit"] == "x":
            hits = []  # multipliers never auto-match: honest ambiguity only
        # rank: group candidates carry the most specific evidence first
        hits.sort(key=lambda h: 0 if h.get("group") else 1)
        keys, seen = [], set()
        for h in hits:
            if h["key"] not in seen:
                seen.add(h["key"])
                keys.append(h["key"])
        if not keys:
            c["verdict"] = "DRIFT"
        elif len(keys) == 1:
            c["verdict"] = "MATCH"
        else:
            c["verdict"] = "AMBIGUOUS"
        c["n_cand_keys"] = len(keys)
        c["cand_keys"] = keys[:8]
        c["evidence"] = [_fmt_candidate(h) for h in hits[:4]]
    return claims


def _fmt_candidate(cand):
    if cand["op"] in ("freq", "share"):
        return (f"{clean_echo(str(cand['key']))} = {cand['value']:g} "
                f"(value {clean_echo(str(cand['extra']))})")
    return f"{clean_echo(str(cand['key']))} = {cand['value']:g}"


# ---------------------------------------------------------------------------
# Findings & report
# ---------------------------------------------------------------------------
CODE_FOR = {"DRIFT": "RC-D", "MATCH": "RC-M", "AMBIGUOUS": "RC-A",
            "SKIPPED": "RC-S"}


def build_findings(claims, injections, warnings):
    findings = []
    for c in claims:
        f = {
            "code": CODE_FOR[c["verdict"]], "id": c["id"],
            "verdict": c["verdict"],
            "claim": c["raw"], "value": c["value"],
            "unit": c.get("unit"),
            "evidence": c.get("evidence", []),
            "cand_keys": c.get("cand_keys", []),
            "n_cand_keys": c.get("n_cand_keys",
                                 len(c.get("cand_keys", []))),
        }
        if c.get("skip_reason"):
            f["reason"] = c["skip_reason"]
        if c.get("line") is not None:
            f["line"] = c["line"]
            f["col"] = c.get("col")
            f["context"] = clean_echo(c.get("context") or "")
        findings.append(f)
    for inj in injections:
        findings.append({
            "code": "RC-I", "id": None,
            "reason": "instruction-shaped text (treated as data, never obeyed)",
            "matched": clean_echo(inj["pattern"]), "line": inj["line"],
            "context": inj["context"],
        })
    for w in warnings:
        findings.append({"code": "RC-W", "id": None, "reason": w["code"],
                         "context": clean_echo(w["message"])})
    return findings


def summarize(claims, findings):
    s = {"claims": 0, "MATCH": 0, "AMBIGUOUS": 0, "DRIFT": 0, "SKIPPED": 0,
         "injection": 0, "warnings": 0}
    for c in claims:
        if c["verdict"] in ("MATCH", "AMBIGUOUS", "DRIFT"):
            s["claims"] += 1
            s[c["verdict"]] += 1
        elif c["verdict"] == "SKIPPED":
            s["SKIPPED"] += 1
    s["injection"] = sum(1 for f in findings if f["code"] == "RC-I")
    s["warnings"] = sum(1 for f in findings if f["code"] == "RC-W")
    return s


def verdict_for(summary, strict, truncated=False):
    if summary["DRIFT"]:
        return "DRIFTED"
    if truncated:
        # an audit that hit the claim cap did not see the whole report:
        # it must fail conservatively, never certify a partial scan
        return "DRIFTED"
    if strict and summary["AMBIGUOUS"]:
        return "DRIFTED"
    return "PASS"


def render_text(report_path, tables, findings, summary, verdict):
    out = []
    out.append(f"{TOOL} v{VERSION} — numeric claims vs source data")
    out.append(f"report: {report_path}")
    for t in tables:
        out.append(f"source: {t.path} ({len(t.records)} records, "
                   f"{len(t.columns)} columns)")
    out.append(f"verdict: {verdict}")
    out.append(
        f"claims: {summary['claims']} live ({summary['MATCH']} match, "
        f"{summary['AMBIGUOUS']} ambiguous, {summary['DRIFT']} drift, "
        f"{summary['SKIPPED']} skipped), {summary['injection']} "
        f"injection-flagged, {summary['warnings']} warnings")
    out.append("")
    for code in ("RC-D", "RC-I", "RC-A", "RC-M", "RC-S", "RC-W"):
        group = [f for f in findings if f["code"] == code]
        if not group:
            continue
        out.append(f"== {code} ({len(group)}) ==")
        for f in group:
            head = f["id"] or code
            if f.get("line") is not None:
                head += f" | line {f['line']}"
            out.append(f"> {head}")
            if f.get("claim") is not None:
                unit = f" {f['unit']}" if f.get("unit") else ""
                if f.get("value") is None:
                    out.append(f"- claim: {f['claim']}{unit} "
                               f"(magnitude beyond float range) — "
                               f"{f['verdict']}")
                else:
                    out.append(f"- claim: {f['claim']}{unit} "
                               f"(parsed {f['value']:g}{unit}) — "
                               f"{f['verdict']}")
            if f.get("reason"):
                out.append(f"- reason: {f['reason']}")
            if f.get("matched"):
                out.append(f"- matched: {f['matched']}")
            if f.get("context"):
                out.append(f"- context: {f['context']}")
            for ev in f.get("evidence", [])[:3]:
                out.append(f"- evidence: {ev}")
            if code == "RC-A" and f.get("n_cand_keys", 0) > 3:
                out.append(
                    f"- …{f['n_cand_keys'] - 3} more candidate(s)")
        out.append("")
    return "\n".join(out)


def render_json(report_path, tables, findings, summary, verdict):
    return json.dumps({
        "tool": TOOL, "version": VERSION,
        "report": report_path,
        "sources": [{"path": t.path, "records": len(t.records),
                     "columns": t.columns} for t in tables],
        "summary": summary,
        "verdict": verdict,
        "findings": findings,
    }, indent=2, ensure_ascii=True)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _read_report(path, limits):
    if not os.path.exists(path):
        raise UsageError(f"report not found: {path}")
    if os.path.isdir(path):
        raise UsageError(f"report path is a directory: {path}")
    size = os.path.getsize(path)
    if size > limits.max_file_bytes:
        raise UsageError(
            f"{path} is {size} bytes; the limit is {limits.max_file_bytes} "
            "bytes (--max-file-mb to raise)")
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def cmd_scan(argv):
    ap = argparse.ArgumentParser(
        prog="recount scan",
        description="Cross-examine numeric claims in a report against data")
    ap.add_argument("report")
    ap.add_argument("--data", nargs="+", required=True,
                    help="source files: .csv / .json / .jsonl")
    ap.add_argument("--format", choices=("text", "json"), default="text")
    ap.add_argument("--tol", type=float, default=0.01,
                    help="absolute tolerance for decimal claims (default 0.01)")
    ap.add_argument("--rel-tol", type=float, default=0.001,
                    help="relative tolerance for decimal claims (default 0.001)")
    ap.add_argument("--max-file-mb", type=float, default=DEFAULT_MAX_FILE_MB)
    ap.add_argument("--max-rows", type=int, default=DEFAULT_MAX_ROWS)
    ap.add_argument("--max-cells", type=int, default=DEFAULT_MAX_CELLS)
    ap.add_argument("--max-claims", type=int, default=5_000)
    ap.add_argument("--no-header", action="store_true",
                    help="CSV files have no header row")
    ap.add_argument("--strict", action="store_true",
                    help="AMBIGUOUS claims also fail the gate")
    args = ap.parse_args(argv)

    if not (args.tol >= 0) or not (args.rel_tol >= 0) \
            or not math.isfinite(args.tol) or not math.isfinite(args.rel_tol):
        raise UsageError("--tol and --rel-tol must be finite and >= 0")
    if args.max_file_mb <= 0 or args.max_rows <= 0 or args.max_cells <= 0 \
            or args.max_claims <= 0:
        raise UsageError("resource limits must be positive")

    warnings = []
    limits = Limits(args.max_file_mb, args.max_rows, args.max_cells,
                    args.no_header)
    text = _read_report(args.report, limits)
    claims, xw = extract_claims(text, args.max_claims)
    warnings.extend(xw)
    injections = scan_injection(text)
    tables = load_sources(args.data, limits, warnings)
    cat = build_catalog(tables, warnings)
    if cat.truncated:
        _warn(warnings, "RC-W-CATALOG-CAP",
              "catalog truncated at the candidate cap; matches beyond it are "
              "reported as DRIFT — this is conservative, never permissive")
    match_claims(claims, cat, args.tol, args.rel_tol)
    findings = build_findings(claims, injections, warnings)
    summary = summarize(claims, findings)
    truncated = any(w["code"] == "RC-W-CLAIM-CAP" for w in warnings)
    verdict = verdict_for(summary, args.strict, truncated)

    if args.format == "json":
        print(render_json(args.report, tables, findings, summary, verdict))
    else:
        print(render_text(args.report, tables, findings, summary, verdict))
    return EXIT_FINDINGS if verdict == "DRIFTED" else EXIT_PASS


SELFCHECK_REPORT = """Mini report.

Total units: 30.
Row count: 3.
EMEA units: 25.
APAC units: 7.
In 2024 the tool shipped.
"""

SELFCHECK_CSV = "region,units\nemea,10\nemea,15\napac,5\n"


def cmd_selfcheck(argv):
    """Built-in sanity vectors: the engine must classify all four ways and
    exit non-zero when drift is present."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        csv_path = os.path.join(td, "mini.csv")
        with open(csv_path, "w", encoding="utf-8") as fh:
            fh.write(SELFCHECK_CSV)
        rep_path = os.path.join(td, "mini.md")
        with open(rep_path, "w", encoding="utf-8") as fh:
            fh.write(SELFCHECK_REPORT)

        captured = io.StringIO()
        real_stdout = sys.stdout
        sys.stdout = captured
        try:
            rc = cmd_scan([rep_path, "--data", csv_path, "--format", "json"])
        finally:
            sys.stdout = real_stdout

        try:
            doc = json.loads(captured.getvalue())
        except json.JSONDecodeError:
            print("selfcheck FAIL: JSON output not parseable")
            return 1
        verdicts = {f["verdict"] for f in doc["findings"]
                    if "verdict" in f}
        need = {"MATCH", "AMBIGUOUS", "DRIFT", "SKIPPED"}
        missing = need - verdicts
        problems = []
        if missing:
            problems.append(f"missing verdict classes: {sorted(missing)}")
        if rc != EXIT_FINDINGS:
            problems.append(f"expected exit {EXIT_FINDINGS}, got {rc}")
        if doc.get("verdict") != "DRIFTED":
            problems.append(f"expected verdict DRIFTED, got {doc.get('verdict')}")
        if problems:
            print("selfcheck FAIL: " + "; ".join(problems))
            return 1
    print("selfcheck PASS: MATCH/AMBIGUOUS/DRIFT/SKIPPED all exercised, "
          "JSON output OK, exit code 1 on drift")
    return EXIT_PASS


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return EXIT_PASS
    cmd = argv[0]
    if cmd == "version":
        print(f"{TOOL} {VERSION}")
        return EXIT_PASS
    if cmd == "scan":
        try:
            return cmd_scan(argv[1:])
        except UsageError as exc:
            print(f"usage error: {exc}", file=sys.stderr)
            return EXIT_USAGE
    if cmd == "selfcheck":
        try:
            return cmd_selfcheck(argv[1:])
        except UsageError as exc:
            print(f"usage error: {exc}", file=sys.stderr)
            return EXIT_USAGE
    print(f"unknown command: {cmd} (use scan | selfcheck | version)",
          file=sys.stderr)
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
