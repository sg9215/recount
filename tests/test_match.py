"""Unit tests for verdict matching: MATCH / AMBIGUOUS / DRIFT / SKIPPED."""
import recount as R


def run(report_text, csv_text, tmp_path, **kw):
    rep = tmp_path / "report.md"
    rep.write_text(report_text, encoding="utf-8")
    data = tmp_path / "data.csv"
    data.write_text(csv_text, encoding="utf-8")
    warnings = []
    lim = R.Limits()
    claims, _xw = R.extract_claims(report_text)
    tables = R.load_sources([str(data)], lim, warnings)
    cat = R.build_catalog(tables, warnings)
    R.match_claims(claims, cat,
                   tol=kw.get("tol", 0.01), rel_tol=kw.get("rel_tol", 0.001))
    return claims


def verdict_of(report_text, csv_text, tmp_path):
    claims = run(report_text, csv_text, tmp_path)
    return {c["raw"]: c["verdict"] for c in claims
            if c["verdict"] != "SKIPPED"}


CSV = "region,units\nemea,10\nemea,15\napac,5\n"


# --- core verdicts ---------------------------------------------------------
def test_match_row_count(tmp_path):
    # rows=2 but count(x)=1: the only candidate for "2" is the row count
    rep = tmp_path / "report.md"
    rep.write_text("Rows: 2.", encoding="utf-8")
    data = tmp_path / "d.jsonl"
    data.write_text('{"x": 1}\n{"note": "y"}\n', encoding="utf-8")
    warnings = []
    lim = R.Limits()
    claims, _ = R.extract_claims(rep.read_text(encoding="utf-8"))
    tables = R.load_sources([str(data)], lim, warnings)
    cat = R.build_catalog(tables, warnings)
    R.match_claims(claims, cat)
    c = claims[0]
    assert c["raw"] == "2" and c["verdict"] == "MATCH"
    assert c["cand_keys"] == ["d.*:rows"]


def test_match_sum(tmp_path):
    v = verdict_of("Total: 30 units.", CSV, tmp_path)
    assert v["30"] == "MATCH"


def test_drift(tmp_path):
    v = verdict_of("Total: 31 units.", CSV, tmp_path)
    assert v["31"] == "DRIFT"


def test_ambiguous_multiple_ops(tmp_path):
    # 3 = rows, units count, region distinct... all equal 3
    v = verdict_of("Count: 3.", CSV, tmp_path)
    assert v["3"] == "AMBIGUOUS"


def test_ambiguous_evidence_lists_candidates(tmp_path):
    claims = run("Count: 3.", CSV, tmp_path)
    c = [x for x in claims if x["raw"] == "3"][0]
    assert len(c["cand_keys"]) >= 2
    assert c["evidence"]


def test_skipped_never_matched(tmp_path):
    claims = run("In 2024 rows were 3.", CSV, tmp_path)
    skipped = [c for c in claims if c["verdict"] == "SKIPPED"]
    assert skipped and skipped[0]["raw"] == "2024"


# --- tolerance -------------------------------------------------------------
def test_decimal_within_abs_tol(tmp_path):
    # sum 2794.505 vs claim 2794.51: within the 0.01 absolute tolerance,
    # and no other aggregate is anywhere near it
    v = verdict_of("Sum: 2794.51 units.", "u\n2784.505\n10\n", tmp_path)
    assert v["2794.51"] == "MATCH"


def test_decimal_outside_tol_drift(tmp_path):
    v = verdict_of("Mean: 2790 per order.",
                   "revenue\n2784.505\n", tmp_path)
    assert v["2790"] == "DRIFT"


def test_rel_tol_scales(tmp_path):
    # 0.1% relative tolerance: 1000 +/- 1
    v = verdict_of("Sum: 1000.5 units.", "u\n500.2\n499.9\n", tmp_path)
    assert v["1000.5"] == "MATCH"


def test_int_claims_exact(tmp_path):
    v = verdict_of("Sum: 1001 units.", "u\n500.2\n499.9\n", tmp_path)
    assert v["1001"] == "DRIFT"


# --- percent ---------------------------------------------------------------
def test_percent_matches_share(tmp_path):
    v = verdict_of("EMEA was 66.67% of rows.", CSV, tmp_path)
    assert v["66.67"] == "MATCH"


def test_percent_no_share_drift(tmp_path):
    v = verdict_of("Ghost was 50.00% of rows.", CSV, tmp_path)
    assert v["50.00"] == "DRIFT"


def test_percent_never_matches_raw(tmp_path):
    # value 5 exists as a cell but as a percent claim it must not match it
    v = verdict_of("Level: 5% share.", "u\n5\n7\n", tmp_path)
    assert v["5"] == "DRIFT"


# --- multipliers -----------------------------------------------------------
def test_multiplier_never_matches(tmp_path):
    v = verdict_of("Grew 2x faster.", "u\n2\n", tmp_path)
    assert v["2"] == "DRIFT"


# --- group binding ---------------------------------------------------------
def test_group_sum_binding(tmp_path):
    v = verdict_of("EMEA units: 25.", CSV, tmp_path)
    assert v["25"] == "MATCH"


def test_group_drift(tmp_path):
    v = verdict_of("APAC units: 7.", CSV, tmp_path)
    assert v["7"] == "DRIFT"


def test_group_binding_case_insensitive(tmp_path):
    v = verdict_of("emea units: 25.", CSV, tmp_path)
    assert v["25"] == "MATCH"


def test_group_binds_across_markdown_wrap(tmp_path):
    # tier names end the previous line; the claim starts the next one.
    # base sum(units) is 55, so the only candidate for 25 is the group sum
    text = "The tiers were Standard, Pro and Enterprise with\n" \
           "units totaling 25."
    v = verdict_of(text, "product,units\nPro,10\nPro,15\nLite,30\n",
                   tmp_path)
    assert v["25"] == "MATCH"


def test_numeric_column_never_self_binds(tmp_path):
    # "50 units" must not bind units=50 and match min=max=50 of itself;
    # three rows keep shares away from a coincidental 50
    v = verdict_of("Largest order was 50 units.",
                   "region,units\nemea,50\nemea,12\napac,7\n", tmp_path)
    assert v["50"] == "MATCH"  # via units:max, the only honest candidate


def test_group_rows(tmp_path):
    # a group's rows and its per-column counts are always equal, so the
    # claim is honestly AMBIGUOUS — but the group rows key must be cited
    claims = run("APAC logged 1 order.", CSV, tmp_path)
    c = [x for x in claims if x["raw"] == "1"][0]
    assert c["verdict"] == "AMBIGUOUS"
    assert "data[region=apac]:rows" in c["cand_keys"]


# --- ambiguity quality -----------------------------------------------------
def test_distinct_needs_column_name(tmp_path):
    # distinct(region)=2 exists, but "3 units" never mentions region;
    # four rows keep the row count away from the min value
    v = verdict_of("Smallest was 3 units.",
                   "region,units\nemea,10\nemea,15\napac,5\napac,3\n",
                   tmp_path)
    assert v["3"] == "MATCH"


def test_distinct_matches_with_column_name(tmp_path):
    v = verdict_of("Region count: 3 distinct values.", CSV, tmp_path)
    assert v["3"] == "AMBIGUOUS"


def test_group_dedupes_freq(tmp_path):
    csv_text = "region,units\n" + "emea,1\n" * 8
    claims = run("EMEA rows: 8.", csv_text, tmp_path)
    c = [x for x in claims if x["raw"] == "8"][0]
    # the bound group's rows candidate and the base freq(region=emea)
    # describe the same subset: the base freq is deduped away. The claim
    # stays honestly AMBIGUOUS (group rows == group units count == 8)
    assert c["verdict"] == "AMBIGUOUS"
    assert not any(":freq=" in k and "[" not in k for k in c["cand_keys"])
    assert any("[region=emea]:rows" in k for k in c["cand_keys"])


def test_evidence_group_first(tmp_path):
    claims = run("EMEA units: 25.", CSV, tmp_path)
    c = [x for x in claims if x["raw"] == "25"][0]
    assert "[" in c["evidence"][0]


# --- scale words -----------------------------------------------------------
def test_scale_word_matches_sum(tmp_path):
    v = verdict_of("Total: 0.03 million units.",
                   "u\n15000\n15000\n", tmp_path)
    assert v["0.03"] == "MATCH"


# --- claims across tables --------------------------------------------------
def test_two_tables(tmp_path, ):
    rep = tmp_path / "report.md"
    rep.write_text("Orders: 3.\nEvents: 2.\n", encoding="utf-8")
    a = tmp_path / "a.csv"
    a.write_text("x\n1\n2\n3\n", encoding="utf-8")
    b = tmp_path / "b.jsonl"
    b.write_text('{"y": 5}\n{"y": 6}\n', encoding="utf-8")
    warnings = []
    lim = R.Limits()
    claims, _ = R.extract_claims(rep.read_text(encoding="utf-8"))
    tables = R.load_sources([str(a), str(b)], lim, warnings)
    cat = R.build_catalog(tables, warnings)
    R.match_claims(claims, cat)
    v = {c["raw"]: c["verdict"] for c in claims}
    assert v["3"] == "AMBIGUOUS"  # rows + count(x)
    assert v["2"] == "AMBIGUOUS"


# --- honesty ---------------------------------------------------------------
def test_verdict_stable_rerun(tmp_path):
    v1 = verdict_of("Total: 30 units.", CSV, tmp_path)
    v2 = verdict_of("Total: 30 units.", CSV, tmp_path)
    assert v1 == v2
