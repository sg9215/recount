"""Unit tests for claim extraction and protected-zone masking."""
import recount as R


def live(claims):
    return [c for c in claims if c["verdict"] != "SKIPPED"]


def skipped(claims):
    return [c for c in claims if c["verdict"] == "SKIPPED"]


def values(claims):
    return [c["value"] for c in live(claims)]


# --- basic numbers ---------------------------------------------------------
def test_integer_claim():
    claims, _ = R.extract_claims("Orders: 42.")
    assert values(claims) == [42.0]


def test_decimal_claim():
    claims, _ = R.extract_claims("Mean: 2,784.50 per order.")
    assert values(claims) == [2784.5]


def test_thousands_separators():
    claims, _ = R.extract_claims("Total was 1,234,567 units.")
    assert values(claims) == [1234567.0]


def test_plus_sign():
    claims, _ = R.extract_claims("Delta: +15 units.")
    assert values(claims) == [15.0]


def test_comma_punctuation_not_swallowed():
    claims, _ = R.extract_claims("Worth 6,174, APAC logged 8.")
    assert values(claims) == [6174.0, 8.0]


def test_comma_fragment_rejected():
    claims, _ = R.extract_claims("Ratio 1,25 is European style.")
    vs = values(claims)
    assert 1.0 not in vs and 25.0 not in vs


def test_no_leading_dot_decimals():
    claims, _ = R.extract_claims("Half is .5 of it.")
    assert values(claims) == []


def test_negative_not_claim():
    claims, _ = R.extract_claims("Delta was -12 and -3.")
    assert values(claims) == [12.0, 3.0]  # sign dropped, magnitude claimed


def test_range_two_claims():
    claims, _ = R.extract_claims("Between 10-20 units.")
    assert values(claims) == [10.0, 20.0]


# --- units -----------------------------------------------------------------
def test_percent_unit():
    claims, _ = R.extract_claims("Share: 33.33% of the book.")
    c = live(claims)[0]
    assert c["unit"] == "%" and c["value"] == 33.33


def test_money_prefix():
    claims, _ = R.extract_claims("Revenue: $66,828 total.")
    c = live(claims)[0]
    assert c["unit"] == "money" and c["value"] == 66828.0


def test_money_suffix_word():
    claims, _ = R.extract_claims("Cost: 1,250 USD budgeted.")
    c = live(claims)[0]
    assert c["unit"] == "money"


def test_scale_word_million():
    claims, _ = R.extract_claims("Audience hit 3.5 million users.")
    c = live(claims)[0]
    assert c["value"] == 3_500_000.0 and c["unit"] == "scale"


def test_scale_letter_uppercase():
    claims, _ = R.extract_claims("Reached 30K requests and 5M rows.")
    assert values(claims) == [30_000.0, 5_000_000.0]


def test_lowercase_m_not_scale():
    claims, _ = R.extract_claims("Ran 5 meters then 3k users.")
    assert values(claims) == [5.0, 3000.0]


def test_multiplier_unit_x():
    claims, _ = R.extract_claims("Throughput grew 3x faster.")
    c = live(claims)[0]
    assert c["unit"] == "x"


# --- protected zones -------------------------------------------------------
def test_year_skipped():
    claims, _ = R.extract_claims("In 2024 the tool shipped.")
    assert len(live(claims)) == 0
    s = skipped(claims)[0]
    assert s["skip_reason"] == "YEAR"


def test_semver_skipped():
    claims, _ = R.extract_claims("Tool is recount v1.0.0.")
    assert len(live(claims)) == 0
    assert all(s["skip_reason"] == "SEMVER" for s in skipped(claims))


def test_datetime_skipped():
    claims, _ = R.extract_claims("Taken 2026-11-30 at 09:30.")
    assert len(live(claims)) == 0


def test_url_skipped():
    claims, _ = R.extract_claims("See https://example.com/x/42?page=3 now.")
    assert len(live(claims)) == 0


def test_email_skipped():
    claims, _ = R.extract_claims("Mail agent42@example.com today.")
    assert len(live(claims)) == 0


def test_citation_skipped():
    claims, _ = R.extract_claims("Sales topped 40k units [3].")
    live_v = values(claims)
    assert live_v == [40000.0]
    s = skipped(claims)[0]
    assert s["skip_reason"] == "CITATION"


def test_inline_code_skipped():
    claims, _ = R.extract_claims("The flag `max_retries=5` controls it.")
    assert len(live(claims)) == 0
    assert skipped(claims)[0]["skip_reason"] == "INLINE-CODE"


def test_fence_skipped():
    text = "Before 7 units.\n\n```\nrow 1 2 3\n```\n\nAfter 9 units."
    claims, _ = R.extract_claims(text)
    assert values(claims) == [7.0, 9.0]
    assert len(skipped(claims)) == 3
    assert all(s["skip_reason"] == "FENCE" for s in skipped(claims))


def test_ordinal_skipped():
    claims, _ = R.extract_claims("The 3rd quarter ended.")
    assert len(live(claims)) == 0
    assert skipped(claims)[0]["skip_reason"] == "ORDINAL"


def test_list_marker_skipped():
    claims, _ = R.extract_claims("1. First item\n2. Second item with 5 units.")
    assert values(claims) == [5.0]
    assert skipped(claims)[0]["skip_reason"] == "LIST-NUMBER"


def test_section_number_skipped():
    claims, _ = R.extract_claims("## 3. Results\n\nMedian was 12 units.")
    assert values(claims) == [12.0]
    assert skipped(claims)[0]["skip_reason"] == "SECTION-NUMBER"


def test_decimal_not_mistaken_for_list_marker():
    claims, _ = R.extract_claims("1.5 million units shipped.")
    assert values(claims) == [1_500_000.0]


def test_every_masked_number_cited():
    text = "v1.0.0 and 2026-11-30 and [7]."
    claims, _ = R.extract_claims(text)
    assert len(live(claims)) == 0
    assert len(skipped(claims)) >= 4  # 1.0, 0, 2026, 11, 30, 7


# --- metadata --------------------------------------------------------------
def test_line_and_col():
    claims, _ = R.extract_claims("First line 5 units.\nSecond line 9 units.")
    a, b = live(claims)
    assert a["line"] == 1 and b["line"] == 2
    assert a["col"] == 12 and b["col"] == 13


def test_ids_sequential():
    claims, _ = R.extract_claims("5 units.\n9 units.\nIn 2020.")
    ids = [c["id"] for c in claims]
    assert ids == ["RC-001", "RC-002", "RC-003"]


def test_context_is_line():
    claims, _ = R.extract_claims("Line one: 5 units total.")
    assert live(claims)[0]["context"] == "Line one: 5 units total."


def test_claim_cap_warns():
    text = " ".join(f"{i} units." for i in range(60))
    claims, warns = R.extract_claims(text, max_claims=10)
    assert len(live(claims)) == 10
    assert any(w["code"] == "RC-W-CLAIM-CAP" for w in warns)


def test_european_style_warning():
    _, warns = R.extract_claims("Value 1.234,56 measured.")
    assert any(w["code"] == "RC-W-EURO-NUMBER" for w in warns)


def test_non_ascii_digit_warning():
    _, warns = R.extract_claims("Count: １２３ units.")
    assert any(w["code"] == "RC-W-NON-ASCII-DIGIT" for w in warns)
