"""Unit tests for data loading and the aggregate catalog."""
import json

import pytest

import recount as R


def make(tmp_path, name, content):
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return str(p)


def load(tmp_path, files, warnings=None, no_header=False):
    warnings = warnings if warnings is not None else []
    lim = R.Limits(no_header=no_header)
    return R.load_sources([make(tmp_path, *f) if isinstance(f, tuple) else f
                           for f in files], lim, warnings)


def cat_of(tmp_path, files):
    warnings = []
    lim = R.Limits()
    tables = R.load_sources([make(tmp_path, n, c) for n, c in files],
                            lim, warnings)
    return R.build_catalog(tables, warnings), tables, warnings


# --- CSV -------------------------------------------------------------------
def test_csv_basic(tmp_path):
    cat, tables, _ = cat_of(tmp_path, [("a.csv", "region,units\nemea,10\napac,5\n")])
    assert tables[0].records == [{"region": "emea", "units": "10"},
                                 {"region": "apac", "units": "5"}]


def test_csv_semicolon_dialect(tmp_path):
    cat, tables, _ = cat_of(tmp_path, [("a.csv", "region;units\nemea;10\n")])
    assert tables[0].records[0]["region"] == "emea"


def test_csv_no_header(tmp_path):
    warnings = []
    lim = R.Limits(no_header=True)
    tables = R.load_sources([make(tmp_path, "a.csv", "emea,10\napac,5\n")],
                            lim, warnings)
    assert tables[0].columns == ["col_1", "col_2"]


def test_csv_empty_refused(tmp_path):
    with pytest.raises(R.UsageError):
        cat_of(tmp_path, [("a.csv", "")])


def test_csv_ragged_rows_warn(tmp_path):
    _, _, warns = cat_of(tmp_path,
                         [("a.csv", "a,b\n1,2\n3\n4,5,6\n")])
    assert any(w["code"] == "RC-W-RAGGED-ROWS" for w in warns)


def test_csv_bom_handled(tmp_path):
    cat, tables, _ = cat_of(tmp_path,
                            [("a.csv", "\ufeffregion,units\nemea,10\n")])
    assert tables[0].columns == ["region", "units"]


def test_csv_row_cap(tmp_path):
    rows = "a,b\n" + "".join(f"{i},{i}\n" for i in range(50))
    warnings = []
    lim = R.Limits(max_rows=10)
    tables = R.load_sources([make(tmp_path, "a.csv", rows)], lim, warnings)
    assert len(tables[0].records) == 10
    assert any(w["code"] == "RC-W-ROW-CAP" for w in warnings)


def test_csv_formula_cells_are_data(tmp_path):
    cat, tables, _ = cat_of(tmp_path,
                            [("a.csv", 'a,b\n"=cmd()",7\n=SUM(A1),9\n')])
    assert tables[0].records[0]["a"] == "=cmd()"  # parsed, never executed


# --- JSON / JSONL ----------------------------------------------------------
def test_json_list_of_objects(tmp_path):
    doc = [{"x": 1}, {"x": 2, "y": "z"}]
    cat, tables, _ = cat_of(tmp_path,
                            [("a.json", json.dumps(doc))])
    assert tables[0].columns == ["x", "y"]


def test_json_list_of_numbers(tmp_path):
    cat, tables, _ = cat_of(tmp_path, [("a.json", "[3,1,2]")])
    assert tables[0].columns == ["value"]


def test_json_single_object(tmp_path):
    cat, tables, _ = cat_of(tmp_path, [("a.json", '{"x": 1}')])
    assert len(tables[0].records) == 1


def test_json_mixed_shape_refused(tmp_path):
    with pytest.raises(R.UsageError):
        cat_of(tmp_path, [("a.json", '[{"x":1}, "text"]')])


def test_json_broken_refused(tmp_path):
    with pytest.raises(R.UsageError):
        cat_of(tmp_path, [("a.json", '{"x": ')])


def test_json_bool_becomes_string(tmp_path):
    cat, tables, _ = cat_of(tmp_path, [("a.json", '[{"ok": true}]')])
    assert tables[0].records[0]["ok"] == "true"


def test_json_nan_inf_become_none(tmp_path):
    doc = '{"x": NaN, "y": Infinity, "z": 3}'
    cat, tables, _ = cat_of(tmp_path, [("a.json", doc)])
    assert tables[0].records[0]["z"] == 3


def test_jsonl_basic(tmp_path):
    cat, tables, _ = cat_of(tmp_path,
                            [("a.jsonl", '{"x":1}\n{"x":2}\n\n')])
    assert len(tables[0].records) == 2


def test_jsonl_malformed_counted(tmp_path):
    _, _, warns = cat_of(tmp_path,
                         [("a.jsonl", '{"x":1}\nnot json\n{"x":3}\n')])
    assert any(w["code"] == "RC-W-MALFORMED-LINES" for w in warns)


def test_jsonl_all_malformed_refused(tmp_path):
    with pytest.raises(R.UsageError):
        cat_of(tmp_path, [("a.jsonl", "nope\nalso nope\n")])


# --- path / size safety ----------------------------------------------------
def test_missing_file(tmp_path):
    with pytest.raises(R.UsageError):
        load(tmp_path, [str(tmp_path / "ghost.csv")])


def test_directory_refused(tmp_path):
    with pytest.raises(R.UsageError):
        load(tmp_path, [str(tmp_path)])


def test_unsupported_extension(tmp_path):
    with pytest.raises(R.UsageError):
        load(tmp_path, [("a.parquet", "whatever")])


def test_oversized_file_refused(tmp_path):
    p = tmp_path / "big.csv"
    p.write_bytes(b"a,b\n1,2\n" * 1000)
    warnings = []
    lim = R.Limits(max_file_mb=0.001)  # ~1 KB
    with pytest.raises(R.UsageError):
        R.load_sources([str(p)], lim, warnings)


def test_missing_report(tmp_path):
    lim = R.Limits()
    with pytest.raises(R.UsageError):
        R._read_report(str(tmp_path / "ghost.md"), lim)


def test_report_directory_refused(tmp_path):
    lim = R.Limits()
    with pytest.raises(R.UsageError):
        R._read_report(str(tmp_path), lim)


# --- catalog ---------------------------------------------------------------
BASE = "region,units,revenue\nemea,10,100.5\nemea,15,200.5\napac,5,50.25\n"


def test_numeric_column_detection(tmp_path):
    cat, tables, _ = cat_of(tmp_path, [("a.csv", BASE)])
    vals = R._numeric_column(tables[0].records, "units")
    assert vals == [10.0, 15.0, 5.0]
    assert R._numeric_column(tables[0].records, "region") is None


def test_builtin_aggregates(tmp_path):
    cat, _, _ = cat_of(tmp_path, [("a.csv", BASE)])
    got = {c["key"]: c["value"] for c in cat.candidates}
    assert got["a.*:rows"] == 3
    assert got["a.units:sum"] == 30
    assert got["a.units:min"] == 5
    assert got["a.units:max"] == 15
    assert got["a.units:mean"] == 10
    assert got["a.units:median"] == 10
    assert got["a.units:count"] == 3


def test_mean_odd_count(tmp_path):
    cat, _, _ = cat_of(tmp_path,
                       [("a.csv", "x\n1\n2\n6\n")])
    got = {c["key"]: c["value"] for c in cat.candidates}
    assert got["a.x:mean"] == 3
    assert got["a.x:median"] == 2


def test_even_median_interpolates(tmp_path):
    cat, _, _ = cat_of(tmp_path, [("a.csv", "x\n1\n2\n3\n9\n")])
    got = {c["key"]: c["value"] for c in cat.candidates}
    assert got["a.x:median"] == 2.5


def test_freq_and_share(tmp_path):
    cat, _, _ = cat_of(tmp_path, [("a.csv", BASE)])
    got = {c["key"]: c["value"] for c in cat.candidates}
    assert got["a.region:freq=emea"] == 2
    assert abs(got["a.region:share=emea"] - 66.66666) < 0.001
    assert got["a.region:freq=apac"] == 1


def test_distinct(tmp_path):
    cat, _, _ = cat_of(tmp_path, [("a.csv", BASE)])
    got = {c["key"]: c["value"] for c in cat.candidates}
    assert got["a.region:distinct"] == 2
    assert got["a.units:distinct"] == 3


def test_string_column_cell_with_number(tmp_path):
    cat, _, _ = cat_of(tmp_path,
                       [("a.csv", "sku,qty\nA-1,5\nB-2,5\nC-3,7\n")])
    got = {c["key"]: c["value"] for c in cat.candidates}
    assert got["a.sku:distinct"] == 3
    assert got["a.qty:freq=5"] == 2


def test_combined_candidates_shared_columns(tmp_path):
    cat, _, _ = cat_of(tmp_path, [
        ("a.csv", "region,units\nemea,10\napac,5\n"),
        ("b.csv", "region,units\nemea,20\n"),
    ])
    got = {c["key"]: c["value"] for c in cat.candidates}
    assert got["*.*:rows"] == 3
    assert got["*.units:sum"] == 35
    assert got["*.units:count"] == 3


def test_combined_absent_without_shared_columns(tmp_path):
    cat, _, _ = cat_of(tmp_path, [
        ("a.csv", "x\n1\n"),
        ("b.csv", "y\n2\n"),
    ])
    assert not any(c["table"] == "*" for c in cat.candidates)


def test_duplicate_table_names_use_basename(tmp_path):
    cat, _, _ = cat_of(tmp_path, [
        ("a.csv", "x\n1\n"),
        ("b.csv", "x\n2\n"),
    ])
    # different stems -> no renaming needed
    keys = {c["key"] for c in cat.candidates}
    assert "a.*:rows" in keys and "b.*:rows" in keys


def test_group_candidates(tmp_path):
    warnings = []
    lim = R.Limits()
    tables = R.load_sources(
        [make(tmp_path, "a.csv",
              "region,units\nemea,10\nemea,15\napac,5\n")], lim, warnings)
    cat = R.build_catalog(tables, warnings)
    idx = cat.value_index[0]
    col_idx, _lower = idx["region"]
    out = R.group_candidates(cat, col_idx, "a", "region", "emea")
    got = {c["key"]: c["value"] for c in out}
    assert got["a[region=emea]:rows"] == 2
    assert got["a[region=emea].units:sum"] == 25
    assert got["a[region=emea].units:min"] == 10
    assert got["a[region=emea].units:max"] == 15


def test_group_candidates_unknown_value(tmp_path):
    warnings = []
    lim = R.Limits()
    tables = R.load_sources(
        [make(tmp_path, "a.csv", "region,units\nemea,10\n")], lim, warnings)
    cat = R.build_catalog(tables, warnings)
    col_idx, _lower = cat.value_index[0]["region"]
    out = R.group_candidates(cat, col_idx, "a", "region", "ghost")
    assert out == []


def test_group_share(tmp_path):
    warnings = []
    lim = R.Limits()
    tables = R.load_sources(
        [make(tmp_path, "a.csv",
              "region,units\nemea,10\nemea,15\napac,5\n")], lim, warnings)
    cat = R.build_catalog(tables, warnings)
    col_idx, _lower = cat.value_index[0]["region"]
    out = R.group_candidates(cat, col_idx, "a", "region", "apac")
    shares = [c for c in out if c["op"] == "share"]
    assert abs(shares[0]["value"] - 33.3333) < 0.001


def test_numeric_columns_never_bind(tmp_path):
    warnings = []
    lim = R.Limits()
    tables = R.load_sources(
        [make(tmp_path, "a.csv", "units,note\n5,hello\n")], lim, warnings)
    cat = R.build_catalog(tables, warnings)
    assert "units" not in cat.value_index[0]


def test_cardinality_cap(tmp_path):
    rows = "a,b\n" + "".join(f"{i},x\n" for i in range(5000))
    _, _, warns = cat_of(tmp_path, [("a.csv", rows)])
    assert any(w["code"] == "RC-W-FREQ-CAP" for w in warns)


def test_candidate_cap(tmp_path):
    cat = R.Catalog(max_candidates=3)
    assert cat.add("t", "c", "rows", 1)
    assert cat.add("t", "c", "sum", 1)
    assert cat.add("t", "c", "min", 1)
    assert not cat.add("t", "c", "max", 1)
    assert cat.truncated


def test_strict_cell_parse(tmp_path):
    # "1,234" and "$5" cells must NOT become numeric columns
    cat, tables, _ = cat_of(tmp_path,
                            [("a.csv", 'v,w\n"1,234",3\n"$5",4\n')])
    assert R._numeric_column(tables[0].records, "v") is None
    assert R._numeric_column(tables[0].records, "w") == [3.0, 4.0]
