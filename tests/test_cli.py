"""CLI behavior: exit codes, output formats, argument safety."""
import json
import os
import subprocess
import sys

import pytest

SCRIPT = os.path.join(os.path.dirname(__file__), "..", "scripts", "recount.py")

CLEAN_CSV = "region,units\nemea,10\nemea,15\napac,5\n"


def run_cli(args, cwd):
    return subprocess.run(
        [sys.executable, SCRIPT] + args,
        cwd=cwd, capture_output=True, text=True, timeout=60)


def write(tmp_path, name, content):
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return name


def make_report(tmp_path):
    write(tmp_path, "report.md", "Total: 30 units.\nAPAC units: 7.\n")
    write(tmp_path, "data.csv", CLEAN_CSV)
    return ["scan", "report.md", "--data", "data.csv"]


def test_pass_exit_zero(tmp_path):
    write(tmp_path, "report.md", "Total: 30 units.\n")
    write(tmp_path, "data.csv", CLEAN_CSV)
    r = run_cli(["scan", "report.md", "--data", "data.csv"], tmp_path)
    assert r.returncode == 0
    assert "verdict: PASS" in r.stdout


def test_drift_exit_one(tmp_path):
    args = make_report(tmp_path)
    r = run_cli(args, tmp_path)
    assert r.returncode == 1
    assert "verdict: DRIFTED" in r.stdout
    assert "RC-D" in r.stdout


def test_strict_ambiguous_exit_one(tmp_path):
    write(tmp_path, "report.md", "Count: 3.\n")  # rows + counts -> ambiguous
    write(tmp_path, "data.csv", CLEAN_CSV)
    r = run_cli(["scan", "report.md", "--data", "data.csv", "--strict"],
                tmp_path)
    assert r.returncode == 1
    r2 = run_cli(["scan", "report.md", "--data", "data.csv"], tmp_path)
    assert r2.returncode == 0


def test_json_format(tmp_path):
    args = make_report(tmp_path)
    r = run_cli(args + ["--format", "json"], tmp_path)
    assert r.returncode == 1
    doc = json.loads(r.stdout)
    assert doc["tool"] == "recount"
    assert doc["verdict"] == "DRIFTED"
    codes = {f["code"] for f in doc["findings"]}
    assert "RC-D" in codes
    assert doc["summary"]["DRIFT"] >= 1


def test_missing_report_exit_two(tmp_path):
    r = run_cli(["scan", "ghost.md", "--data", "d.csv"], tmp_path)
    assert r.returncode == 2
    assert "usage error" in r.stderr


def test_missing_data_exit_two(tmp_path):
    write(tmp_path, "report.md", "Rows: 3.\n")
    r = run_cli(["scan", "report.md", "--data", "ghost.csv"], tmp_path)
    assert r.returncode == 2


def test_no_data_flag_exit_two(tmp_path):
    write(tmp_path, "report.md", "Rows: 3.\n")
    r = run_cli(["scan", "report.md"], tmp_path)
    assert r.returncode == 2


def test_unsupported_extension_exit_two(tmp_path):
    write(tmp_path, "report.md", "Rows: 3.\n")
    write(tmp_path, "d.parquet", "x")
    r = run_cli(["scan", "report.md", "--data", "d.parquet"], tmp_path)
    assert r.returncode == 2


def test_directory_as_data_exit_two(tmp_path):
    write(tmp_path, "report.md", "Rows: 3.\n")
    r = run_cli(["scan", "report.md", "--data", "."], tmp_path)
    assert r.returncode == 2


def test_directory_as_report_exit_two(tmp_path):
    r = run_cli(["scan", ".", "--data", "."], tmp_path)
    assert r.returncode == 2


def test_oversized_report_exit_two(tmp_path):
    write(tmp_path, "report.md", "x " * 100000 + "\nRows: 3.")
    r = run_cli(["scan", "report.md", "--data", "d.csv",
                 "--max-file-mb", "0.001"], tmp_path)
    assert r.returncode == 2
    assert "limit" in r.stderr


def test_bad_tolerance_exit_two(tmp_path):
    args = make_report(tmp_path)
    r = run_cli(args + ["--tol", "-1"], tmp_path)
    assert r.returncode == 2


def test_negative_limits_exit_two(tmp_path):
    args = make_report(tmp_path)
    r = run_cli(args + ["--max-rows", "0"], tmp_path)
    assert r.returncode == 2


def test_unknown_command_exit_two(tmp_path):
    r = run_cli(["frobnicate"], tmp_path)
    assert r.returncode == 2


def test_version_command(tmp_path):
    r = run_cli(["version"], tmp_path)
    assert r.returncode == 0
    assert r.stdout.strip() == "recount 1.0.0"


def test_help_command(tmp_path):
    r = run_cli(["--help"], tmp_path)
    assert r.returncode == 0
    assert "recount" in r.stdout


def test_selfcheck_command(tmp_path):
    r = run_cli(["selfcheck"], tmp_path)
    assert r.returncode == 0
    assert "selfcheck PASS" in r.stdout


def test_examples_clean_passes(tmp_path):
    repo = os.path.abspath(os.path.join(SCRIPT, "..", ".."))
    r = run_cli(["scan", "examples/clean-report.md", "--data",
                 "examples/sales.csv", "examples/events.jsonl"], repo)
    assert r.returncode == 0
    assert "verdict: PASS" in r.stdout


def test_examples_drifted_fails(tmp_path):
    repo = os.path.abspath(os.path.join(SCRIPT, "..", ".."))
    r = run_cli(["scan", "examples/drifted-report.md", "--data",
                 "examples/sales.csv", "examples/events.jsonl"], repo)
    assert r.returncode == 1
    assert "verdict: DRIFTED" in r.stdout


def test_no_header_flag(tmp_path):
    write(tmp_path, "report.md", "Rows: 2.\nTotal: 15.\n")
    write(tmp_path, "d.csv", "emea,10\napac,5\n")
    r = run_cli(["scan", "report.md", "--data", "d.csv", "--no-header"],
                tmp_path)
    assert r.returncode == 0
