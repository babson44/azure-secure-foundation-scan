"""End-to-end CLI behaviour through main() with the replay fixture (no Azure calls)."""
import json
import os

import pytest

import sfscan
from helpers import FIXTURE, load_fixture

NOW = "2026-12-05T09:30:00-05:00"


def run(tmp_path, *extra, replay=None):
    path = FIXTURE
    if replay is not None:
        path = tmp_path / "replay.json"
        path.write_text(json.dumps(replay), encoding="utf-8")
    out = tmp_path / "out"
    code = sfscan.main(["--replay", str(path), "--now", NOW, "--out", str(out), "--no-download", *extra])
    return code, out


def test_full_run_writes_all_outputs(tmp_path, capsys):
    code, out = run(tmp_path)
    assert code == 0
    names = sorted(os.listdir(out))
    assert names == ["sfscan-findings-c0ffee00-20261205-0930.csv", "sfscan-raw-c0ffee00-20261205-0930.json",
                     "sfscan-report-c0ffee00-20261205-0930.html", "sfscan-summary-c0ffee00-20261205-0930.csv"]
    assert "55" in capsys.readouterr().out


def test_french_redacted_run(tmp_path):
    code, out = run(tmp_path, "--lang", "fr", "--redact")
    assert code == 0
    assert all("redacted" in n for n in os.listdir(out))


def test_subscription_filter_and_skip(tmp_path):
    code, out = run(tmp_path, "--subscriptions", "0c0a0001-5b5c-4d1e-9f00-c0a000000001", "--skip", "cost,identity")
    assert code == 0
    raw = json.load(open(next(out.glob("sfscan-raw-*.json")), encoding="utf-8"))
    assert raw["meta"]["subscriptions"] == 1
    assert {c["status"] for c in raw["checks"] if c["category"] in ("cost", "identity")} == {"skipped"}


@pytest.mark.parametrize("args", [("--skip", "bogus"), ("--max-findings-per-check", "0")])
def test_bad_arguments_return_2(tmp_path, args):
    assert run(tmp_path, *args)[0] == 2


def test_not_signed_in_returns_3(tmp_path):
    rp = load_fixture()
    rp["queries"]["subscriptions"] = {"error": "login", "message": "Please run 'az login'"}
    assert run(tmp_path, replay=rp)[0] == 3


def test_no_readable_subscription_returns_4(tmp_path):
    assert run(tmp_path, "--subscriptions", "00000000-0000-0000-0000-000000000000")[0] == 4


def test_version_and_help(capsys):
    with pytest.raises(SystemExit) as e:
        sfscan.main(["--version"])
    assert e.value.code == 0
    assert sfscan.__version__ in capsys.readouterr().out
    with pytest.raises(SystemExit):
        sfscan.main(["--help"])
    assert "--max-findings-per-check" in capsys.readouterr().out
