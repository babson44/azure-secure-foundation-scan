"""CSV / JSON writers and redaction."""
import csv
import json

import sfscan
from helpers import NOW


def _write(model, tmp_path, lang="en"):
    paths = sfscan.output_paths(str(tmp_path), model, NOW.strftime("%Y%m%d-%H%M"))
    sfscan.write_outputs(paths, model, lang)
    return paths


def test_file_names_and_findings_csv(model, tmp_path):
    paths = _write(model, tmp_path)
    assert paths["html"].endswith("sfscan-report-c0ffee00-20261205-0930.html")
    assert paths["csv"].endswith("sfscan-findings-c0ffee00-20261205-0930.csv")
    raw = open(paths["csv"], "rb").read()
    assert raw.startswith(b"\xef\xbb\xbf")
    rows = list(csv.reader(open(paths["csv"], encoding="utf-8-sig", newline="")))
    assert rows[0] == sfscan.CSV_COLUMNS
    assert len(rows) - 1 == len(model["_all"]) == 418
    sub_names = {r[2] for r in rows[1:]}
    assert "Contoso-Prod-Core" in sub_names
    assert {r[16] for r in rows[1:]} <= {"ARG", "Advisor", "Defender", "Policy"}


def test_french_csv_keeps_accents(contoso, tmp_path):
    fr = sfscan.build_model(contoso, lang="fr", now=NOW)
    paths = _write(fr, tmp_path, "fr")
    text = open(paths["csv"], encoding="utf-8-sig").read()
    assert "Couverture Defender" in text or "é" in text


def test_summary_csv_and_raw_json(model, tmp_path):
    paths = _write(model, tmp_path)
    rows = list(csv.DictReader(open(paths["summary"], encoding="utf-8-sig", newline="")))
    levels = {r["Level"] for r in rows}
    assert levels == {"Tenant", "Category", "Subscription", "SubscriptionCategory"}
    assert next(r for r in rows if r["Level"] == "Tenant")["Score"] == "55"
    data = json.load(open(paths["json"], encoding="utf-8"))
    assert {"meta", "score", "kpis", "categories", "top", "subscriptions", "checks", "defender",
            "findings"} <= set(data)
    assert "_all" not in data and len(data["findings"]) == 418


def test_csv_formula_injection_is_neutralized():
    assert sfscan._csv_safe("=HYPERLINK(\"x\")") == "'=HYPERLINK(\"x\")"
    assert sfscan._csv_safe("@SUM(1)") == "'@SUM(1)"
    assert sfscan._csv_safe("-12.5") == "-12.5"
    assert sfscan._csv_safe("vm-01") == "vm-01"


def test_max_findings_per_check_limits_html_only(contoso):
    m = sfscan.build_model(contoso, max_per_check=2, now=NOW)
    assert len(m["_all"]) == 418
    assert max(sum(1 for f in m["findings"] if f["check"] == c["id"]) for c in m["checks"]) == 2
    assert m["score"] == 55


def test_redaction_leaves_no_identifiers(contoso, tmp_path):
    m = sfscan.build_model(contoso, redact=True, now=NOW)
    paths = _write(m, tmp_path)
    assert "redacted" in paths["html"]
    secrets = set(contoso.subs) | {s["name"] for s in contoso.subs.values()} | {contoso.tenant_id}
    for res in contoso.results.values():
        for f in res.findings:
            # built-in policy names also appear as public Defender recommendation titles
            if f.rtype.startswith("microsoft.authorization/"):
                continue
            if f.rtype and f.resource_name and "/" not in f.resource_name and len(f.resource_name) > 6:
                secrets.add(f.resource_name)
    if contoso.account.get("user"):
        secrets.add(contoso.account["user"])
    for key in ("html", "csv", "summary", "json"):
        text = open(paths[key], encoding="utf-8-sig").read()
        leaked = sorted(s for s in secrets if s and s in text)
        assert not leaked, (key, leaked[:5])
        for ip in ("203.0.113.", "198.51.100."):
            assert ip not in text, (key, ip)
