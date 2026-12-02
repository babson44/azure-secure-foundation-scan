"""Per-check behaviour against the fictional Contoso fixture, plus focused unit cases."""
import collections
import datetime as dt

import pytest

import helpers
import sfscan
from helpers import scan

# check id -> (findings, {severity: count}) observed on tests/fixtures/contoso.json
EXPECTED = {
    "DEF-01": (32, {"High": 16, "Medium": 6, "Info": 10}),
    "DEF-02": (7, {"High": 2, "Medium": 2, "Info": 3}),
    "DEF-03": (58, {"Critical": 33, "Medium": 20, "Low": 5}),
    "DEF-04": (30, {"Medium": 30}),
    "POL-01": (2, {"High": 2}),
    "POL-02": (6, {"Low": 6}),
    "POL-03": (2, {"Medium": 2}),
    "POL-04": (7, {"Low": 4, "Info": 3}),
    "POL-05": (21, {"Medium": 21}),
    "POL-06": (1, {"Medium": 1}),
    "POL-07": (16, {"Low": 16}),
    "NET-01": (6, {"Critical": 5, "Medium": 1}),
    "NET-02": (12, {"High": 12}),
    "NET-03": (5, {"Medium": 5}),
    "NET-04": (9, {"High": 7, "Medium": 2}),
    "NET-05": (1, {"High": 1}),
    "NET-06": (5, {"Medium": 5}),
    "NET-07": (11, {"Medium": 7, "Low": 4}),
    "NET-08": (7, {"Info": 7}),
    "NET-09": (2, {"Medium": 2}),
    "RES-01": (44, {"High": 44}),
    "RES-02": (1, {"High": 1}),
    "RES-03": (3, {"Low": 3}),
    "RES-04": (2, {"Low": 2}),
    "RES-05": (3, {"Medium": 3}),
    "RES-06": (9, {"Medium": 9}),
    "LCM-01": (19, {"Critical": 10, "High": 9}),
    "LCM-03": (15, {"Low": 15}),
    "LCM-04": (4, {"Critical": 4}),
    "CST-01": (17, {"Low": 17}),
    "CST-02": (4, {"Low": 4}),
    "CST-03": (5, {"Low": 5}),
    "CST-04": (3, {"Medium": 3}),
    "CST-05": (8, {"Low": 8}),
    "CST-06": (2, {"Medium": 2}),
    "CST-07": (4, {"Low": 4}),
    "CST-08": (22, {"Low": 22}),
    "IAM-01": (2, {"High": 2}),
    "IAM-02": (4, {"Medium": 4}),
    "IAM-03": (4, {"Medium": 4}),
    "ADV-01": (0, {}),
    "ADV-02": (3, {"High": 3}),
}


def test_every_check_has_expectation_or_is_not_assessed(contoso):
    assert set(EXPECTED) | {"LCM-02", "IAM-04"} == set(sfscan.CHECKS)


@pytest.mark.parametrize("cid", sorted(EXPECTED))
def test_check_results(contoso, cid):
    res = contoso.results[cid]
    total, sevs = EXPECTED[cid]
    assert res.status == "ok"
    assert len(res.findings) == total
    assert dict(collections.Counter(f.severity for f in res.findings)) == sevs
    for f in res.findings:
        assert f.title_en and f.title_fr
        assert f.learn_url.startswith("https://learn.microsoft.com/")
        assert f.sub_id == "" or f.sub_id in contoso.subs


def test_registry_is_complete():
    for cid, ck in sfscan.CHECKS.items():
        assert ck["id"] == cid
        assert ck["category"] in sfscan.CATEGORY_IDS
        assert ck["severity"] in sfscan.SEVERITIES
        assert ck["effort"] in sfscan.EFFORT_RANK
        for key in ("title_en", "title_fr", "why_en", "why_fr", "remediation_en", "remediation_fr"):
            assert ck[key].strip(), (cid, key)
            assert "\u2013" not in ck[key] and "\u2014" not in ck[key], (cid, key)
        assert ck["learn_url"].startswith("https://learn.microsoft.com/")
        assert cid in sfscan.BUILDERS


def test_permission_error_marks_not_assessed(contoso):
    res = contoso.results["LCM-02"]
    assert res.status == "not_assessed"
    assert "Missing permission" in res.reason_en and "Permission manquante" in res.reason_fr
    assert contoso.results["IAM-04"].status == "not_assessed"


def test_sql_end_of_support_rows():
    sub = "0c0a0001-5b5c-4d1e-9f00-c0a000000001"
    rows = [
        {"id": f"/subscriptions/{sub}/resourceGroups/rg/providers/Microsoft.SqlVirtualMachine/sqlVirtualMachines/a",
         "name": "a", "type": "microsoft.sqlvirtualmachine/sqlvirtualmachines", "resourceGroup": "rg",
         "subscriptionId": sub, "location": "canadacentral", "tags": {}, "offer": "SQL2014SP3-WS2012R2",
         "version": "", "edition": "Enterprise"},
        {"id": f"/subscriptions/{sub}/resourceGroups/rg/providers/Microsoft.SqlVirtualMachine/sqlVirtualMachines/b",
         "name": "b", "type": "microsoft.sqlvirtualmachine/sqlvirtualmachines", "resourceGroup": "rg",
         "subscriptionId": sub, "location": "canadacentral", "tags": {}, "offer": "SQL2022-WS2022",
         "version": "", "edition": "Standard"},
    ]
    sc = scan({"LCM-02": rows}, skip=("defender", "policy", "network", "resilience", "cost", "identity"))
    res = sc.results["LCM-02"]
    assert res.status == "ok"
    assert [f.resource_name for f in res.findings] == ["a"]
    assert res.findings[0].severity == "Critical"
    assert "2024-07-09" in res.findings[0].detail_en


def test_skip_category():
    sc = scan(skip=("cost",))
    cost = [r for cid, r in sc.results.items() if sfscan.CHECKS[cid]["category"] == "cost"]
    assert cost and all(r.status == "skipped" and not r.findings for r in cost)
    assert sc.results["NET-01"].status == "ok"


def test_advisor_security_dedup_with_defender(contoso):
    adv = contoso.results["ADV-01"]
    assert adv.findings == [] and "Merged into DEF-03" in adv.note_en
    # when Defender assessments are unreadable, Advisor security recommendations are reported instead
    sc = scan({"DEF-03": {"error": "permission", "message": "AuthorizationFailed"}},
              skip=("policy", "network", "resilience", "lifecycle", "cost", "identity"))
    assert sc.results["DEF-03"].status == "not_assessed"
    assert sc.results["ADV-01"].status == "ok"


def test_container_image_vulnerabilities_roll_up_per_registry(contoso):
    rows = [f for f in contoso.results["DEF-03"].findings if f.meta.get("assessment") == "image-vulns"]
    assert sorted((f.severity, f.affected) for f in rows) == [("Critical", 4), ("Medium", 6)]
    assert all(f.resource_name == "crcontosoapps" for f in rows)
    assert "37 vulnerable package finding(s) across 4 image(s)" in [f for f in rows if f.affected == 4][0].detail_en


def test_missing_defender_pricing_is_not_reported_as_off():
    """Some tenants return no pricing rows in Resource Graph: that must not read as 'plan off'."""
    only_def = ("policy", "network", "resilience", "lifecycle", "cost", "identity")
    sc = scan({"pricings": []}, skip=only_def)
    for cid in ("DEF-01", "DEF-04"):
        assert sc.results[cid].status == "not_assessed"
        assert sc.results[cid].findings == []
    assert sfscan.compute_kpis(sc)["defenderCoverage"] is None

    rows = helpers.load_fixture()["queries"]["pricings"]
    gone = rows[0]["subscriptionId"].lower()
    sc = scan({"pricings": [r for r in rows if r["subscriptionId"].lower() != gone]}, skip=only_def)
    for cid in ("DEF-01", "DEF-04"):
        res = sc.results[cid]
        assert res.status == "ok" and "1 subscription" in res.note_en
        assert all(f.sub_id.lower() != gone for f in res.findings)
    assert gone not in sc.extra["defender_matrix"]


@pytest.mark.parametrize("days,sev", [(-1, "Critical"), (0, "High"), (180, "High"), (181, "Medium"),
                                      (365, "Medium"), (366, "Low")])
def test_date_severity(days, sev):
    today = dt.date(2026, 12, 5)
    assert sfscan._date_sev(today + dt.timedelta(days=days), today) == sev
    assert sfscan._date_sev(None, today) == "Medium"


def test_port_ranges_and_internet_sources():
    assert sfscan._port_ranges("*") == [(0, 65535)]
    assert sfscan._port_ranges("3380-3390", ["22", "443,445"]) == [(3380, 3390), (22, 22), (443, 443), (445, 445)]
    assert sfscan._is_internet("Internet", None)
    assert sfscan._is_internet("", ["10.0.0.0/8", "0.0.0.0/0"])
    assert not sfscan._is_internet("VirtualNetwork", ["10.0.0.0/8"])


@pytest.mark.parametrize("args,year", [
    (("Windows Server 2012 R2 Datacenter", "", "", "", ""), "2012"),
    (("", "windows server 2016 standard", "", "", ""), "2016"),
    (("", "", "WindowsServer", "2016-Datacenter", ""), "2016"),
    (("", "", "WindowsServer", "2022-datacenter-azure-edition", ""), ""),
    (("", "", "", "", "6.3.9600"), "2012"),
    (("Ubuntu 22.04", "", "", "", ""), ""),
])
def test_detect_windows_server(args, year):
    assert sfscan._detect_windows_server(*args)[0] == year


def test_nsg_rule_to_all_ports_counts_as_management_exposure():
    sub = "0c0a0001-5b5c-4d1e-9f00-c0a000000001"
    row = {"id": f"/subscriptions/{sub}/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/n",
           "name": "n", "type": "microsoft.network/networksecuritygroups", "resourceGroup": "rg",
           "subscriptionId": sub, "location": "canadacentral", "tags": {}, "ruleName": "any-any", "priority": 100,
           "protocol": "*", "src": "*", "srcs": [], "port": "*", "ports": [], "attached": 1}
    icmp = dict(row, ruleName="ping", protocol="Icmp")
    sc = scan({"NET-01": [row, icmp]}, skip=("defender", "policy", "resilience", "lifecycle", "cost", "identity"))
    fs = sc.results["NET-01"].findings
    assert len(fs) == 1 and fs[0].severity == "Critical" and fs[0].meta["all_ports"]
    assert sc.extra["exposed_mgmt"] == 1
