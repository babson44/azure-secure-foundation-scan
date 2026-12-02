"""Scoring formula, top-10 ranking and KPIs."""
import sfscan


def F(sev, affected=1, check="NET-01", title="t", sub="s1"):
    return sfscan.Finding(check_id=check, severity=sev, affected=affected, title_en=title, sub_id=sub)


def test_penalty_formula():
    # no findings: no penalty, cap from declared severity
    assert sfscan.check_penalty("High", [], 100) == (0.0, 15)
    # one Medium finding on 100 resources: 2 x (1 + 20 x 1/100) = 2.4, cap = 3 x High
    pen, cap = sfscan.check_penalty("High", [F("Medium")], 100)
    assert round(pen, 6) == 2.4 and cap == 15
    # widespread finding is capped at 3 x weight
    assert sfscan.check_penalty("Low", [F("Critical", affected=500)], 100) == (30, 30)
    # Info findings never penalize
    assert sfscan.check_penalty("Medium", [F("Info", affected=50)], 100) == (0.0, 6)


def test_one_noisy_check_cannot_zero_the_score():
    clean = [("High", [])] * 9
    noisy = [("Critical", [F("Critical", affected=10_000)])]
    # caps: 9 x 15 + 30 = 165; the noisy check costs at most its own cap (30) -> 100 x (1 - 30/165) = 82
    assert sfscan.posture_score(clean + noisy, 1000) == 82
    assert sfscan.posture_score(clean, 1000) == 100
    assert sfscan.posture_score([], 1000) is None


def test_fixture_scores(model):
    assert model["score"] == 55
    cats = {c["id"]: c["score"] for c in model["categories"]}
    assert cats == {"defender": 38, "policy": 54, "network": 62, "resilience": 56, "lifecycle": 60,
                    "cost": 62, "identity": 60}
    subs = {s["name"]: s["score"] for s in model["subscriptions"]}
    assert subs["Contoso-Legacy-DC"] == 50 and subs["Contoso-Identity"] == 85
    assert all(0 <= v <= 100 for v in subs.values())


def test_kpis(model):
    k = model["kpis"]
    assert (k["critical"], k["high"], k["medium"], k["low"], k["info"]) == (52, 99, 129, 115, 23)
    assert k["defenderCoverage"] == 42.9
    assert k["unprotectedVms"] == 44
    assert k["exposedMgmtPorts"] == 3
    assert k["eosServers"] == 19
    assert k["annualWaste"] == {"amount": 97192, "currency": "CAD", "other": 0}


def test_top_fixes_grouped_and_ranked(model):
    top = model["top"]
    assert len(top) == 10
    ranks = [(sfscan.SEV_RANK[t["severity"]], -t["affected"]) for t in top]
    assert ranks == sorted(ranks)
    assert len({(t["check"], t["title_en"]) for t in top}) == 10
    assert all(t["severity"] != "Info" and t["affected"] >= t["findings"] >= 1 for t in top)


def test_top_fixes_prefer_quick_wins_on_ties():
    def res(cid, title):
        return sfscan.CheckResult(cid, findings=[F("High", check=cid, title=title)])
    high_effort = next(c for c, ck in sfscan.CHECKS.items() if ck["effort"] == "High")
    low_effort = next(c for c, ck in sfscan.CHECKS.items() if ck["effort"] == "Low")
    top = sfscan.top_fixes({high_effort: res(high_effort, "a"), low_effort: res(low_effort, "b")})
    assert [t["check"] for t in top] == [low_effort, high_effort]
