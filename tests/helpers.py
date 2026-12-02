"""Shared helpers: run a full scan against the fictional Contoso replay fixture."""
import copy
import datetime as dt
import json
from pathlib import Path
from typing import Any, Dict, Optional

import sfscan

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "contoso.json"
NOW = dt.datetime.fromisoformat("2026-12-05T09:30:00-05:00")

_BASE: Optional[Dict[str, Any]] = None


def load_fixture() -> Dict[str, Any]:
    global _BASE
    if _BASE is None:
        _BASE = json.loads(FIXTURE.read_text(encoding="utf-8"))
    return copy.deepcopy(_BASE)


def scan(overrides: Optional[Dict[str, Any]] = None, skip=(), subscriptions=None, mg=None) -> sfscan.Scanner:
    """Run every check against the fixture; ``overrides`` replaces named query results."""
    replay = load_fixture()
    replay["queries"].update(overrides or {})
    null = sfscan._NullProgress()
    client = sfscan.ArgClient(null, mg=mg, replay=replay)
    sc = sfscan.Scanner(client, null, NOW.date(), skip=skip, replay=replay)
    sc.resolve_scope(subscriptions, mg)
    sc.run()
    return sc
