"""Validate every Resource Graph query in sfscan.py against the live service (read-only).

    az login
    python tools/validate_kql.py                       # current az subscription
    python tools/validate_kql.py --subscriptions ID1,ID2

Each query runs once with '| take 1' through sfscan's own read-only client, so this
catches KQL parser errors (reserved words, bad syntax, unknown functions) that the
offline fixture cannot. Exit code 1 if any query is rejected.
"""
import argparse
import os
import sys
from typing import List, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import sfscan  # noqa: E402


def queries() -> List[Tuple[str, str, str]]:
    out = [("subscriptions", sfscan.SUBSCRIPTIONS_KQL, "tenant")]
    out += [(name, d["kql"], d["scope"]) for name, d in sfscan.DATASETS.items()]
    out += [(cid, ck["kql"], ck["scope"]) for cid, ck in sfscan.CHECKS.items() if ck["kql"]]
    out.append(("POL-05-names", "policyresources | where type =~ 'microsoft.authorization/policydefinitions' "
                "| where tolower(id) in ('x') | project id=tolower(id), dn=tostring(properties.displayName)", "tenant"))
    return out


def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--subscriptions", help="Comma-separated subscription IDs (default: current az subscription).")
    args = ap.parse_args(argv)
    if args.subscriptions:
        subs = [s.strip() for s in args.subscriptions.split(",") if s.strip()]
    else:
        subs = [sfscan.run_az(["account", "show"])["id"]]
    progress = sfscan.Progress(1, stream=sys.stderr, quiet=True)
    client = sfscan.ArgClient(progress)
    client.subs = subs
    failed = 0
    for name, kql, scope in queries():
        try:
            rows = client.query(name, kql.rstrip() + "\n| take 1", "subs" if scope == "tenant" else scope)
            print(f"OK    {name:<14} {'rows' if rows else 'no rows'}")
        except sfscan.AzPermissionError as exc:
            print(f"PERM  {name:<14} {exc}")
        except sfscan.AzError as exc:
            failed += 1
            print(f"FAIL  {name:<14} {exc}")
    print(f"\n{len(queries()) - failed} of {len(queries())} queries accepted by Resource Graph.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
