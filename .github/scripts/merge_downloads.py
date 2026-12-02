#!/usr/bin/env python3
"""Record cumulative release-asset download counts into a CSV history.

The one-line run command downloads sfscan.py from a GitHub release asset, so the
asset ``download_count`` is the best public signal of how many scans were run.
GitHub only exposes the running total, so this upserts today's total per
release asset (keyed by date + tag + asset) and the dashboard derives daily
deltas.

Usage:
    merge_downloads.py <releases.json> <dest.csv>
"""
import csv
import datetime as dt
import json
import os
import sys


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: merge_downloads.py <releases.json> <dest.csv>", file=sys.stderr)
        return 2
    src, dst = sys.argv[1], sys.argv[2]
    with open(src, encoding="utf-8") as f:
        releases = json.load(f)

    rows = {}
    if os.path.exists(dst):
        with open(dst, newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                rows[(r["date"], r["tag"], r["asset"])] = int(r["downloads"])

    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    for rel in releases if isinstance(releases, list) else []:
        for asset in rel.get("assets", []):
            rows[(today, rel.get("tag_name", ""), asset.get("name", ""))] = int(asset.get("download_count", 0))

    with open(dst, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["date", "tag", "asset", "downloads"])
        for key in sorted(rows):
            w.writerow([*key, rows[key]])
    print(f"{dst}: {len(rows)} row(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
