"""Build samples/ from the fictional Contoso replay fixture (no Azure access needed).

    python tools/build_samples.py

Writes an English report and CSVs plus a French report, with a fixed scan date so the
output is reproducible. All names, IDs and IPs are fictional (TEST-NET addresses).
"""
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import sfscan  # noqa: E402

FIXTURE = os.path.join(ROOT, "tests", "fixtures", "contoso.json")
NOW = "2026-12-05T09:30:00-05:00"
SAMPLES = os.path.join(ROOT, "samples")


def build(lang: str, keep: dict) -> None:
    tmp = tempfile.mkdtemp(prefix="sfscan-sample-")
    try:
        code = sfscan.main(["--replay", FIXTURE, "--now", NOW, "--out", tmp, "--no-download", "--lang", lang])
        if code != 0:
            raise SystemExit(f"sample build failed for {lang}: exit {code}")
        for name in os.listdir(tmp):
            for prefix, target in keep.items():
                if name.startswith(prefix):
                    shutil.copyfile(os.path.join(tmp, name), os.path.join(SAMPLES, target))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    os.makedirs(SAMPLES, exist_ok=True)
    build("en", {"sfscan-report-": "sfscan-report-contoso-en.html",
                 "sfscan-findings-": "sfscan-findings-contoso.csv",
                 "sfscan-summary-": "sfscan-summary-contoso.csv"})
    build("fr", {"sfscan-report-": "sfscan-report-contoso-fr.html"})
    print(f"Samples written to {SAMPLES}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
