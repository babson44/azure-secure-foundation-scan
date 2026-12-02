import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in (ROOT, ROOT / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import pytest  # noqa: E402

from helpers import NOW, scan  # noqa: E402


@pytest.fixture(scope="session")
def contoso():
    """Scanner after a full run on the Contoso fixture (shared, treat as read-only)."""
    return scan()


@pytest.fixture(scope="session")
def model(contoso):
    import sfscan
    return sfscan.build_model(contoso, lang="en", now=NOW)
