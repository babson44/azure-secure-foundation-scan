#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Azure Secure Foundation Quick Scan (sfscan).

Read-only Azure posture scanner. It queries Azure Resource Graph through the
Azure CLI across every subscription the signed-in identity can read, then
writes a self-contained HTML dashboard, a findings CSV, a summary CSV and a raw
JSON file.

Safety model
------------
* Every Azure call goes through :func:`run_az`, which only accepts an explicit
  allowlist of read commands (``az account show``, ``az rest --method get`` on
  Azure Resource Manager and ``az rest --method post`` to the Resource Graph
  query endpoint). Anything else raises :class:`ReadOnlyViolation`.
* No telemetry and no third-party endpoints. The HTML report embeds all CSS,
  JavaScript and charts inline and works offline.
* Standard library only. The script never reads stdin, so it can be piped:
  ``curl -sSL <url>/sfscan.py | python3 -``.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import datetime as dt
import hashlib
import json
import math
import os
import random
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
import zipfile
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

__version__ = "1.0.0"
TOOL_NAME = "Azure Secure Foundation Quick Scan"
TOOL_SHORT = "sfscan"
REPO_URL_HINT = "github.com/babson44/azure-secure-foundation-scan"

ARG_API_VERSION = "2022-10-01"
ARM_ENDPOINT = "https://management.azure.com/"
ARG_ENDPOINT = "https://management.azure.com/providers/Microsoft.ResourceGraph/resources"
ARG_URL = f"{ARG_ENDPOINT}?api-version={ARG_API_VERSION}"

ARG_PAGE_SIZE = 1000
ARG_SUB_BATCH = 1000
MAX_WORKERS = 4
QUERY_TIMEOUT_S = 180
MAX_RETRIES = 5
HEARTBEAT_S = 15

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
SEV_WEIGHT = {"Critical": 10.0, "High": 5.0, "Medium": 2.0, "Low": 0.5, "Info": 0.0}
EFFORT_RANK = {"Low": 0, "Medium": 1, "High": 2}
PENALTY_CAP_MULTIPLIER = 3.0
PENALTY_SPREAD_FACTOR = 20.0

CATEGORIES: List[Tuple[str, str, str]] = [
    ("defender", "Defender for Cloud coverage", "Couverture Defender for Cloud"),
    ("policy", "Policy and governance", "Politiques et gouvernance"),
    ("network", "Network exposure", "Exposition réseau"),
    ("resilience", "Resilience", "Résilience"),
    ("lifecycle", "Lifecycle and end of support", "Cycle de vie et fin de support"),
    ("cost", "Cost waste and orphans", "Gaspillage et ressources orphelines"),
    ("identity", "Identity and access", "Identités et accès"),
]
CATEGORY_IDS = [c[0] for c in CATEGORIES]
SKIPPABLE = CATEGORY_IDS + ["advisor"]

DEFAULT_REQUIRED_TAGS = ("owner", "environment", "costcenter")

# ---------------------------------------------------------------------------
# Read-only Azure CLI wrapper
# ---------------------------------------------------------------------------

#: Words that must never appear as an az command token. Checked by run_az and
#: by tests/test_readonly_guard.py.
WRITE_VERBS = frozenset({
    "create", "delete", "update", "set", "assign", "put", "patch", "register",
    "unregister", "remove", "add", "purge", "start", "stop", "restart",
    "deallocate", "import", "upgrade", "install", "invoke", "reset",
    "regenerate", "lock", "unlock", "login", "logout", "enable", "disable",
})

#: The only az command prefixes this tool may run.
ALLOWED_COMMANDS: Tuple[Tuple[str, ...], ...] = (
    ("account", "show"),
    ("rest",),
)

#: Allowed HTTP methods for ``az rest``. POST is only allowed to ARG_ENDPOINT.
ALLOWED_REST_METHODS = ("get", "post")


class ReadOnlyViolation(RuntimeError):
    """Raised when code tries to run an az command outside the read allowlist."""


class AzError(RuntimeError):
    """Generic Azure CLI failure."""


class AzPermissionError(AzError):
    """The caller lacks permission (or the provider is not registered)."""


class AzLoginError(AzError):
    """The Azure CLI is not signed in or the token expired."""


class AzThrottledError(AzError):
    """Throttled (HTTP 429) or transient server error after all retries."""


def _opt_value(args: Sequence[str], *names: str) -> Optional[str]:
    """Return the value following an option (``--x v`` or ``--x=v``)."""
    lowered = [str(a) for a in args]
    for i, a in enumerate(lowered):
        al = a.lower()
        for n in names:
            if al == n and i + 1 < len(lowered):
                return lowered[i + 1]
            if al.startswith(n + "="):
                return a[len(n) + 1:]
    return None


def _count_opt(args: Sequence[str], *names: str) -> int:
    n = 0
    for a in args:
        al = str(a).lower()
        if any(al == x or al.startswith(x + "=") for x in names):
            n += 1
    return n


def validate_az_args(args: Sequence[str]) -> None:
    """Raise :class:`ReadOnlyViolation` unless ``args`` is an allowlisted read.

    Rules:
    * leading command tokens (before the first ``-`` option) must exactly match
      an entry in :data:`ALLOWED_COMMANDS` and contain no write verb;
    * ``az rest`` must use ``--method get`` against Azure Resource Manager, or
      ``--method post`` against the Resource Graph query endpoint only.
    """
    if not args:
        raise ReadOnlyViolation("empty az command")
    cmd: List[str] = []
    for a in args:
        s = str(a)
        if s.startswith("-"):
            break
        cmd.append(s.lower())
    for t in cmd:
        if t in WRITE_VERBS:
            raise ReadOnlyViolation(f"write verb '{t}' is not allowed: az {' '.join(cmd)}")
    if tuple(cmd) not in ALLOWED_COMMANDS:
        raise ReadOnlyViolation(f"command not in read allowlist: az {' '.join(cmd)}")
    if cmd == ["rest"]:
        if _count_opt(args, "--method", "-m") != 1:
            raise ReadOnlyViolation("az rest must specify exactly one --method")
        method = (_opt_value(args, "--method", "-m") or "").lower()
        url = _opt_value(args, "--url", "--uri", "-u") or ""
        if _count_opt(args, "--url", "--uri", "-u") != 1:
            raise ReadOnlyViolation("az rest must specify exactly one --url")
        if method not in ALLOWED_REST_METHODS:
            raise ReadOnlyViolation(f"HTTP method '{method}' is not allowed")
        base = url.split("?", 1)[0].rstrip("/").lower()
        if method == "get":
            if not url.lower().startswith(ARM_ENDPOINT):
                raise ReadOnlyViolation("az rest GET is only allowed against Azure Resource Manager")
        elif base != ARG_ENDPOINT.lower():
            raise ReadOnlyViolation("az rest POST is only allowed to the Resource Graph query endpoint")


def _az_executable() -> str:
    exe = shutil.which("az") or shutil.which("az.cmd")
    if not exe:
        raise AzError("Azure CLI (az) was not found. Install it or run from Azure Cloud Shell.")
    return exe


def _exec_az(args: Sequence[str], timeout: float) -> Tuple[int, str, str]:
    """Execute az. The ONLY place in this file that launches the Azure CLI."""
    validate_az_args(args)
    env = dict(os.environ)
    env.setdefault("AZURE_CORE_NO_COLOR", "1")
    env["AZURE_CORE_ONLY_SHOW_ERRORS"] = "1"
    env["AZURE_CORE_COLLECT_TELEMETRY"] = "0"
    env.setdefault("PYTHONIOENCODING", "utf-8")
    cmd = [_az_executable()] + [str(a) for a in args] + ["--only-show-errors", "--output", "json"]
    proc = subprocess.run(  # noqa: S603 - arguments validated by validate_az_args
        cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, env=env,
    )
    return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace")


#: Indirection so tests can stub the executor. Production code never changes it.
AZ_EXECUTOR: Callable[[Sequence[str], float], Tuple[int, str, str]] = _exec_az

_RX_THROTTLE = re.compile(r"\b429\b|too ?many ?requests|ratelimit|throttl", re.I)
_RX_TRANSIENT = re.compile(
    r"\b50[0234]\b|internalservererror|serviceunavailable|gatewaytimeout|badgateway|"
    r"connection (?:aborted|reset)|timed out|temporarily unavailable", re.I)
_RX_PERMISSION = re.compile(
    r"authorizationfailed|\bforbidden\b|\b403\b|does not have authorization|insufficient ?privileges|"
    r"subscriptionnotregistered|not registered to use namespace", re.I)
_RX_LOGIN = re.compile(r"az login|aadsts|interactive authentication|refresh token|not logged in|"
                       r"please run 'az account|no subscription found", re.I)


def _arm_error_text(text: str) -> str:
    """Turn 'Bad Request({"error":{...}})' from az into 'code: message; detail ...' when possible."""
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return ""
    try:
        err = json.loads(text[start:end + 1]).get("error") or {}
    except (ValueError, AttributeError):
        return ""
    parts: List[str] = []
    msg = _s(err.get("message"))
    corr = re.search(r"correlationId\s*=\s*([0-9a-f-]{36})", msg, re.I)
    if msg and not msg.lower().startswith("please provide below info"):
        parts.append(msg)
    for d in err.get("details") or []:
        if not isinstance(d, dict):
            continue
        code, dmsg = _s(d.get("code")), _s(d.get("message"))
        if "line" in d:
            parts.append(f"{code} at line {d.get('line')}, position {d.get('characterPositionInLine')} "
                         f"near '{_s(d.get('token'))}'")
        elif dmsg and dmsg != code:
            parts.append(f"{code}: {dmsg}" if code else dmsg)
    if not parts:
        return ""
    text = (_s(err.get("code")) + ": " if err.get("code") else "") + "; ".join(parts)
    return text + (f" (correlation ID {corr.group(1)})" if corr else "")


def _short_err(text: str, limit: int = 300) -> str:
    text = " ".join((text or "").split())
    for marker in ("ERROR:", "Error:"):
        if marker in text:
            text = text[text.index(marker) + len(marker):].strip()
            break
    return (_arm_error_text(text) or text)[:limit]


def run_az(args: Sequence[str], timeout: float = QUERY_TIMEOUT_S, retries: int = MAX_RETRIES) -> Any:
    """Run an allowlisted, read-only az command and return parsed JSON.

    Retries throttling (429), transient 5xx errors and timeouts with
    exponential backoff plus jitter.
    """
    validate_az_args(args)
    attempt = 0
    while True:
        attempt += 1
        try:
            rc, out, err = AZ_EXECUTOR(args, timeout)
        except subprocess.TimeoutExpired:
            rc, out, err = 1, "", "request timed out"
        if rc == 0:
            out = out.strip()
            if not out:
                return None
            try:
                return json.loads(out)
            except ValueError as exc:
                raise AzError(f"az returned invalid JSON: {exc}") from exc
        if _RX_PERMISSION.search(err):
            raise AzPermissionError(_short_err(err))
        if _RX_LOGIN.search(err) and not _RX_THROTTLE.search(err):
            raise AzLoginError(_short_err(err))
        transient = bool(_RX_THROTTLE.search(err) or _RX_TRANSIENT.search(err))
        if transient and attempt <= retries:
            delay = min(60.0, (2 ** (attempt - 1)) * 1.5) + random.uniform(0, 1.0)
            if _RX_THROTTLE.search(err):
                delay += 2.0
            time.sleep(delay)
            continue
        if transient:
            raise AzThrottledError(_short_err(err))
        raise AzError(_short_err(err) or f"az exited with code {rc}")


# ---------------------------------------------------------------------------
# Progress engine (stderr)
# ---------------------------------------------------------------------------

_tls = threading.local()


def _fmt_dur(seconds: float) -> str:
    seconds = max(0, int(seconds))
    return f"{seconds // 60:02d}:{seconds % 60:02d}"


class Progress:
    """Spinner, step counters, progress bar, ETA and heartbeat on stderr."""

    SPIN_UNI = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    SPIN_ASCII = "|/-\\"

    def __init__(self, total_steps: int, stream: Any = None, quiet: bool = False) -> None:
        self.stream = stream or sys.stderr
        self.quiet = quiet
        try:
            self.tty = bool(self.stream.isatty())
        except Exception:
            self.tty = False
        enc = (getattr(self.stream, "encoding", "") or "").lower()
        self.uni = "utf" in enc
        win_ansi = os.name != "nt" or bool(os.environ.get("WT_SESSION") or os.environ.get("TERM")
                                           or os.environ.get("ANSICON"))
        self.color = self.tty and not os.environ.get("NO_COLOR") and win_ansi
        self.total = total_steps
        self.done = 0
        self.active: Dict[str, Dict[str, Any]] = {}
        self.t0 = time.monotonic()
        self.lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._last_beat = self.t0
        self._line_len = 0
        self._frame = 0

    # -- colour helpers
    def c(self, text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def ok_mark(self) -> str:
        return self.c("✔" if self.uni else "OK", "32")

    def warn_mark(self) -> str:
        return self.c("!" , "33")

    def bad_mark(self) -> str:
        return self.c("✖" if self.uni else "X", "31")

    # -- lifecycle
    def start(self) -> None:
        if self.quiet:
            return
        self._thread = threading.Thread(target=self._loop, name="sfscan-progress", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=1)
        with self.lock:
            self._clear()

    # -- step API
    def step_start(self, key: str, idx: int, label: str) -> None:
        with self.lock:
            self.active[key] = {"idx": idx, "label": label, "status": "", "rows": 0, "start": time.monotonic()}
        _tls.step = key

    def status(self, text: str) -> None:
        key = getattr(_tls, "step", None)
        with self.lock:
            if key in self.active:
                self.active[key]["status"] = text

    def rows(self, n: int) -> None:
        key = getattr(_tls, "step", None)
        with self.lock:
            if key in self.active:
                self.active[key]["rows"] += n

    def step_end(self, key: str, message: str, mark: str = "ok") -> None:
        with self.lock:
            st = self.active.pop(key, None)
            self.done += 1
            secs = time.monotonic() - st["start"] if st else 0.0
            sym = {"ok": self.ok_mark(), "warn": self.warn_mark(), "bad": self.bad_mark()}[mark]
            label = st["label"] if st else key
            self.log(f"{sym} {label} - {message} ({secs:.1f}s)")

    def log(self, text: str) -> None:
        if self.quiet:
            return
        with self.lock:
            self._clear()
            print(text, file=self.stream, flush=True)
            self._last_beat = time.monotonic()
            self._draw()

    # -- rendering
    def _clear(self) -> None:
        if self.tty and self._line_len:
            self.stream.write("\r" + " " * self._line_len + "\r")
            self.stream.flush()
            self._line_len = 0

    def _bar(self, frac: float, width: int = 20) -> str:
        full = int(round(frac * width))
        a, b = ("█", "░") if self.uni else ("#", "-")
        return a * full + b * (width - full)

    def line(self) -> str:
        elapsed = time.monotonic() - self.t0
        frac = self.done / self.total if self.total else 1.0
        eta = ""
        if self.done:
            remaining = (elapsed / self.done) * (self.total - self.done)
            eta = f" ETA {_fmt_dur(remaining)}"
        spin_set = self.SPIN_UNI if self.uni else self.SPIN_ASCII
        spin = spin_set[self._frame % len(spin_set)]
        if self.active:
            key = max(self.active, key=lambda k: self.active[k]["start"])
            st = self.active[key]
            more = f" (+{len(self.active) - 1} more)" if len(self.active) > 1 else ""
            dots = "…" if self.uni else "..."
            status = f" {st['status']}{dots}" if st["status"] else ""
            head = f"[{st['idx']}/{self.total}] {st['label']}{more} {spin}{status} {st['rows']} rows"
        else:
            head = f"{spin} working"
        return f"{head}  ({_fmt_dur(elapsed)})  {self._bar(frac)} {int(frac * 100):3d}%{eta}"

    def _draw(self) -> None:
        if not self.tty or self.quiet or self._stop.is_set():
            return
        text = self.line()
        width = max(20, shutil.get_terminal_size((100, 20)).columns - 1)
        if len(text) > width:
            text = text[: width - 1]
        self.stream.write("\r" + text + " " * max(0, self._line_len - len(text)))
        self.stream.flush()
        self._line_len = len(text)

    def _loop(self) -> None:
        while not self._stop.wait(0.12):
            with self.lock:
                self._frame += 1
                now = time.monotonic()
                if self.tty:
                    self._draw()
                elif now - self._last_beat >= HEARTBEAT_S:
                    print("  ... " + self.line(), file=self.stream, flush=True)
                    self._last_beat = now


class _NullProgress(Progress):
    def __init__(self) -> None:
        super().__init__(1, quiet=True)


# ---------------------------------------------------------------------------
# Azure Resource Graph client (paged, batched, throttle-aware)
# ---------------------------------------------------------------------------


def _chunks(items: Sequence[str], size: int) -> Iterable[List[str]]:
    for i in range(0, len(items), size):
        yield list(items[i:i + size])


class ArgClient:
    """Run Resource Graph queries via ``az rest`` POST to the ARG endpoint.

    * ``scope='subs'``   - batches of <= 1,000 in-scope subscriptions.
    * ``scope='above'``  - same, plus ``AtScopeAboveAndBelow`` so assignments at
      parent management groups are returned (policy and role assignments).
    * ``scope='tenant'`` - no subscription list (tenant, or the --mg scope).

    Using ``az rest`` with a body file (instead of ``az graph query``) avoids
    installing the resource-graph extension and avoids Windows command-line
    length limits when passing up to 1,000 subscription IDs.
    """

    def __init__(self, progress: Progress, mg: Optional[str] = None,
                 replay: Optional[Dict[str, Any]] = None, debug: bool = False) -> None:
        self.subs: List[str] = []
        self.mg = mg
        self.progress = progress
        self.replay = replay
        self.debug = debug
        self.calls = 0
        self._lock = threading.Lock()

    def _post(self, body: Dict[str, Any]) -> Dict[str, Any]:
        fd, path = tempfile.mkstemp(prefix="sfscan-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(body, fh)
            with self._lock:
                self.calls += 1
            resp = run_az(["rest", "--method", "post", "--url", ARG_URL, "--body", "@" + path])
            return resp or {}
        finally:
            try:
                os.remove(path)
            except OSError:
                pass

    def query(self, name: str, kql: str, scope: str = "subs", max_rows: Optional[int] = None) -> List[Dict[str, Any]]:
        """Return all rows (or up to ``max_rows``) for ``kql``."""
        if self.replay is not None:
            entry = self.replay.get("queries", {}).get(name)
            if isinstance(entry, dict) and "error" in entry:
                kind = entry.get("error")
                msg = entry.get("message", "simulated error")
                if kind == "permission":
                    raise AzPermissionError(msg)
                if kind == "login":
                    raise AzLoginError(msg)
                raise AzError(msg)
            rows = [dict(r) for r in (entry or [])]
            self.progress.rows(len(rows))
            return rows[:max_rows] if max_rows else rows
        batches: List[Optional[List[str]]]
        if scope == "tenant":
            batches = [None]
        else:
            if not self.subs:
                return []
            batches = list(_chunks(self.subs, ARG_SUB_BATCH))
        out: List[Dict[str, Any]] = []
        for batch in batches:
            skip: Optional[str] = None
            while True:
                options: Dict[str, Any] = {"$top": ARG_PAGE_SIZE, "resultFormat": "objectArray"}
                if scope == "above":
                    options["authorizationScopeFilter"] = "AtScopeAboveAndBelow"
                if skip:
                    options["$skipToken"] = skip
                body: Dict[str, Any] = {"query": kql, "options": options}
                if batch is not None:
                    body["subscriptions"] = batch
                elif self.mg:
                    body["managementGroups"] = [self.mg]
                if self.debug:
                    self.progress.log(f"  [debug] ARG {name}: batch={len(batch or [])} skip={'yes' if skip else 'no'}")
                resp = self._post(body)
                data = resp.get("data") or []
                if isinstance(data, dict):  # table format fallback
                    cols = [c["name"] for c in data.get("columns", [])]
                    data = [dict(zip(cols, r)) for r in data.get("rows", [])]
                out.extend(data)
                self.progress.rows(len(data))
                skip = resp.get("$skipToken") or resp.get("skipToken")
                if not skip or (max_rows and len(out) >= max_rows):
                    break
            if max_rows and len(out) >= max_rows:
                break
        return out[:max_rows] if max_rows else out


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    """One row in the report. ``affected`` is the number of resources it covers."""

    check_id: str
    severity: str
    sub_id: str = ""
    rg: str = ""
    resource_name: str = ""
    resource_id: str = ""
    rtype: str = ""
    location: str = ""
    detail_en: str = ""
    detail_fr: str = ""
    affected: int = 1
    tags: Dict[str, str] = field(default_factory=dict)
    source: str = "ARG"
    title_en: str = ""
    title_fr: str = ""
    learn_url: str = ""
    savings: float = 0.0
    currency: str = ""
    meta: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CheckResult:
    check_id: str
    status: str = "ok"  # ok | not_assessed | skipped
    reason_en: str = ""
    reason_fr: str = ""
    findings: List[Finding] = field(default_factory=list)
    total_findings: int = 0
    affected_total: int = 0
    max_severity: str = ""
    duration: float = 0.0
    note_en: str = ""
    note_fr: str = ""


# ---------------------------------------------------------------------------
# Reference data (versioned, sourced)
# ---------------------------------------------------------------------------

REFERENCE_LAST_REVIEWED = "2026-12-01"

#: End-of-support dates (Microsoft Lifecycle). key -> (label, date, learn url)
LIFECYCLE: Dict[str, Tuple[str, str, str]] = {
    "ws2008": ("Windows Server 2008 / 2008 R2", "2020-01-14",
               "https://learn.microsoft.com/lifecycle/products/windows-server-2008-r2"),
    "ws2012": ("Windows Server 2012 / 2012 R2", "2023-10-10",
               "https://learn.microsoft.com/lifecycle/products/windows-server-2012-r2"),
    "ws2016": ("Windows Server 2016", "2027-01-12",
               "https://learn.microsoft.com/lifecycle/products/windows-server-2016"),
    "sql2008": ("SQL Server 2008 / 2008 R2", "2019-07-09",
                "https://learn.microsoft.com/lifecycle/products/microsoft-sql-server-2008-r2"),
    "sql2012": ("SQL Server 2012", "2022-07-12",
                "https://learn.microsoft.com/lifecycle/products/microsoft-sql-server-2012"),
    "sql2014": ("SQL Server 2014", "2024-07-09",
                "https://learn.microsoft.com/lifecycle/products/sql-server-2014"),
    "sql2016": ("SQL Server 2016", "2026-07-14",
                "https://learn.microsoft.com/lifecycle/products/sql-server-2016"),
}

RETIRING_SKUS_SOURCE = ("https://learn.microsoft.com/azure/virtual-machines/sizes/lifecycle/"
                        "retirements-and-capacity-restrictions")
RETIRING_SKUS_LAST_REVIEWED = REFERENCE_LAST_REVIEWED

#: VM size series on Azure's published retirement list.
#: (series label, planned retirement date, regex on the size name without "standard_")
RETIRING_SKUS: List[Tuple[str, str, str]] = [
    ("D / Ds (v1)", "2028-05-01", r"ds?(1[1-4]|[1-4])"),
    ("Dv2 / Dsv2", "2028-05-01", r"ds?(1[1-5]|[1-5])(-\d+)?_v2(_promo)?"),
    ("Ls", "2028-05-01", r"l(4|8|16|32)s"),
    ("Av2 / Amv2", "2028-11-15", r"a\d+m?_v2"),
    ("B (v1)", "2028-11-15", r"b\d+(ls|s|ms)"),
    ("F / Fs", "2028-11-15", r"f(1|2|4|8|16)s?"),
    ("Fsv2", "2028-11-15", r"f\d+s_v2"),
    ("G / Gs", "2028-11-15", r"gs?[1-5](-\d+)?"),
    ("Lsv2", "2028-11-15", r"l\d+s_v2"),
    ("Dv3 / Dsv3", "2029-11-15", r"d\d+s?_v3"),
    ("Ev3 / Esv3", "2029-11-15", r"e\d+(-\d+)?i?s?_v3"),
    ("DCsv2", "2026-06-30", r"dc\d+s_v2"),
    ("DCas / DCads / ECas / ECads cc_v5", "2026-09-01", r"[de]c\d+ad?s_cc_v5"),
    ("DCsv3 / DCdsv3", "2029-10-31", r"dc\d+d?s_v3"),
    ("M192i v2", "2027-03-31", r"m192id?m?s_v2"),
    ("NCv3", "2025-09-30", r"nc\d+r?s_v3"),
    ("NVv3", "2026-09-30", r"nv\d+s_v3"),
    ("NVv4", "2026-09-30", r"nv\d+as_v4"),
    ("NP", "2027-05-31", r"np\d+s"),
    ("HC", "2027-05-31", r"hc44(-\d+)?r?s"),
    ("HBv2", "2027-05-31", r"hb120(-\d+)?rs_v2"),
]
_RETIRING_RX = [(label, date, re.compile(r"^(?:standard_|basic_)?" + rx + r"$", re.I))
                for label, date, rx in RETIRING_SKUS]

DEFENDER_PLANS: List[Tuple[str, str, Tuple[str, ...]]] = [
    # (pricing name, label, resource types it protects; empty = whole subscription)
    ("VirtualMachines", "Servers", ("microsoft.compute/virtualmachines", "microsoft.hybridcompute/machines",
                                    "microsoft.compute/virtualmachinescalesets")),
    ("SqlServers", "SQL", ("microsoft.sql/servers",)),
    ("StorageAccounts", "Storage", ("microsoft.storage/storageaccounts",)),
    ("Containers", "Containers", ("microsoft.containerservice/managedclusters",
                                  "microsoft.containerregistry/registries")),
    ("KeyVaults", "Key Vault", ("microsoft.keyvault/vaults",)),
    ("AppServices", "App Service", ("microsoft.web/sites",)),
    ("Arm", "Resource Manager", ()),
    ("CloudPosture", "CSPM", ()),
]

MCSB_ID = "1f3afdf9-d0c9-4c3d-847f-89da613e70a8"
NIST_80053_R5_ID = "179d1daa-458f-4e47-8086-2a68d0d6c38f"
ROLE_OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
ROLE_CONTRIBUTOR = "b24988ac-6180-42a0-ab88-20f7382dd24c"

MGMT_PORTS = {22: "SSH", 3389: "RDP", 5985: "WinRM", 5986: "WinRM/HTTPS"}
RISKY_PORTS = {22: "SSH", 3389: "RDP", 445: "SMB", 1433: "SQL Server", 3306: "MySQL",
               5432: "PostgreSQL", 5985: "WinRM", 5986: "WinRM/HTTPS"}
INTERNET_SOURCES = {"*", "0.0.0.0/0", "0.0.0.0", "internet", "any", "::/0"}
NSG_EXEMPT_SUBNETS = {"gatewaysubnet", "azurefirewallsubnet", "azurefirewallmanagementsubnet",
                      "azurebastionsubnet", "routeserversubnet"}
PROD_TAG_KEYS = {"env", "environment", "stage", "tier"}
PROD_TAG_VALUES = {"prod", "production", "prd"}

# ---------------------------------------------------------------------------
# Shared datasets (queried once, reused by several checks)
# ---------------------------------------------------------------------------

DATASETS: Dict[str, Dict[str, str]] = {
    "baseline": {"scope": "subs", "kql": """
resources
| summarize n=count() by subscriptionId, type=tolower(type)"""},
    "vms": {"scope": "subs", "kql": """
resources
| where type =~ 'microsoft.compute/virtualmachines'
| project id, name, resourceGroup, subscriptionId, location, tags, zones,
  vmSize=tostring(properties.hardwareProfile.vmSize),
  osType=tostring(properties.storageProfile.osDisk.osType),
  offer=tostring(properties.storageProfile.imageReference.offer),
  sku=tostring(properties.storageProfile.imageReference.sku),
  osName=tostring(properties.extended.instanceView.osName),
  osVersion=tostring(properties.extended.instanceView.osVersion),
  powerState=tostring(properties.extended.instanceView.powerState.code),
  avset=tostring(properties.availabilitySet.id),
  vmss=tostring(properties.virtualMachineScaleSet.id)"""},
    "arc": {"scope": "subs", "kql": """
resources
| where type =~ 'microsoft.hybridcompute/machines'
| project id, name, resourceGroup, subscriptionId, location, tags,
  osName=tostring(properties.osName), osSku=tostring(properties.osSku),
  osVersion=tostring(properties.osVersion), osType=tostring(properties.osType),
  status=tostring(properties.status)"""},
    "protected": {"scope": "subs", "kql": """
recoveryservicesresources
| where type =~ 'microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems'
| extend src=tolower(tostring(properties.sourceResourceId))
| where src contains '/microsoft.compute/virtualmachines/'
| distinct src"""},
    "pricings": {"scope": "subs", "kql": """
securityresources
| where type =~ 'microsoft.security/pricings'
| project subscriptionId, plan=name, tier=tostring(properties.pricingTier), subPlan=tostring(properties.subPlan)"""},
    "storage": {"scope": "subs", "kql": """
resources
| where type =~ 'microsoft.storage/storageaccounts'
| project id, name, resourceGroup, subscriptionId, location, tags, kind,
  pna=tostring(properties.publicNetworkAccess), blobPublic=tostring(properties.allowBlobPublicAccess),
  httpsOnly=tostring(properties.supportsHttpsTrafficOnly), tls=tostring(properties.minimumTlsVersion),
  defaultAction=tostring(properties.networkAcls.defaultAction),
  pe=coalesce(array_length(properties.privateEndpointConnections), 0)"""},
    "advisor": {"scope": "subs", "kql": """
advisorresources
| where type =~ 'microsoft.advisor/recommendations'
| where tostring(properties.recommendationStatus) !in~ ('Completed', 'Dismissed', 'Postponed')
  and tostring(properties.platformState) !~ 'Resolved'
  and tostring(properties.customerState) !in~ ('Dismissed', 'Postponed')
| extend category=tostring(properties.category), impact=tostring(properties.impact),
  subCategory=tostring(properties.extendedProperties.recommendationSubCategory)
| where category =~ 'Cost' or subCategory =~ 'ServiceUpgradeAndRetirement'
  or (impact =~ 'High' and category in~ ('Security', 'HighAvailability'))
| project id, subscriptionId, resourceGroup, category, impact, subCategory,
  problem=tostring(properties.shortDescription.problem),
  solution=tostring(properties.shortDescription.solution),
  impactedField=tostring(properties.impactedField), impactedValue=tostring(properties.impactedValue),
  resId=tolower(tostring(properties.resourceMetadata.resourceId)),
  recType=tostring(properties.recommendationTypeId),
  annualSavings=todouble(properties.extendedProperties.annualSavingsAmount),
  savings=todouble(properties.extendedProperties.savingsAmount),
  currency=tostring(properties.extendedProperties.savingsCurrency),
  retirementDate=tostring(properties.extendedProperties.retirementDate),
  retirementFeature=tostring(properties.extendedProperties.retirementFeatureName)"""},
    "roles": {"scope": "above", "kql": f"""
authorizationresources
| where type =~ 'microsoft.authorization/roleassignments'
| extend roleId=tolower(extract('([0-9a-fA-F-]{{36}})$', 1, tostring(properties.roleDefinitionId)))
| where roleId in ('{ROLE_OWNER}', '{ROLE_CONTRIBUTOR}')
| project id, subscriptionId, scope=tostring(properties.scope), principalId=tostring(properties.principalId),
  principalType=tostring(properties.principalType), roleId"""},
    "policyassign": {"scope": "above", "kql": """
policyresources
| where type =~ 'microsoft.authorization/policyassignments'
| project id, name, subscriptionId, scope=tostring(properties.scope),
  defId=tolower(tostring(properties.policyDefinitionId)),
  displayName=tostring(properties.displayName), enforcementMode=tostring(properties.enforcementMode)"""},
    "rgs": {"scope": "subs", "kql": """
resourcecontainers
| where type =~ 'microsoft.resources/subscriptions/resourcegroups'
| project id, name, subscriptionId, location, tags, managedBy"""},
    "topology": {"scope": "subs", "kql": """
resources
| where type in~ ('microsoft.network/virtualnetworks', 'microsoft.network/azurefirewalls',
  'microsoft.network/bastionhosts', 'microsoft.network/ddosprotectionplans',
  'microsoft.network/virtualnetworkgateways', 'microsoft.network/virtualwans')
| extend peerings=iff(type =~ 'microsoft.network/virtualnetworks',
  coalesce(array_length(properties.virtualNetworkPeerings), 0), 0),
  ddos=iff(type =~ 'microsoft.network/virtualnetworks', tostring(properties.enableDdosProtection), '')
| summarize n=count(), peerings=sum(peerings), ddosOn=countif(ddos =~ 'true')
  by subscriptionId, type=tolower(type)"""},
}

SUBSCRIPTIONS_KQL = """
resourcecontainers
| where type =~ 'microsoft.resources/subscriptions'
| project subscriptionId, name, state=tostring(properties.state), tenantId,
  mgChain=properties.managementGroupAncestorsChain"""

# ---------------------------------------------------------------------------
# CHECKS registry
# ---------------------------------------------------------------------------

L = "https://learn.microsoft.com/"


def _check(cid: str, category: str, severity: str, effort: str, title_en: str, title_fr: str,
           why_en: str, why_fr: str, remediation_en: str, remediation_fr: str, learn_url: str,
           kql: str = "", scope: str = "subs", uses: Tuple[str, ...] = (), source: str = "ARG") -> Dict[str, Any]:
    return {"id": cid, "category": category, "severity": severity, "effort": effort,
            "title_en": title_en, "title_fr": title_fr, "why_en": why_en, "why_fr": why_fr,
            "remediation_en": remediation_en, "remediation_fr": remediation_fr,
            "learn_url": learn_url, "kql": kql.strip(), "scope": scope, "uses": uses, "source": source}


_CHECK_LIST: List[Dict[str, Any]] = [
    # ---------------- 1. Defender for Cloud ----------------
    _check("DEF-01", "defender", "High", "Low",
           "Defender plan not enabled", "Plan Defender non activé",
           "Workloads without a Defender plan get no threat detection, so an attack can go unnoticed.",
           "Les charges sans plan Defender n'ont aucune détection des menaces : une attaque peut passer inaperçue.",
           "In Defender for Cloud > Environment settings, turn on the plan for this subscription (Standard tier).",
           "Dans Defender for Cloud > Paramètres d'environnement, activez le plan pour cet abonnement (niveau Standard).",
           L + "azure/defender-for-cloud/connect-azure-subscription", uses=("pricings", "baseline"), source="Defender"),
    _check("DEF-02", "defender", "Medium", "Medium",
           "Low Defender for Cloud secure score", "Degré de sécurisation Defender for Cloud faible",
           "The secure score summarizes how many recommended controls are in place. A low score means broad gaps.",
           "Le degré de sécurisation résume les contrôles recommandés en place. Un score faible signale des lacunes importantes.",
           "Work through the secure score controls with the highest potential increase first.",
           "Traitez d'abord les contrôles qui augmentent le plus le degré de sécurisation.",
           L + "azure/defender-for-cloud/secure-score-security-controls", source="Defender", kql="""
securityresources
| where type =~ 'microsoft.security/securescores' and name =~ 'ascScore'
| project subscriptionId, current=todouble(properties.score.current), maxScore=todouble(properties.score.max),
  pct=todouble(properties.score.percentage)"""),
    _check("DEF-03", "defender", "High", "Medium",
           "Unhealthy Defender for Cloud recommendation", "Recommandation Defender for Cloud non conforme",
           "Defender for Cloud flags this configuration as a security weakness on your resources.",
           "Defender for Cloud signale cette configuration comme une faiblesse de sécurité sur vos ressources.",
           "Open the recommendation in Defender for Cloud and follow its remediation steps (many offer a Fix button).",
           "Ouvrez la recommandation dans Defender for Cloud et suivez les étapes de correction (plusieurs offrent un bouton Corriger).",
           L + "azure/defender-for-cloud/review-security-recommendations", source="Defender", kql="""
securityresources
| where type =~ 'microsoft.security/assessments'
| where tostring(properties.status.code) =~ 'Unhealthy'
| extend sev=tostring(properties.metadata.severity), rec=tostring(properties.displayName),
  rid=tolower(coalesce(tostring(properties.resourceDetails.Id), tostring(properties.resourceDetails.ResourceId),
  tostring(split(tolower(id), '/providers/microsoft.security/assessments/')[0])))
| extend ent=rid has '/securityentitydata/'
| extend key=iff(ent, 'image-vulns', name), rec=iff(ent, '', rec),
  reg=iff(ent, tostring(split(rid, '/securityentitydata/')[0]), '')
| summarize n=count(), imgs=dcount(rid), sample=take_any(rid) by subscriptionId, key, rec, sev, reg"""),
    _check("DEF-04", "defender", "Medium", "Low",
           "Resource not covered by a Defender plan", "Ressource non couverte par un plan Defender",
           "This resource type is supported by Defender for Cloud but its plan is off in the subscription.",
           "Ce type de ressource est pris en charge par Defender for Cloud, mais son plan est désactivé dans l'abonnement.",
           "Enable the matching Defender plan on the subscription (see DEF-01).",
           "Activez le plan Defender correspondant dans l'abonnement (voir DEF-01).",
           L + "azure/defender-for-cloud/defender-for-cloud-introduction", uses=("pricings",), source="Defender", kql="""
resources
| where type in~ ('microsoft.compute/virtualmachines', 'microsoft.hybridcompute/machines', 'microsoft.sql/servers',
  'microsoft.storage/storageaccounts', 'microsoft.containerservice/managedclusters', 'microsoft.keyvault/vaults',
  'microsoft.web/sites')
| project id, name, type=tolower(type), resourceGroup, subscriptionId, location, tags"""),
    # ---------------- 2. Policy and governance ----------------
    _check("POL-01", "policy", "High", "Low",
           "Microsoft cloud security benchmark not assigned", "Référentiel de sécurité cloud Microsoft non attribué",
           "Without the benchmark initiative there is no baseline to measure security compliance against.",
           "Sans cette initiative, il n'y a aucune référence pour mesurer la conformité de sécurité.",
           "Assign the Microsoft cloud security benchmark initiative at the management group (preferred) or subscription.",
           "Attribuez l'initiative du référentiel de sécurité cloud Microsoft au groupe d'administration (idéalement) ou à l'abonnement.",
           L + "security/benchmark/azure/introduction", uses=("policyassign",), source="Policy"),
    _check("POL-02", "policy", "Low", "Low",
           "NIST SP 800-53 Rev. 5 not assigned", "NIST SP 800-53 rév. 5 non attribué",
           "Regulated organizations often need NIST evidence. Assigning it gives a compliance view at no cost.",
           "Les organisations réglementées ont souvent besoin de preuves NIST. L'attribuer donne une vue de conformité sans frais.",
           "If NIST applies to you, assign the NIST SP 800-53 Rev. 5 initiative in audit mode.",
           "Si NIST s'applique à vous, attribuez l'initiative NIST SP 800-53 rév. 5 en mode audit.",
           L + "azure/governance/policy/samples/nist-sp-800-53-r5", uses=("policyassign",), source="Policy"),
    _check("POL-03", "policy", "Medium", "Low",
           "Policy assignment not enforced", "Attribution de stratégie non appliquée",
           "With enforcement mode DoNotEnforce, deny and remediation effects do nothing; the policy only reports.",
           "En mode DoNotEnforce, les effets deny et de correction sont inactifs : la stratégie ne fait que rapporter.",
           "Review the assignment and switch enforcement mode to Default once the impact is understood.",
           "Révisez l'attribution et passez le mode d'application à Default une fois l'impact compris.",
           L + "azure/governance/policy/concepts/assignment-structure", uses=("policyassign",), source="Policy"),
    _check("POL-04", "policy", "Low", "Medium",
           "Policies audit but never deny", "Les stratégies auditent sans jamais bloquer",
           "Audit-only policy finds problems after they happen. A few deny guardrails prevent the riskiest ones.",
           "Les stratégies en audit seulement détectent les problèmes après coup. Quelques garde-fous deny préviennent les plus risqués.",
           "Add deny guardrails for high-risk settings (public IPs on NICs, allowed regions, storage public access).",
           "Ajoutez des garde-fous deny pour les paramètres à risque (IP publiques sur les NIC, régions permises, accès public au stockage).",
           L + "azure/governance/policy/concepts/effect-basics", source="Policy", kql="""
policyresources
| where type =~ 'microsoft.policyinsights/policystates'
| summarize n=count() by subscriptionId, effect=tolower(tostring(properties.policyDefinitionAction))"""),
    _check("POL-05", "policy", "Medium", "Medium",
           "Non-compliant policy", "Stratégie non conforme",
           "Resources are breaking rules your organization assigned on purpose.",
           "Des ressources enfreignent des règles que votre organisation a attribuées volontairement.",
           "Open Policy > Compliance, review the non-compliant resources and remediate or create an exemption.",
           "Ouvrez Stratégie > Conformité, révisez les ressources non conformes et corrigez-les ou créez une exemption.",
           L + "azure/governance/policy/how-to/get-compliance-data", source="Policy", kql="""
policyresources
| where type =~ 'microsoft.policyinsights/policystates'
| where tostring(properties.complianceState) =~ 'NonCompliant'
| summarize n=dcount(tostring(properties.resourceId)) by subscriptionId,
  defId=tolower(tostring(properties.policyDefinitionId)), assignName=tostring(properties.policyAssignmentName)
| top 300 by n desc"""),
    _check("POL-06", "policy", "Medium", "Medium",
           "Subscription directly under the tenant root group", "Abonnement directement sous le groupe racine",
           "Subscriptions outside a management group hierarchy miss inherited policy, RBAC and Defender settings.",
           "Les abonnements hors hiérarchie de groupes d'administration ne héritent pas des stratégies, du RBAC ni des paramètres Defender.",
           "Move the subscription into the right management group of your landing zone hierarchy.",
           "Déplacez l'abonnement dans le bon groupe d'administration de votre hiérarchie de zones d'accueil.",
           L + "azure/governance/management-groups/overview"),
    _check("POL-07", "policy", "Low", "Low",
           "Resource group missing required tags", "Groupe de ressources sans les étiquettes requises",
           "Without owner and cost tags, nobody knows who to call or who pays when something breaks.",
           "Sans étiquettes de responsable et de coûts, personne ne sait qui appeler ni qui paie en cas de problème.",
           "Add the missing tags and use an Azure Policy 'Require a tag' or 'Inherit a tag' rule to keep them.",
           "Ajoutez les étiquettes manquantes et utilisez une stratégie « Exiger une étiquette » ou « Hériter d'une étiquette ».",
           L + "azure/azure-resource-manager/management/tag-resources", uses=("rgs",)),
    # ---------------- 3. Network exposure ----------------
    _check("NET-01", "network", "Critical", "Low",
           "Management or database port open to the internet", "Port d'administration ou de base de données ouvert sur Internet",
           "Ports like RDP, SSH and SQL open to any source are scanned and brute-forced within minutes.",
           "Les ports comme RDP, SSH et SQL ouverts à toute source sont balayés et attaqués en quelques minutes.",
           "Remove the rule or restrict the source to known IPs. Use Azure Bastion or just-in-time VM access for admin.",
           "Supprimez la règle ou limitez la source à des IP connues. Utilisez Azure Bastion ou l'accès juste-à-temps.",
           L + "azure/virtual-network/network-security-groups-overview", kql="""
resources
| where type =~ 'microsoft.network/networksecuritygroups'
| extend attached=coalesce(array_length(properties.networkInterfaces), 0) + coalesce(array_length(properties.subnets), 0)
| mv-expand rule=properties.securityRules limit 1000
| where tostring(rule.properties.direction) =~ 'Inbound' and tostring(rule.properties.access) =~ 'Allow'
| extend src=tostring(rule.properties.sourceAddressPrefix), srcs=rule.properties.sourceAddressPrefixes
| where src in~ ('*', '0.0.0.0/0', '0.0.0.0', 'Internet', 'Any', '::/0') or coalesce(array_length(srcs), 0) > 0
| project id, name, resourceGroup, subscriptionId, location, tags, attached, ruleName=tostring(rule.name),
  src, srcs, port=tostring(rule.properties.destinationPortRange), ports=rule.properties.destinationPortRanges,
  protocol=tostring(rule.properties.protocol), priority=toint(rule.properties.priority)"""),
    _check("NET-02", "network", "High", "Medium",
           "VM with a public IP on its network interface", "VM avec une IP publique sur son interface réseau",
           "A public IP directly on a VM makes it reachable from the internet and bypasses central inspection.",
           "Une IP publique directement sur une VM la rend joignable depuis Internet et contourne l'inspection centrale.",
           "Remove the public IP; publish through a load balancer, Application Gateway or Azure Firewall, and use Bastion for admin.",
           "Retirez l'IP publique; publiez via un équilibreur de charge, Application Gateway ou Pare-feu Azure, et utilisez Bastion pour l'administration.",
           L + "azure/bastion/bastion-overview", uses=("vms",), kql="""
resources
| where type =~ 'microsoft.network/networkinterfaces'
| where isnotempty(tostring(properties.virtualMachine.id))
| mv-expand ipc=properties.ipConfigurations limit 100
| extend pipId=tolower(tostring(ipc.properties.publicIPAddress.id))
| where isnotempty(pipId)
| project vmId=tolower(tostring(properties.virtualMachine.id)), pipId, subscriptionId, resourceGroup, location
| join kind=leftouter (resources | where type =~ 'microsoft.network/publicipaddresses'
  | project pipId=tolower(id), ip=tostring(properties.ipAddress)) on pipId
| project vmId, pipId, ip, subscriptionId, resourceGroup, location"""),
    _check("NET-03", "network", "Medium", "Medium",
           "Subnet without a network security group", "Sous-réseau sans groupe de sécurité réseau",
           "Without an NSG there is no layer-4 filtering between this subnet and the rest of the network.",
           "Sans NSG, aucun filtrage de couche 4 n'existe entre ce sous-réseau et le reste du réseau.",
           "Associate an NSG with the subnet (deny by default, allow only what is needed).",
           "Associez un NSG au sous-réseau (refus par défaut, autoriser seulement le nécessaire).",
           L + "azure/virtual-network/network-security-group-how-it-works", kql="""
resources
| where type =~ 'microsoft.network/virtualnetworks'
| mv-expand subnet=properties.subnets limit 1000
| extend sname=tostring(subnet.name)
| where isempty(tostring(subnet.properties.networkSecurityGroup.id))
| project id, name, resourceGroup, subscriptionId, location, tags, sname,
  prefix=tostring(subnet.properties.addressPrefix),
  delegations=coalesce(array_length(subnet.properties.delegations), 0)"""),
    _check("NET-04", "network", "High", "Low",
           "Storage account allows anonymous blob access", "Compte de stockage permettant l'accès anonyme aux blobs",
           "Anonymous blob access plus a public endpoint is a common cause of data leaks.",
           "L'accès anonyme aux blobs avec un point de terminaison public est une cause fréquente de fuites de données.",
           "Set 'Allow Blob anonymous access' to Disabled and restrict public network access.",
           "Réglez « Autoriser l'accès anonyme aux blobs » à Désactivé et restreignez l'accès réseau public.",
           L + "azure/storage/blobs/anonymous-read-access-prevent", uses=("storage",)),
    _check("NET-05", "network", "High", "Low",
           "Storage account accepts unencrypted HTTP", "Compte de stockage acceptant HTTP non chiffré",
           "Without secure transfer, data and keys can travel in clear text.",
           "Sans transfert sécurisé, les données et les clés peuvent circuler en clair.",
           "Turn on 'Secure transfer required' (HTTPS only).",
           "Activez « Transfert sécurisé requis » (HTTPS seulement).",
           L + "azure/storage/common/storage-require-secure-transfer", uses=("storage",)),
    _check("NET-06", "network", "Medium", "Low",
           "Storage account allows TLS below 1.2", "Compte de stockage permettant TLS inférieur à 1.2",
           "TLS 1.0 and 1.1 are deprecated and weak. Azure Storage is retiring them.",
           "TLS 1.0 et 1.1 sont désuets et faibles. Stockage Azure les retire.",
           "Set the minimum TLS version to 1.2 after confirming clients support it.",
           "Réglez la version TLS minimale à 1.2 après avoir confirmé que les clients la prennent en charge.",
           L + "azure/storage/common/transport-layer-security-configure-minimum-version", uses=("storage",)),
    _check("NET-07", "network", "Medium", "Medium",
           "PaaS service reachable from the public internet", "Service PaaS joignable depuis Internet",
           "Data services with a public endpoint and no private endpoint rely on credentials alone.",
           "Les services de données avec point de terminaison public et sans point de terminaison privé reposent seulement sur les identifiants.",
           "Add a private endpoint and disable public network access, or at minimum restrict it with firewall rules.",
           "Ajoutez un point de terminaison privé et désactivez l'accès public, ou au minimum restreignez-le par règles de pare-feu.",
           L + "azure/private-link/private-endpoint-overview", kql="""
resources
| where type in~ ('microsoft.sql/servers', 'microsoft.keyvault/vaults', 'microsoft.documentdb/databaseaccounts',
  'microsoft.web/sites')
| project id, name, type=tolower(type), resourceGroup, subscriptionId, location, tags, kind,
  pna=tostring(properties.publicNetworkAccess),
  pe=coalesce(array_length(properties.privateEndpointConnections), 0),
  kvDefault=tostring(properties.networkAcls.defaultAction),
  ipRules=coalesce(array_length(properties.ipRules), 0),
  vnetFilter=tostring(properties.isVirtualNetworkFilterEnabled)"""),
    _check("NET-08", "network", "Info", "Low",
           "Network topology overview", "Aperçu de la topologie réseau",
           "Context for the network findings: VNets, peerings and central security services per subscription.",
           "Contexte pour les constats réseau : VNet, appairages et services de sécurité centraux par abonnement.",
           "Compare with your target hub-and-spoke or Virtual WAN design.",
           "Comparez avec votre conception cible en étoile (hub-and-spoke) ou Virtual WAN.",
           L + "azure/cloud-adoption-framework/ready/azure-best-practices/hub-spoke-network-topology", uses=("topology",)),
    _check("NET-09", "network", "Medium", "Low",
           "Bastion deployed but RDP/SSH still exposed", "Bastion déployé, mais RDP/SSH encore exposés",
           "You're paying for Bastion but not using it: admin ports are still open to the internet.",
           "Vous payez pour Bastion sans l'utiliser : les ports d'administration sont encore ouverts sur Internet.",
           "Remove the internet RDP/SSH rules and connect through Azure Bastion.",
           "Supprimez les règles RDP/SSH Internet et connectez-vous par Azure Bastion.",
           L + "azure/bastion/bastion-overview", uses=("topology",)),
    # ---------------- 4. Resilience ----------------
    _check("RES-01", "resilience", "High", "Low",
           "VM not protected by Azure Backup", "VM non protégée par Sauvegarde Azure",
           "Without a backup, ransomware, a bad change or a deleted disk means permanent data loss.",
           "Sans sauvegarde, un rançongiciel, une mauvaise modification ou un disque supprimé signifie une perte définitive.",
           "Enable Azure Backup for the VM with a policy that matches its recovery objectives.",
           "Activez Sauvegarde Azure pour la VM avec une stratégie adaptée à ses objectifs de reprise.",
           L + "azure/backup/backup-azure-vms-introduction", uses=("vms", "protected")),
    _check("RES-02", "resilience", "High", "Low",
           "Backup vault soft delete disabled", "Suppression réversible désactivée sur le coffre",
           "Without soft delete, an attacker or mistake can delete backups permanently.",
           "Sans suppression réversible, un attaquant ou une erreur peut effacer les sauvegardes définitivement.",
           "Enable soft delete (preferably always-on) on the Recovery Services vault.",
           "Activez la suppression réversible (idéalement toujours active) sur le coffre Recovery Services.",
           L + "azure/backup/backup-azure-security-feature-cloud", kql="""
resources
| where type =~ 'microsoft.recoveryservices/vaults'
| project id, name, resourceGroup, subscriptionId, location, tags,
  softDelete=tostring(properties.securitySettings.softDeleteSettings.softDeleteState),
  immutability=tostring(properties.securitySettings.immutabilitySettings.state),
  redundancy=tostring(properties.redundancySettings.standardTierStorageRedundancy)"""),
    _check("RES-03", "resilience", "Low", "Low",
           "Backup vault immutability not enabled", "Immuabilité non activée sur le coffre",
           "Immutable vaults stop anyone from shortening retention or deleting recovery points early.",
           "Les coffres immuables empêchent quiconque de réduire la rétention ou de supprimer des points de récupération.",
           "Enable immutability on the vault, then lock it once validated.",
           "Activez l'immuabilité sur le coffre, puis verrouillez-la une fois validée.",
           L + "azure/backup/backup-azure-immutable-vault-concept", uses=("RES-02",)),
    _check("RES-04", "resilience", "Low", "Medium",
           "Backup vault uses locally redundant storage", "Coffre de sauvegarde en stockage localement redondant",
           "LRS keeps backups in one datacenter. A regional outage could make them unavailable.",
           "LRS conserve les sauvegardes dans un seul centre de données. Une panne régionale pourrait les rendre indisponibles.",
           "For production, use GRS (and enable Cross Region Restore) or ZRS. Redundancy can only change before the first backup.",
           "En production, utilisez GRS (avec restauration interrégion) ou ZRS. La redondance ne change qu'avant la première sauvegarde.",
           L + "azure/backup/backup-create-recovery-services-vault", uses=("RES-02",)),
    _check("RES-05", "resilience", "Medium", "Low",
           "No Service Health alert in subscription", "Aucune alerte Intégrité du service (Service Health)",
           "Without a Service Health alert, nobody is notified about Azure outages, maintenance or retirements.",
           "Sans alerte Intégrité du service, personne n'est avisé des pannes, maintenances ou retraits Azure.",
           "Create an activity log alert for Service Health events and route it to an action group.",
           "Créez une alerte de journal d'activité pour les événements Intégrité du service et acheminez-la vers un groupe d'actions.",
           L + "azure/service-health/alerts-activity-log-service-notifications-portal", kql="""
resources
| where type =~ 'microsoft.insights/activitylogalerts'
| where tobool(properties.enabled) == true
| where tostring(properties.condition) has 'ServiceHealth'
| project subscriptionId, scopes=properties.scopes"""),
    _check("RES-06", "resilience", "Medium", "High",
           "Production VM without zone or availability set", "VM de production sans zone ni groupe à haute disponibilité",
           "A single VM in one fault domain goes down with planned maintenance or a datacenter failure.",
           "Une VM seule dans un domaine d'erreur tombe lors d'une maintenance ou d'une panne de centre de données.",
           "Redeploy across availability zones (or at least an availability set) behind a load balancer.",
           "Redéployez sur plusieurs zones de disponibilité (ou au moins un groupe à haute disponibilité) derrière un équilibreur.",
           L + "azure/reliability/availability-zones-overview", uses=("vms",)),
    # ---------------- 5. Lifecycle ----------------
    _check("LCM-01", "lifecycle", "High", "High",
           "Windows Server at or near end of support", "Windows Server en fin de support ou presque",
           "Out-of-support servers get no security updates, so new vulnerabilities stay open.",
           "Les serveurs hors support ne reçoivent plus de mises à jour de sécurité : les nouvelles failles restent ouvertes.",
           "Upgrade in place or migrate to Windows Server 2022/2025; use Extended Security Updates only as a bridge.",
           "Mettez à niveau ou migrez vers Windows Server 2022/2025; utilisez les mises à jour de sécurité étendues comme transition seulement.",
           L + "windows-server/get-started/extended-security-updates-overview", uses=("vms", "arc")),
    _check("LCM-02", "lifecycle", "High", "High",
           "SQL Server at or near end of support", "SQL Server en fin de support ou presque",
           "Unsupported SQL Server versions get no security fixes and block compliance audits.",
           "Les versions de SQL Server hors support ne reçoivent aucun correctif et bloquent les audits de conformité.",
           "Upgrade to a supported SQL Server version or migrate to Azure SQL Managed Instance.",
           "Mettez à niveau vers une version prise en charge ou migrez vers Azure SQL Managed Instance.",
           L + "sql/sql-server/end-of-support/sql-server-end-of-support-overview", kql="""
resources
| where type in~ ('microsoft.sqlvirtualmachine/sqlvirtualmachines', 'microsoft.azurearcdata/sqlserverinstances')
| project id, name, type=tolower(type), resourceGroup, subscriptionId, location, tags,
  offer=tostring(properties.sqlImageOffer), version=tostring(properties.version), edition=tostring(properties.edition)"""),
    _check("LCM-03", "lifecycle", "Medium", "Medium",
           "VM size on Azure's retirement list", "Taille de VM sur la liste de retrait Azure",
           "Retired VM sizes are stopped and deallocated by Azure on the retirement date.",
           "Azure arrête et désalloue les tailles de VM retirées à la date de retrait.",
           "Resize to a current-generation size (for example Dv5/Dv6, Ev5/Ev6, Bsv2) before the date.",
           "Redimensionnez vers une taille de génération actuelle (par exemple Dv5/Dv6, Ev5/Ev6, Bsv2) avant la date.",
           RETIRING_SKUS_SOURCE, kql="""
resources
| where type in~ ('microsoft.compute/virtualmachines', 'microsoft.compute/virtualmachinescalesets')
| extend size=iff(type =~ 'microsoft.compute/virtualmachines', tostring(properties.hardwareProfile.vmSize), tostring(sku.name)),
  cap=iff(type =~ 'microsoft.compute/virtualmachinescalesets', toint(sku.capacity), 1)
| project id, name, type=tolower(type), resourceGroup, subscriptionId, location, tags, size, cap"""),
    _check("LCM-04", "lifecycle", "High", "Medium",
           "Azure service retirement affecting your resources", "Retrait de service Azure touchant vos ressources",
           "Azure Advisor detected resources that use a feature or service Microsoft is retiring.",
           "Azure Advisor a détecté des ressources qui utilisent une fonction ou un service que Microsoft retire.",
           "Open the Advisor retirement recommendation and follow the migration guidance before the date.",
           "Ouvrez la recommandation de retrait dans Advisor et suivez le guide de migration avant la date.",
           L + "azure/advisor/advisor-how-to-plan-migration-workloads-service-retirement", uses=("advisor",), source="Advisor"),
    # ---------------- 6. Cost waste ----------------
    _check("CST-01", "cost", "Low", "Low",
           "Unattached managed disk", "Disque managé non attaché",
           "Unattached disks keep billing every month and may hold sensitive data nobody watches.",
           "Les disques non attachés sont facturés chaque mois et peuvent contenir des données sensibles sans surveillance.",
           "Confirm it is not needed, snapshot if required, then delete it.",
           "Confirmez qu'il n'est plus requis, prenez un instantané au besoin, puis supprimez-le.",
           L + "azure/virtual-machines/disks-find-unattached-portal", kql="""
resources
| where type =~ 'microsoft.compute/disks'
| where tostring(properties.diskState) =~ 'Unattached'
| project id, name, resourceGroup, subscriptionId, location, tags, sizeGb=toint(properties.diskSizeGB),
  diskSku=tostring(sku.name), created=tostring(properties.timeCreated)"""),
    _check("CST-02", "cost", "Low", "Low",
           "Unassociated public IP address", "Adresse IP publique non associée",
           "Standard public IPs bill even when unused and add to your internet-facing footprint.",
           "Les IP publiques Standard sont facturées même inutilisées et élargissent votre surface exposée.",
           "Delete the public IP if it is not reserved for a planned use.",
           "Supprimez l'IP publique si elle n'est pas réservée à un usage prévu.",
           L + "azure/virtual-network/ip-services/public-ip-addresses", kql="""
resources
| where type =~ 'microsoft.network/publicipaddresses'
| where isempty(tostring(properties.ipConfiguration.id)) and isempty(tostring(properties.natGateway.id))
| project id, name, resourceGroup, subscriptionId, location, tags, ip=tostring(properties.ipAddress),
  pipSku=tostring(sku.name)"""),
    _check("CST-03", "cost", "Low", "Low",
           "Orphaned network interface", "Interface réseau orpheline",
           "Leftover NICs clutter the estate and can hold IP addresses that block subnet changes.",
           "Les NIC résiduelles encombrent l'environnement et peuvent retenir des adresses IP qui bloquent les changements.",
           "Delete the network interface if it is no longer needed.",
           "Supprimez l'interface réseau si elle n'est plus requise.",
           L + "azure/virtual-network/virtual-network-network-interface", kql="""
resources
| where type =~ 'microsoft.network/networkinterfaces'
| where isempty(tostring(properties.virtualMachine.id)) and isempty(tostring(properties.privateEndpoint.id))
  and isempty(tostring(properties.privateLinkService.id)) and isempty(managedBy)
  and coalesce(array_length(properties.hostedWorkloads), 0) == 0
  and tostring(properties.nicType) !~ 'PrivateEndpoint'
| project id, name, resourceGroup, subscriptionId, location, tags"""),
    _check("CST-04", "cost", "Medium", "Low",
           "VM stopped but not deallocated", "VM arrêtée mais non désallouée",
           "A VM stopped from inside the OS still reserves its hardware, so compute keeps billing.",
           "Une VM arrêtée depuis le système d'exploitation réserve encore son matériel : le calcul reste facturé.",
           "Stop the VM from the Azure portal or CLI (deallocate), or delete it if no longer needed.",
           "Arrêtez la VM depuis le portail ou l'interface Azure (désallocation), ou supprimez-la si elle n'est plus requise.",
           L + "azure/virtual-machines/states-billing", uses=("vms",)),
    _check("CST-05", "cost", "Low", "Low",
           "Snapshot older than 90 days", "Instantané de plus de 90 jours",
           "Old snapshots accumulate storage cost and are often forgotten copies of sensitive disks.",
           "Les vieux instantanés accumulent des coûts et sont souvent des copies oubliées de disques sensibles.",
           "Delete snapshots that are no longer needed, or move long-term retention to Azure Backup.",
           "Supprimez les instantanés inutiles ou confiez la rétention longue à Sauvegarde Azure.",
           L + "azure/virtual-machines/snapshot-copy-managed-disk", kql="""
resources
| where type =~ 'microsoft.compute/snapshots'
| extend created=todatetime(properties.timeCreated)
| where created < ago(90d)
| project id, name, resourceGroup, subscriptionId, location, tags, created=tostring(created),
  sizeGb=toint(properties.diskSizeGB)"""),
    _check("CST-06", "cost", "Medium", "Low",
           "App Service plan with no apps", "Plan App Service sans application",
           "A paid App Service plan bills for its instances even with zero apps on it.",
           "Un plan App Service payant est facturé pour ses instances même sans application.",
           "Delete the empty plan or move apps onto it.",
           "Supprimez le plan vide ou déplacez-y des applications.",
           L + "azure/app-service/overview-hosting-plans", kql="""
resources
| where type =~ 'microsoft.web/serverfarms'
| where toint(properties.numberOfSites) == 0
| extend tier=tostring(sku.tier)
| where tier !in~ ('Free', 'Shared', 'Dynamic', 'FlexConsumption')
| project id, name, resourceGroup, subscriptionId, location, tags, tier, planSku=tostring(sku.name)"""),
    _check("CST-07", "cost", "Low", "Low",
           "Empty resource group", "Groupe de ressources vide",
           "Empty resource groups are clutter that confuses ownership and policy scope.",
           "Les groupes de ressources vides encombrent et brouillent la responsabilité et la portée des stratégies.",
           "Delete the resource group if it is not a planned landing spot.",
           "Supprimez le groupe de ressources s'il n'est pas prévu pour un déploiement.",
           L + "azure/azure-resource-manager/management/manage-resource-groups-portal", kql="""
resourcecontainers
| where type =~ 'microsoft.resources/subscriptions/resourcegroups'
| project rgId=tolower(id), name, subscriptionId, location, tags
| join kind=leftouter (resources
  | extend rgId=tolower(strcat('/subscriptions/', subscriptionId, '/resourcegroups/', resourceGroup))
  | summarize n=count() by rgId) on rgId
| where isnull(n) or n == 0
| project id=rgId, name, subscriptionId, location, tags"""),
    _check("CST-08", "cost", "Low", "Low",
           "Azure Advisor cost recommendation", "Recommandation de coûts Azure Advisor",
           "Advisor found a way to reduce spend (rightsizing, reservations, idle resources).",
           "Advisor a trouvé une façon de réduire les dépenses (redimensionnement, réservations, ressources inactives).",
           "Review the Advisor cost recommendation and apply it where it fits.",
           "Révisez la recommandation de coûts d'Advisor et appliquez-la si elle convient.",
           L + "azure/advisor/advisor-cost-recommendations", uses=("advisor",), source="Advisor"),
    # ---------------- 7. Identity ----------------
    _check("IAM-01", "identity", "High", "Medium",
           "Too many direct Owners on subscription", "Trop de propriétaires directs sur l'abonnement",
           "Every standing Owner is a full-control account an attacker can phish. Keep it to 3 or fewer.",
           "Chaque propriétaire permanent est un compte à contrôle total qu'un attaquant peut hameçonner. Limitez à 3 ou moins.",
           "Remove unneeded Owners and make the rest eligible (not permanent) with Privileged Identity Management.",
           "Retirez les propriétaires inutiles et rendez les autres éligibles (non permanents) avec Privileged Identity Management.",
           L + "azure/role-based-access-control/best-practices", uses=("roles",)),
    _check("IAM-02", "identity", "Medium", "Medium",
           "Owner or Contributor at management group or root scope", "Propriétaire ou contributeur au niveau groupe d'administration ou racine",
           "Assignments high in the hierarchy grant control over every subscription below them.",
           "Les attributions haut placées donnent le contrôle de tous les abonnements en dessous.",
           "Scope the assignment down to where it is needed, or make it just-in-time with PIM.",
           "Réduisez la portée de l'attribution au nécessaire ou rendez-la juste-à-temps avec PIM.",
           L + "azure/role-based-access-control/scope-overview", uses=("roles",)),
    _check("IAM-03", "identity", "Medium", "Medium",
           "Service principal with Owner role", "Principal de service avec le rôle Propriétaire",
           "An app credential with Owner can grant itself anything. Leaked secrets become full takeover.",
           "Un identifiant d'application Propriétaire peut tout s'accorder. Un secret divulgué devient une prise de contrôle totale.",
           "Give the service principal a least-privilege role (Contributor or a custom role) and use managed identities.",
           "Donnez au principal de service un rôle à privilège minimal (Contributeur ou personnalisé) et utilisez des identités managées.",
           L + "entra/id-governance/privileged-identity-management/pim-configure", uses=("roles",)),
    _check("IAM-04", "identity", "Medium", "Low",
           "Privileged roles granted to guest users", "Rôles privilégiés accordés à des invités",
           "Guests come from other directories you don't control; privileged guest access is a common audit finding.",
           "Les invités proviennent d'annuaires que vous ne contrôlez pas; un accès privilégié d'invité est un constat d'audit fréquent.",
           "Review guest role assignments with an access review in Microsoft Entra ID.",
           "Révisez les attributions de rôles des invités avec une révision d'accès dans Microsoft Entra ID.",
           L + "entra/id-governance/access-reviews-overview"),
    # ---------------- Advisor (merged) ----------------
    _check("ADV-01", "defender", "High", "Medium",
           "Azure Advisor high-impact security recommendation", "Recommandation de sécurité Advisor à fort impact",
           "Advisor rates this security recommendation as high impact.",
           "Advisor juge cette recommandation de sécurité à fort impact.",
           "Open the recommendation in Azure Advisor and apply the suggested fix.",
           "Ouvrez la recommandation dans Azure Advisor et appliquez la correction suggérée.",
           L + "azure/advisor/advisor-security-recommendations", uses=("advisor",), source="Advisor"),
    _check("ADV-02", "resilience", "High", "Medium",
           "Azure Advisor high-impact reliability recommendation", "Recommandation de fiabilité Advisor à fort impact",
           "Advisor rates this reliability recommendation as high impact.",
           "Advisor juge cette recommandation de fiabilité à fort impact.",
           "Open the recommendation in Azure Advisor and apply the suggested fix.",
           "Ouvrez la recommandation dans Azure Advisor et appliquez la correction suggérée.",
           L + "azure/advisor/advisor-high-availability-recommendations", uses=("advisor",), source="Advisor"),
]

#: Ordered registry keyed by check id. Add a check: append to _CHECK_LIST and
#: register a builder with @builder("ID").
CHECKS: Dict[str, Dict[str, Any]] = {c["id"]: c for c in _CHECK_LIST}

# ---------------------------------------------------------------------------
# Builders: turn query rows into findings
# ---------------------------------------------------------------------------


class NotAssessed(Exception):
    """Raised by a builder when a check cannot be evaluated (reason in EN/FR)."""

    def __init__(self, en: str, fr: str) -> None:
        super().__init__(en)
        self.en = en
        self.fr = fr


#: check id -> builder(scanner, check) returning findings.
BUILDERS: Dict[str, Callable[[Any, Dict[str, Any]], List[Finding]]] = {}


def builder(cid: str) -> Callable[[Callable[..., List[Finding]]], Callable[..., List[Finding]]]:
    """Register the function that turns query rows into findings for ``cid``."""
    def deco(fn: Callable[..., List[Finding]]) -> Callable[..., List[Finding]]:
        if cid not in CHECKS:
            raise KeyError(f"unknown check id {cid}")
        BUILDERS[cid] = fn
        return fn
    return deco


def _s(v: Any) -> str:
    return "" if v is None else str(v)


def _int(v: Any, default: int = 0) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return default


def _float(v: Any) -> float:
    try:
        f = float(v)
        return 0.0 if math.isnan(f) else f
    except (TypeError, ValueError):
        return 0.0


def _as_list(v: Any) -> List[Any]:
    if v is None or v == "":
        return []
    if isinstance(v, list):
        return v
    if isinstance(v, str):
        try:
            parsed = json.loads(v)
        except ValueError:
            return [v]
        return parsed if isinstance(parsed, list) else [parsed]
    return [v]


def _as_dict(v: Any) -> Dict[str, str]:
    if isinstance(v, str) and v.strip().startswith("{"):
        try:
            v = json.loads(v)
        except ValueError:
            return {}
    if isinstance(v, dict):
        return {str(k): _s(x) for k, x in v.items()}
    return {}


def _sub_from_id(rid: str) -> str:
    m = re.search(r"/subscriptions/([^/]+)", rid or "", re.I)
    return m.group(1).lower() if m else ""


def _rg_from_id(rid: str) -> str:
    m = re.search(r"/resourcegroups/([^/]+)", rid or "", re.I)
    return m.group(1) if m else ""


def _name_from_id(rid: str) -> str:
    return (rid or "").rstrip("/").split("/")[-1]


def _type_from_id(rid: str) -> str:
    low = (rid or "").lower().rstrip("/")
    if "/providers/" in low:
        tail = low[low.rindex("/providers/") + len("/providers/"):]
        parts = tail.split("/")
        return "/".join([parts[0]] + parts[1::2])
    if re.search(r"/resourcegroups/[^/]+$", low):
        return "microsoft.resources/subscriptions/resourcegroups"
    if re.fullmatch(r"/subscriptions/[^/]+", low):
        return "microsoft.resources/subscriptions"
    return ""


def _parse_date(value: Any) -> Optional[dt.date]:
    s = _s(value).strip()
    if not s:
        return None
    try:
        return dt.date.fromisoformat(s[:10])
    except ValueError:
        pass
    for fmt in ("%m/%d/%Y", "%Y/%m/%d", "%d %B %Y", "%B %d, %Y"):
        try:
            return dt.datetime.strptime(s.split("T")[0].split(" 00:")[0], fmt).date()
        except ValueError:
            continue
    return None


def _date_sev(date: Optional[dt.date], today: dt.date, default: str = "Medium") -> str:
    """Deadline-driven severity: passed = Critical, <=180 d High, <=365 d Medium, else Low."""
    if date is None:
        return default
    days = (date - today).days
    if days < 0:
        return "Critical"
    if days <= 180:
        return "High"
    if days <= 365:
        return "Medium"
    return "Low"


def _mk(ck: Dict[str, Any], row: Optional[Dict[str, Any]] = None, sev: Optional[str] = None,
        en: str = "", fr: str = "", **kw: Any) -> Finding:
    """Build a Finding from a query row, filling sensible defaults from the resource ID."""
    row = row or {}
    rid = _s(kw.pop("resource_id", None) or row.get("id"))
    sub = _s(kw.pop("sub_id", None) or row.get("subscriptionId") or _sub_from_id(rid)).lower()
    rg = _s(kw.pop("rg", None) or row.get("resourceGroup") or _rg_from_id(rid))
    name = _s(kw.pop("resource_name", None) or row.get("name") or _name_from_id(rid))
    rtype = _s(kw.pop("rtype", None) or row.get("type") or _type_from_id(rid)).lower()
    return Finding(check_id=ck["id"], severity=sev or ck["severity"], sub_id=sub, rg=rg, resource_name=name,
                   resource_id=rid, rtype=rtype, location=_s(kw.pop("location", None) or row.get("location")),
                   tags=_as_dict(kw.pop("tags", None) or row.get("tags")), source=ck["source"],
                   detail_en=en, detail_fr=fr, **kw)


def _sub_finding(sc: Any, ck: Dict[str, Any], sub: str, sev: Optional[str] = None,
                 en: str = "", fr: str = "", **kw: Any) -> Finding:
    """A subscription-level finding (the subscription itself is the 'resource')."""
    return _mk(ck, None, sev=sev, en=en, fr=fr, sub_id=sub, resource_id=f"/subscriptions/{sub}",
               resource_name=sc.sub_name(sub), rtype="microsoft.resources/subscriptions", **kw)


# ---- 1. Defender for Cloud ------------------------------------------------

_PLAN_BY_TYPE = {t: plan for plan, _label, types in DEFENDER_PLANS for t in types}


def _pricing_map(sc: Any) -> Dict[Tuple[str, str], str]:
    return {(_s(r.get("subscriptionId")).lower(), _s(r.get("plan")).lower()): _s(r.get("tier")).lower()
            for r in sc.data("pricings")}


def _pricing_subs(sc: Any, ck: Dict[str, Any], pricing: Dict[Tuple[str, str], str]) -> Set[str]:
    """Subscriptions that returned Defender plan data. Missing data is not proof a plan is off,
    so those subscriptions are left out (with a note) rather than reported as unprotected."""
    have = {sub for sub, _plan in pricing}
    subs = sc.sub_ids()
    missing = [s for s in subs if s not in have]
    if subs and len(missing) == len(subs):
        raise NotAssessed("Resource Graph returned no Defender plan (pricing) data for any subscription in scope.",
                          "Resource Graph n'a retourné aucune donnée de plan Defender pour les abonnements visés.")
    if missing:
        sc.note(ck["id"], f"No Defender plan data returned for {len(missing)} subscription(s); "
                          "their plan status was not assessed.",
                f"Aucune donnée de plan Defender pour {len(missing)} abonnement(s); "
                "l'état de leurs plans n'a pas été évalué.")
    return have


@builder("DEF-01")
def _b_def01(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    pricing = _pricing_map(sc)
    have = _pricing_subs(sc, ck, pricing)
    out: List[Finding] = []
    matrix: Dict[str, Dict[str, str]] = {}
    for sub in sc.sub_ids():
        if sub not in have:
            continue
        counts = sc.res_counts.get(sub, {})
        matrix[sub] = {}
        for plan, label, types in DEFENDER_PLANS:
            tier = pricing.get((sub, plan.lower()), "")
            matrix[sub][label] = "on" if tier == "standard" else "off"
            if tier == "standard":
                continue
            tier_txt = tier.capitalize() if tier else "not set"
            tier_fr = {"free": "gratuit"}.get(tier, "non défini")
            covered = sum(counts.get(t, 0) for t in types)
            if not types:
                sev, aff = "Medium", 1
                en = f"Defender CSPM/{label} plan is {tier_txt}; this plan protects the whole subscription."
                fr = f"Le plan Defender {label} est {tier_fr}; ce plan protège tout l'abonnement."
            else:
                sev, aff = ("High", covered) if covered else ("Info", 0)
                en = f"Defender for {label} is {tier_txt}; {covered} resources of protected types in this subscription."
                fr = f"Defender pour {label} est {tier_fr}; {covered} ressources de types protégés dans cet abonnement."
            out.append(_sub_finding(sc, ck, sub, sev=sev, en=en, fr=fr, affected=aff,
                                    title_en=f"Defender plan not enabled: {label}",
                                    title_fr=f"Plan Defender non activé : {label}",
                                    meta={"plan": label}))
    sc.extra["defender_matrix"] = matrix
    return out


@builder("DEF-02")
def _b_def02(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    scores: Dict[str, float] = {}
    for r in sc.data("DEF-02"):
        sub = _s(r.get("subscriptionId")).lower()
        pct = _float(r.get("pct"))
        if pct > 1.0:
            pct = pct / 100.0
        scores[sub] = pct
        sev = "High" if pct < 0.4 else "Medium" if pct < 0.7 else "Info"
        p = int(round(pct * 100))
        cur, mx = _float(r.get("current")), _float(r.get("maxScore"))
        out.append(_sub_finding(sc, ck, sub, sev=sev, affected=1,
                                en=f"Secure score {p}% ({cur:g} of {mx:g} points).",
                                fr=f"Degré de sécurisation {p} % ({cur:g} sur {mx:g} points).",
                                meta={"pct": pct}))
    sc.extra["secure_scores"] = scores
    return out


_DEF_SEV = {"high": "Critical", "medium": "Medium", "low": "Low"}
_SEV_FR = {"high": "élevée", "medium": "moyenne", "low": "faible"}


@builder("DEF-03")
def _b_def03(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    for r in sc.data("DEF-03"):
        sev = _DEF_SEV.get(_s(r.get("sev")).lower(), "Medium")
        n = _int(r.get("n"), 1)
        sub = _s(r.get("subscriptionId")).lower()
        reg = _s(r.get("reg"))
        if _s(r.get("key")) == "image-vulns" and reg:
            # one row per registry: per-package image findings would otherwise flood the report
            imgs = _int(r.get("imgs"), 1)
            dsev = _s(r.get("sev")) or "n/a"
            out.append(_mk(ck, None, sev=sev, sub_id=sub, resource_id=reg, affected=imgs,
                           title_en=f"Container images with {dsev.lower()} severity vulnerabilities",
                           title_fr=f"Images de conteneur avec vulnérabilités de gravité {_SEV_FR.get(dsev.lower(), dsev)}",
                           en=f"{n} vulnerable package finding(s) across {imgs} image(s) in this registry. "
                              "Rebuild the images on a patched base image and redeploy.",
                           fr=f"{n} constat(s) de paquets vulnérables dans {imgs} image(s) de ce registre. "
                              "Reconstruisez les images sur une image de base corrigée et redéployez-les.",
                           meta={"assessment": "image-vulns"}))
            continue
        title = _s(r.get("rec")) or ck["title_en"]
        sample = _s(r.get("sample"))
        out.append(_mk(ck, None, sev=sev, sub_id=sub, resource_id=sample or f"/subscriptions/{sub}",
                       affected=n, title_en=title, title_fr=title,
                       en=f"{n} unhealthy resource(s). Defender severity: {r.get('sev') or 'n/a'}. Example shown.",
                       fr=f"{n} ressource(s) non conforme(s). Gravité Defender : {r.get('sev') or 's.o.'}. Exemple affiché.",
                       meta={"assessment": _s(r.get("key"))}))
    return out


@builder("DEF-04")
def _b_def04(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    pricing = _pricing_map(sc)
    have = _pricing_subs(sc, ck, pricing)
    labels = {plan: label for plan, label, _t in DEFENDER_PLANS}
    out: List[Finding] = []
    for r in sc.data("DEF-04"):
        rtype = _s(r.get("type")).lower()
        plan = _PLAN_BY_TYPE.get(rtype)
        if not plan:
            continue
        sub = _s(r.get("subscriptionId")).lower()
        if sub not in have or pricing.get((sub, plan.lower()), "") == "standard":
            continue
        label = labels[plan]
        out.append(_mk(ck, r, en=f"Defender for {label} is off in this subscription.",
                       fr=f"Defender pour {label} est désactivé dans cet abonnement."))
    return out


# ---- 2. Policy and governance --------------------------------------------


def _initiative_coverage(sc: Any, guid: str) -> Set[str]:
    covered: Set[str] = set()
    for a in sc.data("policyassign"):
        if not _s(a.get("defId")).lower().endswith(guid):
            continue
        scope = _s(a.get("scope")).lower().rstrip("/")
        parts = scope.split("/")
        if scope.startswith("/subscriptions/"):
            if len(parts) == 3:
                covered.add(parts[2])
            continue
        m = re.search(r"/managementgroups/([^/]+)$", scope)
        for sub, info in sc.subs.items():
            if scope == "" or (m and m.group(1) in info["chain"]):
                covered.add(sub)
    return covered


def _initiative_check(sc: Any, ck: Dict[str, Any], guid: str, label: str) -> List[Finding]:
    covered = _initiative_coverage(sc, guid)
    return [_sub_finding(sc, ck, sub,
                         en=f"{label} (initiative {guid}) is not assigned to this subscription or any parent management group.",
                         fr=f"{label} (initiative {guid}) n'est attribué ni à cet abonnement ni à un groupe d'administration parent.")
            for sub in sc.sub_ids() if sub not in covered]


@builder("POL-01")
def _b_pol01(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    return _initiative_check(sc, ck, MCSB_ID, "Microsoft cloud security benchmark")


@builder("POL-02")
def _b_pol02(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    return _initiative_check(sc, ck, NIST_80053_R5_ID, "NIST SP 800-53 Rev. 5")


@builder("POL-03")
def _b_pol03(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    seen: Set[str] = set()
    for a in sc.data("policyassign"):
        aid = _s(a.get("id")).lower()
        if aid in seen or _s(a.get("enforcementMode")).lower() != "donotenforce":
            continue
        seen.add(aid)
        scope = _s(a.get("scope"))
        name = _s(a.get("displayName")) or _s(a.get("name"))
        out.append(_mk(ck, a, resource_name=name, rtype="microsoft.authorization/policyassignments",
                       sub_id=_sub_from_id(scope), rg=_rg_from_id(scope),
                       en=f"Enforcement mode is DoNotEnforce at scope {scope}.",
                       fr=f"Le mode d'application est DoNotEnforce à la portée {scope}.",
                       meta={"sensitive": [scope]}))
    return out


@builder("POL-04")
def _b_pol04(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    per: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for r in sc.data("POL-04"):
        per[_s(r.get("subscriptionId")).lower()][_s(r.get("effect")).lower()] += _int(r.get("n"))
    out: List[Finding] = []
    for sub in sc.sub_ids():
        eff = per.get(sub)
        if not eff:
            continue
        audit = sum(v for k, v in eff.items() if k.startswith("audit"))
        deny = eff.get("deny", 0)
        if deny == 0 and audit > 0:
            out.append(_sub_finding(sc, ck, sub, en=f"{audit} audit evaluations and no deny effect in place.",
                                    fr=f"{audit} évaluations en audit et aucun effet deny en place."))
        else:
            ratio = f"{audit}:{deny}"
            out.append(_sub_finding(sc, ck, sub, sev="Info",
                                    en=f"Audit to deny evaluation ratio is {ratio}.",
                                    fr=f"Le ratio d'évaluations audit/deny est de {ratio}."))
    return out


@builder("POL-05")
def _b_pol05(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    rows = sc.data("POL-05")
    ids = sorted({_s(r.get("defId")).lower() for r in rows if r.get("defId")})
    names: Dict[str, str] = {}
    if ids:
        quoted = ", ".join("'" + i.replace("'", "") + "'" for i in ids[:300])
        kql = ("policyresources | where type =~ 'microsoft.authorization/policydefinitions' "
               f"| where tolower(id) in ({quoted}) | project id=tolower(id), dn=tostring(properties.displayName)")
        for r in sc.query_optional("POL-05-names", kql, "tenant"):
            names[_s(r.get("id")).lower()] = _s(r.get("dn"))
    out: List[Finding] = []
    for r in rows:
        did = _s(r.get("defId")).lower()
        n = _int(r.get("n"), 1)
        name = names.get(did) or _name_from_id(did)
        assign = _s(r.get("assignName"))
        out.append(_mk(ck, None, sub_id=_s(r.get("subscriptionId")), resource_id=did, resource_name=name,
                       rtype="microsoft.authorization/policydefinitions", affected=n,
                       en=f"{n} non-compliant resource(s) for policy '{name}' (assignment {assign}).",
                       fr=f"{n} ressource(s) non conforme(s) à la stratégie « {name} » (attribution {assign})."))
    return out


@builder("POL-06")
def _b_pol06(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    return [_sub_finding(sc, ck, sub, en="The subscription sits directly under the tenant root management group.",
                         fr="L'abonnement se trouve directement sous le groupe d'administration racine.")
            for sub in sc.sub_ids() if len(sc.subs[sub]["chain"]) <= 1]


_MANAGED_RG_PREFIXES = ("mc_", "databricks-rg", "networkwatcherrg", "cloud-shell-storage-", "defaultresourcegroup-",
                        "azurebackuprg", "managed-", "ai_")


@builder("POL-07")
def _b_pol07(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    required = [t.strip() for t in sc.required_tags if t.strip()]
    if not required:
        return []
    out: List[Finding] = []
    for r in sc.data("rgs"):
        name = _s(r.get("name"))
        if _s(r.get("managedBy")) or name.lower().startswith(_MANAGED_RG_PREFIXES):
            continue
        keys = {k.lower() for k in _as_dict(r.get("tags"))}
        missing = [t for t in required if t.lower() not in keys]
        if missing:
            out.append(_mk(ck, r, rg=name, rtype="microsoft.resources/subscriptions/resourcegroups",
                           en="Missing tags: " + ", ".join(missing) + ".",
                           fr="Étiquettes manquantes : " + ", ".join(missing) + "."))
    return out


# ---- 3. Network exposure --------------------------------------------------


def _port_ranges(*values: Any) -> List[Tuple[int, int]]:
    out: List[Tuple[int, int]] = []
    for v in values:
        for item in _as_list(v):
            for part in _s(item).split(","):
                part = part.strip().lower()
                if not part:
                    continue
                if part in ("*", "any"):
                    out.append((0, 65535))
                elif "-" in part:
                    a, b = part.split("-", 1)
                    if a.strip().isdigit() and b.strip().isdigit():
                        out.append((int(a), int(b)))
                elif part.isdigit():
                    out.append((int(part), int(part)))
    return out


def _is_internet(src: Any, srcs: Any) -> bool:
    cands = [_s(src)] + [_s(x) for x in _as_list(srcs)]
    return any(c.strip().lower() in INTERNET_SOURCES for c in cands if c)


@builder("NET-01")
def _b_net01(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    for r in sc.data("NET-01"):
        if _s(r.get("protocol")).lower() == "icmp" or not _is_internet(r.get("src"), r.get("srcs")):
            continue
        ranges = _port_ranges(r.get("port"), r.get("ports"))
        all_ports = any(a <= 0 and b >= 65535 for a, b in ranges)
        hits = sorted(p for p in RISKY_PORTS if any(a <= p <= b for a, b in ranges))
        if not hits and not all_ports:
            continue
        attached = _int(r.get("attached")) > 0
        what = "all ports" if all_ports else ", ".join(f"{RISKY_PORTS[p]} {p}" for p in hits)
        what_fr = "tous les ports" if all_ports else what
        rule = _s(r.get("ruleName"))
        state_en = "" if attached else " The NSG is not attached to any subnet or NIC yet."
        state_fr = "" if attached else " Le NSG n'est encore associé à aucun sous-réseau ni NIC."
        mgmt = all_ports or any(p in MGMT_PORTS for p in hits)
        out.append(_mk(ck, r, sev="Critical" if attached else "Medium",
                       en=f"Rule '{rule}' (priority {r.get('priority')}) allows {what} from the internet.{state_en}",
                       fr=f"La règle « {rule} » (priorité {r.get('priority')}) autorise {what_fr} depuis Internet.{state_fr}",
                       meta={"ports": hits, "all_ports": all_ports, "attached": attached, "mgmt": mgmt,
                             "sensitive": [rule]}))
    sc.extra["exposed_mgmt"] = sum(1 for f in out if f.meta["attached"] and f.meta["mgmt"])
    return out


@builder("NET-02")
def _b_net02(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    vms = {_s(v.get("id")).lower(): v for v in sc.data("vms")}
    out: List[Finding] = []
    seen: Set[str] = set()
    for r in sc.data("NET-02"):
        vid = _s(r.get("vmId")).lower()
        key = vid + "|" + _s(r.get("pipId")).lower()
        if key in seen:
            continue
        seen.add(key)
        vm = vms.get(vid, {})
        ip = _s(r.get("ip")) or "dynamic"
        out.append(_mk(ck, vm or None, resource_id=_s(vm.get("id")) or vid, sub_id=_s(r.get("subscriptionId")),
                       location=_s(r.get("location")),
                       en=f"Public IP {ip} ({_name_from_id(r.get('pipId'))}) is attached to the VM's network interface.",
                       fr=f"L'IP publique {ip} ({_name_from_id(r.get('pipId'))}) est associée à l'interface réseau de la VM.",
                       meta={"sensitive": [ip, _name_from_id(r.get("pipId"))]}))
    return out


@builder("NET-03")
def _b_net03(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    for r in sc.data("NET-03"):
        sname = _s(r.get("sname"))
        if sname.lower() in NSG_EXEMPT_SUBNETS:
            continue
        out.append(_mk(ck, r, resource_name=f"{r.get('name')}/{sname}",
                       en=f"Subnet '{sname}' ({r.get('prefix') or 'n/a'}) has no NSG.",
                       fr=f"Le sous-réseau « {sname} » ({r.get('prefix') or 's.o.'}) n'a pas de NSG.",
                       meta={"sensitive": [sname, _s(r.get("prefix"))]}))
    return out


def _storage_public(r: Dict[str, Any]) -> bool:
    return _s(r.get("pna")).lower() != "disabled"


@builder("NET-04")
def _b_net04(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    for r in sc.data("storage"):
        bp = _s(r.get("blobPublic")).lower()
        if not _storage_public(r) or bp == "false":
            continue
        if bp == "true":
            out.append(_mk(ck, r, en="Allow Blob anonymous access is enabled and the account has a public endpoint.",
                           fr="L'accès anonyme aux blobs est activé et le compte a un point de terminaison public."))
        else:
            out.append(_mk(ck, r, sev="Medium",
                           en="Allow Blob anonymous access is not set (older accounts default to allowed).",
                           fr="L'accès anonyme aux blobs n'est pas défini (les anciens comptes l'autorisent par défaut)."))
    return out


@builder("NET-05")
def _b_net05(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    return [_mk(ck, r, en="Secure transfer required (HTTPS only) is off.",
                fr="Le transfert sécurisé requis (HTTPS seulement) est désactivé.")
            for r in sc.data("storage") if _s(r.get("httpsOnly")).lower() == "false"]


@builder("NET-06")
def _b_net06(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    for r in sc.data("storage"):
        tls = _s(r.get("tls"))
        if tls.lower() in ("tls1_0", "tls1_1", ""):
            shown = tls or "not set (TLS 1.0)"
            out.append(_mk(ck, r, en=f"Minimum TLS version: {shown}.",
                           fr=f"Version TLS minimale : {tls or 'non définie (TLS 1.0)'}."))
    return out


_PAAS_LABEL = {"microsoft.sql/servers": "Azure SQL server", "microsoft.keyvault/vaults": "Key Vault",
               "microsoft.documentdb/databaseaccounts": "Cosmos DB account", "microsoft.web/sites": "App Service app"}


@builder("NET-07")
def _b_net07(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    for r in sc.data("NET-07"):
        t = _s(r.get("type")).lower()
        if _s(r.get("pna")).lower() == "disabled" or _int(r.get("pe")) > 0:
            continue
        if t == "microsoft.keyvault/vaults" and _s(r.get("kvDefault")).lower() == "deny":
            continue
        if t == "microsoft.documentdb/databaseaccounts" and (
                _int(r.get("ipRules")) > 0 or _s(r.get("vnetFilter")).lower() == "true"):
            continue
        label = _PAAS_LABEL.get(t, t)
        out.append(_mk(ck, r, sev="Low" if t == "microsoft.web/sites" else None,
                       en=f"{label} accepts traffic from the public internet and has no private endpoint.",
                       fr=f"{label} accepte le trafic d'Internet et n'a aucun point de terminaison privé."))
    return out


_TOPO_KEYS = {"microsoft.network/virtualnetworks": "vnets", "microsoft.network/azurefirewalls": "firewalls",
              "microsoft.network/bastionhosts": "bastions", "microsoft.network/ddosprotectionplans": "ddosPlans",
              "microsoft.network/virtualnetworkgateways": "gateways", "microsoft.network/virtualwans": "vwans"}


def _topology(sc: Any) -> Dict[str, Dict[str, int]]:
    topo: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for r in sc.data("topology"):
        sub = _s(r.get("subscriptionId")).lower()
        key = _TOPO_KEYS.get(_s(r.get("type")).lower())
        if key:
            topo[sub][key] += _int(r.get("n"))
        if key == "vnets":
            topo[sub]["peerings"] += _int(r.get("peerings"))
            topo[sub]["ddosVnets"] += _int(r.get("ddosOn"))
    return topo


@builder("NET-08")
def _b_net08(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    topo = _topology(sc)
    sc.extra["topology"] = {k: dict(v) for k, v in topo.items()}
    out: List[Finding] = []
    for sub in sc.sub_ids():
        t = topo.get(sub)
        if not t or not t.get("vnets"):
            continue
        en = (f"{t.get('vnets', 0)} VNets, {t.get('peerings', 0)} peerings, {t.get('firewalls', 0)} Azure Firewalls, "
              f"{t.get('bastions', 0)} Bastion hosts, {t.get('gateways', 0)} gateways, "
              f"{t.get('ddosVnets', 0)} VNets with DDoS protection.")
        fr = (f"{t.get('vnets', 0)} VNet, {t.get('peerings', 0)} appairages, {t.get('firewalls', 0)} pare-feu Azure, "
              f"{t.get('bastions', 0)} hôtes Bastion, {t.get('gateways', 0)} passerelles, "
              f"{t.get('ddosVnets', 0)} VNet protégés contre les DDoS.")
        out.append(_sub_finding(sc, ck, sub, en=en, fr=fr, affected=0, meta={"topology": dict(t)}))
    return out


@builder("NET-09")
def _b_net09(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    net01 = sc.results.get("NET-01")
    if net01 is None or net01.status != "ok":
        raise NotAssessed("Depends on NET-01, which was not assessed.", "Dépend de NET-01, qui n'a pas été évalué.")
    topo = _topology(sc)
    per: Dict[str, int] = defaultdict(int)
    for f in net01.findings:
        if f.meta.get("attached") and (f.meta.get("all_ports") or {22, 3389} & set(f.meta.get("ports", []))):
            per[f.sub_id] += 1
    out: List[Finding] = []
    for sub, n in per.items():
        if topo.get(sub, {}).get("bastions"):
            out.append(_sub_finding(sc, ck, sub, affected=n,
                                    en=f"Bastion is deployed, yet {n} NSG rule(s) still expose RDP/SSH to the internet.",
                                    fr=f"Bastion est déployé, mais {n} règle(s) NSG exposent encore RDP/SSH sur Internet."))
    return out


# ---- 4. Resilience ---------------------------------------------------------


@builder("RES-01")
def _b_res01(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    protected = {_s(r.get("src")).lower() for r in sc.data("protected")}
    return [_mk(ck, v, en="No Azure Backup protected item references this VM.",
                fr="Aucun élément protégé de Sauvegarde Azure ne fait référence à cette VM.")
            for v in sc.data("vms") if _s(v.get("id")).lower() not in protected]


@builder("RES-02")
def _b_res02(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    return [_mk(ck, r, en="Soft delete state: Disabled.", fr="État de la suppression réversible : désactivé.")
            for r in sc.data("RES-02") if _s(r.get("softDelete")).lower() == "disabled"]


@builder("RES-03")
def _b_res03(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    for r in sc.data("RES-02"):
        state = _s(r.get("immutability"))
        if state.lower() in ("", "disabled"):
            out.append(_mk(ck, r, en=f"Immutability: {state or 'not configured'}.",
                           fr=f"Immuabilité : {state or 'non configurée'}."))
    return out


@builder("RES-04")
def _b_res04(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    return [_mk(ck, r, en="Backup storage redundancy: LocallyRedundant.",
                fr="Redondance du stockage de sauvegarde : LocallyRedundant.")
            for r in sc.data("RES-02") if _s(r.get("redundancy")).lower() == "locallyredundant"]


@builder("RES-05")
def _b_res05(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    covered: Set[str] = set()
    for r in sc.data("RES-05"):
        scopes = [_s(x) for x in _as_list(r.get("scopes"))]
        for s in scopes:
            sid = _sub_from_id(s)
            if sid:
                covered.add(sid)
        if not scopes:
            covered.add(_s(r.get("subscriptionId")).lower())
    return [_sub_finding(sc, ck, sub, en="No enabled activity log alert for Service Health targets this subscription.",
                         fr="Aucune alerte de journal d'activité Intégrité du service active ne cible cet abonnement.")
            for sub in sc.sub_ids() if sub not in covered]


def _is_prod(tags: Dict[str, str]) -> bool:
    return any(k.lower() in PROD_TAG_KEYS and v.strip().lower() in PROD_TAG_VALUES for k, v in tags.items())


@builder("RES-06")
def _b_res06(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    for v in sc.data("vms"):
        if not _is_prod(_as_dict(v.get("tags"))):
            continue
        if _as_list(v.get("zones")) or _s(v.get("avset")) or _s(v.get("vmss")):
            continue
        out.append(_mk(ck, v, en="Production-tagged VM with no availability zone, availability set or scale set.",
                       fr="VM étiquetée production sans zone de disponibilité, groupe à haute disponibilité ni groupe identique."))
    return out


# ---- 5. Lifecycle ----------------------------------------------------------

_WS_NAME_RX = re.compile(r"windows\s*server\s*(2008|2012|2016)", re.I)
_WS_SKU_RX = re.compile(r"^(2008|2012|2016)\b|^(2008|2012|2016)-", re.I)
_WS_VERSIONS = (("6.0", "2008"), ("6.1", "2008"), ("6.2", "2012"), ("6.3", "2012"), ("10.0.14393", "2016"))


def _detect_windows_server(name: str, os_sku: str, offer: str, sku: str, version: str) -> Tuple[str, str]:
    """Return (year, source) for Windows Server 2008/2012/2016, else ('', '')."""
    for text, src in ((name, "OS name"), (os_sku, "OS SKU")):
        m = _WS_NAME_RX.search(text or "")
        if m:
            return m.group(1), src
    if "windows" in (offer or "").lower():
        m = _WS_SKU_RX.match(sku or "")
        if m:
            return (m.group(1) or m.group(2)), "image SKU"
    if not name and not os_sku and version:
        for prefix, year in _WS_VERSIONS:
            if version == prefix or version.startswith(prefix + "."):
                return year, "OS version"
    return "", ""


@builder("LCM-01")
def _b_lcm01(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    rows = [(r, "VM") for r in sc.data("vms")] + [(r, "Arc") for r in sc.data("arc")]
    for r, kind in rows:
        os_type = _s(r.get("osType")).lower()
        if os_type and os_type != "windows":
            continue
        year, src = _detect_windows_server(_s(r.get("osName")), _s(r.get("osSku")), _s(r.get("offer")),
                                           _s(r.get("sku")), _s(r.get("osVersion")))
        if not year:
            continue
        label, eos, url = LIFECYCLE["ws" + year]
        sev = _date_sev(_parse_date(eos), sc.today)
        verb_en = "ended" if sev == "Critical" else "ends"
        verb_fr = "a pris fin" if sev == "Critical" else "prend fin"
        out.append(_mk(ck, r, sev=sev, learn_url=url,
                       en=f"{kind} running {label}; support {verb_en} {eos} (detected from {src}).",
                       fr=f"{kind} sous {label}; le support {verb_fr} le {eos} (détecté par {src}).",
                       meta={"eos": eos, "os": label}))
    return out


_SQL_RX = re.compile(r"sql\s*(?:server\s*)?(2008|2012|2014|2016)", re.I)


@builder("LCM-02")
def _b_lcm02(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    for r in sc.data("LCM-02"):
        m = _SQL_RX.search(_s(r.get("offer")) + " " + _s(r.get("version")))
        if not m:
            continue
        label, eos, url = LIFECYCLE["sql" + m.group(1)]
        sev = _date_sev(_parse_date(eos), sc.today)
        out.append(_mk(ck, r, sev=sev, learn_url=url,
                       en=f"{label} ({_s(r.get('edition')) or 'edition n/a'}); end of support {eos}.",
                       fr=f"{label} ({_s(r.get('edition')) or 'édition s.o.'}); fin du support le {eos}.",
                       meta={"eos": eos}))
    return out


def _retiring_size(size: str) -> Optional[Tuple[str, str]]:
    for label, date, rx in _RETIRING_RX:
        if rx.match(size or ""):
            return label, date
    return None


@builder("LCM-03")
def _b_lcm03(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    for r in sc.data("LCM-03"):
        size = _s(r.get("size"))
        hit = _retiring_size(size)
        if not hit:
            continue
        label, date = hit
        cap = max(1, _int(r.get("cap"), 1))
        out.append(_mk(ck, r, sev=_date_sev(_parse_date(date), sc.today), affected=cap,
                       en=f"Size {size} ({label} series) is scheduled to retire on {date}.",
                       fr=f"La taille {size} (série {label}) sera retirée le {date}.",
                       meta={"retires": date}))
    return out


def _advisor_rows(sc: Any, pred: Callable[[Dict[str, Any]], bool]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str]] = set()
    out: List[Dict[str, Any]] = []
    for r in sc.data("advisor"):
        if not pred(r):
            continue
        key = (_s(r.get("resId")).lower() or _s(r.get("id")).lower(), _s(r.get("recType")).lower())
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def _adv_finding(ck: Dict[str, Any], r: Dict[str, Any], sev: Optional[str] = None,
                 extra_en: str = "", extra_fr: str = "", **kw: Any) -> Finding:
    rid = _s(r.get("resId")) or re.split(r"/providers/microsoft\.advisor/", _s(r.get("id")), flags=re.I)[0]
    problem = _s(r.get("problem")) or ck["title_en"]
    solution = _s(r.get("solution"))
    learn = ck["learn_url"]
    meta = kw.pop("meta", {})
    if solution:
        meta["remediation"] = solution
    return _mk(ck, None, sev=sev, sub_id=_s(r.get("subscriptionId")), resource_id=rid,
               rg=_s(r.get("resourceGroup")) or None, title_en=problem, title_fr=problem, learn_url=learn,
               en=(problem + ". " + extra_en).strip(), fr=(problem + ". " + extra_fr).strip(), meta=meta, **kw)


def _is_retirement(r: Dict[str, Any]) -> bool:
    return _s(r.get("subCategory")).lower() == "serviceupgradeandretirement"


@builder("LCM-04")
def _b_lcm04(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    for r in _advisor_rows(sc, _is_retirement):
        date = _parse_date(r.get("retirementDate"))
        feature = _s(r.get("retirementFeature"))
        when = date.isoformat() if date else "n/a"
        en = f"Retiring: {feature or 'feature'}; retirement date {when}."
        fr = f"Retrait : {feature or 'fonction'}; date de retrait {when if date else 's.o.'}."
        out.append(_adv_finding(ck, r, sev=_date_sev(date, sc.today, "Medium"), extra_en=en, extra_fr=fr,
                                meta={"retires": when}))
    return out


# ---- 6. Cost waste ----------------------------------------------------------


@builder("CST-01")
def _b_cst01(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    return [_mk(ck, r, en=f"{_int(r.get('sizeGb'))} GB {_s(r.get('diskSku'))} disk, unattached; created {_s(r.get('created'))[:10] or 'n/a'}.",
                fr=f"Disque {_s(r.get('diskSku'))} de {_int(r.get('sizeGb'))} Go non attaché; créé le {_s(r.get('created'))[:10] or 's.o.'}.")
            for r in sc.data("CST-01")]


@builder("CST-02")
def _b_cst02(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    for r in sc.data("CST-02"):
        ip = _s(r.get("ip")) or "not allocated"
        out.append(_mk(ck, r, en=f"{_s(r.get('pipSku')) or 'Unknown'} SKU public IP {ip} is not associated with any resource.",
                       fr=f"L'IP publique {ip} (SKU {_s(r.get('pipSku')) or 'inconnu'}) n'est associée à aucune ressource.",
                       meta={"sensitive": [ip]}))
    return out


@builder("CST-03")
def _b_cst03(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    return [_mk(ck, r, en="Network interface is not attached to a VM or private endpoint.",
                fr="L'interface réseau n'est associée à aucune VM ni point de terminaison privé.")
            for r in sc.data("CST-03")]


@builder("CST-04")
def _b_cst04(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    return [_mk(ck, v, en=f"Power state is Stopped (not deallocated); size {_s(v.get('vmSize'))} keeps billing.",
                fr=f"État : arrêtée (non désallouée); la taille {_s(v.get('vmSize'))} reste facturée.")
            for v in sc.data("vms") if _s(v.get("powerState")).lower() == "powerstate/stopped"]


@builder("CST-05")
def _b_cst05(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    return [_mk(ck, r, en=f"{_int(r.get('sizeGb'))} GB snapshot created {_s(r.get('created'))[:10]}.",
                fr=f"Instantané de {_int(r.get('sizeGb'))} Go créé le {_s(r.get('created'))[:10]}.")
            for r in sc.data("CST-05")]


@builder("CST-06")
def _b_cst06(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    return [_mk(ck, r, en=f"{_s(r.get('tier'))} plan ({_s(r.get('planSku'))}) hosts no apps.",
                fr=f"Le plan {_s(r.get('tier'))} ({_s(r.get('planSku'))}) n'héberge aucune application.")
            for r in sc.data("CST-06")]


@builder("CST-07")
def _b_cst07(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    return [_mk(ck, r, rg=_s(r.get("name")), rtype="microsoft.resources/subscriptions/resourcegroups",
                en="The resource group contains no resources.", fr="Le groupe de ressources ne contient aucune ressource.")
            for r in sc.data("CST-07") if not _s(r.get("name")).lower().startswith(_MANAGED_RG_PREFIXES)]


def _is_cost(r: Dict[str, Any]) -> bool:
    return _s(r.get("category")).lower() == "cost"


@builder("CST-08")
def _b_cst08(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    totals: Dict[str, float] = defaultdict(float)
    for r in _advisor_rows(sc, _is_cost):
        annual = _float(r.get("annualSavings")) or _float(r.get("savings")) * 12
        cur = _s(r.get("currency")) or "USD"
        totals[cur] += annual
        en = f"Estimated annual savings: {annual:,.0f} {cur}." if annual else ""
        fr = f"Économies annuelles estimées : {annual:,.0f} {cur}.".replace(",", " ") if annual else ""
        out.append(_adv_finding(ck, r, extra_en=en, extra_fr=fr, savings=round(annual, 2), currency=cur))
    sc.extra["waste"] = dict(totals)
    return out


# ---- 7. Identity ------------------------------------------------------------


def _role_rows(sc: Any) -> List[Dict[str, Any]]:
    seen: Set[str] = set()
    out: List[Dict[str, Any]] = []
    for r in sc.data("roles"):
        rid = _s(r.get("id")).lower()
        if rid in seen:
            continue
        seen.add(rid)
        out.append(r)
    return out


def _role_name(role_id: str) -> str:
    return "Owner" if _s(role_id).lower() == ROLE_OWNER else "Contributor"


@builder("IAM-01")
def _b_iam01(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    per: Dict[str, List[str]] = defaultdict(list)
    for r in _role_rows(sc):
        scope = _s(r.get("scope")).lower().rstrip("/")
        if _s(r.get("roleId")).lower() == ROLE_OWNER and re.fullmatch(r"/subscriptions/[^/]+", scope):
            per[scope.split("/")[2]].append(_s(r.get("principalType")) or "Unknown")
    out: List[Finding] = []
    for sub, types in per.items():
        if sub in sc.subs and len(types) > 3:
            mix = ", ".join(f"{types.count(t)} {t}" for t in sorted(set(types)))
            out.append(_sub_finding(sc, ck, sub, affected=len(types),
                                    en=f"{len(types)} direct Owner assignments at subscription scope ({mix}).",
                                    fr=f"{len(types)} attributions Propriétaire directes à la portée de l'abonnement ({mix})."))
    return out


@builder("IAM-02")
def _b_iam02(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    for r in _role_rows(sc):
        scope = _s(r.get("scope")).rstrip("/")
        m = re.search(r"/providers/microsoft\.management/managementgroups/([^/]+)$", scope, re.I)
        if not m and scope != "":
            continue
        where = f"management group '{m.group(1)}'" if m else "root scope '/'"
        where_fr = f"groupe d'administration « {m.group(1)} »" if m else "portée racine « / »"
        role = _role_name(_s(r.get("roleId")))
        pid = _s(r.get("principalId"))
        ptype = _s(r.get("principalType")) or "principal"
        out.append(_mk(ck, None, sub_id="", resource_id=scope or "/", resource_name=m.group(1) if m else "/",
                       rtype="microsoft.management/managementgroups",
                       en=f"{role} granted to {ptype} {pid} at {where}.",
                       fr=f"{role} accordé à {ptype} {pid} au niveau {where_fr}.",
                       meta={"sensitive": [pid, m.group(1) if m else ""]}))
    return out


@builder("IAM-03")
def _b_iam03(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    for r in _role_rows(sc):
        if _s(r.get("roleId")).lower() != ROLE_OWNER or _s(r.get("principalType")).lower() != "serviceprincipal":
            continue
        scope = _s(r.get("scope"))
        pid = _s(r.get("principalId"))
        sub = _sub_from_id(scope)
        out.append(_mk(ck, None, sub_id=sub, resource_id=scope or "/",
                       resource_name=_name_from_id(scope) or "/", rtype=_type_from_id(scope) or "scope",
                       en=f"Service principal {pid} holds Owner at {scope or '/'}.",
                       fr=f"Le principal de service {pid} détient Propriétaire à {scope or '/'}.",
                       meta={"sensitive": [pid, scope]}))
    return out


@builder("IAM-04")
def _b_iam04(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    raise NotAssessed("Needs Microsoft Graph to tell guest users apart; Resource Graph only exposes principal IDs.",
                      "Nécessite Microsoft Graph pour distinguer les invités; Resource Graph n'expose que les ID de principal.")


# ---- Advisor (merged) -------------------------------------------------------


@builder("ADV-01")
def _b_adv01(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    d3 = sc.results.get("DEF-03")
    if d3 is not None and d3.status == "ok":
        sc.note(ck["id"], "Merged into DEF-03: Advisor security recommendations come from Defender for Cloud.",
                "Fusionné dans DEF-03 : les recommandations de sécurité d'Advisor proviennent de Defender for Cloud.")
        return []
    return [_adv_finding(ck, r) for r in _advisor_rows(
        sc, lambda r: _s(r.get("category")).lower() == "security" and _s(r.get("impact")).lower() == "high")]


@builder("ADV-02")
def _b_adv02(sc: Any, ck: Dict[str, Any]) -> List[Finding]:
    res01 = sc.results.get("RES-01")
    unprotected = {f.resource_id.lower() for f in res01.findings} if res01 is not None else set()
    out: List[Finding] = []
    for r in _advisor_rows(sc, lambda r: _s(r.get("category")).lower() == "highavailability"
                           and _s(r.get("impact")).lower() == "high" and not _is_retirement(r)):
        if _s(r.get("resId")).lower() in unprotected and "backup" in _s(r.get("problem")).lower():
            continue
        out.append(_adv_finding(ck, r))
    return out


# ---------------------------------------------------------------------------
# Scanner orchestration
# ---------------------------------------------------------------------------


class Scanner:
    """Resolves scope, caches datasets, runs checks in parallel and collects results."""

    def __init__(self, client: ArgClient, progress: Progress, today: dt.date,
                 required_tags: Sequence[str] = DEFAULT_REQUIRED_TAGS, skip: Sequence[str] = (),
                 replay: Optional[Dict[str, Any]] = None, debug: bool = False) -> None:
        self.client = client
        self.progress = progress
        self.today = today
        self.required_tags = list(required_tags)
        self.skip = {s.strip().lower() for s in skip if s.strip()}
        self.replay = replay
        self.debug = debug
        self.subs: Dict[str, Dict[str, Any]] = {}
        self.res_counts: Dict[str, Dict[str, int]] = {}
        self.results: Dict[str, CheckResult] = {}
        self.extra: Dict[str, Any] = {}
        self.notes: Dict[str, Tuple[str, str]] = {}
        self.account: Dict[str, str] = {}
        self.tenant_id = ""
        self.scope_label = ""
        self.scope_kind = "all"
        self.scope_value = ""
        self.warnings: List[Dict[str, str]] = []
        self.interrupted = False
        self.started = time.monotonic()
        self.duration = 0.0
        self._cache: Dict[str, Any] = {}
        self._locks: Dict[str, threading.Lock] = {}
        self._glock = threading.Lock()
        self._stop = threading.Event()

    # -- helpers used by builders
    def sub_ids(self) -> List[str]:
        return sorted(self.subs, key=lambda s: (self.subs[s]["name"].lower(), s))

    def sub_name(self, sub: str) -> str:
        return self.subs.get(sub, {}).get("name") or sub

    def note(self, cid: str, en: str, fr: str) -> None:
        self.notes[cid] = (en, fr)

    def _lock(self, name: str) -> threading.Lock:
        with self._glock:
            return self._locks.setdefault(name, threading.Lock())

    def data(self, name: str) -> List[Dict[str, Any]]:
        """Rows of a shared dataset or of a check's own query (cached, one query per name)."""
        with self._lock(name):
            if name not in self._cache:
                spec = DATASETS.get(name) or CHECKS[name]
                try:
                    self._cache[name] = self.client.query(name, spec["kql"], spec.get("scope", "subs"))
                except AzError as exc:
                    self._cache[name] = exc
            value = self._cache[name]
        if isinstance(value, Exception):
            raise value
        return value

    def query_optional(self, name: str, kql: str, scope: str = "subs") -> List[Dict[str, Any]]:
        try:
            return self.client.query(name, kql, scope)
        except AzLoginError:
            raise
        except AzError:
            return []

    # -- scope
    def resolve_scope(self, subscriptions: Optional[List[str]], mg: Optional[str]) -> None:
        if self.replay is not None:
            acct = self.replay.get("account", {})
        else:
            acct = run_az(["account", "show"]) or {}
        self.account = {"user": _s((acct.get("user") or {}).get("name")) or "unknown",
                        "tenantId": _s(acct.get("tenantId")), "subscription": _s(acct.get("name"))}
        self.tenant_id = self.account["tenantId"]
        rows = self.client.query("subscriptions", SUBSCRIPTIONS_KQL, "tenant")
        wanted = {s.strip().lower() for s in (subscriptions or []) if s.strip()}
        skipped_state = 0
        for r in rows:
            sid = _s(r.get("subscriptionId")).lower()
            if not sid or (wanted and sid not in wanted):
                continue
            if _s(r.get("state")).lower() in ("disabled", "deleted"):
                skipped_state += 1
                continue
            chain = [_s(x.get("name")).lower() for x in _as_list(r.get("mgChain")) if isinstance(x, dict)]
            self.subs[sid] = {"name": _s(r.get("name")) or sid, "chain": chain, "tenantId": _s(r.get("tenantId"))}
        if wanted:
            missing = sorted(wanted - set(self.subs))
            if missing:
                ids = ", ".join(missing[:5]) + (" ..." if len(missing) > 5 else "")
                self.warn(f"{len(missing)} requested subscription(s) not readable or disabled: {ids}",
                          f"{len(missing)} abonnement(s) demandé(s) illisible(s) ou désactivé(s) : {ids}")
        if skipped_state:
            self.warn(f"{skipped_state} disabled subscription(s) skipped.",
                      f"{skipped_state} abonnement(s) désactivé(s) ignoré(s).")
        self.client.subs = sorted(self.subs)
        if mg:
            self.scope_kind, self.scope_value = "mg", mg
            self.scope_label = f"Management group: {mg}"
        elif wanted:
            self.scope_kind = "subs"
            self.scope_label = f"{len(self.subs)} selected subscription(s)"
        else:
            self.scope_kind = "all"
            self.scope_label = "All accessible subscriptions"

    def warn(self, en: str, fr: str) -> None:
        self.warnings.append({"en": en, "fr": fr})

    # -- checks
    def run_check(self, cid: str) -> CheckResult:
        ck = CHECKS[cid]
        res = CheckResult(cid)
        t0 = time.monotonic()
        if ck["category"] in self.skip or (ck["source"] == "Advisor" and "advisor" in self.skip):
            res.status = "skipped"
            res.reason_en, res.reason_fr = "Skipped by --skip option.", "Ignoré par l'option --skip."
            self.results[cid] = res
            return res
        try:
            for name in list(ck["uses"]) + ([cid] if ck["kql"] else []):
                self.data(name)
            res.findings = BUILDERS[cid](self, ck)
        except NotAssessed as exc:
            res.status, res.reason_en, res.reason_fr = "not_assessed", exc.en, exc.fr
        except AzLoginError:
            raise
        except AzPermissionError as exc:
            res.status = "not_assessed"
            msg = str(exc).strip()
            res.reason_en = f"Missing permission or resource provider not registered: {msg}"
            res.reason_fr = f"Permission manquante ou fournisseur de ressources non inscrit : {msg}"
        except AzError as exc:
            res.status = "not_assessed"
            res.reason_en, res.reason_fr = f"Query failed: {exc}", f"Échec de la requête : {exc}"
        except Exception as exc:  # a bug in one check must never stop the scan
            res.status = "not_assessed"
            res.reason_en = f"Internal error in check: {type(exc).__name__}: {exc}"
            res.reason_fr = f"Erreur interne de la vérification : {type(exc).__name__} : {exc}"
            if self.debug:
                import traceback
                self.progress.log(traceback.format_exc())
        for f in res.findings:
            f.title_en = f.title_en or ck["title_en"]
            f.title_fr = f.title_fr or ck["title_fr"]
            f.learn_url = f.learn_url or ck["learn_url"]
        res.findings.sort(key=lambda f: (SEV_RANK.get(f.severity, 9), -f.affected, self.sub_name(f.sub_id).lower(),
                                         f.resource_name.lower()))
        res.total_findings = len(res.findings)
        res.affected_total = sum(f.affected for f in res.findings)
        if res.findings:
            res.max_severity = res.findings[0].severity
        if cid in self.notes:
            res.note_en, res.note_fr = self.notes[cid]
        res.duration = time.monotonic() - t0
        self.results[cid] = res
        return res

    def _run_group(self, key: str, idx: int, label: str, ids: List[str]) -> None:
        self.progress.step_start(key, idx, label)
        n = na = 0
        for cid in ids:
            if self._stop.is_set():
                break
            self.progress.status(f"{cid} {CHECKS[cid]['title_en'][:42].lower()}")
            res = self.run_check(cid)
            n += res.total_findings
            na += res.status == "not_assessed"
        if self._stop.is_set():
            return
        skipped = all(self.results.get(c) is not None and self.results[c].status == "skipped" for c in ids)
        msg = "skipped" if skipped else f"{n} findings" + (f", {na} not assessed" if na else "")
        self.progress.step_end(key, msg, mark="warn" if na else "ok")

    def run(self) -> None:
        """Run every check. Ctrl+C stops cleanly and keeps partial results."""
        self.progress.start()
        pool: Optional[cf.ThreadPoolExecutor] = None
        try:
            self.progress.step_start("baseline", 1, "Inventory baseline")
            self.progress.status("counting resources")
            try:
                for r in self.data("baseline"):
                    sub = _s(r.get("subscriptionId")).lower()
                    self.res_counts.setdefault(sub, {})[_s(r.get("type")).lower()] = _int(r.get("n"))
                total = sum(sum(v.values()) for v in self.res_counts.values())
                self.progress.step_end("baseline", f"{total:,} resources in {len(self.subs)} subscriptions")
            except AzLoginError:
                raise
            except AzError as exc:
                self.warn(f"Baseline inventory failed, scores are less precise: {exc}",
                          f"Échec de l'inventaire de base, les pointages sont moins précis : {exc}")
                self.progress.step_end("baseline", "failed, continuing", mark="warn")
            groups = []
            for i, (cat, en, _fr) in enumerate(CATEGORIES):
                ids = [c for c, ck in CHECKS.items() if ck["category"] == cat and not c.startswith("ADV-")]
                groups.append(("cat:" + cat, i + 2, en, ids))
            pool = cf.ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="sfscan")
            pending = {pool.submit(self._run_group, *g) for g in groups}
            while pending:
                done, pending = cf.wait(pending, timeout=0.5)
                for fut in done:
                    fut.result()
            adv = [c for c in CHECKS if c.startswith("ADV-")]
            self._run_group("advisor", len(CATEGORIES) + 2, "Advisor and cross-checks", adv)
        except KeyboardInterrupt:
            self.interrupted = True
            self._stop.set()
            self.progress.log(self.progress.c("Interrupted. Writing partial results...", "33"))
        except AzLoginError:
            self._stop.set()
            raise
        finally:
            if pool is not None:
                try:
                    pool.shutdown(wait=not self.interrupted, cancel_futures=True)
                except TypeError:  # Python 3.8
                    pool.shutdown(wait=not self.interrupted)
            self.progress.stop()
            self.duration = time.monotonic() - self.started
            for cid in CHECKS:
                if cid not in self.results:
                    self.results[cid] = CheckResult(cid, status="not_assessed",
                                                    reason_en="Scan interrupted before this check ran.",
                                                    reason_fr="Analyse interrompue avant cette vérification.")

    @property
    def resource_total(self) -> int:
        return sum(sum(v.values()) for k, v in self.res_counts.items() if k in self.subs)

    def sub_resources(self, sub: str) -> int:
        return sum(self.res_counts.get(sub, {}).values())


# ---------------------------------------------------------------------------
# Scoring, top fixes and KPIs
# ---------------------------------------------------------------------------


def _worse(a: str, b: str) -> str:
    return a if SEV_RANK.get(a, 9) <= SEV_RANK.get(b, 9) else b


def check_penalty(declared: str, findings: Sequence[Finding], resources: int) -> Tuple[float, float]:
    """Return (penalty, cap) for one check.

    s* = most severe non-Info finding, A = resources affected, R = resources in scope.
    cap = 3 x w(worse of declared, s*); penalty = min(3 x w(s*), w(s*) x (1 + 20 x A / R)).
    """
    sev_star = ""
    affected = 0
    for f in findings:
        if f.severity == "Info":
            continue
        affected += max(1, f.affected)
        sev_star = _worse(f.severity, sev_star) if sev_star else f.severity
    top = _worse(declared, sev_star) if sev_star else declared
    cap = PENALTY_CAP_MULTIPLIER * SEV_WEIGHT[top]
    if not sev_star:
        return 0.0, cap
    w = SEV_WEIGHT[sev_star]
    pen = min(PENALTY_CAP_MULTIPLIER * w, w * (1 + PENALTY_SPREAD_FACTOR * affected / max(1, resources)))
    return pen, cap


def posture_score(entries: Iterable[Tuple[str, Sequence[Finding]]], resources: int) -> Optional[int]:
    """Score 0-100 = 100 x (1 - sum(penalty) / sum(cap)) over assessed checks."""
    pen = cap = 0.0
    seen = False
    for declared, findings in entries:
        seen = True
        p, c = check_penalty(declared, findings, resources)
        pen += p
        cap += c
    if not seen:
        return None
    if cap <= 0:
        return 100
    return int(round(100 * max(0.0, 1 - pen / cap)))


def _assessed(results: Dict[str, CheckResult]) -> List[CheckResult]:
    return [r for r in results.values() if r.status == "ok"]


def sev_counts(findings: Iterable[Finding]) -> Dict[str, int]:
    out = {s: 0 for s in SEVERITIES}
    for f in findings:
        out[f.severity] = out.get(f.severity, 0) + 1
    return out


def top_fixes(results: Dict[str, CheckResult], limit: int = 10) -> List[Dict[str, Any]]:
    """Group identical findings, rank by severity, blast radius, then effort (quick wins first)."""
    groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for res in _assessed(results):
        ck = CHECKS[res.check_id]
        for f in res.findings:
            if f.severity == "Info":
                continue
            key = (f.check_id, f.title_en)
            g = groups.get(key)
            if g is None:
                g = groups[key] = {"check": f.check_id, "category": ck["category"], "severity": f.severity,
                                   "title_en": f.title_en, "title_fr": f.title_fr, "why_en": ck["why_en"],
                                   "why_fr": ck["why_fr"], "fix_en": f.meta.get("remediation") or ck["remediation_en"],
                                   "fix_fr": f.meta.get("remediation") or ck["remediation_fr"],
                                   "effort": ck["effort"], "learn": f.learn_url, "affected": 0, "findings": 0,
                                   "_subs": set()}
            g["severity"] = _worse(f.severity, g["severity"])
            g["affected"] += max(1, f.affected)
            g["findings"] += 1
            if f.sub_id:
                g["_subs"].add(f.sub_id)
    ranked = sorted(groups.values(), key=lambda g: (SEV_RANK[g["severity"]], -g["affected"],
                                                    EFFORT_RANK.get(g["effort"], 1), g["check"]))
    out = []
    for g in ranked[:limit]:
        g = dict(g)
        g["subscriptions"] = len(g.pop("_subs"))
        out.append(g)
    return out


def compute_kpis(sc: Scanner) -> Dict[str, Any]:
    r = sc.results
    allf = [f for res in _assessed(r) for f in res.findings]
    counts = sev_counts(allf)

    def ok(cid: str) -> bool:
        return cid in r and r[cid].status == "ok"

    coverage = None
    if ok("DEF-01") and sc.subs:
        matrix = sc.extra.get("defender_matrix", {})
        on = sum(1 for sub in matrix.values() for v in sub.values() if v == "on")
        coverage = round(100.0 * on / (len(DEFENDER_PLANS) * len(matrix)), 1) if matrix else None
    waste = None
    if ok("CST-08"):
        totals = sc.extra.get("waste", {})
        if totals:
            cur = max(totals, key=lambda k: totals[k])
            waste = {"amount": round(totals[cur], 0), "currency": cur, "other": len(totals) - 1}
        else:
            waste = {"amount": 0, "currency": "", "other": 0}
    return {
        "critical": counts["Critical"], "high": counts["High"], "medium": counts["Medium"],
        "low": counts["Low"], "info": counts["Info"],
        "defenderCoverage": coverage,
        "unprotectedVms": r["RES-01"].total_findings if ok("RES-01") else None,
        "exposedMgmtPorts": sc.extra.get("exposed_mgmt") if ok("NET-01") else None,
        "eosServers": r["LCM-01"].total_findings if ok("LCM-01") else None,
        "annualWaste": waste,
    }


# ---------------------------------------------------------------------------
# Redaction (--redact)
# ---------------------------------------------------------------------------

_IPV4_RX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")


class Redactor:
    """Deterministic (per run) pseudonyms so a shared report reveals no names, IDs or IPs."""

    def __init__(self, sub_ids: Sequence[str]) -> None:
        self.salt = secrets.token_hex(16)
        self.sub_names = {s: f"Subscription {i + 1:02d}" for i, s in enumerate(sub_ids)}

    def h(self, kind: str, value: str) -> str:
        if not value:
            return value
        digest = hashlib.sha256((self.salt + value.lower()).encode("utf-8")).hexdigest()[:8]
        return f"{kind}-{digest}"

    def sub_id(self, sid: str) -> str:
        return self.h("sub", sid) if sid else sid

    def sub_name(self, sid: str) -> str:
        return self.sub_names.get(sid, self.h("sub", sid))

    def text(self, text: str, mapping: Dict[str, str]) -> str:
        for orig in sorted(mapping, key=len, reverse=True):
            if orig and len(orig) > 2:
                text = re.sub(re.escape(orig), mapping[orig], text, flags=re.I)
        return _IPV4_RX.sub("x.x.x.x", text)

    def finding(self, f: Finding, sub_name: str) -> Finding:
        g = Finding(**{k: getattr(f, k) for k in f.__dataclass_fields__})
        g.meta = {k: v for k, v in f.meta.items() if k != "sensitive"}
        mapping: Dict[str, str] = {}
        for s in f.meta.get("sensitive", []):
            if s:
                mapping[_s(s)] = "[redacted]"
        if f.resource_id:
            mapping[f.resource_id] = self.h("id", f.resource_id)
        if f.resource_name:
            mapping[f.resource_name] = self.h("res", f.resource_name)
        if f.rg:
            mapping[f.rg] = self.h("rg", f.rg)
        if f.sub_id:
            mapping[f.sub_id] = self.sub_id(f.sub_id)
        if sub_name:
            mapping[sub_name] = self.sub_name(f.sub_id)
        g.resource_id = self.h("id", f.resource_id)
        g.resource_name = self.h("res", f.resource_name)
        g.rg = self.h("rg", f.rg)
        g.sub_id = self.sub_id(f.sub_id)
        g.tags = {k: "***" for k in f.tags}
        g.detail_en = self.text(f.detail_en, mapping)
        g.detail_fr = self.text(f.detail_fr, mapping)
        return g


# ---------------------------------------------------------------------------
# Report model and writers (CSV, JSON)
# ---------------------------------------------------------------------------


def _cat_label(cat: str, lang: str) -> str:
    for c, en, fr in CATEGORIES:
        if c == cat:
            return fr if lang == "fr" else en
    return cat


def build_model(sc: Scanner, lang: str = "en", redact: bool = False, max_per_check: int = 500,
                now: Optional[dt.datetime] = None) -> Dict[str, Any]:
    """Everything the writers need, as plain JSON-serializable data."""
    now = now or dt.datetime.now().astimezone()
    red = Redactor(sc.sub_ids()) if redact else None

    def sid(s: str) -> str:
        return red.sub_id(s) if red else s

    def sname(s: str) -> str:
        if not s:
            return ""
        return red.sub_name(s) if red else sc.sub_name(s)

    results = sc.results
    assessed = _assessed(results)
    total_res = sc.resource_total
    score = posture_score(((CHECKS[r.check_id]["severity"], r.findings) for r in assessed), total_res)

    categories = []
    for cat, en, fr in CATEGORIES:
        rs = [r for r in assessed if CHECKS[r.check_id]["category"] == cat]
        na = [r for r in results.values() if CHECKS[r.check_id]["category"] == cat and r.status != "ok"]
        fs = [f for r in rs for f in r.findings]
        categories.append({"id": cat, "en": en, "fr": fr,
                           "score": posture_score(((CHECKS[r.check_id]["severity"], r.findings) for r in rs), total_res),
                           "findings": len(fs), "counts": sev_counts(fs), "checks": len(rs), "notAssessed": len(na)})

    subs_out = []
    by_sub: Dict[str, List[Tuple[str, List[Finding]]]] = {}
    for sub in sc.sub_ids():
        entries = []
        cat_counts: Dict[str, int] = {c: 0 for c in CATEGORY_IDS}
        cat_entries: Dict[str, List[Tuple[str, List[Finding]]]] = {c: [] for c in CATEGORY_IDS}
        allf: List[Finding] = []
        for r in assessed:
            fs = [f for f in r.findings if f.sub_id == sub]
            entries.append((CHECKS[r.check_id]["severity"], fs))
            cat = CHECKS[r.check_id]["category"]
            cat_entries[cat].append((CHECKS[r.check_id]["severity"], fs))
            cat_counts[cat] += sum(1 for f in fs if f.severity != "Info")
            allf.extend(fs)
        by_sub[sub] = entries
        n_res = sc.sub_resources(sub)
        subs_out.append({"id": sid(sub), "name": sname(sub), "resources": n_res,
                         "score": posture_score(entries, n_res), "counts": sev_counts(allf),
                         "byCategory": cat_counts,
                         "catScores": {c: posture_score(cat_entries[c], n_res) for c in CATEGORY_IDS},
                         "secureScore": sc.extra.get("secure_scores", {}).get(sub)})

    checks_out = []
    findings_out: List[Dict[str, Any]] = []
    findings_all: List[Dict[str, Any]] = []
    for cid, ck in CHECKS.items():
        r = results.get(cid) or CheckResult(cid, status="not_assessed", reason_en="Not run.", reason_fr="Non exécutée.")
        checks_out.append({"id": cid, "category": ck["category"], "severity": ck["severity"], "effort": ck["effort"],
                           "title_en": ck["title_en"], "title_fr": ck["title_fr"], "why_en": ck["why_en"],
                           "why_fr": ck["why_fr"], "fix_en": ck["remediation_en"], "fix_fr": ck["remediation_fr"],
                           "learn": ck["learn_url"], "source": ck["source"], "status": r.status,
                           "reason_en": r.reason_en, "reason_fr": r.reason_fr, "note_en": r.note_en,
                           "note_fr": r.note_fr, "findings": r.total_findings, "affected": r.affected_total,
                           "shown": min(r.total_findings, max_per_check), "maxSeverity": r.max_severity,
                           "duration": round(r.duration, 2)})
        for i, f in enumerate(r.findings):
            g = red.finding(f, sc.sub_name(f.sub_id) if f.sub_id else "") if red else f
            row = {"check": cid, "category": ck["category"], "sev": g.severity, "subId": g.sub_id,
                   "sub": sname(f.sub_id), "rg": g.rg, "name": g.resource_name, "id": g.resource_id,
                   "type": g.rtype, "loc": g.location, "title_en": g.title_en, "title_fr": g.title_fr,
                   "detail_en": g.detail_en, "detail_fr": g.detail_fr, "affected": g.affected, "tags": g.tags,
                   "source": g.source, "learn": g.learn_url, "effort": ck["effort"]}
            if g.meta.get("remediation"):
                row["fix"] = g.meta["remediation"]
            if g.savings:
                row["savings"] = g.savings
                row["currency"] = g.currency
            findings_all.append(row)
            if i < max_per_check:
                findings_out.append(row)

    matrix = sc.extra.get("defender_matrix", {})
    defender = {"plans": [label for _p, label, _t in DEFENDER_PLANS],
                "rows": [{"sub": sname(s), "id": sid(s), "plans": matrix[s]} for s in sc.sub_ids() if s in matrix]}

    tenant = sc.tenant_id
    meta = {
        "tool": TOOL_NAME, "short": TOOL_SHORT, "version": __version__, "readOnly": True,
        "scanDate": now.isoformat(timespec="seconds"), "scanDateDisplay": now.strftime("%Y-%m-%d %H:%M %Z").strip(),
        "tenantId": "redacted" if red else tenant, "tenantShort": "redacted" if red else (tenant[:8] or "tenant"),
        "account": "redacted" if red else sc.account.get("user", ""),
        "scope": "Management group: redacted" if (red and sc.scope_kind == "mg") else sc.scope_label,
        "scopeKind": sc.scope_kind, "scopeValue": "redacted" if red else sc.scope_value,
        "subscriptions": len(sc.subs), "resources": total_res, "duration": round(sc.duration, 1),
        "lang": lang, "redacted": bool(red), "interrupted": sc.interrupted, "argCalls": sc.client.calls,
        "referenceReviewed": REFERENCE_LAST_REVIEWED, "retiringSource": RETIRING_SKUS_SOURCE,
        "requiredTags": sc.required_tags, "maxPerCheck": max_per_check, "warnings": sc.warnings,
        "weights": SEV_WEIGHT, "capMultiplier": PENALTY_CAP_MULTIPLIER, "spreadFactor": PENALTY_SPREAD_FACTOR,
    }
    return {
        "meta": meta, "score": score, "kpis": compute_kpis(sc), "categories": categories,
        "top": top_fixes(results), "subscriptions": subs_out, "checks": checks_out, "defender": defender,
        "findings": findings_out, "_all": findings_all,
    }


CSV_COLUMNS = ["ScanDate", "TenantId", "SubscriptionName", "SubscriptionId", "ResourceGroup", "ResourceName",
               "ResourceType", "Location", "Category", "CheckId", "Severity", "Title", "Detail", "Remediation",
               "Effort", "LearnUrl", "Source", "Tags"]


def _csv_safe(value: Any) -> str:
    """Neutralize spreadsheet formula injection."""
    s = _s(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r") and not re.match(r"^-?\d", s):
        return "'" + s
    return s


def output_paths(out_dir: str, model: Dict[str, Any], stamp: str) -> Dict[str, str]:
    short = re.sub(r"[^A-Za-z0-9-]", "", model["meta"]["tenantShort"]) or "tenant"
    base = f"{short}-{stamp}"
    return {"html": os.path.join(out_dir, f"sfscan-report-{base}.html"),
            "csv": os.path.join(out_dir, f"sfscan-findings-{base}.csv"),
            "summary": os.path.join(out_dir, f"sfscan-summary-{base}.csv"),
            "json": os.path.join(out_dir, f"sfscan-raw-{base}.json")}


def write_findings_csv(path: str, model: Dict[str, Any], lang: str) -> int:
    checks = {c["id"]: c for c in model["checks"]}
    m = model["meta"]
    n = 0
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(CSV_COLUMNS)
        for f in model["_all"]:
            ck = checks[f["check"]]
            fix = f.get("fix") or ck["fix_fr" if lang == "fr" else "fix_en"]
            tags = "; ".join(f"{k}={v}" for k, v in sorted(f["tags"].items()))
            w.writerow([_csv_safe(x) for x in (
                m["scanDate"], m["tenantId"], f["sub"], f["subId"], f["rg"], f["name"], f["type"], f["loc"],
                _cat_label(f["category"], lang), f["check"], f["sev"], f["title_" + lang], f["detail_" + lang],
                fix, f["effort"], f["learn"], f["source"], tags)])
            n += 1
    return n


def write_summary_csv(path: str, model: Dict[str, Any], lang: str) -> None:
    m = model["meta"]
    cols = ["ScanDate", "TenantId", "Level", "SubscriptionName", "SubscriptionId", "Category", "Score",
            "Critical", "High", "Medium", "Low", "Info", "Resources"]
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        k = model["kpis"]
        w.writerow([m["scanDate"], m["tenantId"], "Tenant", "", "", "", model["score"], k["critical"], k["high"],
                    k["medium"], k["low"], k["info"], m["resources"]])
        for c in model["categories"]:
            cc = c["counts"]
            w.writerow([m["scanDate"], m["tenantId"], "Category", "", "", c["fr" if lang == "fr" else "en"],
                        c["score"], cc["Critical"], cc["High"], cc["Medium"], cc["Low"], cc["Info"], m["resources"]])
        for s in model["subscriptions"]:
            cc = s["counts"]
            w.writerow([_csv_safe(x) for x in (m["scanDate"], m["tenantId"], "Subscription", s["name"], s["id"], "",
                                               s["score"], cc["Critical"], cc["High"], cc["Medium"], cc["Low"],
                                               cc["Info"], s["resources"])])
            for cat in CATEGORY_IDS:
                w.writerow([_csv_safe(x) for x in (m["scanDate"], m["tenantId"], "SubscriptionCategory", s["name"],
                                                   s["id"], _cat_label(cat, lang), s["catScores"][cat], "", "", "",
                                                   "", "", s["resources"])])


def write_raw_json(path: str, model: Dict[str, Any]) -> None:
    data = {k: v for k, v in model.items() if k not in ("findings", "_all")}
    data["findings"] = model["_all"]
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1)


# ---------------------------------------------------------------------------
# HTML report (single self-contained file, no external resources)
# ---------------------------------------------------------------------------

_URL_RX = re.compile(r"https?://[^\s\"'<>\\)]+", re.I)


def _scrub_urls(text: str) -> str:
    """Keep only learn.microsoft.com links so the report never points elsewhere."""
    return _URL_RX.sub(lambda m: m.group(0) if m.group(0).lower().startswith("https://learn.microsoft.com/")
                       else "[link removed]", text)


def render_html(model: Dict[str, Any], lang: str = "en") -> str:
    payload = {k: v for k, v in model.items() if k != "_all"}
    raw = _scrub_urls(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
    raw = raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    raw = raw.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    out = HTML_TEMPLATE.replace("__LANG__", "fr-CA" if lang == "fr" else "en")
    out = out.replace("__VERSION__", __version__)
    return out.replace("__SFDATA__", raw)


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="__LANG__">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="sfscan __VERSION__">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'">
<title>Azure Secure Foundation Quick Scan</title>
<style>
:root{--bg:#F5F5F5;--card:#FFFFFF;--fg:#242424;--fg2:#424242;--muted:#5C5C5C;--border:#E0E0E0;--link:#0F6CBD;
--btn:#0F6CBD;--btnfg:#FFFFFF;--hover:#EBF3FC;--track:#E6E6E6;--shadow:0 1px 2px rgba(0,0,0,.14),0 0 2px rgba(0,0,0,.10);
--crit:#C50F1F;--high:#DA3B01;--med:#EAA300;--low:#0F6CBD;--info:#8A8A8A;--good:#107C10;--warn:#EAA300;--bad:#C50F1F;
--crit-bg:#FDE7E9;--crit-fg:#A4262C;--high-bg:#FDE7DF;--high-fg:#8F2A00;--med-bg:#FFF4CE;--med-fg:#5E4100;
--low-bg:#EBF3FC;--low-fg:#0E4775;--info-bg:#EFEFEF;--info-fg:#3D3D3D;--ok-bg:#DFF6DD;--ok-fg:#0E5C0E;
--r:8px;--s1:8px;--s2:16px;--s3:24px;--s4:32px;
font-family:"Segoe UI Variable Text","Segoe UI",-apple-system,BlinkMacSystemFont,Roboto,"Helvetica Neue",Arial,sans-serif}
[data-theme=dark]{color-scheme:dark;--bg:#1A1A1A;--card:#292929;--fg:#F5F5F5;--fg2:#DCDCDC;--muted:#B3B3B3;--border:#424242;--link:#62ABF5;
--btn:#115EA3;--btnfg:#FFFFFF;--hover:#2F3A45;--track:#3D3D3D;--shadow:0 1px 3px rgba(0,0,0,.6);
--crit-bg:#3E1013;--crit-fg:#FF9AA2;--high-bg:#3F1A0A;--high-fg:#FFAD87;--med-bg:#3A2D00;--med-fg:#FFD36B;
--low-bg:#0C2A47;--low-fg:#8EC4F8;--info-bg:#363636;--info-fg:#E0E0E0;--ok-bg:#0F2E0F;--ok-fg:#9AD29A}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--fg);font-size:14px;line-height:1.45}
a{color:var(--link)}
button{font:inherit;color:inherit}
.wrap{max-width:1440px;margin:0 auto;padding:var(--s3)}
header.top{background:var(--card);box-shadow:var(--shadow);border-bottom:3px solid var(--btn)}
header.top .wrap{display:flex;flex-wrap:wrap;gap:var(--s2);align-items:center;justify-content:space-between;padding-top:var(--s2);padding-bottom:var(--s2)}
.brand{display:flex;gap:12px;align-items:center}
.logo{width:40px;height:40px;border-radius:8px;background:var(--btn);display:grid;place-items:center;flex:none}
h1{font-size:22px;margin:0;font-weight:600}
h2{font-size:18px;margin:0 0 4px;font-weight:600}
h3{font-size:15px;margin:4px 0;font-weight:600}
.sub{color:var(--muted);margin:0 0 var(--s2)}
.meta{display:flex;flex-wrap:wrap;gap:6px 18px;color:var(--fg2);font-size:13px;margin-top:4px}
.meta b{color:var(--muted);font-weight:600}
.badge{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;background:var(--ok-bg);color:var(--ok-fg);border:1px solid currentColor}
.tools{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.seg{display:inline-flex;border:1px solid var(--border);border-radius:6px;overflow:hidden}
.seg button,.tbtn{background:var(--card);border:0;padding:6px 12px;cursor:pointer;color:var(--fg)}
.tbtn{border:1px solid var(--border);border-radius:6px}
.seg button[aria-pressed=true]{background:var(--btn);color:var(--btnfg)}
.seg button:hover:not([aria-pressed=true]),.tbtn:hover{background:var(--hover)}
.banner{border-radius:var(--r);padding:10px 14px;margin-bottom:var(--s2);border:1px solid}
.banner.warn{background:var(--med-bg);color:var(--med-fg)}
.banner.info{background:var(--low-bg);color:var(--low-fg)}
.banner ul{margin:4px 0 0;padding-left:20px}
.card{background:var(--card);border-radius:var(--r);box-shadow:var(--shadow);padding:var(--s2)}
section{margin-bottom:var(--s4)}
.hero{display:grid;grid-template-columns:minmax(260px,330px) 1fr;gap:var(--s2)}
.gaugecard{display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center}
.gauge{width:100%;max-width:280px}
.gv{transition:stroke-dasharray 1.4s cubic-bezier(.2,.8,.2,1)}
.gnum{font-size:46px;font-weight:700;fill:var(--fg)}
.gsm{font-size:13px;fill:var(--muted)}
.gband{font-weight:600;margin:0}
.kpis{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:var(--s2)}
.kpi{text-align:left;border:1px solid transparent;cursor:pointer;display:flex;flex-direction:column;gap:4px;min-height:112px;border-left:4px solid var(--kc,var(--btn))}
.kpi:hover,.tile:hover,.clk:hover{border-color:var(--link)}
.kpi:focus-visible,.tile:focus-visible,tr.row:focus-visible,button:focus-visible,a:focus-visible{outline:2px solid var(--link);outline-offset:2px}
.kpi .v{font-size:30px;font-weight:700;line-height:1.1}
.kpi .l{color:var(--fg2);font-weight:600}
.kpi .h{color:var(--muted);font-size:12px}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.pill.crit{background:var(--crit-bg);color:var(--crit-fg)}.pill.high{background:var(--high-bg);color:var(--high-fg)}
.pill.med{background:var(--med-bg);color:var(--med-fg)}.pill.low{background:var(--low-bg);color:var(--low-fg)}
.pill.info{background:var(--info-bg);color:var(--info-fg)}.pill.ok{background:var(--ok-bg);color:var(--ok-fg)}
.tag{display:inline-block;padding:1px 8px;border-radius:4px;font-size:12px;background:var(--info-bg);color:var(--info-fg)}
.fixes{display:grid;grid-template-columns:repeat(auto-fill,minmax(420px,1fr));gap:var(--s2)}
.fix{display:flex;gap:var(--s2);border-top:4px solid var(--kc)}
.fixnum{flex:none;width:34px;height:34px;border-radius:50%;background:var(--btn);color:var(--btnfg);display:grid;place-items:center;font-weight:700}
.fixbody{flex:1;min-width:0}
.fixhead{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.fix p{margin:6px 0}
.why{color:var(--fg2)}
.aff{font-weight:600}
.fixlinks{display:flex;gap:var(--s2);align-items:center;margin-top:8px}
.linkbtn{background:none;border:0;color:var(--link);cursor:pointer;padding:0;text-decoration:underline}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:var(--s2)}
.tile{border:1px solid transparent;cursor:pointer;text-align:left;display:flex;gap:12px;align-items:center}
.tile[aria-pressed=true]{border-color:var(--link);background:var(--hover)}
.ring{width:64px;height:64px;flex:none}
.ringtxt{font-size:17px;font-weight:700;fill:var(--fg)}
.tile .n{color:var(--fg2);font-size:13px}
.tile .na{color:var(--med-fg);font-size:12px}
.charts{display:grid;grid-template-columns:repeat(auto-fill,minmax(480px,1fr));gap:var(--s2)}
.chart svg{width:100%;height:auto;display:block}
.chart text{fill:var(--fg);font-size:12px}
.chart .mut{fill:var(--muted)}
.clk{cursor:pointer}
.clk:hover rect,.clk:hover path,.clk:hover circle{opacity:.85}
.legend{display:flex;flex-wrap:wrap;gap:8px;margin-top:8px}
.legend button{display:inline-flex;gap:6px;align-items:center;border:1px solid var(--border);background:var(--card);border-radius:999px;padding:2px 10px;cursor:pointer}
.dot{width:10px;height:10px;border-radius:50%;display:inline-block}
.donutwrap{display:flex;gap:var(--s2);align-items:center;flex-wrap:wrap}
.donutwrap svg{max-width:220px}
.controls{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px;align-items:center}
.controls input,.controls select{font:inherit;padding:6px 10px;border:1px solid var(--border);border-radius:6px;background:var(--card);color:var(--fg);min-width:150px}
.controls input{flex:1 1 260px}
.btn{background:var(--btn);color:var(--btnfg);border:0;border-radius:6px;padding:7px 14px;cursor:pointer;font-weight:600}
.chip{display:inline-flex;gap:6px;align-items:center;background:var(--hover);border:1px solid var(--link);border-radius:999px;padding:2px 4px 2px 10px}
.chip button{border:0;background:none;cursor:pointer;color:var(--link);font-weight:700}
.status{color:var(--fg2);margin:0 0 8px}
.tablewrap{overflow-x:auto}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.03em;color:var(--fg2);white-space:nowrap;background:var(--card);position:sticky;top:0}
th.sortable{cursor:pointer}
th.sortable:hover{color:var(--link)}
tr.row{cursor:pointer}
tr.row:hover td{background:var(--hover)}
tr.row td:first-child{white-space:nowrap}
.caret{display:inline-block;width:12px;color:var(--muted);transition:transform .15s}
tr.row[aria-expanded=true] .caret{transform:rotate(90deg)}
tr.det td{background:var(--bg)}
.dl{display:grid;grid-template-columns:170px 1fr;gap:6px 16px;margin:0}
.dl dt{color:var(--muted);font-weight:600}
.dl dd{margin:0;word-break:break-word}
.mono{font-family:Consolas,"Cascadia Mono",Menlo,monospace;font-size:12px}
.small{font-size:12px;color:var(--muted)}
.pager{display:flex;gap:8px;align-items:center;justify-content:flex-end;margin-top:12px;flex-wrap:wrap}
.pager button{border:1px solid var(--border);background:var(--card);border-radius:6px;padding:5px 12px;cursor:pointer}
.pager button:disabled{opacity:.45;cursor:default}
.sevbar{display:block;width:140px;height:12px}
.score{font-weight:700}
footer{color:var(--fg2);font-size:13px}
footer h3{margin-top:var(--s2)}
footer p{margin:4px 0 8px}
.disclaimer{font-weight:600;color:var(--fg)}
details summary{cursor:pointer;color:var(--link);margin:8px 0}
.empty{color:var(--muted);padding:var(--s2);text-align:center}
@media (max-width:900px){.hero{grid-template-columns:1fr}.fixes,.charts{grid-template-columns:1fr}.dl{grid-template-columns:1fr}}
@media (prefers-reduced-motion:reduce){.gv,.caret{transition:none}}
@media print{
 :root,[data-theme=dark]{--bg:#FFFFFF;--card:#FFFFFF;--fg:#000000;--fg2:#262626;--muted:#4D4D4D;--border:#BDBDBD;--shadow:none;--hover:#FFFFFF;--link:#0F6CBD}
 *{-webkit-print-color-adjust:exact;print-color-adjust:exact}
 .noprint,#charts,#explorer,#subsec,#nasec,.fixlinks .linkbtn{display:none!important}
 .wrap{padding:0;max-width:none}
 header.top{box-shadow:none;border-bottom:2px solid #000}
 .card{border:1px solid #BDBDBD;break-inside:avoid}
 section{margin-bottom:14px;break-inside:auto}
 .hero{grid-template-columns:260px 1fr}
 .fixes{grid-template-columns:1fr 1fr;gap:8px}
 .fix{padding:8px}
 .tiles{grid-template-columns:repeat(4,1fr)}
 #fixsec{break-before:page}
 @page{margin:12mm}
}
</style>
</head>
<body>
<header class="top">
 <div class="wrap">
  <div class="brand">
   <div class="logo" aria-hidden="true"><svg viewBox="0 0 24 24" width="24" height="24"><path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5z" fill="none" stroke="#fff" stroke-width="2"/><path d="m8.5 12 2.5 2.5 4.5-5" fill="none" stroke="#fff" stroke-width="2"/></svg></div>
   <div>
    <h1 id="ttl"></h1>
    <div class="meta" id="meta"></div>
   </div>
  </div>
  <div class="tools noprint">
   <span class="badge" id="robadge"></span>
   <div class="seg" role="group" aria-label="Language"><button id="lang-en" data-lang="en">EN</button><button id="lang-fr" data-lang="fr">FR</button></div>
   <button class="tbtn" id="themebtn"></button>
   <button class="tbtn" id="printbtn"></button>
  </div>
 </div>
</header>
<main class="wrap">
 <div id="banners"></div>
 <section id="herosec" class="hero"></section>
 <section id="fixsec"><h2 data-i18n="fixFirst"></h2><p class="sub" data-i18n="fixFirstSub"></p><div class="fixes" id="fixes"></div></section>
 <section id="catsec"><h2 data-i18n="categories"></h2><p class="sub" data-i18n="catHint"></p><div class="tiles" id="tiles"></div></section>
 <section id="charts"><h2 data-i18n="charts"></h2><p class="sub" data-i18n="chartsHint"></p><div class="charts" id="chartgrid"></div></section>
 <section id="explorer" class="card"><h2 data-i18n="explorer"></h2><div id="explorerbody"></div></section>
 <section id="subsec" class="card"><h2 data-i18n="subView"></h2><p class="sub" data-i18n="subHint"></p><div class="tablewrap" id="subtable"></div></section>
 <section id="nasec" class="card"><h2 data-i18n="naTitle"></h2><p class="sub" data-i18n="naHint"></p><div id="nabody"></div></section>
 <footer class="card" id="footer"></footer>
</main>
<script type="application/json" id="sfdata">__SFDATA__</script>
<script>
(function () {
'use strict';
var D = JSON.parse(document.getElementById('sfdata').textContent);
var M = D.meta;
var SEVS = ['Critical', 'High', 'Medium', 'Low', 'Info'];
var SEVK = {Critical: 'crit', High: 'high', Medium: 'med', Low: 'low', Info: 'info'};
var SEVRANK = {Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4};
var CSV_COLUMNS = ['ScanDate', 'TenantId', 'SubscriptionName', 'SubscriptionId', 'ResourceGroup', 'ResourceName',
  'ResourceType', 'Location', 'Category', 'CheckId', 'Severity', 'Title', 'Detail', 'Remediation', 'Effort',
  'LearnUrl', 'Source', 'Tags'];
var I18N = {
 en: {
  title: 'Azure Secure Foundation Quick Scan', readOnly: 'Read-only scan', tenant: 'Tenant', scanned: 'Scanned',
  scope: 'Scope', subs: 'Subscriptions', resources: 'Resources', duration: 'Duration', version: 'Version',
  account: 'Signed in as', scopeAll: 'All accessible subscriptions', scopeSubs: '{n} selected subscriptions',
  scopeMg: 'Management group: {v}', dark: 'Dark theme', light: 'Light theme', print: 'Print / PDF',
  interrupted: 'This scan was interrupted before it finished. Results are partial.',
  redacted: 'Redacted report: resource names, IDs, subscription names and IP addresses are masked.',
  warnings: 'Scan warnings',
  postureScore: 'Posture score', outOf: 'out of 100', na: 'n/a', notAssessed: 'Not assessed',
  bandBad: 'Needs urgent attention', bandWarn: 'Needs improvement', bandGood: 'Good foundation',
  scoreFoot: 'Higher is better. Based on {n} assessed checks.',
  kCritical: 'Critical findings', kCriticalH: 'Fix these first', kHigh: 'High findings', kHighH: 'Plan in the next sprint',
  kDefender: 'Defender plan coverage', kDefenderH: 'Plans on, across all subscriptions',
  kUnprot: 'VMs without backup', kUnprotH: 'Not protected by Azure Backup',
  kExposed: 'Exposed management ports', kExposedH: 'Open to the internet on attached NSGs',
  kEos: 'End-of-support servers', kEosH: 'Windows Server out of support',
  kWaste: 'Estimated annual waste', kWasteH: 'From Azure Advisor cost recommendations', kWasteOther: '+{n} other currencies',
  clickHint: 'Click to see the findings',
  fixFirst: 'Fix these first', fixFirstSub: 'Top 10 fixes, ranked by severity, then blast radius, then effort (quick wins first).',
  affects: 'Affects {n} {r} in {m} {s}', affectsNoSub: 'Affects {n} {r}', res1: 'resource', resN: 'resources',
  sub1: 'subscription', subN: 'subscriptions', howToFix: 'How to fix:', effort: 'Effort', learnMore: 'Learn more',
  viewFindings: 'View findings', noFixes: 'No actionable findings. Nice work.',
  categories: 'Categories', catHint: 'Each ring shows the category score. Click a category to filter the findings explorer.',
  findingsN: '{n} findings', checksNA: '{n} check(s) not assessed', allFindings: 'all findings',
  charts: 'Overview', chartsHint: 'Click any bar, slice or cell to filter the findings explorer.',
  bySeverity: 'Findings by severity', byCategory: 'Findings by category',
  heatmap: 'Subscriptions by category', heatmapH: 'Count of Critical, High, Medium and Low findings.',
  heatmapMore: 'Showing the {n} subscriptions with the most findings out of {m}.',
  defCov: 'Defender plan coverage', defCovH: 'Number of subscriptions with each plan on or off.',
  on: 'On', off: 'Off', total: 'total',
  explorer: 'Findings explorer', search: 'Search findings, resources, subscriptions...',
  allSev: 'All severities', allCat: 'All categories', allSub: 'All subscriptions', allType: 'All resource types',
  reset: 'Reset filters', downloadCsv: 'Download CSV (filtered view)', shown: '{n} findings match the filters',
  truncated: 'This report embeds {n} of {m} findings (up to {c} per check). The CSV file next to this report contains all of them.',
  colSev: 'Severity', colTitle: 'Finding', colRes: 'Resource', colSub: 'Subscription', colCat: 'Category', colType: 'Resource type',
  detail: 'Detail', why: 'Why it matters', rg: 'Resource group', loc: 'Location', rid: 'Resource ID', tags: 'Tags',
  source: 'Source', check: 'Check', savings: 'Estimated annual savings', none: 'none',
  prev: 'Previous', next: 'Next', pageOf: 'Page {p} of {n}', perPage: 'per page', noMatch: 'No findings match these filters.',
  checkFilter: 'Check {c}', tenantLevel: 'Tenant level',
  subView: 'Subscriptions', subHint: 'Lowest scores first. Click a subscription to filter the findings explorer.',
  score: 'Score', secureScore: 'Defender secure score', sevMix: 'Severity mix',
  naTitle: 'Not assessed', naHint: 'These checks could not run, so they are not counted in any score.',
  allAssessed: 'All checks were assessed.', skipped: 'Skipped', reason: 'Reason', notes: 'Notes',
  allChecks: 'All checks ({n})', status: 'Status', assessed: 'Assessed', findings: 'Findings', severity: 'Severity',
  methodology: 'Methodology',
  methodText: 'sfscan reads resource configuration with Azure Resource Graph (one tenant-wide query per check, paged and batched across subscriptions), including the Azure Advisor, Defender for Cloud, Azure Policy and Azure Backup data that Resource Graph exposes. Nothing is changed in your environment.',
  scoring: 'Scoring',
  scoringText: 'Severity weights w: Critical {c}, High {h}, Medium {m}, Low {l}, Info 0. For each assessed check: penalty = min({k} x w, w x (1 + {s} x affected resources / resources in scope)), where w is the weight of its worst finding, and cap = {k} x the weight of the worse of its declared and worst finding severity. Score = 100 x (1 - total penalty / total cap). Category and subscription scores use the same formula on their own checks and resources, so one noisy check can never zero the score.',
  permissions: 'Permissions used',
  permText: 'Reader on the scanned scope (Security Reader is optional). The only Azure calls are az account show and read-only Resource Graph queries (an HTTP POST to the Resource Graph query endpoint, which only reads data).',
  privacy: 'Privacy', privacyText: 'No data left your tenant. This file has no external dependencies and works offline.',
  disclaimer: 'Point-in-time, configuration-based scan; not a full security audit or penetration test.',
  reference: 'Reference data (end-of-support and retiring VM sizes) last reviewed {d}.', retireSrc: 'Retiring VM sizes source',
  generated: 'Generated by {t} v{v} on {d}.',
  sevCritical: 'Critical', sevHigh: 'High', sevMedium: 'Medium', sevLow: 'Low', sevInfo: 'Info',
  effLow: 'Low', effMedium: 'Medium', effHigh: 'High',
  catS_defender: 'Defender', catS_policy: 'Policy', catS_network: 'Network', catS_resilience: 'Resilience',
  catS_lifecycle: 'Lifecycle', catS_cost: 'Cost', catS_identity: 'Identity'
 },
 fr: {
  title: 'Analyse rapide des fondations sécurisées Azure', readOnly: 'Analyse en lecture seule', tenant: 'Locataire',
  scanned: 'Analysé le', scope: 'Portée', subs: 'Abonnements', resources: 'Ressources', duration: 'Durée',
  version: 'Version', account: 'Connecté en tant que', scopeAll: 'Tous les abonnements accessibles',
  scopeSubs: '{n} abonnements sélectionnés', scopeMg: "Groupe d'administration : {v}", dark: 'Thème sombre',
  light: 'Thème clair', print: 'Imprimer / PDF',
  interrupted: "Cette analyse a été interrompue avant la fin. Les résultats sont partiels.",
  redacted: "Rapport anonymisé : les noms de ressources, les identifiants, les noms d'abonnements et les adresses IP sont masqués.",
  warnings: "Avertissements de l'analyse",
  postureScore: 'Pointage de posture', outOf: 'sur 100', na: 's.o.', notAssessed: 'Non évalué',
  bandBad: 'Attention urgente requise', bandWarn: 'À améliorer', bandGood: 'Bonnes fondations',
  scoreFoot: 'Plus il est élevé, mieux c\u0027est. Basé sur {n} vérifications évaluées.',
  kCritical: 'Constats critiques', kCriticalH: 'À corriger en premier', kHigh: 'Constats élevés', kHighH: 'À planifier au prochain sprint',
  kDefender: 'Couverture des plans Defender', kDefenderH: 'Plans activés, tous abonnements confondus',
  kUnprot: 'VM sans sauvegarde', kUnprotH: 'Non protégées par Sauvegarde Azure',
  kExposed: "Ports d'administration exposés", kExposedH: 'Ouverts à Internet sur des NSG associés',
  kEos: 'Serveurs en fin de support', kEosH: 'Windows Server hors support',
  kWaste: 'Gaspillage annuel estimé', kWasteH: "D'après les recommandations de coûts d'Azure Advisor", kWasteOther: '+{n} autres devises',
  clickHint: 'Cliquez pour voir les constats',
  fixFirst: 'À corriger en premier', fixFirstSub: "Les 10 correctifs prioritaires, classés par gravité, puis par rayon d'impact, puis par effort (gains rapides d'abord).",
  affects: 'Touche {n} {r} dans {m} {s}', affectsNoSub: 'Touche {n} {r}', res1: 'ressource', resN: 'ressources',
  sub1: 'abonnement', subN: 'abonnements', howToFix: 'Comment corriger :', effort: 'Effort', learnMore: 'En savoir plus',
  viewFindings: 'Voir les constats', noFixes: 'Aucun constat à corriger. Beau travail.',
  categories: 'Catégories', catHint: "Chaque anneau indique le pointage de la catégorie. Cliquez sur une catégorie pour filtrer l'explorateur de constats.",
  findingsN: '{n} constats', checksNA: '{n} vérification(s) non évaluée(s)', allFindings: 'tous les constats',
  charts: "Vue d'ensemble", chartsHint: "Cliquez sur une barre, une portion ou une cellule pour filtrer l'explorateur de constats.",
  bySeverity: 'Constats par gravité', byCategory: 'Constats par catégorie',
  heatmap: 'Abonnements par catégorie', heatmapH: 'Nombre de constats critiques, élevés, moyens et faibles.',
  heatmapMore: 'Affichage des {n} abonnements ayant le plus de constats sur {m}.',
  defCov: 'Couverture des plans Defender', defCovH: "Nombre d'abonnements où chaque plan est activé ou non.",
  on: 'Activé', off: 'Désactivé', total: 'total',
  explorer: 'Explorateur de constats', search: 'Rechercher des constats, ressources, abonnements...',
  allSev: 'Toutes les gravités', allCat: 'Toutes les catégories', allSub: 'Tous les abonnements', allType: 'Tous les types de ressources',
  reset: 'Réinitialiser les filtres', downloadCsv: 'Télécharger le CSV (vue filtrée)', shown: '{n} constats correspondent aux filtres',
  truncated: "Ce rapport contient {n} des {m} constats (au plus {c} par vérification). Le fichier CSV à côté de ce rapport les contient tous.",
  colSev: 'Gravité', colTitle: 'Constat', colRes: 'Ressource', colSub: 'Abonnement', colCat: 'Catégorie', colType: 'Type de ressource',
  detail: 'Détail', why: 'Pourquoi c\u0027est important', rg: 'Groupe de ressources', loc: 'Emplacement', rid: 'ID de ressource', tags: 'Étiquettes',
  source: 'Source', check: 'Vérification', savings: 'Économies annuelles estimées', none: 'aucune',
  prev: 'Précédent', next: 'Suivant', pageOf: 'Page {p} de {n}', perPage: 'par page', noMatch: 'Aucun constat ne correspond à ces filtres.',
  checkFilter: 'Vérification {c}', tenantLevel: 'Niveau locataire',
  subView: 'Abonnements', subHint: "Les pointages les plus faibles d'abord. Cliquez sur un abonnement pour filtrer l'explorateur de constats.",
  score: 'Pointage', secureScore: 'Degré de sécurisation Defender', sevMix: 'Répartition des gravités',
  naTitle: 'Non évalué', naHint: "Ces vérifications n'ont pas pu s'exécuter : elles ne comptent dans aucun pointage.",
  allAssessed: 'Toutes les vérifications ont été évaluées.', skipped: 'Ignorée', reason: 'Raison', notes: 'Notes',
  allChecks: 'Toutes les vérifications ({n})', status: 'État', assessed: 'Évaluée', findings: 'Constats', severity: 'Gravité',
  methodology: 'Méthodologie',
  methodText: "sfscan lit la configuration des ressources avec Azure Resource Graph (une requête à l'échelle du locataire par vérification, paginée et regroupée par lots d'abonnements), y compris les données d'Azure Advisor, de Defender for Cloud, d'Azure Policy et de Sauvegarde Azure exposées dans Resource Graph. Rien n'est modifié dans votre environnement.",
  scoring: 'Calcul du pointage',
  scoringText: "Poids de gravité w : Critique {c}, Élevée {h}, Moyenne {m}, Faible {l}, Info 0. Pour chaque vérification évaluée : pénalité = min({k} x w, w x (1 + {s} x ressources touchées / ressources dans la portée)), où w est le poids de son pire constat, et plafond = {k} x le poids de la plus grave entre sa gravité déclarée et celle de son pire constat. Pointage = 100 x (1 - pénalités totales / plafonds totaux). Les pointages par catégorie et par abonnement utilisent la même formule sur leurs propres vérifications et ressources : une seule vérification bruyante ne peut jamais ramener le pointage à zéro.",
  permissions: 'Autorisations utilisées',
  permText: "Lecteur sur la portée analysée (Lecteur de sécurité est facultatif). Les seuls appels Azure sont az account show et des requêtes Resource Graph en lecture seule (un HTTP POST vers le point de terminaison de requête Resource Graph, qui ne fait que lire des données).",
  privacy: 'Confidentialité', privacyText: "Aucune donnée n'a quitté votre locataire. Ce fichier n'a aucune dépendance externe et fonctionne hors ligne.",
  disclaimer: "Analyse ponctuelle basée sur la configuration; il ne s'agit pas d'un audit de sécurité complet ni d'un test d'intrusion.",
  reference: 'Données de référence (fin de support et tailles de VM en retrait) révisées le {d}.', retireSrc: 'Source des tailles de VM en retrait',
  generated: 'Généré par {t} v{v} le {d}.',
  sevCritical: 'Critique', sevHigh: 'Élevée', sevMedium: 'Moyenne', sevLow: 'Faible', sevInfo: 'Info',
  effLow: 'Faible', effMedium: 'Moyen', effHigh: 'Élevé',
  catS_defender: 'Defender', catS_policy: 'Politiques', catS_network: 'Réseau', catS_resilience: 'Résilience',
  catS_lifecycle: 'Cycle de vie', catS_cost: 'Coûts', catS_identity: 'Identités'
 }
};
var lang = M.lang === 'fr' ? 'fr' : 'en';
var CHECKS = {};
D.checks.forEach(function (c) { CHECKS[c.id] = c; });
var CATS = {};
D.categories.forEach(function (c) { CATS[c.id] = c; });
D.findings.forEach(function (f, i) { f._i = i; });
var state = {q: '', sev: '', cat: '', sub: '', type: '', check: '', title: '', sort: 'sev', dir: 1, page: 0, size: 25, open: {}};

function $(id) { return document.getElementById(id); }
function t(k, vars) {
  var s = I18N[lang][k];
  if (s === undefined) s = I18N.en[k];
  if (s === undefined) s = k;
  if (vars) Object.keys(vars).forEach(function (v) { s = s.split('{' + v + '}').join(vars[v]); });
  return s;
}
function loc(o, b) { return o[b + '_' + lang] || o[b + '_en'] || ''; }
function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
    return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c];
  });
}
function num(n) { return Number(n || 0).toLocaleString(lang === 'fr' ? 'fr-CA' : 'en-US'); }
function pctTxt(n) { return num(n) + (lang === 'fr' ? '\u00a0%' : '%'); }
function sevName(s) { return t('sev' + s); }
function effName(e) { return t('eff' + e); }
function pill(s) { return '<span class="pill ' + SEVK[s] + '">' + esc(sevName(s)) + '</span>'; }
function safeUrl(u) { return (typeof u === 'string' && u.indexOf('https://learn.microsoft.com/') === 0) ? u : ''; }
function link(u, label) {
  u = safeUrl(u);
  return u ? '<a href="' + esc(u) + '" target="_blank" rel="noopener noreferrer">' + esc(label || t('learnMore')) + '</a>' : '';
}
function scoreColor(s) { return s == null ? 'var(--muted)' : s < 50 ? 'var(--bad)' : s < 75 ? 'var(--warn)' : 'var(--good)'; }
function catName(id) { var c = CATS[id]; return c ? (lang === 'fr' ? c.fr : c.en) : id; }
function fmtDur(sec) { sec = Math.round(sec || 0); var m = Math.floor(sec / 60), s = sec % 60; return m + ':' + (s < 10 ? '0' : '') + s; }
function affects(n, m) {
  var v = {n: num(n), m: num(m), r: n === 1 ? t('res1') : t('resN'), s: m === 1 ? t('sub1') : t('subN')};
  return m ? t('affects', v) : t('affectsNoSub', v);
}
function money(amount, cur) {
  try {
    if (cur) return Number(amount).toLocaleString(lang === 'fr' ? 'fr-CA' : 'en-US', {style: 'currency', currency: cur, maximumFractionDigits: 0});
  } catch (e) { /* unknown currency code */ }
  return num(Math.round(amount)) + (cur ? ' ' + cur : '');
}
function trunc(s, n) { s = String(s || ''); return s.length > n ? s.slice(0, n - 1) + '\u2026' : s; }

/* ---------------- header ---------------- */
function renderHeader() {
  document.documentElement.lang = lang === 'fr' ? 'fr-CA' : 'en';
  document.title = t('title') + ' - ' + M.tenantShort;
  $('ttl').textContent = t('title');
  var scope = M.scopeKind === 'mg' ? t('scopeMg', {v: M.scopeValue}) :
    M.scopeKind === 'subs' ? t('scopeSubs', {n: num(M.subscriptions)}) : t('scopeAll');
  var items = [[t('tenant'), M.tenantId], [t('scanned'), M.scanDateDisplay], [t('scope'), scope],
    [t('subs'), num(M.subscriptions)], [t('resources'), num(M.resources)], [t('duration'), fmtDur(M.duration)],
    [t('version'), 'v' + M.version]];
  $('meta').innerHTML = items.map(function (i) { return '<span><b>' + esc(i[0]) + '</b> ' + esc(i[1]) + '</span>'; }).join('');
  $('robadge').innerHTML = '<svg viewBox="0 0 16 16" width="12" height="12" aria-hidden="true"><path d="M8 1 2 3.5v4C2 11 4.6 14 8 15c3.4-1 6-4 6-7.5v-4z" fill="currentColor"/></svg>' + esc(t('readOnly'));
  $('lang-en').setAttribute('aria-pressed', String(lang === 'en'));
  $('lang-fr').setAttribute('aria-pressed', String(lang === 'fr'));
  var dark = document.documentElement.getAttribute('data-theme') === 'dark';
  $('themebtn').textContent = dark ? t('light') : t('dark');
  $('printbtn').textContent = t('print');
  var b = '';
  if (M.interrupted) b += '<div class="banner warn" role="status">' + esc(t('interrupted')) + '</div>';
  if (M.redacted) b += '<div class="banner info" role="status">' + esc(t('redacted')) + '</div>';
  if (M.warnings && M.warnings.length) {
    b += '<div class="banner warn"><b>' + esc(t('warnings')) + '</b><ul>' + M.warnings.map(function (w) {
      return '<li>' + esc(typeof w === 'string' ? w : (w[lang] || w.en)) + '</li>';
    }).join('') + '</ul></div>';
  }
  $('banners').innerHTML = b;
  Array.prototype.forEach.call(document.querySelectorAll('[data-i18n]'), function (el) { el.textContent = t(el.getAttribute('data-i18n')); });
}

/* ---------------- hero ---------------- */
function arc(r, a, b, color, w, extra) {
  var C = 2 * Math.PI * r, A = 0.75 * C;
  return '<circle cx="100" cy="100" r="' + r + '" fill="none" stroke="' + color + '" stroke-width="' + w + '" stroke-dasharray="' +
    ((b - a) * A).toFixed(2) + ' ' + C.toFixed(2) + '" stroke-dashoffset="' + (-a * A).toFixed(2) +
    '" transform="rotate(135 100 100)"' + (extra || '') + '/>';
}
function gauge(score) {
  var r = 78, C = 2 * Math.PI * r, A = 0.75 * C;
  var len = score == null ? 0 : A * score / 100;
  var s = '<svg class="gauge" viewBox="0 0 200 178" role="img" aria-label="' + esc(t('postureScore') + ' ' + (score == null ? t('na') : score + '/100')) + '">';
  s += arc(95, 0, 0.5, 'var(--bad)', 5) + arc(95, 0.5, 0.75, 'var(--warn)', 5) + arc(95, 0.75, 1, 'var(--good)', 5);
  s += arc(r, 0, 1, 'var(--track)', 16);
  s += '<circle class="gv" data-len="' + len.toFixed(2) + '" data-c="' + C.toFixed(2) + '" cx="100" cy="100" r="' + r +
    '" fill="none" stroke="' + scoreColor(score) + '" stroke-width="16" stroke-linecap="round" style="stroke-dasharray:0 ' + C.toFixed(2) +
    '" transform="rotate(135 100 100)"/>';
  s += '<text x="100" y="108" text-anchor="middle" class="gnum">' + (score == null ? esc(t('na')) : score) + '</text>';
  s += '<text x="100" y="132" text-anchor="middle" class="gsm">' + esc(t('outOf')) + '</text></svg>';
  return s;
}
function renderHero() {
  var sc = D.score, k = D.kpis;
  var band = sc == null ? t('notAssessed') : sc < 50 ? t('bandBad') : sc < 75 ? t('bandWarn') : t('bandGood');
  var nAssessed = D.checks.filter(function (c) { return c.status === 'ok'; }).length;
  var h = '<div class="card gaugecard"><h2>' + esc(t('postureScore')) + '</h2>' + gauge(sc) +
    '<p class="gband" style="color:' + scoreColor(sc) + '">' + esc(band) + '</p><p class="small">' + esc(t('scoreFoot', {n: nAssessed})) + '</p></div>';
  var w = k.annualWaste;
  var wasteVal = w == null ? null : money(w.amount, w.currency);
  var wasteH = w && w.other ? t('kWasteOther', {n: w.other}) : t('kWasteH');
  var cards = [
    {l: 'kCritical', h: 'kCriticalH', v: k.critical, c: 'var(--crit)', f: {sev: 'Critical'}},
    {l: 'kHigh', h: 'kHighH', v: k.high, c: 'var(--high)', f: {sev: 'High'}},
    {l: 'kDefender', h: 'kDefenderH', v: k.defenderCoverage == null ? null : pctTxt(k.defenderCoverage),
      c: k.defenderCoverage == null ? 'var(--info)' : scoreColor(k.defenderCoverage), f: {cat: 'defender'}},
    {l: 'kUnprot', h: 'kUnprotH', v: k.unprotectedVms, c: k.unprotectedVms ? 'var(--high)' : 'var(--good)', f: {check: 'RES-01'}},
    {l: 'kExposed', h: 'kExposedH', v: k.exposedMgmtPorts, c: k.exposedMgmtPorts ? 'var(--crit)' : 'var(--good)', f: {check: 'NET-01'}},
    {l: 'kEos', h: 'kEosH', v: k.eosServers, c: k.eosServers ? 'var(--high)' : 'var(--good)', f: {check: 'LCM-01'}},
    {l: 'kWaste', h: null, v: wasteVal, c: 'var(--med)', f: {cat: 'cost'}, hh: wasteH}
  ];
  h += '<div class="kpis">' + cards.map(function (c, i) {
    var v = c.v == null ? t('na') : (typeof c.v === 'number' ? num(c.v) : c.v);
    var hint = c.v == null ? t('notAssessed') : (c.hh || t(c.h));
    return '<button class="card kpi" data-kpi="' + i + '" style="--kc:' + c.c + '" title="' + esc(t('clickHint')) + '">' +
      '<span class="l">' + esc(t(c.l)) + '</span><span class="v">' + esc(v) + '</span><span class="h">' + esc(hint) + '</span></button>';
  }).join('') + '</div>';
  $('herosec').innerHTML = h;
  Array.prototype.forEach.call(document.querySelectorAll('[data-kpi]'), function (el) {
    el.addEventListener('click', function () { applyFilter(cards[+el.getAttribute('data-kpi')].f); });
  });
  var g = document.querySelector('.gv');
  if (g) setTimeout(function () { g.style.strokeDasharray = g.getAttribute('data-len') + ' ' + g.getAttribute('data-c'); }, 60);
}

/* ---------------- top fixes ---------------- */
function renderFixes() {
  if (!D.top.length) { $('fixes').innerHTML = '<div class="card empty">' + esc(t('noFixes')) + '</div>'; return; }
  $('fixes').innerHTML = D.top.map(function (g, i) {
    return '<article class="card fix" style="--kc:var(--' + SEVK[g.severity] + ')"><div class="fixnum">' + (i + 1) + '</div><div class="fixbody">' +
      '<div class="fixhead">' + pill(g.severity) + ' <span class="tag">' + esc(catName(g.category)) + '</span> <span class="tag">' +
      esc(t('effort')) + ': ' + esc(effName(g.effort)) + '</span></div><h3>' + esc(loc(g, 'title')) + '</h3>' +
      '<p class="why">' + esc(loc(g, 'why')) + '</p><p class="aff">' + esc(affects(g.affected, g.subscriptions)) + '</p>' +
      '<p><b>' + esc(t('howToFix')) + '</b> ' + esc(loc(g, 'fix')) + '</p><div class="fixlinks">' + link(g.learn) +
      ' <button class="linkbtn" data-top="' + i + '">' + esc(t('viewFindings')) + '</button></div></div></article>';
  }).join('');
  Array.prototype.forEach.call(document.querySelectorAll('[data-top]'), function (el) {
    el.addEventListener('click', function () { var g = D.top[+el.getAttribute('data-top')]; applyFilter({check: g.check, title: g.title_en}); });
  });
}

/* ---------------- category tiles ---------------- */
function ring(score) {
  var r = 26, C = 2 * Math.PI * r, v = score == null ? 0 : score / 100 * C;
  return '<svg viewBox="0 0 64 64" class="ring" aria-hidden="true"><circle cx="32" cy="32" r="26" fill="none" stroke="var(--track)" stroke-width="7"/>' +
    '<circle cx="32" cy="32" r="26" fill="none" stroke="' + scoreColor(score) + '" stroke-width="7" stroke-linecap="round" stroke-dasharray="' +
    v.toFixed(1) + ' ' + C.toFixed(1) + '" transform="rotate(-90 32 32)"/><text x="32" y="38" text-anchor="middle" class="ringtxt">' +
    (score == null ? '-' : score) + '</text></svg>';
}
function renderTiles() {
  $('tiles').innerHTML = D.categories.map(function (c) {
    var chips = ['Critical', 'High'].filter(function (s) { return c.counts[s]; }).map(function (s) {
      return '<span class="pill ' + SEVK[s] + '">' + num(c.counts[s]) + ' ' + esc(sevName(s)) + '</span>';
    }).join(' ');
    return '<button class="card tile" data-cat="' + c.id + '" aria-pressed="' + (state.cat === c.id) + '">' + ring(c.score) +
      '<span><h3>' + esc(catName(c.id)) + '</h3><span class="n">' + esc(t('findingsN', {n: num(c.findings)})) + '</span><br>' + chips +
      (c.notAssessed ? '<br><span class="na">' + esc(t('checksNA', {n: c.notAssessed})) + '</span>' : '') + '</span></button>';
  }).join('');
  Array.prototype.forEach.call(document.querySelectorAll('.tile'), function (el) {
    el.addEventListener('click', function () {
      var id = el.getAttribute('data-cat');
      applyFilter(state.cat === id && !state.sev && !state.sub ? {} : {cat: id});
    });
  });
}

/* ---------------- charts ---------------- */
function chartCard(title, hint, body) {
  return '<div class="card chart"><h3>' + esc(title) + '</h3><p class="small">' + esc(hint || '') + '</p>' + body + '</div>';
}
function donut() {
  var k = D.kpis, total = 0, vals = SEVS.map(function (s) { var v = k[s.toLowerCase()] || 0; total += v; return v; });
  var r = 62, C = 2 * Math.PI * r, off = 0;
  var s = '<svg viewBox="0 0 160 160" role="img" aria-label="' + esc(t('bySeverity')) + '"><circle cx="80" cy="80" r="' + r + '" fill="none" stroke="var(--track)" stroke-width="24"/>';
  SEVS.forEach(function (sev, i) {
    if (!vals[i]) return;
    var len = C * vals[i] / total;
    s += '<g class="clk" data-sevf="' + sev + '"><title>' + esc(sevName(sev) + ': ' + num(vals[i])) + '</title><circle cx="80" cy="80" r="' + r +
      '" fill="none" stroke="var(--' + SEVK[sev] + ')" stroke-width="24" stroke-dasharray="' + len.toFixed(2) + ' ' + C.toFixed(2) +
      '" stroke-dashoffset="' + (-off).toFixed(2) + '" transform="rotate(-90 80 80)"/></g>';
    off += len;
  });
  s += '<text x="80" y="82" text-anchor="middle" style="font-size:26px;font-weight:700">' + num(total) + '</text>' +
    '<text x="80" y="102" text-anchor="middle" class="mut">' + esc(t('findings').toLowerCase()) + '</text></svg>';
  var lg = '<div class="legend">' + SEVS.map(function (sev, i) {
    return '<button data-sevf="' + sev + '"><span class="dot" style="background:var(--' + SEVK[sev] + ')"></span>' + esc(sevName(sev)) + ' <b>' + num(vals[i]) + '</b></button>';
  }).join('') + '</div>';
  return chartCard(t('bySeverity'), '', '<div class="donutwrap">' + s + lg + '</div>');
}
function catBars() {
  var max = 1;
  D.categories.forEach(function (c) { max = Math.max(max, c.findings); });
  var rowH = 30, W = 640, L = 250, BW = 330;
  var s = '<svg viewBox="0 0 ' + W + ' ' + (D.categories.length * rowH + 6) + '" role="img" aria-label="' + esc(t('byCategory')) + '">';
  D.categories.forEach(function (c, i) {
    var y = i * rowH + 4, x = L;
    s += '<g class="clk" data-catf="' + c.id + '"><title>' + esc(catName(c.id) + ': ' + num(c.findings)) + '</title>' +
      '<rect x="0" y="' + y + '" width="' + W + '" height="' + (rowH - 4) + '" fill="transparent"/>' +
      '<text x="' + (L - 10) + '" y="' + (y + 17) + '" text-anchor="end">' + esc(trunc(catName(c.id), 36)) + '</text>';
    SEVS.forEach(function (sev) {
      var v = c.counts[sev] || 0;
      if (!v) return;
      var w = Math.max(2, BW * v / max);
      s += '<rect x="' + x.toFixed(1) + '" y="' + (y + 3) + '" width="' + w.toFixed(1) + '" height="' + (rowH - 10) + '" fill="var(--' + SEVK[sev] + ')"/>';
      x += w;
    });
    s += '<text x="' + (x + 8).toFixed(1) + '" y="' + (y + 17) + '" style="font-weight:600">' + num(c.findings) + '</text></g>';
  });
  return chartCard(t('byCategory'), '', s + '</svg>');
}
function heatmap() {
  var subs = D.subscriptions.map(function (s) {
    var tot = 0; Object.keys(s.byCategory).forEach(function (k) { tot += s.byCategory[k]; });
    return {s: s, tot: tot};
  }).filter(function (x) { return x.tot > 0; }).sort(function (a, b) { return b.tot - a.tot || a.s.name.localeCompare(b.s.name); });
  var all = subs.length, LIMIT = 25;
  subs = subs.slice(0, LIMIT);
  if (!subs.length) return chartCard(t('heatmap'), t('heatmapH'), '<p class="empty">' + esc(t('noFixes')) + '</p>');
  var max = 1;
  subs.forEach(function (x) { D.categories.forEach(function (c) { max = Math.max(max, x.s.byCategory[c.id] || 0); }); });
  var L = 200, CW = 62, RH = 24, TOP = 30, W = L + CW * D.categories.length + 4;
  var s = '<svg viewBox="0 0 ' + W + ' ' + (TOP + RH * subs.length + 4) + '" role="img" aria-label="' + esc(t('heatmap')) + '">';
  D.categories.forEach(function (c, j) {
    s += '<text x="' + (L + j * CW + CW / 2) + '" y="18" text-anchor="middle" class="mut" style="font-size:11px">' + esc(t('catS_' + c.id)) + '</text>';
  });
  subs.forEach(function (x, i) {
    var y = TOP + i * RH;
    s += '<text x="' + (L - 8) + '" y="' + (y + 16) + '" text-anchor="end"><title>' + esc(x.s.name) + '</title>' + esc(trunc(x.s.name, 30)) + '</text>';
    D.categories.forEach(function (c, j) {
      var v = x.s.byCategory[c.id] || 0, ratio = v / max;
      var fill = v ? 'var(--crit)' : 'var(--track)', op = v ? (0.15 + 0.85 * ratio).toFixed(2) : '0.5';
      s += '<g class="clk" data-heat="' + esc(x.s.id) + '|' + c.id + '"><title>' + esc(x.s.name + ' / ' + catName(c.id) + ': ' + num(v)) + '</title>' +
        '<rect x="' + (L + j * CW + 2) + '" y="' + (y + 2) + '" width="' + (CW - 4) + '" height="' + (RH - 4) + '" rx="3" fill="' + fill + '" fill-opacity="' + op + '"/>' +
        '<text x="' + (L + j * CW + CW / 2) + '" y="' + (y + 16) + '" text-anchor="middle" style="font-size:11px;font-weight:600' +
        (ratio > 0.55 ? ';fill:#fff' : '') + '">' + (v ? num(v) : '') + '</text></g>';
    });
  });
  s += '</svg>';
  var more = all > LIMIT ? '<p class="small">' + esc(t('heatmapMore', {n: LIMIT, m: all})) + '</p>' : '';
  return chartCard(t('heatmap'), t('heatmapH'), s + more);
}
function defCoverage() {
  var rows = D.defender.rows, plans = D.defender.plans;
  if (!rows.length) return chartCard(t('defCov'), t('defCovH'), '<p class="empty">' + esc(t('notAssessed')) + '</p>');
  var n = rows.length, RH = 28, L = 150, BW = 380, W = L + BW + 70;
  var s = '<svg viewBox="0 0 ' + W + ' ' + (plans.length * RH + 6) + '" role="img" aria-label="' + esc(t('defCov')) + '">';
  plans.forEach(function (p, i) {
    var on = rows.filter(function (r) { return r.plans[p] === 'on'; }).length, y = i * RH + 4;
    var w1 = BW * on / n, pct = Math.round(100 * on / n);
    s += '<g class="clk" data-catf="defender"><title>' + esc(p + ': ' + t('on') + ' ' + on + ' / ' + t('off') + ' ' + (n - on)) + '</title>' +
      '<text x="' + (L - 10) + '" y="' + (y + 16) + '" text-anchor="end">' + esc(p) + '</text>' +
      '<rect x="' + L + '" y="' + (y + 3) + '" width="' + BW + '" height="' + (RH - 10) + '" rx="3" fill="var(--track)"/>' +
      (on ? '<rect x="' + L + '" y="' + (y + 3) + '" width="' + w1.toFixed(1) + '" height="' + (RH - 10) + '" rx="3" fill="var(--good)"/>' : '') +
      '<text x="' + (L + BW + 8) + '" y="' + (y + 16) + '" style="font-weight:600">' + pctTxt(pct) + '</text></g>';
  });
  s += '</svg><div class="legend"><span><span class="dot" style="background:var(--good)"></span> ' + esc(t('on')) +
    '</span><span><span class="dot" style="background:var(--track)"></span> ' + esc(t('off')) + '</span></div>';
  return chartCard(t('defCov'), t('defCovH'), s);
}
function renderCharts() {
  $('chartgrid').innerHTML = donut() + catBars() + heatmap() + defCoverage();
  var grid = $('chartgrid');
  Array.prototype.forEach.call(grid.querySelectorAll('[data-sevf]'), function (el) {
    el.addEventListener('click', function () { applyFilter({sev: el.getAttribute('data-sevf')}); });
  });
  Array.prototype.forEach.call(grid.querySelectorAll('[data-catf]'), function (el) {
    el.addEventListener('click', function () { applyFilter({cat: el.getAttribute('data-catf')}); });
  });
  Array.prototype.forEach.call(grid.querySelectorAll('[data-heat]'), function (el) {
    el.addEventListener('click', function () { var p = el.getAttribute('data-heat').split('|'); applyFilter({sub: p[0], cat: p[1]}); });
  });
}

/* ---------------- findings explorer ---------------- */
function applyFilter(f) {
  ['sev', 'cat', 'sub', 'type', 'check', 'title'].forEach(function (k) { state[k] = f[k] || ''; });
  state.q = ''; state.page = 0; state.open = {};
  renderTiles();
  renderExplorer();
  $('explorer').scrollIntoView({behavior: 'smooth', block: 'start'});
}
function hay(f) {
  if (!f._h) f._h = [f.title_en, f.title_fr, f.name, f.rg, f.sub, f.type, f.check, f.detail_en, f.detail_fr, f.loc, f.id].join(' ').toLowerCase();
  return f._h;
}
function filtered() {
  var toks = state.q.toLowerCase().split(/\s+/).filter(Boolean);
  var out = D.findings.filter(function (f) {
    if (state.sev && f.sev !== state.sev) return false;
    if (state.cat && f.category !== state.cat) return false;
    if (state.sub && (f.subId || TENANT_KEY) !== state.sub) return false;
    if (state.type && f.type !== state.type) return false;
    if (state.check && f.check !== state.check) return false;
    if (state.title && f.title_en !== state.title) return false;
    if (toks.length) { var h = hay(f); for (var i = 0; i < toks.length; i++) if (h.indexOf(toks[i]) < 0) return false; }
    return true;
  });
  var key = state.sort, dir = state.dir;
  var get = {
    sev: null, title: function (f) { return loc(f, 'title'); }, name: function (f) { return f.name || ''; },
    sub: function (f) { return f.sub || ''; }, cat: function (f) { return catName(f.category); }, type: function (f) { return f.type || ''; }
  }[key];
  out.sort(function (a, b) {
    var c = 0;
    if (get) c = get(a).localeCompare(get(b), undefined, {sensitivity: 'base'});
    if (!c) c = SEVRANK[a.sev] - SEVRANK[b.sev] || (b.affected - a.affected);
    if (!c) c = (a.sub || '').localeCompare(b.sub || '') || (a.name || '').localeCompare(b.name || '');
    return c * dir;
  });
  return out;
}
var TENANT_KEY = '(tenant)';
function options(list, sel, allLabel) {
  return '<option value="">' + esc(allLabel) + '</option>' + list.map(function (o) {
    return '<option value="' + esc(o[0]) + '"' + (o[0] === sel ? ' selected' : '') + '>' + esc(o[1]) + '</option>';
  }).join('');
}
function renderExplorer() {
  var types = {}, subs = {};
  D.findings.forEach(function (f) { if (f.type) types[f.type] = 1; subs[f.subId || TENANT_KEY] = f.sub || t('tenantLevel'); });
  var subList = Object.keys(subs).map(function (k) { return [k, subs[k]]; }).sort(function (a, b) { return a[1].localeCompare(b[1]); });
  var totalAll = 0;
  D.checks.forEach(function (c) { totalAll += c.findings; });
  var h = '<div class="controls"><input type="search" id="q" placeholder="' + esc(t('search')) + '" value="' + esc(state.q) + '" aria-label="' + esc(t('search')) + '">' +
    '<select id="fsev" aria-label="' + esc(t('colSev')) + '">' + options(SEVS.map(function (s) { return [s, sevName(s)]; }), state.sev, t('allSev')) + '</select>' +
    '<select id="fcat" aria-label="' + esc(t('colCat')) + '">' + options(D.categories.map(function (c) { return [c.id, catName(c.id)]; }), state.cat, t('allCat')) + '</select>' +
    '<select id="fsub" aria-label="' + esc(t('colSub')) + '">' + options(subList, state.sub, t('allSub')) + '</select>' +
    '<select id="ftype" aria-label="' + esc(t('colType')) + '">' + options(Object.keys(types).sort().map(function (k) { return [k, k]; }), state.type, t('allType')) + '</select>' +
    '<button class="tbtn" id="freset">' + esc(t('reset')) + '</button><button class="btn" id="fcsv">' + esc(t('downloadCsv')) + '</button></div>';
  if (state.check) {
    var ck = CHECKS[state.check];
    h += '<p><span class="chip">' + esc(t('checkFilter', {c: state.check})) + ': ' + esc(state.title ? trunc(findTitle(state.title), 70) : (ck ? loc(ck, 'title') : '')) +
      ' <button id="fchk" aria-label="clear">\u00d7</button></span></p>';
  }
  var rows = filtered();
  h += '<p class="status" role="status">' + esc(t('shown', {n: num(rows.length)})) + '</p>';
  if (totalAll > D.findings.length) h += '<div class="banner info">' + esc(t('truncated', {n: num(D.findings.length), m: num(totalAll), c: num(M.maxPerCheck)})) + '</div>';
  var pages = Math.max(1, Math.ceil(rows.length / state.size));
  if (state.page >= pages) state.page = pages - 1;
  var start = state.page * state.size, page = rows.slice(start, start + state.size);
  var cols = [['sev', 'colSev'], ['title', 'colTitle'], ['name', 'colRes'], ['sub', 'colSub'], ['cat', 'colCat'], ['type', 'colType']];
  h += '<div class="tablewrap"><table><thead><tr>' + cols.map(function (c) {
    var sorted = state.sort === c[0];
    return '<th class="sortable" data-sort="' + c[0] + '" aria-sort="' + (sorted ? (state.dir > 0 ? 'ascending' : 'descending') : 'none') + '">' +
      esc(t(c[1])) + (sorted ? (state.dir > 0 ? ' \u25b2' : ' \u25bc') : '') + '</th>';
  }).join('') + '</tr></thead><tbody>';
  if (!page.length) h += '<tr><td colspan="6" class="empty">' + esc(t('noMatch')) + '</td></tr>';
  page.forEach(function (f) {
    var open = !!state.open[f._i];
    h += '<tr class="row" tabindex="0" data-i="' + f._i + '" aria-expanded="' + open + '"><td><span class="caret">\u25b6</span> ' + pill(f.sev) + '</td>' +
      '<td>' + esc(loc(f, 'title')) + '</td><td>' + esc(f.name || '-') + (f.affected > 1 ? ' <span class="small">(' + num(f.affected) + ')</span>' : '') + '</td>' +
      '<td>' + esc(f.sub || t('tenantLevel')) + '</td><td>' + esc(catName(f.category)) + '</td><td class="small">' + esc(f.type || '') + '</td></tr>';
    if (open) h += '<tr class="det"><td colspan="6">' + details(f) + '</td></tr>';
  });
  h += '</tbody></table></div><div class="pager"><label>' + '<select id="psize">' + [25, 50, 100, 250].map(function (n) {
    return '<option' + (n === state.size ? ' selected' : '') + '>' + n + '</option>';
  }).join('') + '</select> ' + esc(t('perPage')) + '</label><button id="pprev"' + (state.page ? '' : ' disabled') + '>' + esc(t('prev')) + '</button><span>' +
    esc(t('pageOf', {p: state.page + 1, n: pages})) + '</span><button id="pnext"' + (state.page < pages - 1 ? '' : ' disabled') + '>' + esc(t('next')) + '</button></div>';
  $('explorerbody').innerHTML = h;
  wireExplorer(rows, pages);
}
function findTitle(titleEn) {
  for (var i = 0; i < D.findings.length; i++) if (D.findings[i].title_en === titleEn) return loc(D.findings[i], 'title');
  return titleEn;
}
function details(f) {
  var ck = CHECKS[f.check] || {};
  var tags = Object.keys(f.tags || {}).map(function (k) { return k + '=' + f.tags[k]; }).join('; ');
  var items = [[t('detail'), esc(loc(f, 'detail'))], [t('why'), esc(loc(ck, 'why'))],
    [t('howToFix').replace(/\s*:$/, ''), esc(f.fix || loc(ck, 'fix'))], [t('effort'), esc(effName(f.effort))]];
  if (f.savings) items.push([t('savings'), esc(money(f.savings, f.currency))]);
  items.push([t('colSub'), esc((f.sub || t('tenantLevel')) + (f.subId ? ' (' + f.subId + ')' : ''))]);
  if (f.rg) items.push([t('rg'), esc(f.rg)]);
  if (f.loc) items.push([t('loc'), esc(f.loc)]);
  if (f.id) items.push([t('rid'), '<span class="mono">' + esc(f.id) + '</span>']);
  items.push([t('tags'), esc(tags || t('none'))], [t('source'), esc(f.source)],
    [t('check'), esc(f.check + ' - ' + loc(ck, 'title'))]);
  var l = link(f.learn);
  if (l) items.push([t('learnMore'), l]);
  return '<dl class="dl">' + items.map(function (i) { return '<dt>' + esc(i[0]) + '</dt><dd>' + i[1] + '</dd>'; }).join('') + '</dl>';
}
function wireExplorer(rows, pages) {
  var q = $('q'), timer = null;
  q.addEventListener('input', function () {
    clearTimeout(timer);
    timer = setTimeout(function () {
      var pos = q.selectionStart;
      state.q = q.value; state.page = 0; state.open = {};
      renderExplorer();
      var nq = $('q'); nq.focus(); try { nq.setSelectionRange(pos, pos); } catch (e) { /* ignore */ }
    }, 200);
  });
  [['fsev', 'sev'], ['fcat', 'cat'], ['fsub', 'sub'], ['ftype', 'type']].forEach(function (p) {
    $(p[0]).addEventListener('change', function (e) {
      state[p[1]] = e.target.value; state.page = 0; state.open = {};
      if (p[1] === 'cat') renderTiles();
      renderExplorer();
    });
  });
  $('freset').addEventListener('click', function () { applyFilter({}); });
  $('fcsv').addEventListener('click', function () { downloadCsv(rows); });
  if ($('fchk')) $('fchk').addEventListener('click', function () { state.check = ''; state.title = ''; state.page = 0; renderExplorer(); });
  $('psize').addEventListener('change', function (e) { state.size = +e.target.value; state.page = 0; renderExplorer(); });
  $('pprev').addEventListener('click', function () { if (state.page > 0) { state.page--; renderExplorer(); } });
  $('pnext').addEventListener('click', function () { if (state.page < pages - 1) { state.page++; renderExplorer(); } });
  Array.prototype.forEach.call(document.querySelectorAll('th[data-sort]'), function (th) {
    th.addEventListener('click', function () {
      var k = th.getAttribute('data-sort');
      if (state.sort === k) state.dir = -state.dir; else { state.sort = k; state.dir = 1; }
      renderExplorer();
    });
  });
  Array.prototype.forEach.call(document.querySelectorAll('tr.row'), function (tr) {
    function toggle() { var i = tr.getAttribute('data-i'); state.open[i] = !state.open[i]; renderExplorer(); var n = document.querySelector('tr.row[data-i="' + i + '"]'); if (n) n.focus(); }
    tr.addEventListener('click', toggle);
    tr.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } });
  });
}
function csvCell(v) {
  v = v == null ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(v) && !/^-?\d/.test(v)) v = "'" + v;
  if (/[",\r\n]/.test(v)) v = '"' + v.replace(/"/g, '""') + '"';
  return v;
}
function downloadCsv(rows) {
  var lines = [CSV_COLUMNS.join(',')];
  rows.forEach(function (f) {
    var ck = CHECKS[f.check] || {};
    var tags = Object.keys(f.tags || {}).sort().map(function (k) { return k + '=' + f.tags[k]; }).join('; ');
    lines.push([M.scanDate, M.tenantId, f.sub, f.subId, f.rg, f.name, f.type, f.loc, catName(f.category), f.check, f.sev,
      loc(f, 'title'), loc(f, 'detail'), f.fix || loc(ck, 'fix'), f.effort, f.learn, f.source, tags].map(csvCell).join(','));
  });
  var blob = new Blob(['\ufeff' + lines.join('\r\n')], {type: 'text/csv;charset=utf-8'});
  var a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'sfscan-findings-filtered-' + M.tenantShort + '.csv';
  document.body.appendChild(a);
  a.click();
  setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

/* ---------------- subscriptions ---------------- */
function sevBar(counts) {
  var total = 0, x = 0;
  SEVS.slice(0, 4).forEach(function (s) { total += counts[s] || 0; });
  var s = '<svg class="sevbar" viewBox="0 0 140 12" preserveAspectRatio="none" aria-hidden="true"><rect width="140" height="12" rx="3" fill="var(--track)"/>';
  if (total) SEVS.slice(0, 4).forEach(function (sev) {
    var w = 140 * (counts[sev] || 0) / total;
    if (w) s += '<rect x="' + x.toFixed(1) + '" width="' + w.toFixed(1) + '" height="12" fill="var(--' + SEVK[sev] + ')"/>';
    x += w;
  });
  return s + '</svg>';
}
function renderSubs() {
  var list = D.subscriptions.slice().sort(function (a, b) {
    var sa = a.score == null ? 101 : a.score, sb = b.score == null ? 101 : b.score;
    return sa - sb || a.name.localeCompare(b.name);
  });
  var h = '<table><thead><tr><th>' + esc(t('colSub')) + '</th><th>' + esc(t('score')) + '</th><th>' + esc(t('resources')) + '</th>' +
    SEVS.slice(0, 4).map(function (s) { return '<th>' + esc(sevName(s)) + '</th>'; }).join('') + '<th>' + esc(t('sevMix')) + '</th><th>' +
    esc(t('secureScore')) + '</th></tr></thead><tbody>';
  list.forEach(function (s) {
    h += '<tr class="row" tabindex="0" data-sub="' + esc(s.id) + '"><td><b>' + esc(s.name) + '</b><br><span class="small mono">' + esc(s.id) + '</span></td>' +
      '<td><span class="score" style="color:' + scoreColor(s.score) + '">' + (s.score == null ? esc(t('na')) : s.score) + '</span></td>' +
      '<td>' + num(s.resources) + '</td>' + SEVS.slice(0, 4).map(function (sev) {
        var v = s.counts[sev] || 0;
        return '<td>' + (v ? '<span class="pill ' + SEVK[sev] + '">' + num(v) + '</span>' : '<span class="small">0</span>') + '</td>';
      }).join('') + '<td>' + sevBar(s.counts) + '</td><td>' + (s.secureScore == null ? '<span class="small">' + esc(t('na')) + '</span>' : pctTxt(Math.round(s.secureScore * 100))) + '</td></tr>';
  });
  if (!list.length) h += '<tr><td colspan="9" class="empty">' + esc(t('na')) + '</td></tr>';
  $('subtable').innerHTML = h + '</tbody></table>';
  Array.prototype.forEach.call(document.querySelectorAll('tr[data-sub]'), function (tr) {
    function go() { applyFilter({sub: tr.getAttribute('data-sub')}); }
    tr.addEventListener('click', go);
    tr.addEventListener('keydown', function (e) { if (e.key === 'Enter') go(); });
  });
}

/* ---------------- not assessed + all checks ---------------- */
function renderNA() {
  var na = D.checks.filter(function (c) { return c.status !== 'ok'; });
  var notes = D.checks.filter(function (c) { return c.note_en; });
  var h = '';
  if (!na.length) h += '<p><span class="pill ok">' + esc(t('allAssessed')) + '</span></p>';
  else h += '<div class="tablewrap"><table><thead><tr><th>' + esc(t('check')) + '</th><th>' + esc(t('colCat')) + '</th><th>' + esc(t('status')) +
    '</th><th>' + esc(t('reason')) + '</th></tr></thead><tbody>' + na.map(function (c) {
      return '<tr><td><b>' + esc(c.id) + '</b> ' + esc(loc(c, 'title')) + '</td><td>' + esc(catName(c.category)) + '</td><td><span class="pill ' +
        (c.status === 'skipped' ? 'info' : 'med') + '">' + esc(c.status === 'skipped' ? t('skipped') : t('notAssessed')) + '</span></td><td>' + esc(loc(c, 'reason')) + '</td></tr>';
    }).join('') + '</tbody></table></div>';
  if (notes.length) h += '<h3>' + esc(t('notes')) + '</h3><ul>' + notes.map(function (c) { return '<li><b>' + esc(c.id) + '</b> ' + esc(loc(c, 'note')) + '</li>'; }).join('') + '</ul>';
  h += '<details><summary>' + esc(t('allChecks', {n: D.checks.length})) + '</summary><div class="tablewrap"><table><thead><tr><th>' + esc(t('check')) + '</th><th>' +
    esc(t('colCat')) + '</th><th>' + esc(t('severity')) + '</th><th>' + esc(t('effort')) + '</th><th>' + esc(t('status')) + '</th><th>' + esc(t('findings')) +
    '</th><th>' + esc(t('learnMore')) + '</th></tr></thead><tbody>' + D.checks.map(function (c) {
      var st = c.status === 'ok' ? '<span class="pill ok">' + esc(t('assessed')) + '</span>' : '<span class="pill ' + (c.status === 'skipped' ? 'info' : 'med') + '">' +
        esc(c.status === 'skipped' ? t('skipped') : t('notAssessed')) + '</span>';
      return '<tr><td><b>' + esc(c.id) + '</b> ' + esc(loc(c, 'title')) + '</td><td>' + esc(catName(c.category)) + '</td><td>' + pill(c.severity) + '</td><td>' +
        esc(effName(c.effort)) + '</td><td>' + st + '</td><td>' + (c.findings ? '<button class="linkbtn" data-chk="' + esc(c.id) + '">' + num(c.findings) + '</button>' : '0') +
        '</td><td>' + link(c.learn, 'Learn') + '</td></tr>';
    }).join('') + '</tbody></table></div></details>';
  $('nabody').innerHTML = h;
  Array.prototype.forEach.call(document.querySelectorAll('[data-chk]'), function (el) {
    el.addEventListener('click', function () { applyFilter({check: el.getAttribute('data-chk')}); });
  });
}

/* ---------------- footer ---------------- */
function renderFooter() {
  var w = M.weights;
  var h = '<h3>' + esc(t('methodology')) + '</h3><p>' + esc(t('methodText')) + '</p>' +
    '<h3>' + esc(t('scoring')) + '</h3><p>' + esc(t('scoringText', {c: w.Critical, h: w.High, m: w.Medium, l: w.Low, k: M.capMultiplier, s: M.spreadFactor})) + '</p>' +
    '<h3>' + esc(t('permissions')) + '</h3><p>' + esc(t('permText')) + '</p>' +
    '<h3>' + esc(t('privacy')) + '</h3><p>' + esc(t('privacyText')) + '</p>' +
    '<p class="disclaimer">' + esc(t('disclaimer')) + '</p>' +
    '<p class="small">' + esc(t('reference', {d: M.referenceReviewed})) + ' ' + link(M.retiringSource, t('retireSrc')) + '</p>' +
    '<p class="small">' + esc(t('generated', {t: t('title'), v: M.version, d: M.scanDateDisplay})) + '</p>';
  $('footer').innerHTML = h;
}

function renderAll() {
  renderHeader(); renderHero(); renderFixes(); renderTiles(); renderCharts(); renderExplorer(); renderSubs(); renderNA(); renderFooter();
}
function setTheme(th) {
  document.documentElement.setAttribute('data-theme', th);
  try { localStorage.setItem('sfscan-theme', th); } catch (e) { /* storage blocked */ }
  renderHeader();
}
var theme = null;
try { theme = localStorage.getItem('sfscan-theme'); } catch (e) { /* storage blocked */ }
if (theme !== 'dark' && theme !== 'light') theme = (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) ? 'dark' : 'light';
document.documentElement.setAttribute('data-theme', theme);
Array.prototype.forEach.call(document.querySelectorAll('[data-lang]'), function (b) {
  b.addEventListener('click', function () { lang = b.getAttribute('data-lang'); renderAll(); });
});
$('themebtn').addEventListener('click', function () { setTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark'); });
$('printbtn').addEventListener('click', function () { window.print(); });
renderAll();
})();
</script>
</body>
</html>
"""


def write_html(path: str, model: Dict[str, Any], lang: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render_html(model, lang))


def write_outputs(paths: Dict[str, str], model: Dict[str, Any], lang: str) -> None:
    """Write every output file. A failing writer never prevents the others."""
    errors = []
    for key, fn in (("html", lambda p: write_html(p, model, lang)),
                    ("csv", lambda p: write_findings_csv(p, model, lang)),
                    ("summary", lambda p: write_summary_csv(p, model, lang)),
                    ("json", lambda p: write_raw_json(p, model))):
        try:
            fn(paths[key])
        except OSError as exc:
            errors.append(f"{os.path.basename(paths[key])}: {exc}")
    if errors:
        raise OSError("; ".join(errors))


# ---------------------------------------------------------------------------
# Delivery: Cloud Shell download or local browser
# ---------------------------------------------------------------------------


def is_cloudshell() -> bool:
    """Azure Cloud Shell sets ACC_CLOUD, and AZUREPS_HOST_ENVIRONMENT=cloud-shell/x.y in PowerShell."""
    if os.environ.get("ACC_CLOUD"):
        return True
    return "cloud-shell" in os.environ.get("AZUREPS_HOST_ENVIRONMENT", "").lower()


def _cloudshell_download(path: str) -> bool:
    """Ask Cloud Shell to send ``path`` to the browser with its built-in ``download`` command.

    ``download`` writes a control sequence to the terminal, so stdout must stay
    attached to the terminal (never captured). Returns True on success.
    """
    exe = shutil.which("download")
    cmds: List[List[str]] = []
    if exe:
        cmds.append([exe, path])
    bash = shutil.which("bash")
    if bash:
        cmds.append([bash, "-ic", 'download "$1"', "sfscan", path])
    for cmd in cmds:
        try:
            rc = subprocess.run(cmd, stdin=subprocess.DEVNULL, timeout=60).returncode  # noqa: S603
        except (OSError, subprocess.SubprocessError):
            continue
        if rc == 0:
            time.sleep(1.5)  # Cloud Shell drops back-to-back downloads without a short pause
            return True
    return False


def make_zip(paths: Dict[str, str]) -> str:
    html = paths["html"]
    zpath = os.path.join(os.path.dirname(html),
                         os.path.basename(html).replace("sfscan-report-", "sfscan-").rsplit(".", 1)[0] + ".zip")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
        for key in ("html", "csv", "summary", "json"):
            if os.path.exists(paths[key]):
                zf.write(paths[key], os.path.basename(paths[key]))
    return zpath


def deliver(paths: Dict[str, str], no_download: bool, log: Callable[[str], None]) -> Optional[str]:
    """Download (Cloud Shell) or open (elsewhere) the report. Returns the zip path if one was made."""
    if no_download:
        return None
    if is_cloudshell():
        log("Sending the report to your browser downloads...")
        ok_html = _cloudshell_download(paths["html"])
        ok_csv = ok_html and _cloudshell_download(paths["csv"])
        zpath = None
        if not (ok_html and ok_csv):
            try:
                zpath = make_zip(paths)
                if _cloudshell_download(zpath):
                    log("Downloaded a zip with all outputs: " + os.path.basename(zpath))
            except OSError as exc:
                log(f"Could not create the zip: {exc}")
        log("If your browser blocked the download, use Manage files > Download and enter: "
            + (zpath or paths["html"]))
        return zpath
    try:
        uri = "file:///" + os.path.abspath(paths["html"]).replace(os.sep, "/").lstrip("/")
        if webbrowser.open(uri):
            log("Opened the report in your default browser.")
    except Exception:  # no browser on a headless machine is fine
        pass
    return None


def default_out_dir() -> str:
    home = os.path.expanduser("~")
    cloud = os.path.join(home, "clouddrive")
    return os.path.join(cloud if os.path.isdir(cloud) else home, "sfscan")


# ---------------------------------------------------------------------------
# Banner and terminal summary
# ---------------------------------------------------------------------------


class _Painter:
    def __init__(self, stream: Any) -> None:
        try:
            tty = bool(stream.isatty())
        except Exception:
            tty = False
        win_ansi = os.name != "nt" or bool(os.environ.get("WT_SESSION") or os.environ.get("TERM")
                                           or os.environ.get("ANSICON"))
        self.color = tty and not os.environ.get("NO_COLOR") and win_ansi
        enc = (getattr(stream, "encoding", "") or "").lower()
        self.uni = "utf" in enc

    def __call__(self, text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text


SEV_COLOR = {"Critical": "1;31", "High": "31", "Medium": "33", "Low": "36", "Info": "37"}


def print_banner(sc: Scanner, out_dir: str, stream: Any) -> None:
    p = _Painter(stream)
    rule = ("─" if p.uni else "-") * 64
    print(p(rule, "2"), file=stream)
    print(p(f" {TOOL_NAME}", "1") + f"  v{__version__}   " + p(" READ-ONLY SCAN ", "30;42"), file=stream)
    print(p(rule, "2"), file=stream)
    rows = [("Account", sc.account.get("user", "")), ("Tenant", sc.tenant_id or "unknown"),
            ("Scope", sc.scope_label), ("Subscriptions", str(len(sc.subs))), ("Output folder", out_dir)]
    for k, v in rows:
        print(f"  {k:<14} {v}", file=stream)
    for w in sc.warnings:
        print(p("  ! " + w["en"], "33"), file=stream)
    print(p(rule, "2"), file=stream, flush=True)


def _score_color(score: Optional[int]) -> str:
    if score is None:
        return "37"
    return "32" if score >= 75 else ("33" if score >= 50 else "31")


def print_summary(model: Dict[str, Any], paths: Dict[str, str], zpath: Optional[str], lang: str,
                  stream: Any) -> None:
    p = _Painter(stream)
    m, k = model["meta"], model["kpis"]
    rule = ("─" if p.uni else "-") * 64
    fr = lang == "fr"
    score = model["score"]
    print("", file=stream)
    print(p(rule, "2"), file=stream)
    title = "RÉSUMÉ DE L'ANALYSE" if fr else "SCAN SUMMARY"
    if m.get("interrupted"):
        title += " (PARTIEL)" if fr else " (PARTIAL)"
    print(p(f" {title}", "1"), file=stream)
    print(p(rule, "2"), file=stream)
    label = "Pointage de posture" if fr else "Posture score"
    print(f"  {label:<22} " + p(f"{score if score is not None else 'n/a'} / 100", "1;" + _score_color(score)),
          file=stream)
    sev_names = {"Critical": "Critique", "High": "Élevée", "Medium": "Moyenne", "Low": "Faible", "Info": "Info"}
    counts = "  ".join(p(f"{(sev_names[s] if fr else s)} {k[s.lower()]}", SEV_COLOR[s]) for s in SEVERITIES)
    print(f"  {'Constats' if fr else 'Findings':<22} {counts}", file=stream)
    n_na = sum(1 for c in model["checks"] if c["status"] == "not_assessed")
    if n_na:
        lbl = "Non évaluées" if fr else "Not assessed"
        print(f"  {lbl:<22} " + p(f"{n_na} " + ("vérification(s), voir le rapport" if fr else "check(s), see report"),
                                  "33"), file=stream)
    res_line = (f"{m['resources']:,} dans {m['subscriptions']} abonnement(s)" if fr
                else f"{m['resources']:,} in {m['subscriptions']} subscription(s)")
    print(f"  {'Ressources' if fr else 'Resources':<22} {res_line}", file=stream)
    top = model["top"][:5]
    if top:
        print("", file=stream)
        print(p("  " + ("5 correctifs prioritaires" if fr else "Top 5 fixes"), "1"), file=stream)
        for i, t in enumerate(top, 1):
            sev = t["severity"]
            pill = p(f"{(sev_names[sev] if fr else sev):<8}", SEV_COLOR[sev])
            title_t = t["title_fr" if fr else "title_en"]
            where = (f"{t['affected']} ressource(s), {t['subscriptions']} abonnement(s)" if fr
                     else f"{t['affected']} resource(s), {t['subscriptions']} subscription(s)")
            print(f"  {i:>2}. {pill} {title_t}", file=stream)
            print(p(f"      {where}", "2"), file=stream)
    print("", file=stream)
    print(p("  " + ("Fichiers" if fr else "Files"), "1"), file=stream)
    names = ({"html": "Rapport HTML", "csv": "CSV constats", "summary": "CSV sommaire", "json": "JSON brut"} if fr else
             {"html": "HTML report", "csv": "Findings CSV", "summary": "Summary CSV", "json": "Raw JSON"})
    for key in ("html", "csv", "summary", "json"):
        print(f"    {names[key]:<14} {paths[key]}", file=stream)
    if zpath:
        print(f"    {'Zip':<14} {zpath}", file=stream)
    calls = f"{m['argCalls']} appels Resource Graph" if fr else f"{m['argCalls']} Resource Graph calls"
    print(f"  {'Durée' if fr else 'Duration':<22} {_fmt_dur(m['duration'])} ({calls})", file=stream)
    print(p(rule, "2"), file=stream, flush=True)


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def _csv_list(value: Optional[str]) -> List[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="sfscan",
        description=f"{TOOL_NAME}: read-only Azure posture scan (Defender, policy, network, resilience, "
                    "lifecycle, cost and identity). Writes an HTML dashboard and CSV files.",
        epilog="Example: curl -sSL <release-url>/sfscan.py | python3 - --lang fr --mg <managementGroupId>")
    scope = ap.add_mutually_exclusive_group()
    scope.add_argument("--subscriptions", metavar="ID1,ID2", help="Comma-separated subscription IDs to scan.")
    scope.add_argument("--mg", metavar="MG_ID", help="Scan every subscription under this management group.")
    ap.add_argument("--lang", choices=("en", "fr"), default="en", help="Report and CSV language (default en).")
    ap.add_argument("--out", metavar="DIR", help="Output folder (default ~/clouddrive/sfscan or ~/sfscan).")
    ap.add_argument("--redact", action="store_true", help="Mask resource names, IDs and IPs for safe sharing.")
    ap.add_argument("--no-download", action="store_true", help="Do not download or open the report.")
    ap.add_argument("--skip", metavar="CAT,...", help="Skip categories: " + ", ".join(SKIPPABLE) + ".")
    ap.add_argument("--max-findings-per-check", type=int, default=500, metavar="N",
                    help="Max findings per check shown in the HTML (CSV keeps all). Default 500.")
    ap.add_argument("--required-tags", metavar="TAG,...", default=",".join(DEFAULT_REQUIRED_TAGS),
                    help="Tags every resource group should carry (default owner,environment,costcenter).")
    ap.add_argument("--debug", action="store_true", help="Verbose diagnostics on stderr.")
    ap.add_argument("--version", action="version", version=f"sfscan {__version__}")
    ap.add_argument("--replay", metavar="FILE", help=argparse.SUPPRESS)
    ap.add_argument("--now", metavar="ISO", help=argparse.SUPPRESS)
    return ap


def _safe_streams() -> None:
    """Never crash on a console that cannot encode accents or symbols (e.g. cp1252 pipes on Windows)."""
    for stream in (sys.stdout, sys.stderr):
        enc = (getattr(stream, "encoding", "") or "").lower().replace("-", "")
        if enc != "utf8" and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except (ValueError, OSError):
                pass


def main(argv: Optional[Sequence[str]] = None) -> int:
    _safe_streams()
    args = build_parser().parse_args(argv)
    err = sys.stderr
    skip = [s.lower() for s in _csv_list(args.skip)]
    bad = [s for s in skip if s not in SKIPPABLE]
    if bad:
        print(f"Unknown --skip value(s): {', '.join(bad)}. Valid: {', '.join(SKIPPABLE)}", file=err)
        return 2
    if args.max_findings_per_check < 1:
        print("--max-findings-per-check must be 1 or more.", file=err)
        return 2
    replay = None
    if args.replay:
        with open(args.replay, encoding="utf-8") as fh:
            replay = json.load(fh)
    now = dt.datetime.fromisoformat(args.now) if args.now else dt.datetime.now().astimezone()
    out_dir = os.path.abspath(os.path.expanduser(args.out)) if args.out else default_out_dir()

    progress = Progress(total_steps=len(CATEGORIES) + 2)
    client = ArgClient(progress, mg=args.mg, replay=replay, debug=args.debug)
    sc = Scanner(client, progress, now.date(), required_tags=_csv_list(args.required_tags), skip=skip,
                 replay=replay, debug=args.debug)
    p = _Painter(err)
    print(p(f"{TOOL_NAME} v{__version__}: checking your Azure CLI sign-in...", "2"), file=err, flush=True)
    try:
        sc.resolve_scope(_csv_list(args.subscriptions) or None, args.mg)
    except AzLoginError as exc:
        print(p("You are not signed in to Azure CLI. Run: az login", "31") + f"\n  ({exc})", file=err)
        return 3
    except AzError as exc:
        print(p(f"Could not list subscriptions: {exc}", "31"), file=err)
        return 3
    except KeyboardInterrupt:
        print("Cancelled.", file=err)
        return 130
    if not sc.subs:
        print(p("No readable subscriptions in scope. Check --subscriptions/--mg and that you have Reader access.",
                "31"), file=err)
        return 4
    try:
        os.makedirs(out_dir, exist_ok=True)
    except OSError as exc:
        print(p(f"Cannot create output folder {out_dir}: {exc}", "31"), file=err)
        return 5
    print_banner(sc, out_dir, err)
    try:
        sc.run()
    except AzLoginError as exc:
        print(p("Your Azure CLI session expired during the scan. Run: az login, then rerun.", "31")
              + f"\n  ({exc})", file=err)
        return 3

    model = build_model(sc, lang=args.lang, redact=args.redact, max_per_check=args.max_findings_per_check, now=now)
    paths = output_paths(out_dir, model, now.strftime("%Y%m%d-%H%M"))
    try:
        write_outputs(paths, model, args.lang)
    except OSError as exc:
        print(p(f"Could not write some outputs: {exc}", "31"), file=err)
    zpath = None
    if not sc.interrupted:
        zpath = deliver(paths, args.no_download, lambda s: print(s, file=err, flush=True))
    print_summary(model, paths, zpath, args.lang, sys.stdout)
    if sc.interrupted:
        sys.stdout.flush()
        err.flush()
        os._exit(130)  # worker threads may still be blocked on az; leave now with partial results saved
    return 0


if __name__ == "__main__":
    sys.exit(main())
