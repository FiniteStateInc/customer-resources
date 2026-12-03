"""
Shared helpers for CVE-update processing.

This module is the single source of truth for:
  - fetching and classifying /public/v0/cves/updates records
    (consumed by Security Progress and Version Comparison), and
  - CRA-specific helpers (CveUpdate dataclass, normalize_update,
    threshold_crossings_from_updates) used by the CRA Compliance
    morning-queue report.

Wire format for /cves/updates records:
    {
        "cveId": "CVE-2024-1234",
        "type": "update" | "new" | "retract",
        "oldValue": {"severity": "HIGH", "cvss": 7.5, "exploitMaturity": "poc"},
        "newValue": {"severity": "HIGH", "cvss": 7.5, "exploitMaturity": "weaponized"},
        "projects": [{"id": "p1", "name": "Home Cloud", "defaultBranch": {...}}],
    }

    Notes (audit 2026-05-23):
      - oldValue is null for type=="new"; newValue is null for type=="retract"
      - The endpoint carries NO timestamps and NO inKev/exploitInfo deltas
        (API wishlist #15-#17).

    Notes (live, 2026-10-15):
      - A startDate..endDate window over 90 days is rejected with HTTP 400;
        ``fetch_cve_updates_window`` fetches longer windows in slices.
      - A database-timeout or unidentified 504 is recovered by retrying
        from the same start with a narrower window, down to single days
        (``_SliceRecovery``); a 429 or identified platform timeout gets
        bounded same-page retries. Only those recovery requests are paced
        (at least 1s); ordinary pages are not. The run remembers the
        narrowed window size (``_WindowMemory``), so the rest of the slice,
        later slices and version pairs are requested in it.
      - Identical records repeat (a Jan-2026 window: 5,858 records, 1,111
        distinct); the fetch drops exact repeats. Paging is stable.
      - Severity and exploitMaturity values are lowercase; older records
        (Jan-Mar 2026) are type "update" with oldValue null and only
        exploitMaturity set, and an empty projects list.
"""

from __future__ import annotations

import json
import logging
import math
import threading
import weakref
from collections.abc import Callable
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

import pandas as pd

from fs_report.api_client import _cancellable_sleep, _is_db_timeout, _retry_wait
from fs_report.models import Config

logger = logging.getLogger(__name__)

# The endpoint rejects a startDate..endDate window longer than this with HTTP
# 400 ("CVE update windows may not exceed 90 days"; observed live 2026-10-15,
# not in the OpenAPI spec). Exactly 90 days is accepted.
_MAX_WINDOW_DAYS = 90

# Severity rank mapping for comparison
_SEVERITY_RANK: dict[str, int] = {
    "UNKNOWN": 0,
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def _to_iso8601z(date_str: str | None) -> str | None:
    """Convert "2024-01-01" or "2024-01-01T00:00:00" to "2024-01-01T00:00:00Z".

    Returns None if date_str is None or unparseable.
    """
    if not date_str:
        return None
    try:
        dt = pd.to_datetime(date_str, utc=False)
        # Format without microseconds, with Z suffix
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:  # noqa: BLE001
        return None


def _fetch_cve_updates(
    api_client: Any,
    config: Config,
    errors: list[str] | None = None,
    *,
    check_cancel: Callable[[], None] | None = None,
) -> list[dict]:
    """Fetch all CVE updates for the run's period (``config`` start/end dates).

    Never folder-scoped. ``config.folder_filter`` is the raw ``--folder``
    input — often a folder name — and the endpoint's ``folderId`` rejects
    names and ignores subfolders, so passing it through made a ``--folder
    "Name"`` run silently get no external changes. A caller that needs folder
    scope narrows the result itself with ``scope_updates_to_projects`` and
    the engine-resolved folder tree (Security Progress), or post-filters
    against its own findings (Version Comparison, CRA Compliance).

    Returns empty list if api_client is None or dates are missing, and when
    the lookup failed — then a WARNING says no updates are reported, and
    ``errors`` (when given) receives the reason, as from
    ``fetch_cve_updates_window``.
    """
    start_date = getattr(config, "start_date", None)
    end_date = getattr(config, "end_date", None)
    failures: list[str] = []
    updates = fetch_cve_updates_window(
        api_client, start_date, end_date, errors=failures, check_cancel=check_cancel
    )
    if errors is not None:
        errors.extend(failures)
    # One line per run period here; the per-window fetch logs at DEBUG
    # because Version Comparison repeats it for every version pair.
    if failures:
        logger.warning(
            "CVE updates for period %s to %s could not be looked up; " "reporting none",
            _to_iso8601z(start_date) or start_date,
            _to_iso8601z(end_date) or end_date,
        )
    elif api_client is not None:
        logger.info(
            "Fetched %d CVE updates for period %s to %s",
            len(updates),
            _to_iso8601z(start_date),
            _to_iso8601z(end_date),
        )
    return updates


def scope_updates_to_projects(
    updates: list[dict], project_ids: AbstractSet[Any]
) -> list[dict]:
    """Keep the /cves/updates records that touch any of ``project_ids``.

    Each kept record's ``projects`` list is narrowed to those projects, so a
    report scoped to a folder tree never names a project outside it. IDs
    compare as strings (the engine's folder set holds strings; the wire may
    carry numbers). A record with no in-scope project is dropped.
    """
    wanted = {str(pid) for pid in project_ids}
    scoped: list[dict] = []
    for update in updates:
        projects = [
            p
            for p in update.get("projects") or []
            if isinstance(p, dict) and str(p.get("id")) in wanted
        ]
        if projects:
            scoped.append({**update, "projects": projects})
    return scoped


def fetch_cve_updates_window(
    api_client: Any,
    start_date: str | None,
    end_date: str | None,
    errors: list[str] | None = None,
    *,
    check_cancel: Callable[[], None] | None = None,
) -> list[dict]:
    """Fetch all CVE updates from /public/v0/cves/updates between two dates,
    with pagination.

    Dates may be ``YYYY-MM-DD`` or ISO datetimes. There is deliberately no
    folder parameter: the endpoint's ``folderId`` rejects names and ignores
    subfolders, so callers scope the result client-side (see
    ``_fetch_cve_updates``). Returns an empty list if api_client is None or either
    date is missing or unparseable. When ``errors`` is given, a missing date or
    a failed request appends a message to it, so a caller can tell "no updates"
    from "could not look".

    A window longer than the endpoint's 90-day cap is fetched as contiguous
    slices. A window the server times out on is narrowed and fetched again
    (``_SliceRecovery``), and the narrower size is remembered for the rest
    of the run on the same ``api_client`` — the rest of the slice, later
    slices, later lookups — growing back as windows succeed
    (``_WindowMemory``). The result is all or nothing: a request that fails
    for good fails the whole window, returning no records (never the slices
    or pages fetched before it, which would read as the full window's
    updates) and requesting no later slice. Exact-duplicate records, which
    the endpoint repeats, are dropped. ``check_cancel`` (raises to stop) is
    called before every request and during every wait.
    """
    if api_client is None:
        return []

    start = _to_iso8601z(start_date)
    end = _to_iso8601z(end_date)

    if not start or not end:
        if errors is not None:
            message = f"missing or unparseable date ({start_date!r}, {end_date!r})"
            logger.warning("Could not look up CVE updates: %s", message)
            errors.append(message)
        return []

    # APIClient exposes its httpx client directly (no `.get()` helper); use it
    # the same way the rest of the codebase does for endpoints that don't fit
    # the QueryConfig shape (see scan_quality.py, dependency_resolver.py).
    url = f"{api_client.base_url}/public/v0/cves/updates"

    results: list[dict] = []
    seen: set[str] = set()
    memory = _window_memory(api_client)
    for slice_start, slice_end in _window_slices(start, end):
        recovery = _SliceRecovery(api_client, check_cancel, memory)
        try:
            staged = recovery.fetch_slice(url, slice_start, slice_end)
        except _LookupFailed as exc:
            message = str(exc)
            logger.warning(
                "Could not fetch CVE updates for %s to %s (failed on %s to %s, "
                "offset=%d): %s",
                slice_start,
                slice_end,
                exc.start,
                exc.end,
                exc.offset,
                message,
            )
            if errors is not None:
                errors.append(message)
            # A failed slice fails the window. Partial records would read as
            # the whole window's updates — a silent undercount — so none are
            # returned, and later slices are not worth the requests.
            return []
        for record in staged:
            key = json.dumps(record, sort_keys=True, default=str)
            if key not in seen:
                seen.add(key)
                results.append(record)

    logger.debug("Fetched %d CVE updates for period %s to %s", len(results), start, end)
    return results


def _window_slices(start: str, end: str) -> list[tuple[str, str]]:
    """Split ``start``..``end`` into consecutive windows the endpoint accepts.

    The endpoint rejects windows longer than ``_MAX_WINDOW_DAYS`` with HTTP
    400. Its ``startDate`` is exclusive and ``endDate`` inclusive, so each
    slice starts at the previous slice's end and a record on the boundary is
    fetched once. A window within the cap — or a reversed one, which has no
    records — is sent as it is.
    """
    lo, hi = pd.Timestamp(start), pd.Timestamp(end)
    step = pd.Timedelta(days=_MAX_WINDOW_DAYS)
    if hi - lo <= step:
        return [(start, end)]
    slices: list[tuple[str, str]] = []
    cur = lo
    while cur < hi:
        nxt = min(cur + step, hi)
        slices.append((_format_z(cur), _format_z(nxt)))
        cur = nxt
    return slices


def _format_z(ts: pd.Timestamp) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


# Minimum seconds before each request of a slice in recovery; a larger
# ``request_delay`` wins. Ordinary requests are not paced by this.
_RECOVERY_PACE = 1.0
# Same-page retries for a 429 or an identified platform timeout.
_SAME_PAGE_RETRIES = 2
# Longest server cooldown waited out. A longer Retry-After fails the lookup
# rather than retrying before the server allows it.
_MAX_COOLDOWN = 120.0
# Platform (gateway/function) timeout codes: the request ran out of time at
# the edge, not in the database, so the same page is retried and the window
# is not split. HELIX-2940 (2026-11-04) traced every observed 504 on this
# route to the database statement timeout (8 s), which splits. The platform
# limit is 300 s, beyond this fetcher's 60 s request timeout, so a slow
# window reaches this retry only if a gateway in front answers sooner; past
# 60 s the client times out and the lookup fails.
_PLATFORM_TIMEOUT_CODES = frozenset(
    {"FUNCTION_INVOCATION_TIMEOUT", "EDGE_FUNCTION_INVOCATION_TIMEOUT"}
)
_PLATFORM_TIMEOUT_MARKERS = (
    "FUNCTION_INVOCATION_TIMEOUT",
    "EDGE_FUNCTION_INVOCATION_TIMEOUT",
    "GATEWAY_TIMEOUT",
)


class _LookupFailed(Exception):
    """A terminal lookup failure; cancellation never uses this path.

    Carries the window and offset of the request that failed, which after a
    timeout is narrower than the slice being fetched.
    """

    def __init__(self, message: str, start: str, end: str, offset: int) -> None:
        super().__init__(message)
        self.start = start
        self.end = end
        self.offset = offset


class _WindowTimedOut(Exception):
    """A database or unidentified 504 on one window: the caller narrows the
    window and tries again from the same start."""

    def __init__(self, message: str, offset: int) -> None:
        super().__init__(message)
        self.offset = offset


def _response_body(response: Any) -> str:
    """The response text, or "" when there is none or it cannot be read."""
    if response is None:
        return ""
    try:
        return response.text or ""
    except Exception:  # noqa: BLE001
        return ""


def _window_days(start: str, end: str) -> int:
    """Length of ``start``..``end`` in whole days, a part day counting as one."""
    lo, hi = pd.Timestamp(start), pd.Timestamp(end)
    return math.ceil((hi - lo) / pd.Timedelta(days=1))


# Clean windows at the remembered size before it doubles. Doubled again
# each time a larger window tried after a growth times out, up to the cap,
# so a server that keeps refusing the bigger size is probed less and less.
_GROW_AFTER = 2
_GROW_AFTER_MAX = 8


@dataclass
class _WindowMemory:
    """The window size, in days, this run requests CVE updates in.

    ``days`` is None until a window times out: requests then use the full
    slice (up to 90 days), as they always have. A window of ``n`` days that
    times out sets ``days`` to ``n // 2`` (at least 1), and the walk goes on
    from the same start in windows of that size — the rest of the slice,
    later slices and later version pairs alike — instead of each starting
    again from its full window and paying the 90 → 45 → … → 1 day timeouts.
    A one-day window that times out leaves ``days`` at 1, so in a total
    outage each later lookup fails after one timed-out request, not seven.

    It grows back: after ``grow_after`` consecutive windows of the
    remembered size complete, ``days`` doubles, returning to full slices
    (None) once it reaches 90 days; that can happen within one long lookup.
    The growth is a probe: a window larger than the size grown from that
    then times out narrows ``days`` again and doubles ``grow_after`` (up to
    ``_GROW_AFTER_MAX``). Only database or unidentified 504s narrow it;
    429s, platform timeouts and other failures leave it alone. A narrower
    window means more requests per lookup, and the lookup stays all or
    nothing: any request that fails for good fails it.
    """

    days: int | None = None
    clean: int = 0
    grow_after: int = _GROW_AFTER
    # The size ``days`` last grew from, until a larger window completes.
    probe_from: int | None = None
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def start_days(self) -> int | None:
        with self.lock:
            return self.days

    def timed_out(self, size: int) -> None:
        """A window of ``size`` days (at least 1) timed out."""
        with self.lock:
            if self.probe_from is not None and size > self.probe_from:
                self.grow_after = min(self.grow_after * 2, _GROW_AFTER_MAX)
            self.probe_from = None
            self.clean = 0
            narrowed = max(1, size // 2)
            if self.days is None or narrowed < self.days:
                self.days = narrowed
                logger.info(
                    "A %d-day CVE-updates window timed out; requesting "
                    "%d-day windows from here on this run",
                    size,
                    narrowed,
                )

    def served(self, size: float) -> None:
        """A window ``size`` days long completed without a timeout."""
        with self.lock:
            if self.probe_from is not None and size > self.probe_from:
                self.probe_from = None
            if self.days is None or size < self.days:
                return
            self.clean += 1
            if self.clean < self.grow_after:
                return
            self.clean = 0
            self.probe_from = self.days
            grown = self.days * 2
            self.days = None if grown >= _MAX_WINDOW_DAYS else grown
            logger.debug(
                "CVE-updates windows grow to %s",
                "full slices" if self.days is None else f"{self.days} days",
            )


# One memory per API client, so it lasts as long as the run that owns the
# client and a new client (a new run) starts from full windows.
_WINDOW_MEMORIES: weakref.WeakKeyDictionary[Any, _WindowMemory] = (
    weakref.WeakKeyDictionary()
)
_WINDOW_MEMORIES_LOCK = threading.Lock()


def _window_memory(api_client: Any) -> _WindowMemory:
    """The run's window memory for ``api_client`` (a fresh, unshared one when
    the client cannot be weakly referenced)."""
    with _WINDOW_MEMORIES_LOCK:
        try:
            memory = _WINDOW_MEMORIES.get(api_client)
            if memory is None:
                memory = _WindowMemory()
                _WINDOW_MEMORIES[api_client] = memory
        except TypeError:
            return _WindowMemory()
    return memory


@dataclass
class _SliceRecovery:
    """Fetch one slice, recovering from server timeouts.

    Requests go out unpaced, as an ordinary lookup's pages always have, until
    the slice's first failure. From then on the slice is in recovery and each
    request waits at least ``_RECOVERY_PACE`` seconds (``request_delay`` when
    larger). ``fetch_slice`` walks the slice in consecutive windows of the
    run's remembered size (``_WindowMemory``; the whole slice when nothing is
    remembered). A database-timeout or unidentified 504 discards that
    window's pages and retries from the same start with a window a whole
    number of days long (about half), down to single days; a one-day window
    that times out fails the lookup. A 429 or an identified platform timeout
    retries the same page up to ``_SAME_PAGE_RETRIES`` times, honouring
    Retry-After.
    """

    api_client: Any
    check_cancel: Callable[[], None] | None
    memory: _WindowMemory = field(default_factory=_WindowMemory)
    recovering: bool = False

    def _pace(self) -> float:
        delay = getattr(self.api_client, "request_delay", 0.0)
        if not isinstance(delay, (int, float)) or not math.isfinite(delay):
            delay = 0.0
        return max(_RECOVERY_PACE, float(delay))

    def _before_request(self, cooldown: float) -> None:
        if self.check_cancel is not None:
            self.check_cancel()
        if self.recovering:
            _cancellable_sleep(max(self._pace(), cooldown), self.check_cancel)

    def fetch_slice(self, url: str, start: str, end: str) -> list[dict]:
        """Fetch one slice in consecutive windows, all or nothing."""
        lo, hi = pd.Timestamp(start), pd.Timestamp(end)
        staged: list[dict] = []
        cur, cur_text = lo, start
        while True:
            days = self.memory.start_days()
            if days is None or cur + pd.Timedelta(days=days) >= hi:
                nxt, nxt_text = hi, end
            else:
                nxt = cur + pd.Timedelta(days=days)
                nxt_text = _format_z(nxt)
            size = _window_days(cur_text, nxt_text)
            try:
                staged.extend(self.fetch(url, cur_text, nxt_text))
            except _WindowTimedOut as timeout:
                if size >= 1:
                    self.memory.timed_out(size)
                if size <= 1:
                    raise _LookupFailed(
                        str(timeout), cur_text, nxt_text, timeout.offset
                    ) from timeout.__cause__
                continue
            # Growth needs a window at least the remembered size, measured
            # exactly: a few hours do not prove a whole day.
            self.memory.served((nxt - cur) / pd.Timedelta(days=1))
            if nxt >= hi:
                return staged
            cur, cur_text = nxt, nxt_text

    def fetch(self, url: str, start: str, end: str) -> list[dict]:
        # Stage locally: a timeout on any page invalidates this window's
        # pages before a narrower window starts again at offset zero.
        staged: list[dict] = []
        offset = 0
        retries = 0
        cooldown = 0.0
        while True:
            self._before_request(cooldown)
            cooldown = 0.0
            params = {
                "startDate": start,
                "endDate": end,
                "limit": 100,
                "offset": offset,
            }
            try:
                response = self.api_client.client.get(url, params=params, timeout=60)
                response.raise_for_status()
                payload = response.json()
                # Endpoint returns either a bare list or {"data": [...]}.
                if isinstance(payload, dict) and "data" in payload:
                    batch = payload["data"]
                elif isinstance(payload, list):
                    batch = payload
                else:
                    batch = []
            except Exception as failure:  # noqa: BLE001
                # Only HTTP/decoding work is caught. Stop checks and waits are
                # outside this try, so the runner's cancellation propagates.
                self.recovering = True
                failed = getattr(failure, "response", None)
                status = getattr(failed, "status_code", None)
                if status == 504 and not _is_platform_timeout(failed):
                    raise _WindowTimedOut(
                        _request_error_message(failure), offset
                    ) from failure
                if (
                    failed is not None
                    and status in (429, 504)
                    and retries < _SAME_PAGE_RETRIES
                ):
                    cooldown = _feed_retry_wait(
                        failed.headers.get("Retry-After"), retries
                    )
                    if cooldown > _MAX_COOLDOWN:
                        raise _LookupFailed(
                            f"CVE update server asked to wait {cooldown:.0f}s, "
                            f"over the {_MAX_COOLDOWN:.0f}s limit: "
                            f"{_request_error_message(failure)}",
                            start,
                            end,
                            offset,
                        ) from failure
                    retries += 1
                    continue
                raise _LookupFailed(
                    _request_error_message(failure), start, end, offset
                ) from failure

            staged.extend(batch)
            if len(batch) < 100:
                return staged
            offset += len(batch)
            retries = 0


def _is_platform_timeout(response: Any) -> bool:
    """True when a 504 names a gateway/function timeout and not a database
    one: the same page is retried instead of the window being split."""
    body = _response_body(response)
    if _is_db_timeout(body):
        return False
    code = str(response.headers.get("x-vercel-error", "")).upper()
    return code in _PLATFORM_TIMEOUT_CODES or any(
        marker in body for marker in _PLATFORM_TIMEOUT_MARKERS
    )


def _feed_retry_wait(value: str | None, retries: int) -> float:
    """Honor delta seconds and HTTP dates without clamping server cooldowns."""
    if value:
        try:
            seconds = float(value)
        except ValueError:
            try:
                at = parsedate_to_datetime(value)
                if at.tzinfo is None:
                    at = at.replace(tzinfo=UTC)
                seconds = max(0.0, (at - datetime.now(UTC)).total_seconds())
            except (ValueError, TypeError, OverflowError):
                seconds = -1
        if math.isfinite(seconds) and seconds >= 0:
            return seconds
    return _retry_wait(None, retries)


def _request_error_message(exc: Exception) -> str:
    """The exception text plus the response body when there is one: httpx's
    ``raise_for_status`` message omits the body, which is where the endpoint
    says why it refused (e.g. "CVE update windows may not exceed 90 days")."""
    body = _response_body(getattr(exc, "response", None)).strip()
    if not body:
        return str(exc)
    return f"{exc} — {body[:500]}"


def _exploit_rank(maturity: str | None) -> int:
    """Map exploit maturity string to a comparable rank (0-3)."""
    if not maturity:
        return 0
    m = maturity.upper()
    if m in ("POC", "PROOF_OF_CONCEPT"):
        return 1
    if m == "FUNCTIONAL":
        return 2
    if m in ("HIGH", "WEAPONIZED", "EXPLOITED_IN_WILD"):
        return 3
    # UNPROVEN and unknown values -> 0
    return 0


def _process_cve_updates(updates: list[dict]) -> dict[str, list[dict]]:
    """Classify CVE updates into categories.

    Returns a dict with keys:
        added, retracted, severity_escalated, severity_downgraded,
        exploit_gained, exploit_subsided, other_updates

    A single update may appear in BOTH severity_escalated AND exploit_gained.
    """
    result: dict[str, list[dict]] = {
        "added": [],
        "retracted": [],
        "severity_escalated": [],
        "severity_downgraded": [],
        "exploit_gained": [],
        "exploit_subsided": [],
        "other_updates": [],
    }

    for update in updates:
        cve_id = update.get("cveId", "")
        utype = update.get("type", "")
        old_val = update.get("oldValue") or {}
        new_val = update.get("newValue") or {}
        project_names = [
            p.get("name", "") for p in update.get("projects", []) if isinstance(p, dict)
        ]

        if utype == "new":
            result["added"].append(
                {
                    "cve_id": cve_id,
                    "new_severity": new_val.get("severity"),
                    "new_cvss": new_val.get("cvss"),
                    "projects": project_names,
                }
            )
        elif utype == "retract":
            result["retracted"].append(
                {
                    "cve_id": cve_id,
                    "old_severity": old_val.get("severity"),
                    "projects": project_names,
                }
            )
        elif utype == "update":
            old_sev = old_val.get("severity")
            new_sev = new_val.get("severity")
            old_exploit = old_val.get("exploitMaturity")
            new_exploit = new_val.get("exploitMaturity")

            old_sev_rank = _SEVERITY_RANK.get((old_sev or "").upper(), 0)
            new_sev_rank = _SEVERITY_RANK.get((new_sev or "").upper(), 0)
            old_exp_rank = _exploit_rank(old_exploit)
            new_exp_rank = _exploit_rank(new_exploit)

            sev_changed = False
            exp_changed = False

            if new_sev_rank > old_sev_rank:
                sev_changed = True
                result["severity_escalated"].append(
                    {
                        "cve_id": cve_id,
                        "old_severity": old_sev,
                        "new_severity": new_sev,
                        "old_cvss": old_val.get("cvss"),
                        "new_cvss": new_val.get("cvss"),
                        "projects": project_names,
                    }
                )
            elif new_sev_rank < old_sev_rank:
                sev_changed = True
                result["severity_downgraded"].append(
                    {
                        "cve_id": cve_id,
                        "old_severity": old_sev,
                        "new_severity": new_sev,
                        "old_cvss": old_val.get("cvss"),
                        "new_cvss": new_val.get("cvss"),
                        "projects": project_names,
                    }
                )

            if new_exp_rank > old_exp_rank:
                exp_changed = True
                result["exploit_gained"].append(
                    {
                        "cve_id": cve_id,
                        "old_exploit": old_exploit,
                        "new_exploit": new_exploit,
                        "severity": new_sev,
                        "projects": project_names,
                    }
                )
            elif new_exp_rank < old_exp_rank:
                exp_changed = True
                result["exploit_subsided"].append(
                    {
                        "cve_id": cve_id,
                        "old_exploit": old_exploit,
                        "new_exploit": new_exploit,
                        "severity": new_sev,
                        "projects": project_names,
                    }
                )

            if not sev_changed and not exp_changed:
                result["other_updates"].append(
                    {
                        "cve_id": cve_id,
                        "old_severity": old_sev,
                        "new_severity": new_sev,
                        "projects": project_names,
                    }
                )

    return result


# ---------------------------------------------------------------------------
# CRA-specific helpers (Task A1.B)
# ---------------------------------------------------------------------------


@dataclass
class CveUpdate:
    """Normalized view of one /cves/updates record for CRA Compliance.

    The API returns camelCase keys (cveId / oldValue / newValue /
    exploitMaturity); this dataclass holds the snake_case normalized
    form so CRA-side code reads cleanly. Wire-format details:

      - type is "update" | "new" | "retract" (NOT "modify")
      - oldValue and newValue carry only {severity, cvss, exploitMaturity}
      - oldValue is null for type=="new"; newValue is null for type=="retract"
      - /cves/updates carries NO timestamps and NO inKev/exploitInfo deltas
        (audit 2026-05-23; API wishlist #15-#17)

    Detection of KEV / ransomware / threat-actor crossings is NOT this
    dataclass's job — see fs_report/cra/snapshot.py.
    """

    cve_id: str
    type: str  # "update" | "new" | "retract"
    old: dict[str, Any]
    new: dict[str, Any]
    projects: list[dict[str, Any]] = field(default_factory=list)


def _normalize_side(side: dict[str, Any] | None) -> dict[str, Any]:
    """Convert one of {oldValue, newValue} from API camelCase to
    normalized snake_case. None → empty dict (matches the dataclass
    contract for retract/new debuts)."""
    if not side:
        return {}
    out: dict[str, Any] = {}
    if "severity" in side:
        out["severity"] = side["severity"]
    if "cvss" in side:
        out["cvss"] = side["cvss"]
    if "exploitMaturity" in side:
        out["exploit_maturity"] = side["exploitMaturity"]
    return out


def normalize_update(record: dict[str, Any]) -> CveUpdate:
    """Convert one raw /cves/updates record to a CveUpdate.

    The function preserves project IDs (the existing _process_cve_updates
    drops them and keeps only names). See spec §0 wire-format details.
    """
    return CveUpdate(
        cve_id=record.get("cveId", ""),
        type=record.get("type", ""),
        old=_normalize_side(record.get("oldValue")),
        new=_normalize_side(record.get("newValue")),
        projects=list(record.get("projects", [])),
    )


# Maturity tiers this helper recognizes. Order is meaningful only for
# diagnostics — the predicate uses set membership on the threshold.
_MATURITY_TIERS = {"poc", "weaponized"}


def _maturity_in_threshold(maturity: str | None, threshold: set[str]) -> bool:
    """True when `maturity` (lowercase, audit-confirmed) is one of the
    threshold's maturity tiers."""
    return maturity in (threshold & _MATURITY_TIERS)


def threshold_crossings_from_updates(
    updates: list[CveUpdate],
    threshold: set[str],
) -> set[str]:
    """Return CVE IDs whose maturity tier crossed INTO the threshold.

    Crossing rules (per spec §0):
      - type=="update": old.maturity not in threshold AND new.maturity in threshold
      - type=="new":    new.maturity in threshold
      - type=="retract": never a crossing

    Args:
        updates: List of CveUpdate records (already normalized via
            normalize_update — wire-format camelCase has been mapped
            to snake_case).
        threshold: Set of CRA tier names. Tier values MUST be lowercase
            ("kev", "weaponized", "poc", "ransomware", "threat_actor")
            to match the audit-confirmed lowercase ``exploitMaturity``
            values on the wire. Uppercase or mixed-case values are
            silently treated as no-tiers (intersection with
            ``_MATURITY_TIERS`` is empty).

    KEV / ransomware / threat-actor crossings are NOT computed here —
    those come from snapshot-diff in fs_report/cra/snapshot.py because
    /cves/updates lacks the relevant fields (audit 2026-05-23; API
    wishlist #15-#17).
    """
    crossed: set[str] = set()
    for u in updates:
        if u.type == "retract":
            continue
        if not _maturity_in_threshold(u.new.get("exploit_maturity"), threshold):
            continue
        if u.type == "new":
            crossed.add(u.cve_id)
            continue
        # type == "update"
        if not _maturity_in_threshold(u.old.get("exploit_maturity"), threshold):
            crossed.add(u.cve_id)
    return crossed
