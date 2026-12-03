"""Shared value coercion: YAML / form booleans and platform licence fields.

A leaf module: it imports nothing from ``fs_report``, so the store, the
engine and the web layer can all use it without an import cycle.
"""

from __future__ import annotations

import math
from typing import Any


def coerce_bool(value: Any) -> bool:
    """Coerce *value* to a real bool using the run path's truthy semantics.

    A value is True only if it is already ``True`` (a real bool) or its string
    form (stripped, lowercased) is one of ``"true"`` / ``"on"`` / ``"1"`` /
    ``"yes"``.  Everything else — including the strings ``"false"`` / ``"0"`` /
    ``"no"`` — is False (never the truthy ``bool("false")``).

    This single shared helper is the home for the coercion the run path
    (``run._coerce_touched_flag``), the export path
    (``workflow_export._coerce_bool``), and the ``target_agnostic`` strip
    (``workflow_store`` + those modules) all use, so a hand-edited / inline
    YAML string boolean such as ``"false"`` is read consistently everywhere.
    """
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "on", "1", "yes")


# Keys read from one license entry (a ``*LicenseDetails`` element, or a dict in
# a license list), best first. ``spdx`` is the API's key (LicenseDetail.spdx);
# ``spdxId`` / ``spdxid`` are alternate spellings of the same id; ``license`` is
# the FULL DISPLAY NAME ("GNU General Public License v2.0"), so it comes after
# every id key — preferring it would put prose in columns that carry SPDX ids;
# ``name`` is the last resort (the ``{"name": "Sleepycat"}`` shape).
LICENSE_ENTRY_KEYS: tuple[str, ...] = ("spdx", "spdxId", "spdxid", "license", "name")

# What Python / pandas print for a missing value. A cache or frame round trip
# can turn a null into one of these strings; it is not a license. SPDX's own
# ``NONE`` keyword (no license applies) is a value and is kept.
_MISSING_TEXT = frozenset({"nan", "NaN", "None", "<NA>", "NaT"})


def _license_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, float) and math.isnan(value):
        return ""
    text = str(value).strip()
    return "" if text in _MISSING_TEXT else text


def license_entry_text(entry: Any) -> str:
    """One license entry as text: a dict read by `LICENSE_ENTRY_KEYS` (the first
    non-blank string value), anything else as its stripped string. '' for a
    blank or missing value.

    Only a string value names a license: a nested structure
    (``{"license": {"id": ...}}``) is skipped, never ``str()``'d into a repr.
    """
    if isinstance(entry, dict):
        for key in LICENSE_ENTRY_KEYS:
            value = entry.get(key)
            text = _license_text(value) if isinstance(value, str) else ""
            if text:
                return text
        return ""
    return _license_text(entry)


def coerce_license_value(val: Any) -> str:
    """One license field's value as display text — the formatter every report
    uses, so a field reads the same everywhere.

    Handles the shapes /public/v0/components returns:
      - plain string ("Sleepycat", "MIT OR Apache-2.0") → stripped, as-is
      - list / tuple of strings or entries (["MIT", "Apache-2.0"],
        a ``*LicenseDetails`` array) → each entry's text, de-duplicated in
        order, comma-joined
      - a single dict entry → read by key, never ``str()``'d into a repr
      - None / NaN / a stringified missing value ("nan", "None") → ""

    Dict entries are read by `LICENSE_ENTRY_KEYS`.
    """
    if isinstance(val, (list, tuple)):
        parts = [license_entry_text(item) for item in val]
        return ", ".join(dict.fromkeys(p for p in parts if p))
    return license_entry_text(val)
