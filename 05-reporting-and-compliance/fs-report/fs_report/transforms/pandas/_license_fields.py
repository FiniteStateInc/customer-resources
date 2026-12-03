# Copyright (c) 2024 Finite State, Inc.
"""Which license a component carries, and which platform field it came from.

One precedence for every report that names a single license per component
(License Report, License Diff, Component List, Human Readable SBOM, Assessment
Overview, Customer Brief, Executive Dashboard, CVE Component Evidence, the
Remediation Package's component detail and ``fs-report list components``):
every concluded field, then every declared field, then the generic ones. That
is the order the License Report already uses for a row's policy, copyleft
family and URL (``concludedLicenseDetails > declaredLicenseDetails >
licenseDetails``), so a component's license always agrees with them. Within a
kind the string field is read before its structured ``*LicenseDetails`` array.
Each field's value is formatted by ``fs_report.coerce.coerce_license_value``,
the one formatter every report shares.

The rationale for concluded-first is in ``sqlite_cache.py`` ("User-specified
licenses (takes precedence)").
"""

from __future__ import annotations

from typing import Any

import pandas as pd

from fs_report.coerce import coerce_license_value

SOURCE_CONCLUDED = "Concluded"  # set by an analyst on the platform
SOURCE_DECLARED = "Declared"  # as originally detected from the package/scan
SOURCE_UNSPECIFIED = "Unspecified"  # generic field that does not say which
LICENSE_SOURCE_ORDER = (SOURCE_CONCLUDED, SOURCE_DECLARED, SOURCE_UNSPECIFIED)

# (field, source) in precedence order.
LICENSE_FIELDS: tuple[tuple[str, str], ...] = (
    ("concludedLicenses", SOURCE_CONCLUDED),
    ("concludedLicenseDetails", SOURCE_CONCLUDED),
    ("declaredLicenses", SOURCE_DECLARED),
    # Singular spelling kept for backward compat with older fixtures.
    ("declaredLicense", SOURCE_DECLARED),
    ("declaredLicenseDetails", SOURCE_DECLARED),
    ("licenses", SOURCE_UNSPECIFIED),
    ("license", SOURCE_UNSPECIFIED),
    ("licenseDetails", SOURCE_UNSPECIFIED),
)


def extract_license_and_source(comp: Any) -> tuple[str, str]:
    """The best available license string and the kind of field it came from.

    Returns ``(license, source)``: source is ``Concluded`` or ``Declared`` for
    those kinds, ``Unspecified`` for the generic ``licenses`` / ``license`` /
    ``licenseDetails`` fields (which do not say which kind they hold), and
    ``("", "")`` when the component has no license. A concluded license equal
    to the declared one is still ``Concluded``: an analyst confirmed it.

    ``comp`` is any record with ``.get`` (a dict, or a pandas row Series).
    """
    for field, source in LICENSE_FIELDS:
        text = coerce_license_value(comp.get(field))
        if text:
            return text, source
    return "", ""


def resolve_license_frame(
    df: pd.DataFrame,
    kinds: frozenset[str] | None = None,
) -> tuple[pd.Series, pd.Series]:
    """`extract_license_and_source` for every row of ``df``, column by column.

    Returns ``(license, source)`` Series aligned to ``df.index`` without
    materialising one record per row (Component List frames can be
    portfolio-sized). ``kinds`` limits the fields read to those sources — e.g.
    ``{SOURCE_CONCLUDED}`` gives each row's concluded license alone.
    """
    license_ = pd.Series("", index=df.index, dtype=object)
    source = pd.Series("", index=df.index, dtype=object)
    for field, kind in LICENSE_FIELDS:
        if field not in df.columns or (kinds is not None and kind not in kinds):
            continue
        values = df[field].map(coerce_license_value).fillna("").astype(str)
        take = (license_ == "") & (values != "")
        license_ = license_.mask(take, values)
        source = source.mask(take, kind)
    return license_, source
