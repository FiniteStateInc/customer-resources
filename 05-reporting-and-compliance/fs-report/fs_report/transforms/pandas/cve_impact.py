"""
Pandas transform for the CVE Impact report.

Consumes pre-aggregated CVE records from ``/public/v0/cves`` and produces:
- A flat DataFrame (one row per CVE) for CSV/XLSX export
- A list of per-CVE dossier dicts for HTML rendering (only when ``--cve`` is specified)

When ``--cve`` is specified the engine also enriches with per-finding
reachability data fetched from ``/public/v0/findings``.
"""

from __future__ import annotations

import ast
import logging
import re
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from fs_report.llm_client import LLMClient

import pandas as pd

from fs_report.llm_client import build_tenant_scope, normalize_project_ref
from fs_report.models import Config

logger = logging.getLogger(__name__)


def cve_impact_pandas_transform(
    data: list[dict[str, Any]] | pd.DataFrame,
    config: Config,
    additional_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Transform ``/cves`` endpoint data into CVE-centric impact report.

    Args:
        data: Raw CVE records from ``/public/v0/cves`` (list of dicts or DF).
        config: Application configuration (includes ``cve_filter``).
        additional_data: Optional dict that may contain:
            - ``reachability``: mapping of cveId -> list of finding dicts
              (only present when ``--cve`` was specified).

    Returns:
        Dictionary with keys:
        - ``main``: flat DataFrame for CSV/XLSX (one row per unique CVE)
        - ``dossiers``: list of per-CVE dossier dicts (populated only when
          ``config.cve_filter`` is set, empty list otherwise)
        - ``mode``: ``"dossier"`` when ``--cve`` is set, ``"summary"`` otherwise
        - ``summary``: portfolio-level summary statistics dict
    """
    additional_data = additional_data or {}
    reachability_map: dict[str, list[dict[str, Any]]] = additional_data.get(
        "reachability", {}
    )
    enriched_exploit_map: dict[str, list[dict[str, Any]]] = additional_data.get(
        "exploit_details", {}
    )

    # Accept list-of-dicts or DataFrame ---------------------------------
    records: list[dict[str, Any]]
    if isinstance(data, pd.DataFrame):
        if data.empty:
            return _empty_result()
        records = data.to_dict("records")  # type: ignore[assignment]
    elif not data:
        return _empty_result()
    else:
        records = list(data)

    if not records:
        return _empty_result()

    # Determine mode from config ----------------------------------------
    cve_filter_list: list[str] | None = None
    if config.cve_filter:
        cve_filter_list = [
            c.strip().upper() for c in config.cve_filter.split(",") if c.strip()
        ]
    mode = "dossier" if cve_filter_list else "summary"

    # Defensive post-filter by --cve (API already filters, but this
    # ensures correctness when transform is called directly in tests
    # or if the API filter is approximate).
    if cve_filter_list:
        records = [
            r for r in records if str(r.get("cveId", "")).upper() in cve_filter_list
        ]
        if not records:
            logger.warning(f"No CVE records match --cve filter: {config.cve_filter}")
            return _empty_result()

    # Build one output row per CVE record -------------------------------
    rows: list[dict[str, Any]] = []

    for rec in records:
        cve_id = rec.get("cveId", "")
        if not cve_id:
            continue

        # Severity / risk -----------------------------------------------
        severity = str(rec.get("severity", "UNKNOWN")).upper()
        risk = _safe_float(rec.get("risk", 0)) / 10.0

        # CWE -----------------------------------------------------------
        cwe = _extract_cwe_from_list(rec.get("cwes"))

        # EPSS -----------------------------------------------------------
        epss_percentile = _safe_float(rec.get("epssPercentile", 0))
        epss_score = _safe_float(rec.get("epssScore", 0))

        # KEV / exploits -------------------------------------------------
        in_kev = bool(rec.get("inKev", False))
        exploit_info = _ensure_list(rec.get("exploitInfo"))
        exploit_details = _collect_exploit_details(exploit_info)

        # Projects & components ------------------------------------------
        affected_projects = _ensure_list(rec.get("affectedProjects"))
        affected_components = _ensure_list(rec.get("affectedComponents"))

        project_names = sorted(
            {p.get("name", "Unknown") for p in affected_projects if isinstance(p, dict)}
        )
        project_count = len(project_names)

        components = sorted(
            {
                f"{c.get('name', 'Unknown')}:{c.get('version', '')}"
                for c in affected_components
                if isinstance(c, dict)
            }
        )

        # Build lookup maps for IDs (used to make links clickable)
        project_id_map = _build_project_id_map(affected_projects)
        component_map = _build_component_map(affected_components)

        # Dates ----------------------------------------------------------
        first_detected = str(rec.get("firstDetected", ""))
        last_detected = str(rec.get("lastDetected", ""))

        # Reachability (from enrichment, dossier mode only) ---------------
        reach_findings = reachability_map.get(cve_id, [])
        reachable_projects: list[str] = []
        unreachable_count = 0
        unknown_count = 0
        project_details: list[dict[str, Any]] = []
        attack_vector = ""
        vuln_functions: list[str] = []

        if reach_findings:
            project_details = _build_project_details_from_findings(
                reach_findings, project_id_map, component_map
            )
            # Override /cves counts with version-filtered data
            project_names = sorted({p["project_name"] for p in project_details})
            project_count = len(project_names)
            components = sorted(
                {p["component"] for p in project_details if p.get("component")}
            )
            reachable_projects = [
                p["project_name"]
                for p in project_details
                if p["reachability_label"] == "REACHABLE"
            ]
            unreachable_count = sum(
                1 for p in project_details if p["reachability_label"] == "UNREACHABLE"
            )
            unknown_count = sum(
                1
                for p in project_details
                if p["reachability_label"] in ("INCONCLUSIVE", "UNKNOWN")
            )
            # Title from first finding
            title = str(reach_findings[0].get("title", "")) if reach_findings else ""

            # --- Enrich from findings data ---

            # Exploit info: /cves endpoint often returns empty exploitInfo;
            # use the dedicated /findings/{id}/exploits endpoint data
            # from additional_data["exploit_details"], which has actual
            # source/url/description metadata.
            enriched_exploits = enriched_exploit_map.get(cve_id, [])
            if enriched_exploits:
                exploit_details = _collect_exploit_details(enriched_exploits)
            else:
                # Fallback: check hasKnownExploit boolean on findings
                for f in reach_findings:
                    if f.get("hasKnownExploit") or f.get("has_known_exploit"):
                        # We know exploits exist but don't have details
                        if not exploit_details:
                            exploit_details = [
                                {
                                    "source": "Finite State",
                                    "url": "",
                                    "description": "Known exploit detected "
                                    "(details unavailable)",
                                }
                            ]
                        break

            # Attack vector: pick the worst across all findings
            attack_vector = _worst_attack_vector(reach_findings)

            # Vulnerable functions: extract from reachability factors
            vuln_functions = _extract_vuln_functions_from_findings(reach_findings)

        else:
            # No reachability enrichment -- use project count as unknown
            unknown_count = project_count
            title = ""
            # Build lightweight project details from /cves data
            # Label as UNKNOWN (not INCONCLUSIVE) because reachability
            # was never run — there are no findings to analyse.
            for p in affected_projects:
                if isinstance(p, dict):
                    pname = p.get("name", "Unknown")
                    pid = p.get("id")
                    latest_vid = _get_latest_version_id(p)
                    latest_vname = _get_latest_version_name(p)
                    # Find components for this project
                    proj_components = component_map.get(str(pid), [])
                    comp_str = (
                        ", ".join(
                            f"{c['name']}:{c['version']}" for c in proj_components
                        )
                        if proj_components
                        else ""
                    )
                    # For BOM URL, prefer vcId (version-component ID used in
                    # componentId= param) over generic component id.
                    # Also match component to this project's version.
                    matched_comp = _match_component_for_project(
                        proj_components, latest_vid
                    )
                    project_details.append(
                        {
                            "project_name": pname,
                            "project_id": pid,
                            "project_version": latest_vname,
                            "project_version_id": latest_vid,
                            "component": comp_str,
                            "component_id": matched_comp,
                            "reachability_label": "UNKNOWN",
                            "reachability_score": 0.0,
                            "triage_status": "",
                            "detected": first_detected,
                        }
                    )
            project_details.sort(key=lambda x: x["project_name"])

        has_exploit = len(exploit_details) > 0
        exploit_count = len(exploit_details)

        # CVE description from enrichment --------------------------------
        cve_descriptions: dict[str, str] = additional_data.get("cve_descriptions", {})
        nvd_missing_cves: list[str] = additional_data.get("nvd_missing_cves", [])
        lookup_failed_cves: list[str] = additional_data.get(
            "reachability_failed_cves", []
        )
        description = cve_descriptions.get(cve_id, "")

        rows.append(
            {
                "CVE ID": cve_id,
                "Severity": severity,
                "CVSS": risk,
                "Title": title,
                "CWE": cwe,
                "EPSS Percentile": round(epss_percentile, 4),
                "EPSS Score": round(epss_score, 6),
                "KEV": in_kev,
                "Has Exploit": has_exploit,
                "Exploits": exploit_count,
                "Affected Projects": project_count,
                "Reachable In": len(reachable_projects),
                "Unreachable In": unreachable_count,
                "Inconclusive In": unknown_count,
                "Project Names": ", ".join(project_names),
                "Reachable Projects": ", ".join(sorted(reachable_projects)),
                "Components": ", ".join(components),
                "First Detected": first_detected,
                "Last Detected": last_detected,
                "Reachability Lookup Failed": cve_id in set(lookup_failed_cves),
                # Internal fields for dossier rendering
                "_exploit_details": exploit_details,
                "_project_details": project_details,
                "_attack_vector": attack_vector,
                "_vuln_functions": vuln_functions,
                "_description": description,
                "_nvd_unavailable": cve_id in set(nvd_missing_cves),
            }
        )

    if not rows:
        return _empty_result()

    # Sort by CVSS descending, then by project count --------------------
    rows.sort(key=lambda r: (-r["CVSS"], -r["Affected Projects"]))

    # Build flat DataFrame for CSV/XLSX ---------------------------------
    csv_columns = _csv_columns()
    main_df = pd.DataFrame(rows)[csv_columns]

    # Build dossiers for HTML (only in dossier mode) --------------------
    dossiers: list[dict[str, Any]] = []
    if mode == "dossier":
        for row in rows:
            dossiers.append(
                {
                    "cve_id": row["CVE ID"],
                    "severity": row["Severity"],
                    "cvss": row["CVSS"],
                    "title": row["Title"],
                    "description": row["_description"],
                    "cwe": row["CWE"],
                    "epss_percentile": row["EPSS Percentile"],
                    "epss_score": row["EPSS Score"],
                    "kev": row["KEV"],
                    "has_exploit": row["Has Exploit"],
                    "exploit_count": row["Exploits"],
                    "affected_count": row["Affected Projects"],
                    "reachable_count": row["Reachable In"],
                    "unreachable_count": row["Unreachable In"],
                    "unknown_count": row["Inconclusive In"],
                    "exploit_details": row["_exploit_details"],
                    "project_details": row["_project_details"],
                    "attack_vector": row["_attack_vector"],
                    "vuln_functions": ", ".join(row["_vuln_functions"]),
                    "first_detected": row["First Detected"],
                    "last_detected": row["Last Detected"],
                    "nvd_unavailable": row["_nvd_unavailable"],
                    "reachability_unavailable": row["Reachability Lookup Failed"],
                    "nvd_url": f"https://nvd.nist.gov/vuln/detail/{row['CVE ID']}",
                    "cwe_url": (
                        f"https://cwe.mitre.org/data/definitions/"
                        f"{row['CWE'].replace('CWE-', '')}.html"
                        if row["CWE"].startswith("CWE-")
                        else ""
                    ),
                }
            )

    # Track extra output files (prompts) for user-visible listing
    extra_generated_files: list[str] = []

    # AI guidance and prompt export (dossier mode only) ------------------
    if mode == "dossier" and dossiers:
        _deployment_ctx = (
            additional_data.get("deployment_context") if additional_data else None
        )
        _prompts_path = _enrich_dossiers_with_ai(
            dossiers,
            rows,
            config,
            deployment_context=_deployment_ctx,
            additional_data=additional_data,
        )
        if _prompts_path:
            extra_generated_files.append(_prompts_path)

    # Build summary statistics ------------------------------------------
    summary = _build_summary(rows)

    logger.info(
        f"CVE Impact: {len(rows)} unique CVEs across "
        f"{summary['total_projects']} projects (mode={mode})"
    )

    return {
        "main": main_df,
        "dossiers": dossiers,
        "mode": mode,
        "summary": summary,
        "_extra_generated_files": extra_generated_files,
    }


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

_CSV_COLUMNS = [
    "CVE ID",
    "Severity",
    "CVSS",
    "Title",
    "CWE",
    "EPSS Percentile",
    "EPSS Score",
    "KEV",
    "Has Exploit",
    "Exploits",
    "Affected Projects",
    "Reachable In",
    "Unreachable In",
    "Inconclusive In",
    "Project Names",
    "Reachable Projects",
    "Components",
    "First Detected",
    "Last Detected",
    # Last, so existing columns keep their positions. True when the
    # per-CVE /findings lookup failed: every affected project then reads
    # UNKNOWN (counted in Inconclusive In) and exploits may be missing.
    # False when no lookup ran (no --cve), as well as when it succeeded.
    "Reachability Lookup Failed",
]


def _csv_columns() -> list[str]:
    """Return the canonical CSV column list."""
    return list(_CSV_COLUMNS)


def _empty_result() -> dict[str, Any]:
    """Return an empty result dict."""
    return {
        "main": pd.DataFrame(columns=_csv_columns()),
        "dossiers": [],
        "mode": "summary",
        "summary": {
            "total_cves": 0,
            "total_projects": 0,
            "severity_counts": {},
            "total_reachable": 0,
            "total_unreachable": 0,
            "total_unknown": 0,
        },
    }


def _safe_float(val: Any) -> float:
    """Safely convert to float, returning 0.0 on failure."""
    try:
        return float(val) if val is not None else 0.0
    except (ValueError, TypeError):
        return 0.0


def _ensure_list(val: Any) -> list[Any]:
    """Ensure the value is a list."""
    if isinstance(val, list):
        return val
    if isinstance(val, str):
        try:
            parsed = ast.literal_eval(val)
            if isinstance(parsed, list):
                return parsed
        except (ValueError, SyntaxError):
            pass
    return []


def _extract_cwe_from_list(cwes: Any) -> str:
    """Extract the first CWE from a cwes list or string."""
    items = _ensure_list(cwes)
    if items:
        cwe = str(items[0]).replace("CWE-CWE-", "CWE-")
        return cwe
    if isinstance(cwes, str):
        match = re.search(r"CWE-\d+", cwes)
        if match:
            return match.group(0)
    return ""


def _collect_exploit_details(
    exploit_info: list[Any],
) -> list[dict[str, str]]:
    """Collect and deduplicate exploit details from exploit endpoint data.

    The /findings/{pvId}/{findingId}/exploits endpoint returns exploit
    objects with these fields (among others):
        - url: link to exploit (e.g. GitHub PoC repo)
        - name: human-readable description / title
        - refsource: source identifier (e.g. "github-exploits", "nist-nvd2")
        - exploit_maturity: e.g. "poc", "weaponized"
        - exploit_type: e.g. "denial-of-service"

    We normalise these into {source, url, description} dicts for display,
    and also preserve maturity/type when available.
    """
    seen_urls: set[str] = set()
    details: list[dict[str, str]] = []
    for item in exploit_info:
        if not isinstance(item, dict):
            continue
        url = item.get("url", "")
        if url and url in seen_urls:
            continue
        if url:
            seen_urls.add(url)
        # Map from API field names to our normalised display fields
        source = str(item.get("refsource", "") or item.get("source", "Unknown"))
        description = str(item.get("name", "") or item.get("description", ""))[:300]
        detail: dict[str, str] = {
            "source": source,
            "url": url,
            "description": description,
        }
        maturity = item.get("exploit_maturity", "")
        if maturity:
            detail["maturity"] = str(maturity)
        exploit_type = item.get("exploit_type", "")
        if exploit_type:
            detail["type"] = str(exploit_type)
        details.append(detail)
    return details


def _get_latest_version_name(project: dict[str, Any]) -> str:
    """Extract the latest version name from an affectedProjects entry."""
    branch = project.get("defaultBranch")
    if isinstance(branch, dict):
        latest = branch.get("latestVersion")
        if isinstance(latest, dict):
            return str(latest.get("name", ""))
    return ""


def _get_latest_version_id(project: dict[str, Any]) -> Any:
    """Extract the latest version ID from an affectedProjects entry."""
    branch = project.get("defaultBranch")
    if isinstance(branch, dict):
        latest = branch.get("latestVersion")
        if isinstance(latest, dict):
            return latest.get("id")
    return None


def _build_project_id_map(
    affected_projects: list[Any],
) -> dict[str, dict[str, Any]]:
    """Build a name->info lookup from affectedProjects.

    Returns mapping of project_name -> {id, version_id, version_name}.
    """
    result: dict[str, dict[str, Any]] = {}
    for p in affected_projects:
        if not isinstance(p, dict):
            continue
        name = p.get("name", "Unknown")
        result[name] = {
            "id": p.get("id"),
            "version_id": _get_latest_version_id(p),
            "version_name": _get_latest_version_name(p),
        }
    return result


def _build_component_map(
    affected_components: list[Any],
) -> dict[str, list[dict[str, Any]]]:
    """Build a project_id->components lookup from affectedComponents.

    Returns mapping of str(projectId) -> list of component info dicts.
    """
    result: dict[str, list[dict[str, Any]]] = {}
    for c in affected_components:
        if not isinstance(c, dict):
            continue
        pid = str(c.get("projectId", ""))
        if pid not in result:
            result[pid] = []
        result[pid].append(
            {
                "id": c.get("id"),
                "vcId": c.get("vcId"),
                "name": c.get("name", "Unknown"),
                "version": c.get("version", ""),
                "projectVersionId": c.get("projectVersionId"),
            }
        )
    return result


def _match_component_for_project(
    components: list[dict[str, Any]], version_id: Any
) -> Any:
    """Pick the best component ID for a BOM URL.

    Prefers ``vcId`` (version-component ID used in the ``componentId=`` URL
    param).  When multiple components exist, tries to match the one whose
    ``projectVersionId`` matches the given *version_id*.
    """
    if not components:
        return None

    # Try to find a component that matches this specific version
    if version_id:
        vid_str = str(version_id)
        for c in components:
            if str(c.get("projectVersionId", "")) == vid_str:
                return c.get("vcId") or c.get("id")

    # Fall back to first component's vcId or id
    first = components[0]
    return first.get("vcId") or first.get("id")


def _reachability_label(score: float, is_null: bool) -> str:
    """Map a reachability score to a human-readable label.

    * ``is_null=True`` (score was absent/null) → ``UNKNOWN`` — reachability
      was never run for this finding.
    * ``score > 0``  → ``REACHABLE``
    * ``score < 0``  → ``UNREACHABLE``
    * ``score == 0``  → ``INCONCLUSIVE`` — analysis ran but was inconclusive.
    """
    if is_null:
        return "UNKNOWN"
    if score > 0:
        return "REACHABLE"
    if score < 0:
        return "UNREACHABLE"
    return "INCONCLUSIVE"


def _worst_attack_vector(findings: list[dict[str, Any]]) -> str:
    """Return the worst (most exposed) attack vector across findings.

    Rank: NETWORK > ADJACENT > LOCAL > PHYSICAL.
    """
    rank = {"NETWORK": 0, "ADJACENT": 1, "LOCAL": 2, "PHYSICAL": 3}
    best = ""
    best_rank = 99
    for f in findings:
        av = str(f.get("attackVector") or f.get("attack_vector") or "").upper()
        r = rank.get(av, 99)
        if r < best_rank:
            best = av
            best_rank = r
    return best


def _extract_vuln_functions_from_findings(
    findings: list[dict[str, Any]],
) -> list[str]:
    """Extract unique vulnerable function names from findings' factors."""
    funcs: list[str] = []
    seen: set[str] = set()
    for f in findings:
        factors = f.get("factors") or f.get("reachability_factors") or []
        if isinstance(factors, str):
            try:
                factors = ast.literal_eval(factors)
            except (ValueError, SyntaxError):
                factors = []
        if not isinstance(factors, list):
            continue
        for factor in factors:
            if isinstance(factor, dict) and factor.get("entity_type") == "vuln_func":
                name = factor.get("entity_name", "")
                if name and name not in seen:
                    seen.add(name)
                    funcs.append(name)
    return funcs


def _build_project_details_from_findings(
    findings: list[dict[str, Any]],
    project_id_map: dict[str, dict[str, Any]] | None = None,
    component_map: dict[str, list[dict[str, Any]]] | None = None,
) -> list[dict[str, Any]]:
    """Build per-project detail rows from findings enrichment data.

    Groups by project name and picks the worst reachability per project.
    Sorts reachable-first.  Enriches with IDs from the ``/cves`` endpoint
    maps when available.
    """
    project_id_map = project_id_map or {}
    component_map = component_map or {}

    # Group by (project_name, project_version_id) so each version gets its
    # own row with internally-consistent IDs.  A finding is unique to its
    # version, so mixing finding IDs across versions produces broken URLs.
    rows: dict[tuple[str, str], dict[str, Any]] = {}

    for f in findings:
        pname = _nested_get(f, "project", "name", default="Unknown")
        # Support both API (camelCase) and cache/normalized (snake_case) keys.
        # Distinguish null (reachability never ran → UNKNOWN) from 0
        # (ran but inconclusive → INCONCLUSIVE).
        reach_val = f.get("reachabilityScore")
        reach_is_null = reach_val is None
        if reach_is_null:
            reach_val = f.get("reachability_score")
            reach_is_null = reach_val is None
        reach_score = _safe_float(reach_val)
        reach_label = _reachability_label(reach_score, reach_is_null)

        comp_name = _nested_get(f, "component", "name", default="Unknown")
        comp_version = _nested_get(f, "component", "version", default="")
        component = f"{comp_name}:{comp_version}" if comp_version else comp_name

        pv_version = _nested_get(f, "projectVersion", "version", default="")
        detected = str(f.get("detected", ""))

        # Triage/VEX status from finding
        triage_status = str(f.get("status") or "").upper()

        # IDs from finding — prefer vcId for BOM URL (componentId= param)
        project_id: Any = _nested_get(f, "project", "id") or None
        pv_id: Any = _nested_get(f, "projectVersion", "id") or None
        comp_vc_id: Any = _nested_get(f, "component", "vcId") or None
        comp_id: Any = _nested_get(f, "component", "id") or None
        finding_internal_id: Any = f.get("id") or None

        # Fall back to /cves project map if finding didn't have IDs
        if not project_id and pname in project_id_map:
            pinfo = project_id_map[pname]
            project_id = pinfo.get("id")
            if not pv_id:
                pv_id = pinfo.get("version_id")

        # Key on (project_name, version_id) to keep IDs consistent per row
        row_key = (pname, str(pv_id or ""))

        if row_key not in rows:
            rows[row_key] = {
                "project_name": pname,
                "project_id": project_id or None,
                "project_version": pv_version,
                "project_version_id": pv_id or None,
                "component": component,
                "component_id": comp_vc_id or comp_id or None,
                "finding_internal_id": finding_internal_id,
                "reachability_label": reach_label,
                "reachability_score": reach_score,
                "triage_status": triage_status,
                "detected": detected,
            }
        else:
            existing = rows[row_key]
            if reach_score > existing["reachability_score"]:
                existing["reachability_label"] = reach_label
                existing["reachability_score"] = reach_score
                existing["finding_internal_id"] = finding_internal_id
                existing["component"] = component
                existing["component_id"] = comp_vc_id or comp_id or None
            # Keep the most "actioned" triage status
            if triage_status and not existing.get("triage_status"):
                existing["triage_status"] = triage_status

    # Sort: REACHABLE first, then INCONCLUSIVE, then UNKNOWN, then UNREACHABLE
    order = {"REACHABLE": 0, "INCONCLUSIVE": 1, "UNKNOWN": 2, "UNREACHABLE": 3}
    return sorted(
        rows.values(),
        key=lambda p: (order.get(p["reachability_label"], 9), p["project_name"]),
    )


def _nested_get(d: dict[str, Any], parent: str, child: str, default: str = "") -> str:
    """Get a nested dict value, handling flat keys too."""
    # Nested dict
    parent_val = d.get(parent)
    if isinstance(parent_val, dict):
        return str(parent_val.get(child, default))
    # Flat key (e.g. "project.name" from cache)
    flat_key = f"{parent}.{child}"
    if flat_key in d:
        return str(d.get(flat_key, default))
    return default


_SEVERITY_RANK = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
    "UNKNOWN": 5,
}

_ATTACK_VECTOR_RANK = {
    "NETWORK": 0,
    "ADJACENT": 1,
    "LOCAL": 2,
    "PHYSICAL": 3,
}


def _build_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Build portfolio-level summary statistics."""
    severity_counts: dict[str, int] = {}
    all_projects: set[str] = set()

    for row in rows:
        sev = row["Severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        for pname in row["Project Names"].split(", "):
            if pname:
                all_projects.add(pname)

    total_reachable = sum(r["Reachable In"] for r in rows)
    total_unreachable = sum(r["Unreachable In"] for r in rows)
    total_unknown = sum(r["Inconclusive In"] for r in rows)

    # Top CVEs by project count for chart
    top_cves = [
        {
            "cve_id": r["CVE ID"],
            "count": r["Affected Projects"],
            "severity": r["Severity"],
        }
        for r in rows[:20]
    ]

    # Reachability by severity for chart
    reach_by_severity: dict[str, dict[str, int]] = {}
    for row in rows:
        sev = row["Severity"]
        if sev not in reach_by_severity:
            reach_by_severity[sev] = {"reachable": 0, "unreachable": 0, "unknown": 0}
        reach_by_severity[sev]["reachable"] += row["Reachable In"]
        reach_by_severity[sev]["unreachable"] += row["Unreachable In"]
        reach_by_severity[sev]["unknown"] += row["Inconclusive In"]

    # Worst severity / CVSS across all CVEs (for dossier cards)
    worst_severity = "UNKNOWN"
    worst_cvss = 0.0
    for row in rows:
        sev = row["Severity"]
        cvss = row["CVSS"]
        if _SEVERITY_RANK.get(sev, 99) < _SEVERITY_RANK.get(worst_severity, 99):
            worst_severity = sev
        if cvss > worst_cvss:
            worst_cvss = cvss

    # Worst attack vector (from dossier enrichment data)
    worst_attack_vector = "N/A"
    for row in rows:
        av = row.get("_attack_vector", "")
        if av and _ATTACK_VECTOR_RANK.get(av, 99) < _ATTACK_VECTOR_RANK.get(
            worst_attack_vector, 99
        ):
            worst_attack_vector = av

    return {
        "total_cves": len(rows),
        "total_projects": len(all_projects),
        "severity_counts": severity_counts,
        "total_reachable": total_reachable,
        "total_unreachable": total_unreachable,
        "total_unknown": total_unknown,
        "top_cves": top_cves,
        "reach_by_severity": reach_by_severity,
        "worst_severity": worst_severity,
        "worst_cvss": worst_cvss,
        "worst_attack_vector": worst_attack_vector,
    }


# ---------------------------------------------------------------------------
# AI guidance and prompt generation
# ---------------------------------------------------------------------------


def _build_cve_prompt(
    dossier: dict[str, Any],
    row: dict[str, Any],
    nvd_snippet: str = "",
    deployment_context: Any | None = None,
) -> str:
    """Build an LLM prompt for remediation guidance for one CVE.

    This is a standalone function that does NOT require an API key or
    LLMClient instantiation.  It produces the same prompt that ``--ai``
    would send to Claude, so users can paste it into any LLM.

    Args:
        dossier: CVE dossier dict with severity, cvss, description, etc.
        row: Corresponding row dict from the output table.
        nvd_snippet: Optional pre-formatted NVD fix version data
            (from NVDClient.format_for_prompt).
        deployment_context: Optional deployment context for persona/product
            customization.
    """
    cve_id = dossier["cve_id"]
    severity = dossier["severity"]
    cvss = dossier["cvss"]
    description = dossier.get("description") or dossier.get("title") or ""
    cwe = dossier.get("cwe", "")
    epss = dossier.get("epss_percentile", 0)
    attack_vector = dossier.get("attack_vector", "")
    vuln_functions = dossier.get("vuln_functions", "")
    components_str = row.get("Components", "")
    kev = dossier.get("kev", False)
    first_detected = dossier.get("first_detected", "")

    # Calculate finding age if first_detected is available
    age_str = ""
    if first_detected:
        try:
            from datetime import datetime

            detected_dt = datetime.fromisoformat(first_detected.replace("Z", "+00:00"))
            age_days = (datetime.now(detected_dt.tzinfo) - detected_dt).days
            age_str = f" ({age_days} days ago)"
        except (ValueError, TypeError):
            pass

    # Affected projects with reachability and triage status
    project_lines: list[str] = []
    for p in dossier.get("project_details", []):
        line = (
            f"- {p['project_name']} ({p.get('project_version', '')}): "
            f"{p.get('reachability_label', 'INCONCLUSIVE')}"
        )
        if p.get("component"):
            line += f" — component: {p['component']}"
        ts = p.get("triage_status", "")
        if ts:
            line += f" — VEX status: {ts}"
        project_lines.append(line)

    # Exploit info
    exploit_lines: list[str] = []
    for exp in dossier.get("exploit_details", []):
        exploit_lines.append(
            f"- Source: {exp.get('source', 'Unknown')}, "
            f"URL: {exp.get('url', 'N/A')}"
        )

    reach_note = ""
    if dossier.get("reachability_unavailable"):
        reach_note = (
            "\nReachability and exploit details could not be fetched for this "
            "CVE. Treat every project's reachability as unknown (not "
            "unreachable), and do not conclude that no exploits exist.\n"
        )

    nvd_section = ""
    if nvd_snippet:
        nvd_section = f"\n{nvd_snippet}\n"
    else:
        nvd_section = (
            "\n## NVD Fix Data\n"
            "NVD data was unavailable for this CVE. Set FIX_VERSION to "
            '"UNKNOWN — verify latest stable release" and CONFIDENCE to "low".\n'
        )

    # Aggregate VEX status across affected projects
    vex_dist: dict[str, int] = {}
    vex_not_triaged = 0
    for p in dossier.get("project_details", []):
        ts = p.get("triage_status", "")
        if ts:
            vex_dist[ts] = vex_dist.get(ts, 0) + 1
        else:
            vex_not_triaged += 1
    vex_summary_lines: list[str] = []
    if vex_not_triaged:
        vex_summary_lines.append(f"- Not yet triaged: {vex_not_triaged}")
    for st, cnt in sorted(vex_dist.items(), key=lambda x: -x[1]):
        vex_summary_lines.append(f"- {st}: {cnt}")
    vex_section = (
        "\n## VEX / Triage Status\n" + "\n".join(vex_summary_lines) + "\n"
        if vex_summary_lines
        else ""
    )

    from fs_report.deployment_context import build_context_section, get_persona
    from fs_report.llm_client import _fix_version_block, _workaround_block

    _persona = get_persona(deployment_context)
    _ctx_section = build_context_section(deployment_context)

    prompt = f"""You are a {_persona}. Provide specific remediation guidance for the following CVE.
If any affected projects already have a VEX status (e.g. NOT_AFFECTED, RESOLVED), factor that into your guidance — they may only need verification rather than new remediation.

IMPORTANT CONSTRAINTS:
- Base your FIX_VERSION and RATIONALE strictly on the NVD data and advisory references provided below. You may use your general security knowledge for GUIDANCE, WORKAROUND, and CODE_SEARCH.
- If NVD fix version data is not provided below, set FIX_VERSION to "UNKNOWN — verify latest stable release" and CONFIDENCE to "low".

## CVE: {cve_id}
- Severity: {severity} (CVSS {cvss})
- CWE: {cwe or 'N/A'}
- EPSS: {epss * 100:.1f}th percentile
- Attack Vector: {attack_vector or 'N/A'}
- In CISA KEV: {'Yes' if kev else 'No'}
- First Detected: {first_detected or 'Unknown'}{age_str}

## Description
{description or 'No description available.'}

## Affected Components
{components_str or 'N/A'}

## Vulnerable Functions (from binary analysis)
{vuln_functions or 'None identified'}

## Affected Projects ({len(project_lines)})
{chr(10).join(project_lines) if project_lines else 'N/A'}
{reach_note}{vex_section}
## Known Exploits
{chr(10).join(exploit_lines) if exploit_lines else ('Not available (lookup failed)' if reach_note else 'None known')}
{nvd_section}{_ctx_section}
Respond in this exact format:
FIX_VERSION: <{_fix_version_block()}>
RATIONALE: <1 sentence explaining why this fix or version is recommended, citing NVD data or advisory if available>
GUIDANCE: <1-3 sentence upgrade/remediation guidance>
WORKAROUND: <{_workaround_block(deployment_context)}>
CODE_SEARCH: <grep/search patterns to find affected code — use specific vulnerable function names if known>
PROJECT_NOTES: <If multiple projects are affected, provide a markdown table with columns: Project, Current Component, Action. If only one project, state "Single project — see guidance above.">
CONFIDENCE: <high (exact fix version confirmed via NVD data or advisory), medium (version estimated from known patterns), low (uncertain — verify independently)>"""

    return prompt


def _enrich_dossiers_with_ai(
    dossiers: list[dict[str, Any]],
    rows: list[dict[str, Any]],
    config: Config,
    deployment_context: Any | None = None,
    additional_data: dict[str, Any] | None = None,
) -> str | None:
    """Enrich dossier dicts with AI guidance and/or exportable prompts.

    Modifies dossiers in-place, adding:
    - ``ai_guidance``: dict with fix_version, guidance, etc. (when ``--ai``)
    - ``ai_prompt``: raw prompt string (when ``--ai-prompts``)

    Also writes a prompts markdown file when ``--ai-prompts`` is set.

    Returns:
        Path to the prompts file if written, else None.
    """
    want_live_ai = getattr(config, "ai", False)
    want_prompts = getattr(config, "ai_prompts", False)

    if not want_live_ai and not want_prompts:
        return None

    # --- Initialise NVD client for fix-version enrichment ---
    nvd = None
    if getattr(config, "skip_nvd", False):
        logger.info("NVD enrichment skipped (--no-nvd)")
    else:
        try:
            from fs_report.nvd_client import NVD_ATTRIBUTION, NVDClient

            cache_dir = getattr(config, "cache_dir", None)
            cache_ttl = getattr(config, "cache_ttl", 0) or 0
            nvd_api_key = getattr(config, "nvd_api_key", None)
            nvd = NVDClient(
                api_key=nvd_api_key,
                cache_dir=cache_dir,
                cache_ttl=max(cache_ttl, 86400),
                domain=getattr(config, "domain", None),
            )
            logger.info(NVD_ATTRIBUTION)

            # Batch-fetch NVD data for all dossier CVEs upfront
            cve_ids = [d["cve_id"] for d in dossiers if d.get("cve_id")]
            if cve_ids:
                logger.info(f"Fetching NVD fix data for {len(cve_ids)} CVEs...")
                nvd.get_batch(cve_ids, progress=True)
        except Exception as e:
            logger.info(
                f"NVD client unavailable (fix-version enrichment disabled): {e}"
            )

    # --- Initialise LLM client (once, outside the loop) ---
    llm = None
    if want_live_ai:
        try:
            from fs_report.llm_client import LLMClient
        except ImportError:
            logger.error(
                "AI guidance requested but 'anthropic' or 'openai' package "
                "not installed"
            )
            want_live_ai = False

        if want_live_ai:
            cache_dir = getattr(config, "cache_dir", None)
            cache_ttl = max(getattr(config, "cache_ttl", 0) or 0, 7 * 24 * 3600)
            try:
                llm = LLMClient(
                    cache_dir=cache_dir,
                    cache_ttl=cache_ttl,
                    provider=getattr(config, "ai_provider", None),
                    model_high=getattr(config, "ai_model_high", None),
                    model_low=getattr(config, "ai_model_low", None),
                    effort_high=getattr(config, "ai_effort_high", None),
                    effort_low=getattr(config, "ai_effort_low", None),
                    deployment_context=deployment_context,
                    cache_scope=build_tenant_scope(
                        getattr(config, "domain", None),
                        getattr(config, "auth_token", None),
                    ),
                )
            except (ValueError, ImportError) as e:
                logger.error(f"AI guidance requested but LLM client init failed: {e}")
                want_live_ai = False

    # Build row lookup by CVE ID for prompt construction
    row_by_cve: dict[str, dict[str, Any]] = {}
    for r in rows:
        row_by_cve[r["CVE ID"]] = r

    # Build prompts for every dossier
    prompts: list[tuple[str, str, str]] = []  # (cve_id, components, prompt_text)
    for d in dossiers:
        cve_id = d["cve_id"]
        row = row_by_cve.get(cve_id, {})

        # Get NVD fix snippet for this CVE
        nvd_snippet = ""
        if nvd:
            nvd_snippet = nvd.format_for_prompt(cve_id)

        prompt = _build_cve_prompt(
            d, row, nvd_snippet=nvd_snippet, deployment_context=deployment_context
        )

        if want_prompts:
            d["ai_prompt"] = prompt
            components_label = row.get("Components", "")[:80]
            prompts.append((cve_id, components_label, prompt))

        if want_live_ai:
            assert llm is not None  # guarded by want_live_ai
            # Scope the per-CVE dossier narrative (which names affected projects)
            # to the tenant + this CVE's affected project-version set, under a
            # "dossier" kind so it never collides with component guidance. No
            # stable project id -> None -> regenerated, never shared.
            _pvids = sorted(
                {
                    normalize_project_ref(p.get("project_version_id"))
                    for p in d.get("project_details", [])
                }
                - {""}
            )
            # A failed findings lookup bypasses the cache (None): guidance
            # written from that thin prompt must not be served to a later
            # healthy run, and a cached answer must not hide the prompt's note.
            dossier_scope = (
                llm._narrative_scope("dossier\x1f" + ",".join(_pvids))
                if _pvids and not d.get("reachability_unavailable")
                else None
            )
            guidance = _call_llm_for_cve(prompt, cve_id, llm, scope=dossier_scope)
            if guidance:
                d["ai_guidance"] = guidance

    if llm is not None:
        stats = llm.get_stats()
        logger.info(
            "CVE Impact AI guidance: %d API calls, %d cache hits, "
            "%d/%d tokens in/out",
            stats["api_calls"],
            stats["cache_hits"],
            stats.get("input_tokens", 0),
            stats.get("output_tokens", 0),
        )
        llm.record_usage_metadata(additional_data)

    # Write prompts file
    if want_prompts and prompts:
        return _write_prompts_file(prompts, config)
    return None


def _call_llm_for_cve(
    prompt: str,
    cve_id: str,
    llm: LLMClient,
    scope: str | None = None,
) -> dict[str, str] | None:
    """Call the LLM for a single CVE and return parsed guidance.

    Args:
        prompt: The formatted LLM prompt for this CVE.
        cve_id: The CVE identifier (used as cache key).
        llm: An already-initialized LLMClient instance.
        scope: Effective cache scope (tenant + affected-project set) for this
            dossier's narrative. When ``None`` the cache is bypassed so the
            project-naming narrative is never shared across reports/customers.
    """
    try:
        # Check cache first — only use if it has meaningful content
        cached = llm.get_cached_remediation(cve_id, scope=scope)
        if cached and any(
            cached.get(k) for k in ("fix_version", "guidance", "workaround")
        ):
            logger.info(f"AI cache hit for {cve_id}")
            return cached

        logger.info(f"Calling AI for {cve_id}...")
        text = llm._call_llm(prompt, "component", 500)
        result = _parse_ai_response(text)
        # Only cache if we got meaningful content
        if any(result.get(k) for k in ("fix_version", "guidance", "workaround")):
            llm.cache_remediation(cve_id, result, scope=scope)
            logger.info(f"AI guidance generated for {cve_id}")
        else:
            logger.warning(f"AI response for {cve_id} had no parseable fields")
        return result
    except Exception as e:
        logger.error(f"AI guidance failed for {cve_id}: {e}")
        return None


def _parse_ai_response(text: str) -> dict[str, str]:
    """Parse structured LLM response into a guidance dict.

    Supports multi-line field values — continuation lines that don't
    start with a recognized prefix are appended to the previous field.

    Handles common LLM formatting quirks: markdown bold (``**PREFIX:**``),
    bullet prefixes (``- PREFIX:``), and extra whitespace.
    """
    field_map = {
        "FIX_VERSION": "fix_version",
        "RATIONALE": "rationale",
        "GUIDANCE": "guidance",
        "WORKAROUND": "workaround",
        "CODE_SEARCH": "code_search_hints",
        "PROJECT_NOTES": "project_notes",
        "CONFIDENCE": "confidence",
    }
    result: dict[str, str] = dict.fromkeys(field_map.values(), "")
    current_key: str | None = None

    for line in text.strip().split("\n"):
        line = line.strip()
        if not line:
            continue
        # Strip markdown/bullet formatting before matching prefixes
        clean = re.sub(r"^[\s\-•*#]+", "", line).strip()
        # Also strip trailing bold markers from the prefix area
        clean = clean.replace("**", "")
        matched = False
        for prefix, key in field_map.items():
            if clean.startswith(f"{prefix}:"):
                result[key] = clean.split(":", 1)[1].strip()
                # CONFIDENCE is the terminal field — stop accumulating
                # so trailing LLM output doesn't corrupt it.
                current_key = key if key != "confidence" else None
                matched = True
                break
        if not matched and current_key is not None:
            result[current_key] += " " + line

    # Trim and normalize
    for k in result:
        result[k] = result[k].strip()

    # Validate confidence — only accept known levels; strip trailing words
    raw_conf = result.get("confidence", "medium").lower().strip()
    first_word = raw_conf.split()[0] if raw_conf else "medium"
    valid_levels = {"high", "medium", "low"}
    result["confidence"] = first_word if first_word in valid_levels else "medium"

    return result


def _write_prompts_file(
    prompts: list[tuple[str, str, str]],
    config: Config,
) -> str:
    """Write a markdown file with all AI prompts for copy-paste use.

    Returns:
        Path to the written prompts file.
    """
    from datetime import datetime
    from pathlib import Path

    output_dir = Path(config.output_dir)
    recipe_dir = output_dir / "CVE Impact"
    recipe_dir.mkdir(parents=True, exist_ok=True)

    prompts_path = recipe_dir / "CVE Impact_prompts.md"
    lines: list[str] = [
        "# CVE Impact - AI Remediation Prompts\n",
        f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')} "
        f"| CVEs: {len(prompts)}\n",
        "\nPaste each prompt into your preferred LLM for remediation guidance.\n",
    ]

    for cve_id, components, prompt_text in prompts:
        label = f"{cve_id}"
        if components:
            label += f" ({components})"
        lines.append(f"\n---\n\n## {label}\n\n")
        lines.append(f"```\n{prompt_text}\n```\n")

    prompts_path.write_text("\n".join(lines), encoding="utf-8")
    logger.info(f"AI prompts written to {prompts_path}")
    return str(prompts_path)
