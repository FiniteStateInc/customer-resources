"""Collect platform data for a project version (and its dependency tree) into SbomDoc."""

from __future__ import annotations

import logging
import re
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any

from fs_report.api_client import _cancellable_sleep
from fs_report.coerce import coerce_license_value
from fs_report.dependency_resolver import DependencyNode, DependencyResolver
from fs_report.models import QueryConfig, QueryParams
from fs_report.sbom_export.mapping import (
    advisory_source,
    cdx_justification,
    cdx_response,
    cdx_state,
    clean_supplier,
    cvss_method,
    license_terms,
    split_cpes,
)
from fs_report.sbom_export.model import (
    Author,
    Component,
    Lifecycle,
    ProjectNode,
    Rating,
    SbomDoc,
    Supplier,
    Vuln,
)
from fs_report.sbom_export.options import SbomOptions
from fs_report.transforms.pandas.cve_component_evidence import (
    evidence_workers,
    fetch_evidence_record,
)

_DROPPED_PROPERTIES = {"finitestate:sbom:vulnerability_match_hints"}
# uniqueTestTypes -> lifecycle (live, 2026-10-26). Binary scans describe the
# built artefact; source scans what precedes the build; an imported SBOM was
# (by design) made at build time. A mixed set takes the latest phase any scan
# reflects; any other set claims no lifecycle.
_POST_BUILD_TESTS = {"SCA", "SAST", "CONFIG", "VULNERABILITY_ANALYSIS"}
_PRE_BUILD_TESTS = {"SOURCE_SCA", "SONARQUBE", "SONARQUBE_DETAILED"}
_BUILD_TESTS = {"SBOM_IMPORT", "SPDX"}
_CWE = re.compile(r"^CWE-(\d+)$")
_MATURITY = {"poc": 1, "weaponized": 2}
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
# Concurrent list pages per fetch (see APIClient._fetch_all_parallel).
_PARALLEL_PAGES = 8
# Sources whose components were not matched in the scanned files, so the
# match-evidence endpoint has nothing for them. Live, 2026-11-11: 0 of 1,194
# such components across 89 versions had evidence — 1,144 came back empty and
# 50 failed (a 502, retried, then a 404 on the fallback route), which counted
# them as failed lookups. A component with any other source, or none, is
# still looked up.
_NO_EVIDENCE_SOURCES = frozenset({"sbom_import", "source_sca", "spdx", "user"})
# Scans that upload no binary, so the version has no unpacked filesystem:
# imported SBOMs and source scans.
# Live, 2026-12-01, SBOM_IMPORT and SOURCE_SCA versions 404 on the tree ("No
# firmware analysis available for this version"); SPDX and the SonarQube
# types were not seen live and are listed by what they are. A version with
# any other scan type, or none recorded, is still looked up: a wasted call
# costs less than a dropped hash.
_NO_TREE_TESTS = frozenset(
    {"SBOM_IMPORT", "SPDX", "SOURCE_SCA", "SONARQUBE", "SONARQUBE_DETAILED"}
)
# Root types (parameters dropped) that name a directory, not the uploaded
# file. None was seen live: unpacked directories there have no type at all.
_DIRECTORY_TYPES = frozenset(
    {"inode/directory", "directory", "application/x-directory"}
)


def _sha256(value: Any) -> str | None:
    return value.lower() if isinstance(value, str) and _SHA256.match(value) else None


def _lifecycle(tests: set[Any]) -> Lifecycle:
    if tests & _POST_BUILD_TESTS:
        return "post-build"
    if tests & _BUILD_TESTS:
        return "build"
    return "pre-build" if tests & _PRE_BUILD_TESTS else None


def _max(a: float | None, b: Any) -> float | None:
    return a if b is None else b if a is None else max(a, b)


def _get_one(api_client: Any, endpoint: str) -> dict[str, Any]:
    rows = api_client.fetch_data(
        QueryConfig(endpoint=endpoint, params=QueryParams()), use_cache=False
    )
    return rows[0] if rows else {}


def _fetch_all(
    api_client: Any,
    endpoint: str,
    flt: str,
    check_cancel: Callable[[], None],
    **extra: Any,
) -> list[dict[str, Any]]:
    query = QueryConfig(
        endpoint=endpoint, params=QueryParams(limit=10000, filter=flt, **extra)
    )
    # strict: no cache (the persistent SQLite cache (web UI default) stores a
    # trimmed column set — no purl, description, hashes, type, CVSS vector or
    # triage detail) and raise on retry exhaustion or a short count: no
    # silent partial SBOM. A Stop lands between pages, not after the fetch.
    rows: list[dict[str, Any]] = api_client.fetch_all_with_resume(
        query,
        show_progress=False,
        strict=True,
        check_cancel=check_cancel,
        parallel_pages=_PARALLEL_PAGES,
    )
    return rows


def _project_node(project: dict[str, Any], vid: str, vname: str) -> ProjectNode:
    ids = project.get("softwareIdentifiers") or {}
    purls = ids.get("purls") or []
    return ProjectNode(
        key=vid,
        project_id=str(project.get("id", "")),
        project_name=str(project.get("name", "")),
        version_id=vid,
        version_name=vname,
        project_type=str(project.get("type") or ""),
        folder=(project.get("folder") or {}).get("name"),
        purl=purls[0] if purls else None,
        cpes=list(ids.get("cpes") or []),
    )


def _licenses(val: Any) -> list[str]:
    """One term per list item (a multi-licence component); a string is one term."""
    items = val if isinstance(val, list) else [val]
    return [t for i in items for t in license_terms(coerce_license_value([i]), None)[0]]


def _component(c: dict[str, Any], vid: str) -> Component:
    purl = c.get("purl")
    raw_origin = c.get("origin") or c.get("source")
    origin = (
        raw_origin
        if isinstance(raw_origin, str)
        else ",".join(map(str, raw_origin)) if isinstance(raw_origin, list) else ""
    )
    return Component(
        key=f"{vid}:{c['id']}",
        project_key=vid,
        name=str(c.get("name") or ""),
        version=c.get("version") or None,
        type=c.get("type") or "library",
        group=c.get("groupName") or None,
        purl=purl or None,
        cpes=split_cpes(c),
        hashes=[
            (h["alg"], h["content"])
            for h in c.get("hashes") or []
            if h.get("alg") and h.get("content")
        ],
        declared_licenses=_licenses(c.get("declaredLicenses")),
        concluded_licenses=_licenses(c.get("concludedLicenses")),
        supplier=clean_supplier(c.get("supplier"), purl),
        description=c.get("description") or None,
        summary=c.get("summaryDescription") or None,
        homepage=c.get("homepageUrl") or None,
        external_refs=[
            # Lower-case once: every writer maps the type by exact match.
            (str(r.get("type") or "other").strip().lower(), r["url"])
            for r in c.get("externalReferences") or []
            if r.get("url")
        ],
        author=c.get("author") or None,
        eol_date=(c.get("eolDate") or "")[:10] or None,
        comment=c.get("comment") or None,
        properties=[
            (p["name"], str(p.get("value", "")))
            for p in c.get("properties") or []
            if p.get("name") and p["name"] not in _DROPPED_PROPERTIES
        ]
        + ([("finitestate:origin", origin)] if origin else []),
        replaced=_replaced(c.get("replaced")),
    )


def _replaced(r: Any) -> tuple[str, str | None] | None:
    if not isinstance(r, dict) or not r.get("name"):
        return None
    return str(r["name"]), (str(r["version"]) if r.get("version") else None)


def _image_record(
    rows: list[dict[str, Any]], node: ProjectNode, logger: logging.Logger
) -> dict[str, Any] | None:
    """The platform's record of the scanned image itself (it names the project
    version): same name as the project, type firmware or the project's own
    type, no purl. Only a single unambiguous match is returned."""
    types = {node.project_type.lower(), "firmware"}
    hits = [
        c
        for c in rows
        if node.project_name
        and str(c.get("name") or "").lower() == node.project_name.lower()
        and str(c.get("type") or "").lower() in types
        and not c.get("purl")
    ]
    if len(hits) > 1:
        logger.debug("%d image-like components in %s: not folding", len(hits), node.key)
    return hits[0] if len(hits) == 1 else None


def _may_have_tree(version: dict[str, Any]) -> bool:
    """False only when every scan the version records uploads no binary, so
    it has no unpacked filesystem (the tree endpoint 404s). No record or no
    recorded scan types means nothing to go by, so it is looked up."""
    tests = {t.get("id") for t in (version or {}).get("uniqueTestTypes") or []}
    return not tests or not tests <= _NO_TREE_TESTS


def _image_hash(
    api_client: Any, vid: str, logger: logging.Logger
) -> list[tuple[str, str]]:
    """SHA-256 of the uploaded file, from the root of the version's unpacked
    filesystem. The tree is rooted at the uploaded file itself (live,
    2026-12-01: raw .bin, encrypted .bin, multi-file .zip and .img.gz uploads
    all matched the file's own SHA-256), so the hash is written only when the
    root is a file: it has a type, and not a directory type (MIME parameters
    ignored). Unpacked directories have no type."""
    try:
        root = _get_one(
            api_client, f"/public/v0/projects/versions/{vid}/filesystem/tree"
        )
    except Exception as exc:  # 404 without a binary scan, 403 without access
        logger.debug("No filesystem tree for %s: %s", vid, exc)
        return []
    h = _sha256(root.get("file_hash"))
    if not h or root.get("file_path") != "/":
        return []
    mime = str(root.get("mime_type") or "").split(";")[0].strip().lower()
    if not mime or mime in _DIRECTORY_TYPES:
        logger.debug(
            "Filesystem root of %s is not a file (type %r): no image hash", vid, mime
        )
        return []
    return [("SHA-256", h)]


def _evidence_files(response: Any) -> list[tuple[str, str | None]]:
    """(path, SHA-256) per file the component was matched in, API order."""
    record = response[0] if isinstance(response, list) and response else response
    if not isinstance(record, dict):
        return []
    files: dict[str, str | None] = {}
    for sub in (record.get("evidence") or {}).get("subcomponent") or []:
        h = _sha256(sub.get("file_hash"))
        for path in sub.get("file_paths") or []:
            if isinstance(path, str) and files.get(path) is None:
                files[path] = h
    for path in record.get("related_file_paths") or []:
        if isinstance(path, str):
            files.setdefault(path, None)
    return list(files.items())


def _may_have_evidence(row: dict[str, Any]) -> bool:
    """False when every source of the component is one that is never matched
    in the scanned files (``_NO_EVIDENCE_SOURCES``)."""
    sources: set[str] = set()
    for key in ("source", "origin"):
        raw = row.get(key)
        items = [raw] if isinstance(raw, str) else raw if isinstance(raw, list) else []
        sources.update(str(s).lower() for s in items if s)
    return not sources or not sources <= _NO_EVIDENCE_SOURCES


def _add_evidence(
    api_client: Any,
    vid: str,
    comps: list[tuple[Component, str]],
    logger: logging.Logger,
    check_cancel: Callable[[], None],
) -> None:
    def fetch(cid: str) -> Any:
        # Outside the try: a Stop must end the fan-out, not count as a failed
        # lookup. Every queued lookup checks first, so the pool drains at once.
        check_cancel()
        try:
            return fetch_evidence_record(api_client, vid, cid)
        except Exception as exc:
            logger.warning("Evidence fetch failed for component %s: %s", cid, exc)
            return None

    cids = [cid for _, cid in comps]
    if api_client.allows_parallel():
        with ThreadPoolExecutor(max_workers=evidence_workers()) as pool:
            records = list(pool.map(fetch, cids))
    else:
        # A raised --request-delay, or an overload seen by a parallel fetch:
        # the list fetches already go page by page, and so do these.
        delay = api_client.request_delay
        logger.info(
            "Match evidence for %d components in %s: one at a time, %.2gs apart",
            len(cids),
            vid,
            delay,
        )
        records = []
        for i, cid in enumerate(cids):
            if i and delay > 0:
                _cancellable_sleep(delay, check_cancel)
            records.append(fetch(cid))
    for (comp, _), record in zip(comps, records, strict=True):
        comp.evidence_files = _evidence_files(record)
    failed = records.count(None)
    if failed:
        logger.warning(
            "Match evidence unavailable for %d of %d components in %s: "
            "written without file locations",
            failed,
            len(comps),
            vid,
        )


def _add_finding(
    vulns: dict[tuple, Vuln], f: dict[str, Any], comp_key: str | None
) -> None:
    fid = str(f["findingId"])
    state = cdx_state(f.get("status"))
    justification = cdx_justification(f.get("justification"))
    response = cdx_response(f.get("response"))
    detail = f.get("reason") or None
    # Merge per findingId, but only across identical triage: findings are
    # triaged per component, and merging different analyses would misreport VEX.
    key = (fid, state, justification, tuple(response), detail)
    v = vulns.get(key)
    if v is None:
        source, url = advisory_source(fid)
        v = vulns[key] = Vuln(
            id=fid,
            source_name=source,
            source_url=url,
            description=f.get("description") or None,
            state=state,
            justification=justification,
            response=response,
            detail=detail,
        )
    # Per-advisory values that should agree; if not, keep the most severe.
    v.in_kev |= f.get("inKev") is True
    v.in_vulncheck_kev |= f.get("inVcKev") is True
    v.epss_score = _max(v.epss_score, f.get("epssScore"))
    v.epss_percentile = _max(v.epss_percentile, f.get("epssPercentile"))
    # weaponized > poc > unknown strings; among equals the first seen stays.
    mat = f.get("exploitMaturity") or None
    cur = v.exploit_maturity
    if mat and (cur is None or _MATURITY.get(mat, 0) > _MATURITY.get(cur, 0)):
        v.exploit_maturity = mat
    if comp_key and comp_key not in v.affects:
        v.affects.append(comp_key)
    vector = f.get("cvssVector") or None
    if f.get("cvssScore") is not None or f.get("severity") or vector:
        rating = Rating(
            source=v.source_name,
            score=f.get("cvssScore"),
            severity=f.get("severity") or None,
            method=cvss_method(vector),
            vector=vector,
        )
        if rating not in v.ratings:
            v.ratings.append(rating)
    for cwe in f.get("cwes") or []:
        m = _CWE.match(str(cwe))
        if m and int(m.group(1)) not in v.cwes:
            v.cwes.append(int(m.group(1)))


def collect(
    api_client: Any,
    project: dict[str, Any],
    version_id: str,
    version_name: str,
    opts: SbomOptions,
    author: Author,
    logger: logging.Logger,
    check_cancel: Callable[[], None] = lambda: None,
) -> SbomDoc:
    """Fetch components (and CVE-type findings) for the version tree into SbomDoc."""
    if opts.include_dependencies:
        tree = DependencyResolver(
            api_client, strict=True, check_cancel=check_cancel
        ).resolve(project["id"], str(project.get("name", "")), version_id)
    else:
        tree = DependencyNode(
            project["id"], str(project.get("name", "")), version_id, []
        )

    projects: dict[str, ProjectNode] = {
        version_id: _project_node(project, version_id, version_name)
    }
    for node in tree.all_nodes():
        vid = str(node.version_id)
        if vid not in projects:
            child = _get_one(api_client, f"/public/v0/projects/{node.project_id}")
            projects[vid] = _project_node(
                child or {"id": node.project_id, "name": node.project_name},
                vid,
                node.version_name,
            )
        # A re-visited node (diamond/cycle) is a childless leaf, so each
        # edge is recorded exactly once, from the first visit.
        for ch in node.children:
            ck = str(ch.version_id)
            if ck != vid and ck not in projects[vid].children:  # no self-loops
                projects[vid].children.append(ck)

    components: list[Component] = []
    vulns: dict[tuple, Vuln] = {}
    dropped: set[str] = set()
    versions: dict[str, dict[str, Any]] = {}
    for vid in projects:
        check_cancel()
        # Scan types: the lifecycle, and whether there is a filesystem tree.
        version = versions[vid] = _get_one(api_client, f"/public/v0/versions/{vid}")
        emitted: dict[str, str] = {}
        rows = [
            c
            for c in _fetch_all(
                api_client,
                "/public/v0/components",
                f"projectVersion=={vid}",
                check_cancel,
            )
            if c.get("type") != "file" and not c.get("excluded")
        ]
        pnode = projects[vid]
        image = _image_record(rows, pnode, logger)
        if image:
            # Fold into the project node: not a second top-level entry, and
            # its findings affect the project itself.
            rows.remove(image)
            folded = _component(image, vid)
            pnode.hashes = folded.hashes
            if folded.version:  # upload date or version name; the root keeps vname
                pnode.properties.append(("finitestate:image_version", folded.version))
            emitted[str(image["id"])] = vid
        if not pnode.hashes:
            if _may_have_tree(version):
                pnode.hashes = _image_hash(api_client, vid, logger)
            else:
                logger.debug("No binary scan in %s: no filesystem tree lookup", vid)
        evidence_comps: list[tuple[Component, str]] = []
        for c in rows:
            comp = _component(c, vid)
            components.append(comp)
            emitted[str(c["id"])] = comp.key
            if _may_have_evidence(c):
                evidence_comps.append((comp, str(c["id"])))
        if opts.file_evidence:
            skipped = len(rows) - len(evidence_comps)
            if skipped:
                logger.info(
                    "Match evidence lookup skipped for %d of %d components in "
                    "%s: their only sources are sbom_import, source_sca, spdx "
                    "or user, which have no match evidence",
                    skipped,
                    len(rows),
                    vid,
                )
            if evidence_comps:
                _add_evidence(api_client, vid, evidence_comps, logger, check_cancel)
        if not opts.include_vex:
            continue
        for f in _fetch_all(
            api_client,
            "/public/v0/findings",
            f"projectVersion=={vid};type==cve",
            check_cancel,
            archived=False,
            excluded=False,
        ):
            fid = str(f.get("findingId") or "")
            if f.get("type") != "cve" or not fid or fid.startswith("FS-"):
                continue
            comp_key = emitted.get(str((f.get("component") or {}).get("id")))
            if comp_key is None:  # not emitted: contributes nothing
                dropped.add(fid)
                continue
            _add_finding(vulns, f, comp_key)

    gone = dropped - {v.id for v in vulns.values()}
    if gone:
        logger.info(
            "Dropped %d vulnerabilities whose components are not in the SBOM "
            "(file, excluded or unlisted components)",
            len(gone),
        )

    for vid, pnode in projects.items():
        version = versions[vid]
        if not version:
            logger.warning(
                "Version %s not returned by /versions: lifecycle unknown, "
                "none written",
                vid,
            )
        tests = {t.get("id") for t in version.get("uniqueTestTypes") or []}
        pnode.lifecycle = _lifecycle(tests)
        if not pnode.version_name:  # the dependency record had no label
            pnode.version_name = str(
                version.get("version") or version.get("name") or ""
            )
    return SbomDoc(
        root=version_id,
        projects=projects,
        components=components,
        vulns=list(vulns.values()),
        author=author,
        serial=str(uuid.uuid4()),
        timestamp=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        lifecycle=projects[version_id].lifecycle,
        supplier=(
            Supplier(opts.supplier, opts.supplier_url, opts.supplier_email)
            if opts.supplier
            else None
        ),
        data_license=opts.data_license,
        completeness=opts.completeness,
        primary_license=opts.primary_license,
        primary_copyright=opts.primary_copyright,
    )
