#!/usr/bin/env python3
"""
Remove duplicate project dependencies from a parent project version.

A CI pipeline that attaches each new build of a child project to a parent
version, without removing the build it attached last time, leaves the parent
depending on many versions of the same child. Every attached version adds its
components and findings to the parent, which slows the parent's pages down.
The platform shows a "Multiple versions of the same project are attached"
alert for this; this script cleans it up.

A duplicate group is a child project attached to the parent at two or more
distinct versions (the same rule the platform's alert uses: grouped by child
project id, not name). In each group the script keeps the NEWEST child version,
meaning the one with the latest `created` timestamp on the platform (the time
the version was created, not when it was attached), unless you choose with
--keep. Every dependency on any other version of that child is removed.

Usage:
    remove_duplicate_dependencies.py --version-id <parent version id>
    remove_duplicate_dependencies.py --project-id <parent project id>   # its default branch's latest version
    remove_duplicate_dependencies.py ... --keep <child version id>      # keep this one instead of the newest
    remove_duplicate_dependencies.py ... --apply                        # actually remove

Dry run by default: prints every group and writes a CSV of what would be kept
and removed. Removing a dependency deletes only the link from the parent
version to the child version; the child project and its versions are not
changed. Auth: FS_TOKEN (or FINITE_STATE_AUTH_TOKEN), or --token. The domain
defaults to app.finitestate.io; override with FINITE_STATE_DOMAIN or --domain.
Python 3.9+ standard library only.
"""

import argparse
import contextlib
import csv
import datetime
import email.utils
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT = 300
RETRY_STATUSES = {409, 429, 500, 502, 503, 504}   # 409 = parent version busy (branching)
MAX_RETRIES = 6
DEP_PAGE_SIZE = 500
VERSION_PAGE_SIZE = 1000

CSV_COLUMNS = ["child_project_id", "child_project_name", "decision", "child_version_id", "child_version_name",
               "child_version_created", "dependency_id", "relationship_type", "carry_forward", "attached_at",
               "attached_by", "reason", "result"]


def die(msg):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


# --------------------------------------------------------------------------- #
# Grouping and keep selection (pure, covered by --self-check)
# --------------------------------------------------------------------------- #

def group_duplicates(deps):
    """{child project id: [dependency, ...]} for every child project attached
    at 2+ distinct versions. Rows with no child project or version id (which a
    redacted row may lack) are left out, as the platform's alert does."""
    by_child = {}
    for d in deps:
        pid = (d.get("dependencyProject") or {}).get("id")
        vid = (d.get("dependencyProjectVersion") or {}).get("id")
        if pid and vid:
            by_child.setdefault(pid, []).append(d)
    return {pid: rows for pid, rows in by_child.items()
            if len({r["dependencyProjectVersion"]["id"] for r in rows}) > 1}


def parse_time(value):
    """An API timestamp as an aware datetime, or None if it can't be read.
    Accepts a trailing Z and any number of fractional digits (Python 3.9's
    fromisoformat takes neither); a time without an offset is taken as UTC."""
    if not value:
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    text = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], text, count=1)
    try:
        when = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=datetime.timezone.utc)


def choose_keep(rows, created, keep_ids):
    """Decide one group. Returns (kept version ids, reason), or (None, reason)
    when the group must be left alone.

    created:  {child version id: ISO timestamp} for the versions that could be
              read; a version missing here has an unknown creation time.
    keep_ids: the --keep version ids the user gave (any group).
    """
    versions = {r["dependencyProjectVersion"]["id"] for r in rows}
    chosen = versions & keep_ids
    if chosen:
        return chosen, "chosen with --keep"
    unknown = sorted(v for v in versions if parse_time(created.get(v)) is None)
    if unknown:
        return None, (f"creation time unknown for {len(unknown)} version(s) ({', '.join(unknown)}); "
                      "pass --keep <child version id> for this group")
    newest = max(versions, key=lambda v: (parse_time(created[v]), v))
    return {newest}, f"newest version (created {created[newest]})"


def plan(deps, created, keep_ids, only_children=None):
    """Turn the dependency list into one decision per dependency row of every
    duplicate group. Returns (rows for the CSV, dependency ids to remove)."""
    out, remove = [], []
    for pid, rows in sorted(group_duplicates(deps).items(),
                            key=lambda kv: (-len(kv[1]), kv[1][0]["dependencyProject"].get("name") or "")):
        if only_children and pid not in only_children:
            continue
        kept, reason = choose_keep(rows, created, keep_ids)
        oldest = datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)
        for r in sorted(rows, key=lambda r: parse_time(created.get(r["dependencyProjectVersion"]["id"])) or oldest,
                        reverse=True):
            vid = r["dependencyProjectVersion"]["id"]
            if kept is None:
                decision = "skip"
            elif vid in kept:
                decision = "keep"
            else:
                decision = "remove"
                remove.append(r["id"])
            out.append({
                "child_project_id": pid,
                "child_project_name": r["dependencyProject"].get("name") or "",
                "decision": decision,
                "child_version_id": vid,
                "child_version_name": r["dependencyProjectVersion"].get("name") or "",
                "child_version_created": created.get(vid) or "",
                "dependency_id": r["id"],
                "relationship_type": r.get("relationshipType") or "",
                "carry_forward": "" if r.get("carryForward") is None else str(bool(r["carryForward"])).lower(),
                "attached_at": r.get("createdAt") or "",
                "attached_by": r.get("createdBy") or "",
                "reason": reason if decision != "remove" else f"older than the kept version ({reason})",
                "result": "",
            })
    return out, remove


# --------------------------------------------------------------------------- #
# Finite State API
# --------------------------------------------------------------------------- #

class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def retry_after_seconds(header, fallback):
    """Retry-After is either seconds or an HTTP date."""
    if not header:
        return fallback
    try:
        wait = float(header)
    except ValueError:
        try:
            when = email.utils.parsedate_to_datetime(header)
        except (TypeError, ValueError):
            return fallback
        if when.tzinfo is None:
            when = when.replace(tzinfo=datetime.timezone.utc)
        wait = (when - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
    return max(1.0, min(wait, 300.0))


class Client:
    def __init__(self, domain, token):
        domain = domain.strip().removeprefix("https://").removeprefix("http://").rstrip("/")
        self.base = f"https://{domain}/api/public/v0"
        self.token = token

    def request(self, method, path, params=None):
        url = self.base + path + ("?" + urllib.parse.urlencode(params) if params else "")
        for attempt in range(MAX_RETRIES + 1):
            req = urllib.request.Request(url, method=method)
            req.add_header("X-Authorization", self.token)
            req.add_header("Accept", "application/json")
            try:
                with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                    raw = resp.read()
                    return json.loads(raw) if raw else None
            except urllib.error.HTTPError as e:
                detail = e.read().decode("utf-8", "replace")[:500]
                if e.code in RETRY_STATUSES and attempt < MAX_RETRIES:
                    wait = retry_after_seconds(e.headers.get("Retry-After"), min(2.0 ** attempt, 30.0))
                    print(f"note: HTTP {e.code} on {method} {path}, retrying in {wait:.0f}s", file=sys.stderr)
                    time.sleep(wait)
                    continue
                raise ApiError(e.code, f"HTTP {e.code} for {method} {url}: {detail}")
            except urllib.error.URLError as e:
                raise ApiError(None, f"request failed for {method} {url}: {e.reason}")
        raise ApiError(None, f"gave up on {method} {url}")

    def paged(self, path, page_size, params=None):
        offset = 0
        while True:
            page = self.request("GET", path, dict(params or {}, limit=page_size, offset=offset)) or []
            yield from page
            if len(page) < page_size:
                return
            offset += page_size

    def default_version(self, project_id):
        project = self.request("GET", f"/projects/{project_id}") or {}
        latest = ((project.get("defaultBranch") or {}).get("latestVersion") or {}).get("id")
        if not latest:
            die(f"project {project_id} has no latest version on its default branch; pass --version-id")
        return latest

    def dependencies(self, version_id):
        # Oldest attachment first, then id: the API's own stable order.
        return list(self.paged(f"/project-versions/{version_id}/dependencies", DEP_PAGE_SIZE,
                               {"sort": "createdAt:asc"}))

    def version_created(self, groups):
        """{version id: created} for every version of the child projects in
        groups ({child project id: dependency rows}). A child project the token
        can't read is reported and left out, so its group is skipped."""
        created, forbidden = {}, []
        for pid in sorted(groups):
            try:
                for v in self.paged(f"/projects/{pid}/versions", VERSION_PAGE_SIZE):
                    if v.get("id") and v.get("created"):
                        created[v["id"]] = v["created"]
            except ApiError as e:
                if e.status == 403:
                    forbidden.append((groups[pid][0]["dependencyProject"].get("name") or "", pid))
                else:
                    print(f"warning: can't list versions of child project {pid}: {e}", file=sys.stderr)
        if forbidden:
            print(f"warning: your API token can't view {len(forbidden)} child project(s) (it lacks the "
                  "VIEW_PROJECT permission on them), so the creation times of their versions can't be read "
                  "and their groups are skipped; nothing is removed from them:", file=sys.stderr)
            for name, pid in sorted(forbidden):
                print(f"  {name or '(no name)'}  {pid}", file=sys.stderr)
            print("To include them, ask an admin to give the token's user access to those projects, or pick "
                  "the version to keep in each with --keep <child version id> (the CSV lists them).",
                  file=sys.stderr)
        return created

    def delete_dependency(self, dependency_id):
        self.request("DELETE", f"/project-dependencies/{dependency_id}")


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

def parse_args(argv):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--version-id", help="Parent project version to clean up")
    p.add_argument("--project-id", help="Parent project; without --version-id, uses its default branch's "
                                        "latest version")
    p.add_argument("--keep", action="append", default=[], metavar="CHILD_VERSION_ID",
                   help="Keep this child version in its group instead of the newest; repeatable "
                        "(two in one group keeps both)")
    p.add_argument("--only-child", action="append", default=[], metavar="CHILD_PROJECT_ID",
                   help="Only clean up the group of this child project; repeatable (default: every group)")
    p.add_argument("--csv", help="Report path (default duplicate-dependencies-<version id>.csv)")
    p.add_argument("--apply", action="store_true", help="Remove the dependencies (default: dry run)")
    p.add_argument("--domain", default=os.environ.get("FINITE_STATE_DOMAIN") or "app.finitestate.io",
                   help="Finite State domain (default app.finitestate.io)")
    p.add_argument("--token", default=os.environ.get("FS_TOKEN") or os.environ.get("FINITE_STATE_AUTH_TOKEN"))
    p.add_argument("--self-check", action="store_true", help="Run the built-in tests and exit")
    args = p.parse_args(argv)
    if args.self_check:
        return args
    if not (args.version_id or args.project_id):
        die("--version-id or --project-id is required")
    if not args.token:
        die("--token is required (or set FS_TOKEN)")
    return args


def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def print_plan(rows):
    current = None
    for r in rows:
        if r["child_project_id"] != current:
            current = r["child_project_id"]
            group = [x for x in rows if x["child_project_id"] == current]
            print(f"\n{r['child_project_name'] or '(restricted project)'} ({current}): "
                  f"{len({x['child_version_id'] for x in group})} versions attached")
            if r["decision"] == "skip":
                print(f"  SKIPPED: {r['reason']}")
        if r["decision"] != "skip":
            print(f"  {r['decision'].upper():6} {r['child_version_name']:30} created {r['child_version_created']:32}"
                  f" version {r['child_version_id']}")


def main(argv=None):
    args = parse_args(argv if argv is not None else sys.argv[1:])
    if args.self_check:
        self_check()
        return

    client = Client(args.domain, args.token)
    try:
        version_id = args.version_id or client.default_version(args.project_id)
        deps = client.dependencies(version_id)
        groups = group_duplicates(deps)
        created = client.version_created(groups) if groups else {}
    except ApiError as e:
        die(str(e))

    attached = {r["dependencyProjectVersion"]["id"] for rows in groups.values() for r in rows}
    unknown_keep = set(args.keep) - attached
    if unknown_keep:
        die(f"--keep {', '.join(sorted(unknown_keep))} is not a child version in any duplicate group of "
            f"{version_id}")
    unknown_child = set(args.only_child) - set(groups)
    if unknown_child:
        die(f"--only-child {', '.join(sorted(unknown_child))} has no duplicate group in {version_id}")

    rows, remove = plan(deps, created, set(args.keep), set(args.only_child))
    out = args.csv or f"duplicate-dependencies-{version_id}.csv"
    write_csv(out, rows)

    print(f"Parent version {version_id} on {args.domain}: {len(deps)} project dependencies, "
          f"{len(groups)} child projects attached at more than one version.")
    print("Kept in each group: the child version with the latest 'created' time (when the version was "
          "created, not when it was attached), unless chosen with --keep.")
    if not rows:
        print("Nothing to do.")
        return
    print_plan(rows)
    counts = {d: sum(r["decision"] == d for r in rows) for d in ("keep", "remove", "skip")}
    print(f"\nKeep {counts['keep']}, remove {counts['remove']}, skipped {counts['skip']} "
          f"(skipped groups need --keep). Report: {out}")

    if not args.apply:
        print(f"\nDry run: {len(remove)} dependencies would be removed. Rerun with --apply to remove them.")
        return

    by_id = {r["dependency_id"]: r for r in rows}
    failed = 0
    for i, dep_id in enumerate(remove, 1):
        try:
            client.delete_dependency(dep_id)
            by_id[dep_id]["result"] = "removed"
        except ApiError as e:
            # 404: already gone (removed in the UI or by an earlier run).
            by_id[dep_id]["result"] = "already gone" if e.status == 404 else f"failed: {e}"
            failed += e.status != 404
            print(f"  {dep_id}: {by_id[dep_id]['result']}", file=sys.stderr)
        if i % 10 == 0 or i == len(remove):
            print(f"  removed {i}/{len(remove)}")
    write_csv(out, rows)

    try:
        left = group_duplicates(client.dependencies(version_id))
    except ApiError as e:
        die(f"removals done, but re-reading the dependencies failed: {e}")
    print(f"Done: {len(remove) - failed} removed, {failed} failed. "
          f"{len(left)} child projects still attached at more than one version. Report: {out}")
    if failed:
        sys.exit(1)


def self_check():
    def dep(dep_id, child, version, name="child"):
        return {"id": dep_id, "dependencyProject": {"id": child, "name": name},
                "dependencyProjectVersion": {"id": version, "name": version}, "createdAt": "2026-01-01T00:00:00Z"}

    deps = [
        dep("d1", "A", "a1"), dep("d2", "A", "a2"), dep("d3", "A", "a3"),
        dep("d4", "B", "b1"),                                   # single version: not a duplicate
        dep("d5", "C", "c1"), dep("d6", "C", "c1"),             # same version twice: not a duplicate
        dep("d7", "D", "x1"), dep("d8", "D", "x2"), dep("d9", "D", "x2"),
        {"id": "d10", "dependencyProject": {"id": "A"}, "dependencyProjectVersion": {}, "redacted": True},
    ]
    created = {"a1": "2026-03-01T00:00:00Z", "a2": "2026-05-01T00:00:00.5Z", "a3": "2026-04-01T00:00:00Z",
               "x1": "2026-02-01T00:00:00Z", "x2": "2026-06-01T00:00:00Z"}

    groups = group_duplicates(deps)
    assert set(groups) == {"A", "D"}, groups
    assert len(groups["A"]) == 3                                  # row without a version id ignored

    assert choose_keep(groups["A"], created, set())[0] == {"a2"}  # latest created, not latest attached
    assert choose_keep(groups["A"], created, {"a1"}) == ({"a1"}, "chosen with --keep")
    assert choose_keep(groups["A"], created, {"a1", "a3", "zz"})[0] == {"a1", "a3"}
    assert choose_keep(groups["A"], {"a1": "2026-01-01T00:00:00Z"}, set())[0] is None   # unknown -> skip
    assert choose_keep(groups["A"], {"a1": "x", "a2": "2026-01-01T00:00:00Z", "a3": ""}, set())[0] is None
    tie = {"a1": "2026-01-01T00:00:00Z", "a2": "2026-01-01T00:00:00+00:00", "a3": "2025-01-01T00:00:00Z"}
    assert choose_keep(groups["A"], tie, set())[0] == {"a2"}       # equal times: deterministic by id
    # Times compare as instants, not strings: offsets and fraction lengths differ.
    offsets = {"a1": "2026-05-01T02:00:00+02:00", "a2": "2026-05-01T01:00:00Z", "a3": "2026-04-01T00:00:00Z"}
    assert choose_keep(groups["A"], offsets, set())[0] == {"a2"}   # 00:00Z vs 01:00Z
    fractions = {"a1": "2026-05-01T00:00:00.5Z", "a2": "2026-05-01T00:00:00.123456Z", "a3": "2026-05-01T00:00:00Z"}
    assert choose_keep(groups["A"], fractions, set())[0] == {"a1"}
    assert parse_time("2026-05-01T00:00:00") == parse_time("2026-05-01T00:00:00.000Z")   # no offset = UTC

    rows, remove = plan(deps, created, set())
    assert sorted(remove) == ["d1", "d3", "d7"], remove
    assert [r["decision"] for r in rows if r["child_project_id"] == "D"] == ["keep", "keep", "remove"]
    assert rows[0]["child_project_id"] == "A"                     # biggest group first
    assert {r["carry_forward"] for r in rows} == {""}             # field absent -> blank
    deps[0]["carryForward"] = True
    assert plan(deps, created, set())[0][2]["carry_forward"] == "true"   # d1 is A's oldest row
    assert {r["dependency_id"] for r in rows} == {"d1", "d2", "d3", "d7", "d8", "d9"}

    rows, remove = plan(deps, created, {"x1"})                    # keep the older one in D
    assert sorted(remove) == ["d1", "d3", "d8", "d9"], remove

    rows, remove = plan(deps, created, set(), only_children={"D"})
    assert remove == ["d7"] and {r["child_project_id"] for r in rows} == {"D"}

    rows, remove = plan(deps, {}, set())                          # nothing readable: remove nothing
    assert remove == [] and {r["decision"] for r in rows} == {"skip"}

    # A child project the token can't view is listed once, by name, and skipped.
    class Fake(Client):
        def paged(self, path, page_size, params=None):
            if "/projects/A/" in path:
                raise ApiError(403, "HTTP 403 ... Missing permission: VIEW_PROJECT")
            yield {"id": "x1", "created": "2026-02-01T00:00:00Z"}

    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        got = Fake("example.test", "t").version_created(group_duplicates(deps))
    assert got == {"x1": "2026-02-01T00:00:00Z"}
    assert "can't view 1 child project(s)" in err.getvalue() and "  child  A" in err.getvalue()
    assert "HTTP 403" not in err.getvalue()
    print("self-check passed")


if __name__ == "__main__":
    main()
