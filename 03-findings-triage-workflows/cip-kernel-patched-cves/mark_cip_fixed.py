#!/usr/bin/env python3
"""
Resolve Linux kernel CVE findings that the CIP project has already fixed.

Civil Infrastructure Platform (CIP) kernels such as 4.19.325-cip137 keep the
upstream version number while CIP backports security fixes into each cipN
release. Vulnerability matching sees only the upstream 4.19.325, so CVEs that
CIP fixed in cip119 still show as open on cip137.

CIP publishes the fix status of every kernel CVE, per CIP branch, in its
kernel-sec tracker (https://gitlab.com/cip-project/cip-kernel/cip-kernel-sec).
Each issues/CVE-*.yml file lists `fixed-version` tags per branch, e.g.
    fixed-version:
      cip/4.19: [v4.19.325-cip119]
This script downloads that tracker (pinned to one commit), walks the kernel CVE
findings of a project version, and sets the VEX status of each CVE that CIP
fixed at or before your release, with a reason naming the CIP release, fix
commit and tracker file.

Usage:
    mark_cip_fixed.py --project-version-id <id> --cip-release v4.19.325-cip137
    mark_cip_fixed.py ... --apply             # actually write the statuses

Dry run by default: it prints a summary and writes a CSV of every decision.
Auth: FS_TOKEN (or FINITE_STATE_AUTH_TOKEN), or --token. The domain defaults
to app.finitestate.io; override with FINITE_STATE_DOMAIN or --domain.
Python 3 standard library only.
"""

import argparse
import contextlib
import csv
import email.utils
import datetime
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

GITLAB_PROJECT = "cip-project/cip-kernel/cip-kernel-sec"
GITLAB_API = "https://gitlab.com/api/v4/projects/" + urllib.parse.quote(GITLAB_PROJECT, safe="")
TRACKER_BLOB = "https://gitlab.com/" + GITLAB_PROJECT + "/-/blob/{sha}/issues/{cve}.yml"
# Proof links: the CIP backport commit and release tag in CIP's own kernel repo,
# and the upstream fix the backport cites ("commit <sha> upstream.").
LINUX_CIP = "https://gitlab.com/cip-project/cip-kernel/linux-cip"
CIP_COMMIT = LINUX_CIP + "/-/commit/{}"
CIP_TAG = LINUX_CIP + "/-/tags/{}"
MAINLINE_COMMIT = "https://git.kernel.org/linus/{}"

TIMEOUT = 300
RETRY_STATUSES = {409, 429, 500, 502, 503, 504}   # 409 = version busy (branching)
MAX_RETRIES = 6
PAGE_SIZE = 1000
# The bulk status route caps a request at 500 items AND 100KB. A reason here is
# ~500 bytes, up to ~1.6KB for the few 7-commit fixes, so 50 items stays under
# the byte cap even if every item in a batch were one of those.
WRITE_BATCH = 50
UNTRIAGED = {None, "", "NO_STATUS", "NONE", "OPEN", "UNKNOWN"}
KERNEL_COMPONENT_NAMES = {"linux", "linux kernel", "linux_kernel", "kernel"}

MATCH_COLUMNS = ["id", "cve", "component", "current_status", "new_status", "cip_fixed_in",
                 "fix_commits", "cip_commit_urls", "cip_release_url", "mainline_fix_urls", "tracker_url",
                 "reason"]
CSV_COLUMNS = ["id", "cve", "component", "current_status", "decision", "cip_fixed_in",
               "fix_commits", "detail", "result"]


def die(msg):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


class ApiError(Exception):
    pass


# --------------------------------------------------------------------------- #
# CIP kernel-sec tracker
# --------------------------------------------------------------------------- #

def parse_issue(text):
    """Pull the `fixed-by`, `fixed-version` and `ignore` mappings out of one
    kernel-sec issue file.

    The files are canonicalised by the tracker's own cleanup.py: top-level keys
    at column 0, branch keys indented two spaces, values either a flow list
    (`[a, b]`, possibly wrapped onto further-indented lines) or a scalar /
    block scalar. Only those three mappings are needed, so this reads that
    shape directly instead of requiring PyYAML.

    Limitation: YAML anchors/aliases are not resolved. Checked against a full
    YAML parser over all 23,350 files: one file uses them, on a Debian branch.
    On a CIP branch an alias would read as an unparseable tag, so the CVE is
    left unresolved rather than wrongly resolved.
    """
    wanted = {"fixed-by", "fixed-version", "ignore", "introduced-by", "introduced-version"}
    out = {k: {} for k in wanted}
    section = None
    key = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            top = line.split(":", 1)[0].strip()
            section = top if top in wanted else None
            key = None
            continue
        if section is None:
            continue
        m = re.match(r"^  (\S[^:]*):\s?(.*)$", line)
        if m and not line.startswith("   "):
            key = m.group(1).strip().strip("'\"")
            out[section][key] = m.group(2)
        elif key is not None:
            out[section][key] += " " + line.strip()

    def as_list(raw):
        raw = raw.strip()
        if raw.startswith("["):
            raw = raw.strip("[]")
        return [v.strip().strip("'\"") for v in raw.split(",") if v.strip()]

    ignore = {}
    for k, v in out["ignore"].items():
        v = v.strip()
        if v[:1] in ("|", ">"):        # block scalar indicator; text follows it
            v = v[1:].lstrip("+-").strip()
        ignore[k] = v.strip("'\"")
    return {
        "fixed-by": {k: as_list(v) for k, v in out["fixed-by"].items()},
        "fixed-version": {k: as_list(v) for k, v in out["fixed-version"].items()},
        "ignore": ignore,
        "introduced-by": {k: as_list(v) for k, v in out["introduced-by"].items()},
        "introduced-version": {k: as_list(v) for k, v in out["introduced-version"].items()},
    }


def release_number(tag):
    """The CIP release counters in a tag, as a comparable tuple:
    v4.19.325-cip119 -> (119, 0), v4.19.325-cip120-rt42 -> (120, 42),
    v4.19-st3 -> (3, 0). None if there isn't one. On an -rt branch the rt
    counter orders releases that share a cip number."""
    m = re.search(r"-(?:cip|st)(\d+)(?:-rt(\d+))?", tag or "")
    return (int(m.group(1)), int(m.group(2) or 0)) if m else None


def release_kind(tag):
    """'st' for an ST release, 'cip' for a cipN release, plus '-rt' when real-time:
    v4.19.325-cip137-rt51 -> 'cip-rt'. The counters of different kinds are
    unrelated, so a release is only compared against tags of its own kind."""
    m = re.search(r"-(cip|st)\d+(-rt)?\d*", tag or "")
    return (m.group(1) + ("-rt" if m.group(2) else "")) if m else None


def branch_kind(branch):
    """cip/4.19 -> 'cip', cip/4.19-rt -> 'cip-rt', cip/4.19-st -> 'st'."""
    if branch.endswith("-st"):
        return "st"
    return "cip-rt" if branch.endswith("-rt") else "cip"


def branch_problem(release, branch):
    """Why --cip-release can't be checked against --branch, or None if it can.
    The branch must be the release's kernel series, and its releases of the
    same kind: an -rt release may also use its base cip branch, because
    cipN-rtM is built on cipN and so carries every base fix up to cipN
    ((137, 51) >= (119, 0) reads correctly)."""
    series, branch_series = mainline_version(release), mainline_version(branch.split("/", 1)[-1])
    if series is None or series != branch_series:
        return f"--cip-release {release} is not on the kernel series of branch {branch}"
    kinds = (release_kind(release), branch_kind(branch))
    if kinds[0] != kinds[1] and kinds != ("cip-rt", "cip"):
        return (f"--cip-release {release} is a {kinds[0]} release but branch {branch} carries {kinds[1]} "
                "releases; their release numbers can't be compared")
    return None


def tracker_has_branch(issues, branch):
    """Whether any tracker entry records a fix or ignore for the branch. When
    none does, main warns: a typo or unmaintained series would otherwise read
    silently as "no fix" everywhere (a brand-new branch can also have none)."""
    return any(branch in issue[key] for issue in issues.values()
               for key in ("fixed-by", "fixed-version", "ignore"))


def pick_kernel(findings, version=None, component_id=None):
    """Narrow the findings to one kernel component. One --cip-release describes
    one kernel, so resolving two kernel components from it would be wrong:
    components are told apart by ID (two can share a name and version).
    Raises ValueError, listing the components, unless exactly one remains."""
    def comp(f):
        return f.get("component") or {}

    def cid(f):
        return None if comp(f).get("id") is None else str(comp(f)["id"])

    def ident(f):
        c = comp(f)
        return cid(f) or f"{c.get('name', '')} {c.get('version', '')}"

    def listing(fs):
        kernels = {}
        for f in fs:
            kernels.setdefault(ident(f), [comp(f), 0])[1] += 1
        return kernels, "\n".join(
            ("  id " + str(c["id"]) if c.get("id") is not None else "  (no component id)")
            + f": {c.get('name', '')} {c.get('version', '')} ({n} findings)"
            for k, (c, n) in sorted(kernels.items()))

    chosen = findings
    if component_id:
        chosen = [f for f in chosen if cid(f) == component_id.strip()]
    if version:
        chosen = [f for f in chosen if (comp(f).get("version") or "").strip().lower() == version.strip().lower()]
    kernels, _ = listing(chosen)
    if len(kernels) == 1:
        return chosen
    _, everything = listing(findings)
    if not kernels:
        raise ValueError(f"no kernel component matches --component-id/--component-version; found:\n{everything}")
    raise ValueError(f"{len(kernels)} kernel components match:\n{listing(chosen)[1]}")


def mainline_version(tag):
    """v5.1-rc1 -> (5, 1); 4.19-rt -> (4, 19). None if unreadable."""
    m = re.match(r"^v?(\d+)\.(\d+)", tag or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def default_branch(release):
    """v4.19.325-cip137 -> cip/4.19, v4.19.325-cip137-rt51 -> cip/4.19-rt,
    v4.19-st5 -> cip/4.19-st."""
    m = re.match(r"^v?(\d+)\.(\d+)", release)
    if not m:
        die(f"can't read a kernel version from --cip-release {release!r}")
    suffix = {"st": "-st", "cip-rt": "-rt"}.get(release_kind(release), "")
    return f"cip/{m.group(1)}.{m.group(2)}{suffix}"


def evaluate(issue, branch, target):
    """Decide one CVE. Returns (decision, fixed_in, commits, detail).

    decision is one of:
      fixed            CIP fixed it in a release <= target  -> will be resolved
      fixed_later      fixed only in a release newer than target
      fix_unreleased   fix commit recorded for the branch but no release tag yet
      unreadable_tag   a fixed-version tag for the branch has no release number
                       this script can read (reported only)
      ignored_by_cip   CIP marks it as not relevant for the branch (reported only)
      introduced_after_branch  the bug entered mainline after the branch's base
                       version and no backport introduced it (reported only:
                       a NOT_AFFECTED candidate, left for a human to confirm)
      not_fixed        no fix recorded for the branch
      not_tracked      no kernel-sec issue file for this CVE
    """
    if issue is None:
        return "not_tracked", "", "", "No CIP kernel-sec entry for this CVE"
    commits = [c for c in issue["fixed-by"].get(branch, []) if c != "never"]
    tags = issue["fixed-version"].get(branch, [])
    numbers = [release_number(t) for t in tags]
    unreadable = [t for t, n in zip(tags, numbers) if n is None]
    if unreadable:
        return "unreadable_tag", "", " ".join(commits), f"Can't read a release number from {', '.join(unreadable)}"
    if tags:
        # A multi-commit fix lists one tag per commit; it is complete only once
        # the LAST of them has shipped.
        fixed_in = tags[numbers.index(max(numbers))]
        if max(numbers) <= target:
            return "fixed", fixed_in, " ".join(commits), ""
        return "fixed_later", fixed_in, " ".join(commits), f"Fixed in {fixed_in}, newer than this build"
    if commits:
        return "fix_unreleased", "", " ".join(commits), "Fix commit recorded but not yet in a tagged CIP release"
    base = mainline_version(branch.split("/", 1)[-1])
    introduced = [mainline_version(t) for t in issue["introduced-version"].get("mainline", [])]
    backported_in = [b for b in issue["introduced-by"] if b != "mainline"]
    if base and introduced and all(v and v > base for v in introduced) and not backported_in:
        tags = ", ".join(issue["introduced-version"]["mainline"])
        return "introduced_after_branch", "", "", f"Introduced in mainline {tags}, after {base[0]}.{base[1]}"
    note = issue["ignore"].get(branch) or issue["ignore"].get("all")
    if note:
        return "ignored_by_cip", "", "", " ".join(note.split())[:300]
    return "not_fixed", "", "", "No CIP fix recorded for this branch"


def http_get(url, attempts=4, missing_ok=False):
    """GET from GitLab, retrying network errors and 429/5xx with backoff.
    With missing_ok, a 404 returns None instead of stopping the run."""
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(urllib.request.Request(url), timeout=TIMEOUT) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            if e.code == 404 and missing_ok:
                return None
            if e.code not in RETRY_STATUSES or attempt == attempts - 1:
                die(f"HTTP {e.code} for GET {url}")
            wait = retry_after_seconds(e.headers.get("Retry-After"), 2.0 ** (attempt + 1))
        except urllib.error.URLError as e:
            if attempt == attempts - 1:
                die(f"request failed for GET {url}: {e.reason}")
            wait = 2.0 ** (attempt + 1)
        print(f"note: GitLab request failed, retrying in {wait:.0f}s", file=sys.stderr)
        time.sleep(wait)


def commit_on_gitlab(sha):
    """Whether the official cip-kernel-sec project on gitlab.com has this commit."""
    return http_get(f"{GITLAB_API}/repository/commits/{sha}", missing_ok=True) is not None


def load_tracker(ref, local_dir, on_gitlab=commit_on_gitlab):
    """Return (sha, {CVE-ID: issue}). Downloads the issues/ tree at one pinned
    commit, or reads a local checkout when --cip-sec-dir is given."""
    issues = {}
    if local_dir:
        # The proof links in each reason name the tracker commit on gitlab.com,
        # so the checkout's HEAD must be a commit of the official project there
        # (not a fork or local commit), and issues/ must match it: local edits
        # would make the linked commit show different evidence.
        try:
            sha = subprocess.run(["git", "-C", local_dir, "rev-parse", "HEAD"], capture_output=True,
                                 text=True, check=True).stdout.strip()
            dirty = subprocess.run(["git", "-C", local_dir, "status", "--porcelain", "--", "issues"],
                                   capture_output=True, text=True, check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            die(f"--cip-sec-dir {local_dir} must be a git checkout of cip-kernel-sec "
                "(its commit is linked in every reason)")
        if dirty:
            die(f"--cip-sec-dir {local_dir} has local changes under issues/; discard them, "
                "so the linked commit matches the files read")
        if not on_gitlab(sha):
            die(f"--cip-sec-dir {local_dir} is at {sha[:12]}, which the official cip-kernel-sec project on "
                "gitlab.com doesn't have, so the tracker links in each reason would not resolve; "
                "check out a commit from that project")
        idir = os.path.join(local_dir, "issues")
        try:
            for name in os.listdir(idir):
                if name.startswith("CVE-") and name.endswith(".yml"):
                    with open(os.path.join(idir, name), encoding="utf-8") as fh:
                        issues[name[:-4]] = parse_issue(fh.read())
        except OSError as e:
            die(f"can't read the tracker's issue files in {idir}: {e}")
        if not issues:
            die(f"no CVE-*.yml issue files in {idir}")
        return sha, issues

    sha = json.loads(http_get(f"{GITLAB_API}/repository/commits/{urllib.parse.quote(ref, safe='')}"))["id"]
    blob = http_get(f"{GITLAB_API}/repository/archive.tar.gz?sha={sha}&path=issues")
    # Read members in memory: nothing from the archive touches the filesystem.
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
        for member in tar:
            name = member.name.rsplit("/", 1)[-1]
            if member.isfile() and name.startswith("CVE-") and name.endswith(".yml"):
                issues[name[:-4]] = parse_issue(tar.extractfile(member).read().decode("utf-8"))
    if not issues:
        die("downloaded the CIP kernel-sec tracker but found no issue files")
    return sha, issues


# --------------------------------------------------------------------------- #
# Finite State API
# --------------------------------------------------------------------------- #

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

    def request(self, method, path, params=None, body=None):
        url = self.base + path + ("?" + urllib.parse.urlencode(params) if params else "")
        data = json.dumps(body).encode("utf-8") if body is not None else None
        for attempt in range(MAX_RETRIES + 1):
            req = urllib.request.Request(url, data=data, method=method)
            req.add_header("X-Authorization", self.token)
            req.add_header("Accept", "application/json")
            if data is not None:
                req.add_header("Content-Type", "application/json")
            try:
                with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                    raw = resp.read()
                    return json.loads(raw) if raw else None
            except urllib.error.HTTPError as e:
                detail = e.read().decode("utf-8", "replace")[:1000]
                if e.code in RETRY_STATUSES and attempt < MAX_RETRIES:
                    wait = retry_after_seconds(e.headers.get("Retry-After"), min(2.0 ** attempt, 30.0))
                    print(f"note: HTTP {e.code} on {method} {path}, retrying in {wait:.0f}s", file=sys.stderr)
                    time.sleep(wait)
                    continue
                raise ApiError(f"HTTP {e.code} for {method} {url}\n{detail}")
            except urllib.error.URLError as e:
                raise ApiError(f"request failed for {method} {url}: {e.reason}")
        raise ApiError(f"gave up on {method} {url}")

    def kernel_findings(self, pvid, names):
        """Every CVE finding in the version whose component is the kernel.
        Component names are matched here, not in the API filter, so a name
        such as `kernel` is found as well as `linux`."""
        params = {
            "filter": f"projectVersion=={pvid};category==CVE",
            "excluded": "false",
            "includeComments": "false",
            "includeAdditionalDetails": "false",
            "limit": PAGE_SIZE,
        }
        offset = 0
        while True:
            page = self.request("GET", "/findings", dict(params, offset=offset))
            if isinstance(page, dict):
                page = page.get("items") or page.get("data")
            page = page or []
            for f in page:
                comp = (f.get("component") or {}).get("name") or ""
                if comp.strip().lower() in names:
                    yield f
            if len(page) < PAGE_SIZE:
                return
            offset += PAGE_SIZE

    def bulk_status(self, pvid, items):
        """PUT one batch and return {finding id: result} for each item. Each item
        names a finding by its unique id, so a CVE shared with another component
        is never touched. The route answers 200 for a partly applied batch, so
        the per-item results are what say whether each write landed."""
        resp = self.request("PUT", f"/findings/{pvid}/status/bulk", body={"findings": items})
        results = {str(r.get("findingId")): r for r in (resp or {}).get("results", [])}
        out = {}
        for item in items:
            r = results.get(str(item["findingId"]))
            if r is None:
                out[item["findingId"]] = "failed: no result returned for this finding"
            elif r.get("success"):
                out[item["findingId"]] = f"set to {item['status']}"
            else:
                out[item["findingId"]] = f"failed: {r.get('error') or 'unknown error'}"
        return out


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

def parse_args(argv):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--project-version-id", help="Project version to triage")
    p.add_argument("--cip-release", help="The CIP release the device runs, e.g. v4.19.325-cip137")
    p.add_argument("--branch", help="kernel-sec branch name (default: from --cip-release, e.g. cip/4.19)")
    p.add_argument("--status", default="RESOLVED", choices=["RESOLVED", "RESOLVED_WITH_PEDIGREE"],
                   help="VEX status to set on fixed CVEs (default RESOLVED)")
    p.add_argument("--component-name", action="append",
                   help="Kernel component name, case-insensitive; repeatable "
                        f"(default: {', '.join(sorted(KERNEL_COMPONENT_NAMES))})")
    p.add_argument("--component-id",
                   help="Only this kernel component (its ID, as listed when there is more than one). "
                        "Required when the project version holds more than one kernel component")
    p.add_argument("--component-version",
                   help="Only the kernel component at this version, when that picks out exactly one")
    p.add_argument("--overwrite", action="store_true",
                   help="Also update findings that already have a VEX status (default: skip them)")
    p.add_argument("--ref", default="master", help="kernel-sec git ref to download (default master)")
    p.add_argument("--cip-sec-dir", help="Use a local cip-kernel-sec checkout instead of downloading")
    p.add_argument("--csv", help="Decision report path (default cip-triage-<version id>.csv)")
    p.add_argument("--export-matches", metavar="PATH",
                   help="Also write a CSV of only the findings that match (would be / were resolved)")
    p.add_argument("--apply", action="store_true", help="Write the statuses (default: dry run)")
    p.add_argument("--domain", default=os.environ.get("FINITE_STATE_DOMAIN") or "app.finitestate.io",
                   help="Finite State domain (default app.finitestate.io)")
    p.add_argument("--token", default=os.environ.get("FS_TOKEN") or os.environ.get("FINITE_STATE_AUTH_TOKEN"))
    p.add_argument("--self-check", action="store_true", help="Run the built-in tests and exit")
    args = p.parse_args(argv)
    if args.self_check:
        return args
    for flag in ("project_version_id", "cip_release", "token"):
        if not getattr(args, flag):
            die(f"--{flag.replace('_', '-')} is required (the token may come from FS_TOKEN)")
    return args


def main(argv=None):
    args = parse_args(argv if argv is not None else sys.argv[1:])
    if args.self_check:
        self_check()
        return

    target = release_number(args.cip_release)
    if target is None:
        die(f"--cip-release {args.cip_release!r} has no cipN/stN release number")
    branch = args.branch or default_branch(args.cip_release)
    problem = branch_problem(args.cip_release, branch)
    if problem:
        die(problem)
    names = {n.strip().lower() for n in (args.component_name or KERNEL_COMPONENT_NAMES)}

    sha, issues = load_tracker(args.ref, args.cip_sec_dir)
    print(f"CIP kernel-sec: {len(issues)} CVE entries at {sha}")
    if not tracker_has_branch(issues, branch):
        print(f"warning: no CIP kernel-sec entry records a fix or ignore for branch {branch}. Check --branch "
              "and --cip-release; if the branch is right, every CVE will read as not_fixed.", file=sys.stderr)
    print(f"Branch {branch}, this build is {args.cip_release}")

    client = Client(args.domain, args.token)
    try:
        findings = list(client.kernel_findings(args.project_version_id, names))
    except ApiError as e:
        die(str(e))
    out = args.csv or f"cip-triage-{args.project_version_id}.csv"
    if not findings:
        for path, columns in ((out, CSV_COLUMNS), (args.export_matches, MATCH_COLUMNS)):
            if path:
                with open(path, "w", newline="", encoding="utf-8") as fh:
                    csv.DictWriter(fh, fieldnames=columns).writeheader()
        print(f"No open CVE findings on a component named {sorted(names)} in {args.project_version_id}. "
              "Nothing to do. (Check --component-name if the kernel component has another name.)")
        return
    try:
        findings = pick_kernel(findings, args.component_version, args.component_id)
    except ValueError as e:
        die(f"{e}\nChoose the component that runs {args.cip_release} with --component-id "
            "(or --component-version, for a component listed without an id).")

    rows, to_write, matches, counts = [], [], [], {}
    for f in findings:
        cve = f.get("findingId") or ""
        status = f.get("status")
        decision, fixed_in, commits, detail = evaluate(issues.get(cve), branch, target)
        if decision == "fixed" and status not in UNTRIAGED and not args.overwrite:
            decision, detail = "already_triaged", f"Already {status}; rerun with --overwrite to replace"
        counts[decision] = counts.get(decision, 0) + 1
        comp = f.get("component") or {}
        rows.append({"id": f.get("id"), "cve": cve,
                     "component": f"{comp.get('name', '')} {comp.get('version', '')}".strip(),
                     "current_status": status or "", "decision": decision, "cip_fixed_in": fixed_in,
                     "fix_commits": commits, "detail": detail, "result": ""})
        if decision == "fixed":
            proof = {
                "cip_commit_urls": " ".join(CIP_COMMIT.format(c) for c in commits.split()),
                "cip_release_url": CIP_TAG.format(fixed_in),
                "mainline_fix_urls": " ".join(MAINLINE_COMMIT.format(c)
                                              for c in issues[cve]["fixed-by"].get("mainline", [])),
                "tracker_url": TRACKER_BLOB.format(sha=sha, cve=cve),
            }
            upstream = f" (upstream fix {proof['mainline_fix_urls']})" if proof["mainline_fix_urls"] else ""
            reason = (f"Fixed by CIP backport in {fixed_in} ({branch}); this build runs {args.cip_release}. "
                      f"CIP fix: {proof['cip_commit_urls'] or 'n/a'}{upstream}. "
                      f"Release: {proof['cip_release_url']}. Source: CIP kernel-sec {proof['tracker_url']}")
            to_write.append({"findingId": f["id"], "status": args.status, "reason": reason})
            matches.append({**rows[-1], **proof, "new_status": args.status, "reason": reason})

    def write_report():
        with open(out, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
            writer.writeheader()
            writer.writerows(sorted(rows, key=lambda r: (r["decision"], r["cve"])))

    write_report()
    print(f"\n{len(findings)} kernel CVE findings:")
    for decision in sorted(counts, key=lambda d: -counts[d]):
        print(f"  {decision:16} {counts[decision]}")
    print(f"Report: {out}")
    if args.export_matches:
        with open(args.export_matches, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=MATCH_COLUMNS, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(sorted(matches, key=lambda r: r["cve"]))
        print(f"Matches: {args.export_matches} ({len(matches)} findings)")

    if not args.apply:
        print(f"\nDry run: {len(to_write)} findings would be set to {args.status}. Rerun with --apply to write.")
        return
    # Every batch is attempted, and every finding's outcome goes into the
    # report's result column, so a partial run shows exactly what was written.
    results = apply_batches(client, args.project_version_id, to_write)
    for r in rows:
        if r["id"] in results:
            r["result"] = results[r["id"]]
    write_report()
    failed = sum(1 for v in results.values() if not v.startswith("set to"))
    print(f"Done: {len(to_write) - failed} of {len(to_write)} findings set to {args.status}. Results in {out}")
    if failed:
        die(f"{failed} updates failed; see the result column in {out}, then rerun to retry them")


def apply_batches(client, pvid, to_write):
    """Write in batches; return {finding id: result}. A failed batch is
    recorded against each of its findings and the next batch still runs."""
    results = {}
    for i in range(0, len(to_write), WRITE_BATCH):
        batch = to_write[i:i + WRITE_BATCH]
        try:
            got = client.bulk_status(pvid, batch)
        except ApiError as e:
            reason = "failed: " + str(e).splitlines()[0]
            got = {item["findingId"]: reason for item in batch}
        results.update(got)
        failed = sum(1 for v in got.values() if not v.startswith("set to"))
        done = min(i + WRITE_BATCH, len(to_write))
        print(f"  batch {done}/{len(to_write)}: {len(batch) - failed} written"
              + (f", {failed} FAILED" if failed else ""))
    return results


def self_check():
    sample = """description: 'net: sched: example'
comments:
  cip/cip-kernel-sec: |-
    Fixed in v6.14-rc1.
fixed-by:
  cip/4.19: [010df7e345cc0b7b6c7e933672ab197911b0c559]
  cip/4.19-st: [aaaa, bbbb,
    cccc]
  mainline: [bc50835e83f60f56e9bec2b392fb5544f250fb6f]
fixed-version:
  cip/4.19: [v4.19.325-cip119]
  cip/4.19-rt: [v4.19.325-cip120-rt42]
  cip/4.19-st: [v4.19-st3, v4.19-st5]
ignore:
  cip/4.4: |-
    Driver not used by CIP
    members.
"""
    issue = parse_issue(sample)
    assert issue["fixed-by"]["cip/4.19"] == ["010df7e345cc0b7b6c7e933672ab197911b0c559"]
    assert issue["fixed-by"]["cip/4.19-st"] == ["aaaa", "bbbb", "cccc"], issue["fixed-by"]
    assert issue["fixed-version"]["cip/4.19-rt"] == ["v4.19.325-cip120-rt42"]
    assert "cip/cip-kernel-sec" not in issue["fixed-by"]           # comments section ignored
    assert issue["ignore"]["cip/4.4"].startswith("Driver not used")

    assert release_number("v4.19.325-cip119") == (119, 0)
    assert release_number("v4.19.325-cip120-rt42") == (120, 42)
    assert release_number("v4.19-st3") == (3, 0)
    assert release_number("v4.19.325") is None
    assert default_branch("v4.19.325-cip137") == "cip/4.19"
    assert default_branch("4.19.325-cip137-rt51") == "cip/4.19-rt"
    assert default_branch("v4.19-st5") == "cip/4.19-st"
    assert release_kind("v4.19.325-cip137") == branch_kind("cip/4.19") == "cip"
    assert release_kind("v4.19.325-cip137-rt51") == branch_kind("cip/4.19-rt") == "cip-rt"
    assert release_kind("v4.19-st5") == branch_kind("cip/4.19-st") == "st"
    assert branch_problem("v4.19.325-cip137", "cip/4.19") is None
    assert branch_problem("v4.19.325-cip137", "cip/4.19-st")              # cipN vs stN counters
    assert branch_problem("v4.19-st5", "cip/4.19")
    assert branch_problem("v4.19.325-cip137-rt51", "cip/4.19") is None    # rt carries base fixes
    assert branch_problem("v4.19.325-cip137-rt51", "cip/4.19-rt") is None
    assert branch_problem("v4.19.325-cip137", "cip/4.19-rt")
    assert branch_problem("v4.19.325-cip137-rt51", "cip/5.10")            # another kernel series
    assert branch_problem("v4.19.325-cip137", "cip/5.10")
    assert evaluate(issue, "cip/4.19", (137, 51))[0] == "fixed"        # rt build, base branch tag cip119

    # Kernel selection: components are told apart by ID, even with equal name and version.
    def kf(cid, name="linux", version="4.19.325"):
        return {"id": f"f-{cid}", "component": {"id": cid, "name": name, "version": version}}
    one = [kf("k1"), kf("k1")]
    assert pick_kernel(one) == one
    twins = [kf("k1"), kf("k2")]
    for bad in ((twins,), (twins, "4.19.325")):                       # same version: still ambiguous
        try:
            pick_kernel(*bad)
            raise AssertionError("ambiguous kernels accepted")
        except ValueError as e:
            assert "id k1" in str(e) and "id k2" in str(e)
    assert pick_kernel(twins, component_id="k2") == [twins[1]]
    numeric = [{"component": {"id": 7, "name": "linux"}}, {"component": {"id": 8, "name": "linux"}}]
    assert pick_kernel(numeric, component_id="8") == [numeric[1]]   # ids compared as text
    no_ids = [kf(None), kf(None, version="5.10.1")]
    try:
        pick_kernel(no_ids, component_id="None")                    # a missing id never matches
        raise AssertionError("missing component id matched")
    except ValueError as e:
        assert "(no component id): linux 4.19.325" in str(e) and "id None" not in str(e)
    assert pick_kernel(no_ids, "5.10.1") == [no_ids[1]]
    assert pick_kernel([kf("k1"), kf("k2", version="5.10.1")], "5.10.1") == [kf("k2", version="5.10.1")]
    try:
        pick_kernel(twins, component_id="nope")
        raise AssertionError("unmatched --component-id accepted")
    except ValueError as e:
        assert "found:" in str(e) and "id k1" in str(e)

    # --cip-sec-dir must be a clean git checkout with issue files.
    with tempfile.TemporaryDirectory() as tmp:
        def refused(path, on_gitlab=lambda sha: True):
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    load_tracker("master", path, on_gitlab)
            except SystemExit:
                return True
            return False
        assert refused(tmp)                                              # not a git checkout
        git = ["git", "-C", tmp, "-c", "user.email=t@example.test", "-c", "user.name=t"]
        try:
            subprocess.run(git + ["init", "-q"], check=True, capture_output=True)
        except (OSError, subprocess.CalledProcessError):
            print("note: git unavailable, --cip-sec-dir checks skipped")
        else:
            os.mkdir(os.path.join(tmp, "issues"))
            with open(os.path.join(tmp, "issues", "CVE-2020-0001.yml"), "w", encoding="utf-8") as fh:
                fh.write(sample)
            subprocess.run(git + ["add", "-A"], check=True, capture_output=True)
            subprocess.run(git + ["commit", "-qm", "t"], check=True, capture_output=True)
            assert refused(tmp, on_gitlab=lambda sha: False)             # commit gitlab.com doesn't have
            asked = []
            sha, loaded = load_tracker("master", tmp, on_gitlab=lambda c: asked.append(c) or True)
            assert asked == [sha]                                        # the HEAD commit is what's checked
            assert len(sha) == 40 and loaded["CVE-2020-0001"]["fixed-version"]["cip/4.19"] == ["v4.19.325-cip119"]
            with open(os.path.join(tmp, "issues", "CVE-2020-0001.yml"), "a", encoding="utf-8") as fh:
                fh.write("\n# edited\n")
            assert refused(tmp)                                          # local edits under issues/

    assert tracker_has_branch({"CVE-1": issue}, "cip/4.19-st")
    assert tracker_has_branch({"CVE-1": issue}, "cip/4.4")            # mentioned only under ignore
    assert not tracker_has_branch({"CVE-1": issue}, "cip/4.19.325")    # typo'd branch
    assert evaluate(issue, "cip/4.19", (137, 0))[0] == "fixed"
    assert evaluate(issue, "cip/4.19", (119, 0))[0] == "fixed"        # fixed in exactly this release
    assert evaluate(issue, "cip/4.19", (118, 0))[0] == "fixed_later"
    assert evaluate(issue, "cip/4.19-st", (4, 0))[0] == "fixed_later"  # needs the LAST tag (st5)
    assert evaluate(issue, "cip/4.19-st", (5, 0))[1] == "v4.19-st5"
    assert evaluate(issue, "cip/4.19-rt", (120, 42))[0] == "fixed"
    assert evaluate(issue, "cip/4.19-rt", (120, 41))[0] == "fixed_later"  # same cip number, older rt
    assert evaluate(issue, "cip/4.19-rt", (121, 1))[0] == "fixed"
    assert evaluate(issue, "cip/4.4", (99, 0))[0] == "ignored_by_cip"
    assert evaluate(issue, "cip/5.10", (99, 0))[0] == "not_fixed"
    assert evaluate(None, "cip/4.19", (137, 0))[0] == "not_tracked"
    unreleased = parse_issue("fixed-by:\n  cip/6.1: [deadbeef]\n")
    assert evaluate(unreleased, "cip/6.1", (50, 0))[0] == "fix_unreleased"
    odd = parse_issue("fixed-by:\n  cip/6.1: [deadbeef]\nfixed-version:\n  cip/6.1: [v6.1.5-cip3, '*alias']\n")
    assert evaluate(odd, "cip/6.1", (50, 0))[0] == "unreadable_tag"
    never = parse_issue("fixed-by:\n  cip/6.1: [never]\n")
    assert evaluate(never, "cip/6.1", (50, 0))[0] == "not_fixed"
    late = parse_issue("introduced-version:\n  mainline: [v5.1-rc1]\n")
    assert evaluate(late, "cip/4.19", (137, 0))[0] == "introduced_after_branch"
    assert evaluate(late, "cip/5.10", (99, 0))[0] == "not_fixed"
    backport = parse_issue("introduced-by:\n  mainline: [aa]\n  cip/4.19: [bb]\n"
                           "introduced-version:\n  mainline: [v5.1-rc1]\n")
    assert evaluate(backport, "cip/4.19", (137, 0))[0] == "not_fixed"   # bug backported into the branch
    early = parse_issue("introduced-version:\n  mainline: [v4.19-rc1]\n")
    assert evaluate(early, "cip/4.19", (1, 0))[0] == "not_fixed"

    # Writes: per-item results, a partly applied batch, and a failed batch.
    class FakeClient(Client):
        def __init__(self):
            super().__init__("example.test", "t")
            self.calls = 0

        def request(self, method, path, params=None, body=None):
            self.calls += 1
            ids = [i["findingId"] for i in body["findings"]]
            if self.calls == 2:
                raise ApiError("HTTP 500 for PUT ...\nbody")
            return {"results": [{"findingId": ids[0], "success": True},
                                {"findingId": ids[1], "success": False, "error": "not found"}]}

    items = [{"findingId": f"f{n}", "status": "RESOLVED"} for n in range(WRITE_BATCH + 3)]
    with contextlib.redirect_stdout(io.StringIO()):
        got = apply_batches(FakeClient(), "pv", items)
    assert len(got) == len(items)
    assert got["f0"] == "set to RESOLVED"
    assert got["f1"] == "failed: not found"
    assert got["f2"] == "failed: no result returned for this finding"
    assert got[f"f{WRITE_BATCH}"] == "failed: HTTP 500 for PUT ..."   # second batch failed, still recorded

    class EchoClient(Client):                                       # echoes the id as a number
        def request(self, method, path, params=None, body=None):
            return {"results": [{"findingId": int(i["findingId"]), "success": True} for i in body["findings"]]}
    assert EchoClient("example.test", "t").bulk_status("pv", [{"findingId": "123", "status": "RESOLVED"}]) == \
        {"123": "set to RESOLVED"}
    print("self-check passed")


if __name__ == "__main__":
    main()
