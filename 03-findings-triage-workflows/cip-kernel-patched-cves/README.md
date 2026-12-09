# Resolve CIP-patched kernel CVEs

Sets the VEX status of Linux kernel CVE findings that the Civil Infrastructure Platform (CIP) project has already fixed in your CIP kernel release.

## Why

CIP kernels such as `4.19.325-cip137` keep the upstream version number while CIP backports security fixes into each `cipN` release. Vulnerability matching sees only the upstream version (`4.19.325`), so a CVE that CIP fixed in `cip119` still shows as open on a `cip137` kernel. For a branch like 4.19, whose last upstream release was in December 2024, that is thousands of findings.

CIP publishes the fix status of every kernel CVE, per CIP branch, in its public [kernel-sec tracker](https://gitlab.com/cip-project/cip-kernel/cip-kernel-sec). Each `issues/CVE-*.yml` file lists the release that fixed it on each branch:

```yaml
fixed-by:
  cip/4.19: [010df7e345cc0b7b6c7e933672ab197911b0c559]
fixed-version:
  cip/4.19: [v4.19.325-cip119]
```

This script downloads the tracker (pinned to one commit), compares each kernel CVE finding against your release, and resolves the ones CIP fixed at or before it. Each resolved finding gets a reason that carries its own proof: the CIP backport commit and release tag in CIP's kernel repo (linux-cip), the upstream fix the backport cites, and the tracker file at the pinned commit:

> Fixed by CIP backport in v4.19.13-cip1 (cip/4.19); this build runs v4.19.325-cip137. CIP fix: https://gitlab.com/cip-project/cip-kernel/linux-cip/-/commit/20965de7f47207394ffe03d70a4806f5e1cfcd7f (upstream fix https://git.kernel.org/linus/01310bb7c9c98752cc763b36532fab028e0f8f81). Release: https://gitlab.com/cip-project/cip-kernel/linux-cip/-/tags/v4.19.13-cip1. Source: CIP kernel-sec https://gitlab.com/cip-project/cip-kernel/cip-kernel-sec/-/blob/<sha>/issues/CVE-2018-16871.yml

The CIP commit's message names the upstream commit it backports (`commit <sha> upstream.`), so a reviewer can follow CVE → upstream fix → CIP backport → CIP release.

## Requirements

Python 3.9 or newer, standard library only. Needs network access to gitlab.com and your Finite State domain.

```bash
export FS_TOKEN=<your api token>
```

The domain defaults to `app.finitestate.io`. Set `FINITE_STATE_DOMAIN` or pass `--domain` only if your organization is hosted elsewhere.

## Usage

```bash
# Dry run (default): prints a summary and writes cip-triage-<version id>.csv
python3 mark_cip_fixed.py --project-version-id <id> --cip-release v4.19.325-cip137

# Write the statuses
python3 mark_cip_fixed.py --project-version-id <id> --cip-release v4.19.325-cip137 --apply
```

`--cip-release` is the CIP tag your kernel was built from. The kernel banner shows it: `4.19.325-cip137-st21` is `v4.19.325-cip137` (the cip137 tree carries both the `-cip137` and `-st21` version suffixes). A real-time kernel (`-cip137-rt51`) maps to the `cip/4.19-rt` branch and an ST release (`v4.19-st5`) to `cip/4.19-st` automatically. On the `-rt` branch the rt counter is compared too, so a fix in `cip137-rt52` is not applied to a `cip137-rt51` build. The script refuses a `--branch` on another kernel series, or one whose releases are of a different kind from `--cip-release` (for example a `cipN` release with `cip/4.19-st`), because their release numbers are unrelated. An `-rt` release may be checked against its base branch (`--branch cip/4.19`), since `cipN-rtM` is built on `cipN` and carries every base-branch fix up to it.

| Option | Default | Purpose |
|---|---|---|
| `--branch` | from `--cip-release` | kernel-sec branch, e.g. `cip/4.19`, `cip/5.10-rt` |
| `--status` | `RESOLVED` | or `RESOLVED_WITH_PEDIGREE` (CycloneDX: fixed, with commit history as evidence) |
| `--component-name` | `linux`, `linux kernel`, `linux_kernel`, `kernel` | kernel component name(s), case-insensitive, repeatable |
| `--component-id` | | only this kernel component. Required when the project version holds more than one kernel component: the script stops and lists them with their IDs, because one `--cip-release` describes one kernel |
| `--component-version` | | only the kernel component at this version, when that picks out exactly one |
| `--overwrite` | off | also update findings that already have a VEX status (`OPEN` and `UNKNOWN` count as no status) |
| `--ref` | `master` | tracker git ref to use |
| `--cip-sec-dir` | download | use a local git checkout of the tracker instead; its commit is the one linked in each reason, so its HEAD must be a commit of the official cip-kernel-sec project (checked against gitlab.com) with no local changes under `issues/` |
| `--csv` | `cip-triage-<id>.csv` | decision report path |
| `--export-matches PATH` | off | also write a CSV of only the matching findings (finding ID, CVE, CIP release that fixed it, and proof links: `cip_commit_urls`, `cip_release_url`, `mainline_fix_urls`, `tracker_url`, plus the reason that will be written) |
| `--self-check` | | run the built-in tests and exit |

## What it decides

Every kernel CVE finding gets one decision in the CSV. Only `fixed` is written.

| Decision | Meaning |
|---|---|
| `fixed` | CIP fixed it in a release at or before yours. **Resolved.** |
| `fixed_later` | Fixed only in a newer CIP release: upgrading fixes it |
| `fix_unreleased` | A fix commit is recorded but not yet in a tagged release |
| `unreadable_tag` | The tracker lists a release tag for the branch that has no release number the script can read; check it by hand |
| `introduced_after_branch` | The bug entered mainline after your branch's base version (e.g. 5.1 for a 4.19 kernel) and no backport brought it in. A candidate for `NOT_AFFECTED`; review before marking |
| `ignored_by_cip` | CIP marks it as not relevant to the branch; the reason is in the CSV. Not proof for your kernel configuration |
| `not_fixed` | CIP has no fix for the branch: genuinely open |
| `not_tracked` | No tracker entry for this CVE |
| `already_triaged` | Would be resolved, but the finding already has a status other than `OPEN` or `UNKNOWN` (use `--overwrite`) |

Findings are updated by their unique finding ID, so a CVE that also affects another component is never touched. Writes go through the bulk status endpoint in batches of 50, retrying on 409/429/5xx. With `--apply`, every batch is attempted and the CSV's `result` column records each finding's outcome (`set to RESOLVED`, or `failed: <reason>`); the script exits 1 if any failed. A rerun retries only the failures, because findings already resolved are skipped as `already_triaged`.

## Limitations

- Only the CIP release number is compared. The answer is only as current as the tracker, which CIP updates continuously; rerun after new CIP releases or tracker updates.
- `ignored_by_cip` and `introduced_after_branch` are reported, never written: they depend on your kernel configuration and should be confirmed by someone who knows the build.
- Only `--project-version-id` is supported; take the ID from the version's URL.
- A kernel carrying both counters, such as `4.19.325-cip137-st21`, is checked against `cip/4.19` only. A CVE that CIP recorded as fixed only on the `cip/4.19-st` branch is reported `not_fixed` and left open: never wrongly resolved, but not resolved either.
