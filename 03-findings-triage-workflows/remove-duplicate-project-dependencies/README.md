# Remove duplicate project dependencies

Removes older versions of the same child project from a parent project version's project dependencies, keeping one version of each child.

## Why

A CI pipeline that attaches each new build of a child project to a parent version, without removing the build it attached last time, leaves the parent depending on many versions of the same child. Every attached version adds its components and findings to the parent, which makes the parent's pages slow, and can make them fail to load.

The platform warns about this on the version page ("Multiple versions of the same project are attached"), but removing the extra versions one at a time in the Project Dependencies view is slow when there are dozens. This script does it in one pass.

## What counts as a duplicate

The same rule the platform's warning uses: a **child project attached to the parent version at two or more different versions**. Children are matched by project ID, not by name, so two different projects that share a name are never merged. A child attached twice at the *same* version is not a duplicate and is left alone.

## Which version is kept

By default, the **newest** version in each group: the child version with the latest **creation time** on the platform (the `created` time of the version itself, not the time it was attached to the parent). Version names are not compared, because CI names such as `15.0.0-8638b0b` carry a commit hash, not an order. If two versions were created at the same moment, the one with the higher version ID is kept, so reruns choose the same one.

To keep a different version, pass `--keep <child version id>` (repeatable; give two IDs from the same group to keep both). The child version IDs are in the dry-run output and the CSV.

Every project dependency that points at any other version of that child is removed. Removing a project dependency deletes only the link from the parent version to that child version: the child project, its versions, their components and findings are not changed, and you can attach a version again later.

## Requirements

Python 3.9 or newer, standard library only. Needs network access to your Finite State domain, and an API token for a user who can edit the parent version (viewing it is enough for a dry run).

```bash
export FS_TOKEN=<your api token>
```

The domain defaults to `app.finitestate.io`. Pass `--domain` (or set `FINITE_STATE_DOMAIN`) only if your organization is hosted elsewhere. The first line of the output names the domain it used.

## Usage

```bash
# Dry run (default): prints every group and writes duplicate-dependencies-<version id>.csv
python3 remove_duplicate_dependencies.py --version-id <parent version id>

# Same, for the latest version on the project's default branch
python3 remove_duplicate_dependencies.py --project-id <parent project id>

# Remove them
python3 remove_duplicate_dependencies.py --version-id <parent version id> --apply
```

Both IDs are in the version's URL: `https://app.finitestate.io/projects/<project id>/versions/<version id>/...`.

Run the dry run first and check the CSV. To try `--apply` on a single child before the rest, add `--only-child <child project id>`.

| Option | Default | Purpose |
|---|---|---|
| `--version-id` | | parent project version to clean up |
| `--project-id` | | parent project; without `--version-id`, uses the latest version on its default branch |
| `--keep CHILD_VERSION_ID` | newest in each group | keep this child version instead; repeatable |
| `--only-child CHILD_PROJECT_ID` | every group | only clean up this child's group; repeatable |
| `--csv` | `duplicate-dependencies-<version id>.csv` | report path |
| `--apply` | off | remove the dependencies (default: dry run) |
| `--domain` | `app.finitestate.io` | Finite State domain |
| `--token` | `FS_TOKEN` | API token (also reads `FINITE_STATE_AUTH_TOKEN`) |
| `--self-check` | | run the built-in tests and exit |

## The report

One row per project dependency in a duplicate group, newest first within each group:

| Column | Meaning |
|---|---|
| `decision` | `keep`, `remove`, or `skip` (group left alone, see below) |
| `child_project_id`, `child_project_name` | the child project |
| `child_version_id`, `child_version_name`, `child_version_created` | the child version this dependency points at, and when it was created |
| `dependency_id` | the project dependency itself (what `--apply` removes) |
| `relationship_type`, `attached_at`, `attached_by` | the dependency's relationship type, and when and by whom it was attached |
| `carry_forward` | whether the platform copies this dependency into the parent's next version (`true`/`false`) |
| `reason` | why it is kept or removed |
| `result` | after `--apply`: `removed`, `already gone`, or `failed: <error>` |

With `--apply`, the CSV is rewritten with the `result` of each removal, and the script reads the parent's dependencies again and reports how many children are still attached at more than one version.

## Limitations

- A group is **skipped** (nothing removed) when the creation time of one of its versions can't be read. The usual cause is a token that can't view the child project (HTTP 403, missing `VIEW_PROJECT`): the script lists those child projects together in one warning. Give the token's user access to them, or pass `--keep` with the child version to keep in each (the CSV lists the versions).
- "Newest" means most recently created. If your pipeline creates versions out of order (for example, rebuilding an old release), check the dry run, and use `--keep` where the newest-created version is not the one you want.
- It fixes the parent version you name. Other versions of the parent, and the pipeline that attaches new builds, are unchanged; rerun after builds, or change the pipeline to remove the previous version when it attaches a new one.
- Removals run one at a time, retrying when the parent version is busy (HTTP 409, for example while it is being branched) or rate-limited. A failed removal is reported in the CSV and does not stop the rest; the script exits non-zero if any failed.
