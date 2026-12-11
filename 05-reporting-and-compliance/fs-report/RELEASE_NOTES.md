# Release Notes

## Version 2.3.2 (December 2026)

### AI guidance moves to Claude Sonnet 5.5

On Anthropic, both AI tiers now default to `claude-sonnet-5-5`: summaries,
`--ai-analysis` and the per-finding / per-component guidance. Before, they
were Claude Opus 4.6 for summaries and Claude Sonnet 4.6 for bulk guidance.
OpenAI, Copilot and Gemini defaults are unchanged, and `--ai-model-high` /
`--ai-model-low` still override either tier.

- **Thinking effort per tier.** Sonnet 5.5 thinks before it answers, and
  thinking shares each call's token budget. Summary calls now ask for
  `medium` effort and bulk calls for `low`, which keeps short guidance inside
  its budget. Effort is sent only to models that accept it (Sonnet 4.6 and
  later, Opus 4.5 and later, Haiku 5.5); older models such as Haiku 4.5 or
  Sonnet 4.5 get the API default. If the API rejects the effort setting, the
  call is repeated once without it, and that model gets no effort for the
  rest of the run.
- **Declined requests.** When the model declines a request, that piece of
  guidance is reported as unavailable. Partial text is no longer parsed or
  cached as guidance.
- **One-time cache regeneration.** AI results are cached by model and effort,
  so the first `--ai` run after upgrading regenerates every cached Anthropic
  result, at the usual API cost. Later runs use the cache as before.

### Thinking effort overrides

```bash
fs-report run --recipe "Triage Prioritization" --project "Router FW" \
  --ai --ai-depth full --ai-effort-low medium
```

`--ai-effort-high` (summaries) and `--ai-effort-low` (per-finding and
per-component guidance), or the `ai_effort_high` / `ai_effort_low` keys in
`config.yaml`, take `low`, `medium`, `high`, `xhigh`, `max`, or `off`. `off`
sends no effort setting, for a proxy or gateway that rejects it; a bare `off`
in `config.yaml` (which YAML reads as `false`) means the same. Higher effort
reasons more but runs slower and costs more. Overrides apply only on
Anthropic, and only to models that accept effort.

- An invalid level stops an `--ai` run with exit code 1. Without `--ai` it is
  ignored with a warning.
- The effort is part of the AI cache key, so changing it regenerates the
  affected results. Runs that send no effort (other providers, older models,
  `off`) keep their existing cache.
- `fs-report config show` lists both keys as a run will read them.

## Version 2.3.1 (December 2026)

### SBOM Export: match-evidence files and the image hash

```bash
fs-report run --recipe "SBOM Export" --project "Router FW" --sbom-file-evidence
```

- **`--sbom-file-evidence`** (off by default; web UI: *Include match-evidence
  files*) records the firmware files each component was matched in, with each
  file's SHA-256 where the platform has one (a file without one is listed by
  path only): CycloneDX `evidence.occurrences`
  (JSON, XML, protobuf) or `finitestate:evidence_file` annotations (SPDX 2.3
  and 3.0). A file's hash is never written as the component's own hash: a
  library can be statically linked inside a larger binary. Paths are neither
  collapsed nor capped (unlike CVE Component Evidence, which collapses paths
  inside an archive to the archive), so each file keeps its own hash: on one
  487-component OpenWrt image the export gained 2,503 file entries, 23 of them
  with a SHA-256.
- It costs one or two API calls per component, not counting retries (two when
  the first route fails and a fallback route is tried), 5 components at a time
  (`FS_REPORT_EVIDENCE_WORKERS`). With `--request-delay` above its 0.5 s
  default, or once a parallel list fetch earlier in the run has met an
  overload, lookups go one at a time with that delay between them; failed
  evidence lookups do not themselves trigger this. Components whose only
  sources are `sbom_import`, `source_sca`, `spdx` or `user` have no match
  evidence and are skipped; in the document a skipped component looks the
  same as one with no evidence (the run log gives the count). A failed lookup is logged with the component ID
  and leaves that component without files.
- **Image hash (always on, where available).** A project version whose image
  record carries no hash, or that has no image record, now gets the uploaded
  file's own SHA-256, which the platform records at the root of the unpacked
  filesystem. It is written only when that root is a file, not a directory,
  and was checked against the uploaded file for raw and encrypted `.bin`,
  `.img.gz` and multi-file `.zip` uploads. That is one extra call for each
  such version, dependency projects included. A version whose scans are all
  SBOM imports or source scans has no unpacked filesystem: it costs no call
  and gets no hash.

### SBOM Export is 3–4× faster

Component and findings pages are fetched in parallel (500-row pages, 8 at a
time), CycloneDX JSON and
SPDX 3 validation are much quicker, and the SPDX license index is built once
per run instead of on every lookup. On two firmware images CycloneDX 1.6
went from about 40–53 s to 10–12 s, and SPDX 3.0 from about 56–58 s to 16–17 s,
with the same components and vulnerabilities. If a parallel fetch has a page
fail or its counts don't add up, that fetch is redone page by page. If the
failure looks like overload (a timeout, a dropped connection, a 429, or a 5xx
other than a database timeout), fs-report first waits out a numeric
`Retry-After` (up to 120 s) and then fetches page by page for the rest of the
run. **With `--request-delay` above its 0.5 s default, fetching is page by page
from the start**, so a raised delay gives up the parallel-fetch part of this
speedup (validation and the license index stay faster).

CycloneDX JSON (signed or not) and SPDX 2.3 JSON now open with their header
fields
(CycloneDX: `$schema`, `bomFormat`, `specVersion`, `serialNumber`, `version`;
SPDX 2.3: `spdxVersion`, `dataLicense`, `SPDXID`, `name`, `documentNamespace`),
so you can tell what a file is without scrolling. Only the key order changed,
so tooling that compares these files byte for byte will see a difference.
Protobuf, XML, RDF/XML, YAML, tag-value and SPDX 3.0 JSON-LD are unchanged.

### License Report: a License Source column, and one license in every report

The License Report gains a **License Source** column after **License**:
`Concluded` (set by an analyst on the platform), `Declared` (as originally
detected), or `Unspecified` (the platform's generic license field, which says
neither); it is blank for a component with no license. A concluded license
that matches the declared one is still
`Concluded`. Summary rows list every source among the license's components.
**The column is inserted after License in the HTML, CSV and XLSX outputs, so
every later column moves one place right**: anything that reads them by column
position has to re-map. Reading by header name is unaffected.

Every report that names one license per component now chooses it the same way:
concluded, then declared, then generic. That covers License Report, License
Diff, Component List, Human Readable SBOM, Assessment Overview, Customer Brief,
Executive Dashboard, CVE Component Evidence, Remediation Package and
`fs-report list components` (Component List's separate Declared License and
Concluded License columns still show each kind separately, now read from
every field of that kind and formatted like the rest; its charts and KPIs use
the shared choice, and so does Copyleft Status when the platform gives no
copyleft family). Before, several read the declared license first,
Executive Dashboard ignored concluded licenses, and CVE Component Evidence's
`Licenses - names` missed some license fields, so the same component could
show different licenses in different reports. **If an analyst has concluded a
license, these reports now show it**, and license charts, counts and copyleft
classifications may shift, as may which rows a License Report `--license`
filter keeps. Executive Dashboard also counts a multi-license
value toward each of its licenses, as Assessment Overview and Customer Brief
already did; like them, it still counts a license name that itself contains a
comma ("Apache License, Version 2.0") as two. Its copyleft KPIs classify each
component by the most restrictive of its licenses, not by the whole
multi-license value.

License values are also formatted one way everywhere: entries carrying only an
`spdxId` are recognised (also when matching each part of a compound license
to its policy and URL, so a policy verdict or link can change even where the
license itself does not), lists are de-duplicated and comma-joined (some reports
used to print them as `['MIT', …]`), stringified empty values such as `nan` or
`None` show blank, and the SPDX `NONE` keyword is kept (Human Readable SBOM
used to blank it). SBOM Export still writes declared and concluded licenses
separately, but uses the same formatter, so a literal `None`/`nan` license
string is no longer exported as SPDX `NONE`.

### Large CVE projects no longer crawl through the public NVD API

On a project with more than 10,000 uncached CVEs, NVD enrichment sent every ID
to the hosted NVD mirror in one request. The mirror refused it, and fs-report
then fetched every CVE one at a time from the rate-limited public NVD API: about
two hours on a large firmware. Now:

- Mirror requests go in chunks of up to 10,000 IDs. Set
  `FS_NVD_MIRROR_MAX_BATCH` to a whole number to send smaller chunks if large
  requests time out (values below 1 count as 1; a non-number is ignored with a
  warning; a value above the mirror's maximum costs one rejected request per
  lookup batch before the chunk is re-split).
- A chunk that fails transiently (5xx, 408, 429, a timeout or a cut-off reply)
  is retried once after its `Retry-After`, at least 2 s (2 s when there is
  none or it can't be read); a
  `Retry-After` over 30 s sends the chunk straight to the public API instead.
  A chunk the mirror says is too large is re-split. Only the IDs still missing
  after that go to the public API.
- CVE IDs are trimmed and upper-cased first, so ` cve-2024-1234 ` is looked
  up as `CVE-2024-1234`. IDs that are still malformed (`CVE-2021-XXXX`) are
  skipped with a warning instead of failing the whole request; non-CVE IDs
  (such as `FS-…` findings) are never sent, but are counted in the closing
  "CVEs could not be resolved" warning.
- A failed chunk logs a warning naming the chunk, the status and the mirror's
  error, and another when its IDs fall back to the public API.

### CVE-change lookups survive database timeouts

Version Comparison, Security Progress and CRA Compliance read external CVE
changes from the platform in windows of up to 90 days. A window that timed out
(a database timeout, or a 504 the platform doesn't identify) used to fail the
lookup. It is now split, down to single days if
needed, and the rest of the run continues at the narrowed size (growing back
after windows at that size succeed), so later windows don't start over at
full size; a probe to grow back can still time out on a slow server. Smaller
windows mean more requests, and once a request in a ≤90-day slice has failed,
that slice's later requests are paced at least 1 s apart, even with a
smaller `--request-delay`. A one-day window that still times out
fails the lookup. A 429 or a gateway timeout the platform identifies as its
own is not split: it gets two
same-page retries that honour `Retry-After`, and fails the lookup if the server
asks for more than 120 s.

### CVE Impact and folder runs: findings lookups no longer time out

With no sort given, the platform orders findings by risk score, and a query
narrowed to one CVE or one project version could then time out in its
database at any page size: a CVE with a single finding timed out on a
one-row page. CVE Impact was left with no reachability for that CVE (2.3.0
says the lookup failed), and an Executive Summary over a folder stopped at a
version the database could not serve even on its own.

Every report that fetches findings in full now asks for them sorted by
detection date, which the database served in about 2 seconds in those cases,
and puts them back in the platform's default order (risk, highest first)
before the report sees them, so reports come out as before. The exception is
the block of findings whose risk reads 0: the API also reports a missing risk
score as 0, so within that block the order is by finding ID. With
`--cache-ttl`, findings cached by an earlier version are fetched again once.

### Database timeouts split a version batch about 2 minutes sooner

2.3.0 split a batch of project versions that the database timed out on, but
only after narrowing the page (10,000 → 1,000 rows) and then two paced retries
at the smallest page size: 90 seconds of waiting
plus the time each retry took to time out, about 2 minutes on the 2.3.0
regression run. A batch of several versions now skips those retries and splits
as soon as its first page times out at the smallest size. A timeout past the
first page, or on a single version, still gets the two retries.

## Version 2.3.0 (October 2026)

### New recipe: SBOM Export (CycloneDX / SPDX with VEX)

A standards SBOM for one project version, built directly from live platform
data (components plus CVE-type findings) rather than the platform's own SBOM
export:

```bash
fs-report run --recipe "SBOM Export" --project "Router FW"                     # CycloneDX 1.6 JSON
fs-report run --recipe "SBOM Export" --project "Router FW" --sbom-standard spdx-2.3 --sbom-encoding tag-value
fs-report run --recipe "SBOM Export" --project "Router FW" --sbom-split        # one file per project version
fs-report run --recipe "SBOM Export" --project "Router FW" --no-vex --standalone
```

| Standard | Encodings (first is the default) |
|---|---|
| `cyclonedx-1.6` (default), `cyclonedx-1.7` | `json`, `xml`, `protobuf` |
| `spdx-2.3` | `json`, `yaml`, `xml`, `rdf-xml`, `tag-value` |
| `spdx-3.0` | `json-ld` |

Every combination passes the official validators (CycloneDX CLI, pyspdxtools,
SPDX tools-java). An invalid standard/encoding pair fails before any API call.

- **Scope.** `--project` must match exactly one project; a name shared by
  several fails and lists each candidate with its folder (narrow with
  `--folder` or pass the ID). The default version is the project's current
  version. Dependency projects are nested in by default.
- **VEX.** Only CVE-type advisories (CVE, GHSA, PYSEC, CLSA, BIT, ECHO…) —
  no `FS-*`, config, SAST, credential or crypto findings. A finding nobody
  has triaged is listed with no analysis: the export never claims
  `in_triage` on the platform's behalf.
- **Exploit data.** Vulnerabilities carry CISA KEV, VulnCheck KEV, EPSS
  score/percentile and exploit maturity when the platform has them: native
  SPDX 3.0 exploit-catalogue and EPSS assessments, `finitestate:*` properties
  plus a CISA KEV catalogue advisory link in CycloneDX, and an annotation plus
  KEV link in SPDX 2.3. Exploit data never sets a VEX status.
- **No invented data.** A missing licence, supplier or hash is omitted
  (CycloneDX) or `NOASSERTION` (SPDX). Platform suppliers such as `generic`
  or `ipkg` are package namespaces, not producers, and are treated as unknown.
- **Author.** The API token's user by default; `--sbom-author "Acme PSIRT"`
  writes an organization instead.
- **Signing** (off by default): `--sign-key cosign.key` writes a Sigstore
  bundle next to the file without a public Rekor entry (verify with
  `cosign verify-blob --key cosign.pub --bundle F.bundle --insecure-ignore-tlog=true F`);
  `--sign-keyless` publishes to Rekor (CLI only); `--sign-key key.pem
  --sign-embedded` embeds a JSF (CycloneDX JSON) or XML-DSig (CycloneDX XML)
  signature. Key passwords come only from `COSIGN_PASSWORD`.
- **Your own metadata** (all optional, never derived from platform data):
  `--sbom-supplier "Acme Inc"` (plus `--sbom-supplier-url`,
  `--sbom-supplier-email`) names the supplier of the described product;
  `--sbom-data-license CC0-1.0` sets the CycloneDX document licence (SPDX
  documents are always CC0-1.0); `--sbom-completeness complete|incomplete|unknown`
  records your attestation (default `unknown`) as CycloneDX compositions and
  SPDX 3.0 relationship completeness. With `--sbom-split` the supplier goes
  on the exported product's document only, not on its dependency projects;
  completeness goes on every document. On a demo project these plus an embedded
  signature lift the sbomqs score from 5.87 to 7.01.
  `--sbom-primary-license GPL-2.0-only` (an SPDX expression) and
  `--sbom-primary-copyright "Copyright 2026 Acme Inc"` state the product's
  licence (as concluded by you) and copyright on the root component/package;
  sbomqs's FSCT profile fails an SBOM without them. Both are in the web UI too.
- **No duplicate image entry.** The platform's record of the scanned image
  (same name as the project, no purl) is folded into the project itself: its
  SHA-256 becomes the product's hash, its upload date is kept as
  `finitestate:image_version`, and it is no longer listed beside the product.
- **Licences.** CycloneDX now carries both the declared and the concluded
  licence, each acknowledged; when either is an SPDX expression (which
  CycloneDX 1.6 can't mix with other entries) only the concluded one is kept,
  or the declared one when there is no concluded licence.
- **Web UI.** An SBOM Export tile under Compliance with the same options
  (key-based signing only; the key path is never stored in run history).

On the OpenWRT demo project, sbomqs (v2.1.2) scores the CycloneDX 1.6 export
6.13 / 7.63 / 4.97 (Interlynk / NTIA 2026 / BSI) against 6.13 / 7.04 / 4.41
for the platform's own export. The remaining gaps are in the data: component
hashes are rare, the public API has no component-to-component dependency
graph, and most platform suppliers are package namespaces.

Fixed before release: with a persistent cache enabled (the web UI default, or
`--cache-ttl`) the export read components and findings through the trimmed
cache tables, losing purls, hashes and every VEX entry; it now always reads
them live.

### Triage Prioritization and Remediation Package: the CVSS factor now scales with CVSS

The platform's `risk` field is CVSS × 10 (a CVSS 6.9 arrives as 69), but the
CVSS factor read it as a 0–10 score, so nearly every finding with a CVSS got
the full +10 points. It now scales with the score: CVSS 6.9 adds 6.9 points.

- **Scores drop**, and some findings may move to a lower band. Remediation
  Package priorities, which reuse the triage score, may drop too.
- **CVSS reads 6.9, not 69**, in the report's CVSS column and in the AI prompt.
- **New `cvss_score` column** (CVSS, 0–10) beside `risk` (still CVSS × 10) in
  CSV/XLSX exports, and usable in gate conditions.

### Scan Queue: a scan stuck in any scan type is flagged

A scan the platform left in `STARTED` showed as "processing" indefinitely
unless it was an SCA or Source SCA scan; one Reachability scan read as processing for over
three months. Any scan type is now flagged as stuck after 24 hours (SCA and
Source SCA after one hour, as before) and drops out of the queue after two weeks.

### Connection errors that outlast the retries now fail the run

When a connection error with no HTTP status (a reset, DNS or TLS failure, or a
read timeout) failed every retry, the fetch used to end with the rows it had so
far, and the report ran on that short list as if it were complete. The run now
fails instead:

```
API request failed at offset N: max retries exceeded (<error>)
```

This is usually a network blip: re-run. Nothing from the failed fetch is
cached. The one exception is the scan list behind Scan Analysis and Platform
Usage, which keeps the scans fetched so far; Platform Usage says the list was
cut short, Scan Analysis does not.

### CVE Impact: a failed findings lookup is now visible

CVE Impact fetches reachability and exploit details with one findings lookup
per CVE. When that lookup failed (for example on a 504), the CVE's projects
read `UNKNOWN` and its exploits read "None known", with nothing to say a lookup
had failed. The CVE list, severity, EPSS, KEV and affected projects were
unaffected, since they come from a separate lookup. Now, for each CVE whose
lookup failed:

- the HTML dossier carries an amber banner, its exploits read "Not available",
  and the failed CVEs are named once above the dossiers;
- the Markdown dossier carries the same notes;
- CSV/XLSX have a new last column, `Reachability Lookup Failed`;
- the AI prompt (`--ai`, `--ai-prompts`) says reachability is unknown, not
  unreachable, and the guidance for that CVE is not cached.

Re-running when the platform responds normally fills these CVEs in.

### A database timeout on a batch of versions no longer fails the report

Folder, product and multi-version runs fetch findings and components a batch of
project versions at a time (`--batch-size`, default 5). When the platform's
database could not serve a batch even at the smallest page size, the whole
report stopped, however many other versions would have loaded. fs-report now
splits the batch and retries each half, down to one version at a time:

```
The database timed out fetching 5 versions together (…). Retrying them as 2 + 3: <ids> | <ids>
```

A run that has to split is slower, but it finishes. Only a version that times
out on its own still stops the run; the error names the version and ends with
the platform's response, `requestId` included, for Support.

Executive Dashboard's default summary mode fetches components in its own
batches of 25 project versions (15 when it fetches more than 200;
`--batch-size` does not change them) and now splits those too, logging
`/components batch of 25 projectVersions failed (…); bisecting into 12 + 13`.
Its `--detailed` mode batches by project and is not covered: there a timeout
still leaves the report without components. Until you upgrade, `--batch-size 1`
on the CLI is the workaround for the version-batched reports.

### AI guidance no longer fails on models that think before they answer

`--ai` with an Anthropic model that returns extended thinking (for example
`--ai-model-high claude-opus-5-5 --ai-model-low claude-sonnet-5-5`) made
roughly half of the per-finding calls in Triage Prioritization fail with
`'ThinkingBlock' object has no attribute 'text'`, logged as
`Finding guidance failed for CVE-…`, and those findings fell back to the
"guidance unavailable" text. fs-report read only the first content block of
the reply, which for these models is the thinking block, not the answer.

The client now joins every text block in the reply and skips `thinking`,
`redacted_thinking` and any other non-text block. These models also share the
`max_tokens` budget between thinking and the answer, so a reply that thought
and was then cut off by the budget (`stop_reason: max_tokens`, whether no text
came back or the answer stopped partway) is retried once with the 16,000-token
analysis ceiling; if the retry fails or returns nothing, the first reply's
text is kept. A reply without thinking that hits the budget is returned as
before. A reply that has no text fails with
`Anthropic response contained no text content block (blocks: […],
stop_reason: …)` instead of an attribute error. The default models
(`claude-opus-4-6` / `claude-sonnet-4-6`) do not think unless asked and are
unchanged.

### The ⌘K command palette works again

Since 2.0, choosing an item in the ⌘K command palette (Enter or a click) did
nothing on any page: no report opened, no scope was set, no page opened. Esc
closed the palette but left its blurred backdrop over the screen until you
clicked. Both work again. Choosing a report opens its configure screen, set
to the project or folder you picked in the palette (or your default scope if
you picked none); start the run from there.

### Builder: a Project or Period override no longer blurs the screen

Setting a step's Project or Period override in the Builder covered the screen
with a blurred overlay; the palette backdrop's style was also being applied to
the override chip. That is fixed. The same clash had hidden Settings' "config
override" badge on the AI models; that badge now shows.

### Workflow Builder: a step no longer picks up another step's scope

Selecting a step in the Builder could copy the previously selected step's
Folder or Project override into it: add a step, give it a Folder override,
add a second step and select it, and the second step showed "1 override" with
the first step's folder, though it was never set. Re-selecting a step with a
Version override could also drop that version. Each step now shows and keeps
only its own overrides. A workflow saved with an unwanted override keeps it:
select the step and clear its Folder or Project override in the inspector.

## Version 2.2.0 (October 2026)

### Filter versions by name: `--include-versions` / `--exclude-versions`

Reports that cover more than one version can now skip versions by name. The
motivating case is Security Progress on a product that re-scans the same release
as interim "checkpoint" versions — the trend should show final releases only:

```bash
fs-report run --recipe "Security Progress" --project X --exclude-versions '*checkpoint*'
fs-report run --recipe "Security Progress" --project X \
    --include-versions '2.4.*' --exclude-versions '*checkpoint*'
```

Matching works exactly like `--project` globs: case-insensitive, against the
**whole** version name, so a bare word is an exact match — `checkpoint` matches
only a version named exactly that; `*checkpoint*` matches any name containing
it. Both flags repeat. Include patterns are OR'd together, and an exclude always
wins.

The filter applies to Version Comparison and Security Progress (before the
`--period` trim, so the baseline kept from just before the window is itself an
allowed version), Scan Analysis, Scan Quality, and any `--all-versions`
findings or components fetch (Reachability VEX Coverage included). It never touches an explicit
`--baseline-version`/`--current-version` pair or an explicit `--version`.

**It does not yet apply to reports that use the latest version of each
project** — the default (`--current-version-only`) for findings and component
reports. Choosing the latest *non-excluded* version is not supported yet, so
those reports run unfiltered and say so in a warning at the end of the run.
Add `--all-versions` to filter them.
Platform Usage is exempt by design — a checkpoint scan is still usage — and CRA
Compliance and Component Impact, which fetch their own data, are left wholly
unfiltered rather than half-filtered.

A filtered report says so: a **Versions** chip in HTML, a `Versions` row in
Markdown, and `metadata.filters.include_versions` / `exclude_versions` in JSON.
A recipe the filter could not apply to logs why at the end of its run, and an
exclude pattern that matched no version is called out too.

On the web UI the two filters are text fields under **Current version only** in
the run modal, on the report card's Report tab and in the Builder step
inspector — shown only on the reports that honour them. Several patterns are
comma-separated there (a comma inside a `[...]` character class stays part of
the pattern). A saved filter is per-report, never a global default,
because a global filter would quietly narrow every run.

### Version Comparison: Status Changes

A new **Status changes** section sits beside Fixed/New findings and Component
changes. It lists findings present in **both** versions of a pair whose VEX
status changed, typed by whether the finding still needs action:

| Type | Meaning | Example |
|---|---|---|
| **Reopened** | did not need action, now does | `NOT_AFFECTED` → untriaged (the triage did not carry over) |
| **Closed** | needed action, now does not | `OPEN` → `NOT_AFFECTED` |
| **Reclassified** | status moved, actionability did not | `OPEN` → `EXPLOITABLE` |

Status is compared **per component version**: the same component version on
both sides is compared directly, a single upgraded occurrence (`1.0` → `1.1`) is
compared across the upgrade — so triage that did not follow an upgrade reads as
Reopened — and any other version newly carrying the finding is listed only when
it reopens it. A partially triaged finding never reads as Closed. Counts are
status-change rows (finding × component version), not distinct findings.

It appears in HTML (latest-pair panel, per-step tables in the Version changelog,
a progression column), in Markdown, and as `_Detail_Status_Changes.csv` plus a
**Status Changes** XLSX sheet. The Summary CSV gains `Status Changes (vs prev)`
and Findings Detail gains `Status`, both appended last.

### Version Comparison: external CVE changes now actually load

The **Externally changed** panel and the notes on New findings — CVEs whose
severity or exploit status a platform update changed between two versions —
were added in March and **never ran in production**: the engine never gave the
report an API client, and the fetch called a method `APIClient` does not have,
with the error swallowed. Both are now fixed, so this data appears for the first
time:

- **One `/public/v0/cves/updates` lookup per version pair.** Each lookup after
  the first waits `--request-delay`, the same pacing the report already uses for
  version fetches. An INFO line every 25 lookups reports progress.
- **A new External Changes export** — `_Detail_External_Changes.csv` and an
  XLSX sheet — with one row per finding, per change type, per pair: window dates, CVE, component
  and version, change type, and old/new severity and exploit maturity. Markdown
  gains an **External CVE Changes** section.
- **Opt out** with `--no-external-changes`, `external_changes: false` in the
  config file, or the **Look up external CVE changes** toggle in the web UI
  (run modal, report card, Builder step and compound sections). The web toggle
  is stored only as a per-report opt-out, never a Settings default.
- **"Not looked up" is said out loud.** When lookups were skipped or one failed,
  HTML and Markdown say so, so an empty panel never reads as "nothing changed
  externally". A failed pair's count reads blank, not 0.

Windows longer than 90 days now work too — see the CVE-updates section below.

### BREAKING: Version Comparison's `_Progression.csv` drops its list columns

`_Progression.csv` used to repeat whole lists in single cells —
`findings_in_version`, `fixed_findings`, `new_findings`, `component_churn`,
`status_changes`, `externally_changed`, `external_changes_window` — as
Python-repr text, one cell holding every finding of a version. **Those columns
are gone.** The rows they carried are in the detail exports (Findings Detail for each
version's findings; Findings Churn, Component Churn, Status Changes and External
Changes for what changed), and CSV and XLSX now carry
the same 18 scalar columns, documented in `docs/COLUMN_REFERENCE.md`. A
fetch-failed version reads blank or "fetch failed" there, never 0.

**Anything reading those list columns must switch to the detail exports.**
Additions elsewhere are appended last, so positional readers of the other
exports are unaffected: Findings Churn gains `External Change Note` (the note
that used to ride on `new_findings`), and Findings Churn, Component Churn,
Status Changes and External Changes all end with **`Pair Type`** — `Consecutive`,
or `Latest across failed version` (below).

### Version Comparison: smaller fixes

- **Markdown New Findings listed every finding of every version.** New and
  Fixed are now built from Findings Churn's change type, so they list only what
  changed between versions.
- **The latest pair could be missing from the exports.** When a failed version
  sat between the last two fetched versions, the latest pair was not a
  progression step, so its rows reached the panels but no export. They are now
  in every detail export, marked `Pair Type` = `Latest across failed version`,
  and the pair is matched to steps by version ID, so a reused version name
  cannot hide its rows.
- **A named scope that matches nothing now fails.** A `--project` or `--folder`
  with no active project used to write an empty report with exit 0; it now
  fails the recipe. An empty folder no longer falls through to comparing the
  whole portfolio.
- Uncompared pairs read "—" or "Not compared" instead of 0, and each Version
  changelog step shows at most 50 rows per table, naming the export that holds
  the rest — the HTML no longer grows with every finding of every version.

### CVE updates: 90-day windows, repeated records, folder scope

The shared `/public/v0/cves/updates` lookup behind Version Comparison, Security
Progress and CRA Compliance had three defects, found in live runs:

- **Windows over 90 days were rejected.** The endpoint answers any longer
  window with HTTP 400, so Security Progress `--period 6m` silently showed **no**
  CVE changes (while `3m` showed thousands), CRA Compliance `--since 120d` found
  none, and any Version Comparison pair more than 90 days apart could never be
  looked up. Long windows are now fetched in contiguous slices of at most 90
  days. A failed slice fails the whole window rather than passing off a partial
  result as complete: Version Comparison marks the pair "not looked up",
  Security Progress logs a WARNING and reports none, and **CRA Compliance now
  stops the run** — a partial CRA report is more dangerous than a failed one,
  and `last-run` does not advance past an interval that was never checked.
- **Repeated records inflated counts.** The endpoint returns identical records
  many times over (one window held 5,858 records for 1,111 distinct changes).
  They are now dropped, so Security Progress's category counts and Version
  Comparison's Externally changed rows count each change once.
- **Security Progress `--folder "Name"` showed no external changes.** The raw
  `--folder` value was sent as the endpoint's `folderId`, which rejects names and
  ignores subfolders. The lookup is now unscoped and narrowed to the folder's
  resolved project tree, subfolders included.

Security Progress also now fails when a `--project` or `--folder` matches no
active project, and gives an empty report with a warning when no project has two
versions to compare — instead of taking its fallback, which was an unscoped
portfolio-wide snapshot.

### Cached fetches: interrupted and simultaneous runs

With `--cache-ttl` set, fs-report's SQLite cache had two ways to return the
wrong data:

- **An interrupted fetch re-ran into a truncated result.** A fetch stopped
  after N rows (Ctrl-C, a crash) "resumed" at offset N — with its first N rows
  deleted — and cached the tail as the complete answer for the whole TTL.
- **Two runs at once could both get empty data.** The second run saw the first
  run's live fetch as incomplete and "resumed" it, wiping its rows, so both read
  back nothing — Version Comparison wrote an empty report with exit 0.

A fetch now **claims** its cache entry, with an owner and a heartbeat on every
stored page and every retry. A second run that finds a live claim fetches on its
own without touching the first run's rows. An interrupted fetch is refetched
from page one — resuming would stitch together two snapshots of an
offset-paginated API taken up to an hour apart, which can skip records with no
error, and it never worked anyway. A claim whose heartbeat has been quiet for
10 minutes counts as abandoned. The startup cleanup now measures idleness from
the heartbeat, so a live fetch running longer than an hour is no longer deleted
when another run opens the cache.

### A backend query timeout now narrows the request instead of repeating it

The platform answers an over-large findings page with

```
HTTP 504
{"errors":[{"error":"Database query timed out. Try narrowing the request
 or retrying."}]}
```

That is a request-cost problem, not a load problem, and the two need opposite
responses. fs-report treated every 504 as load: it re-sent the identical
10,000-row page on a 30/60/90/120s ladder, up to eight times. Waiting does not
make an over-budget query cheaper, so a project version whose findings page sat
just past the backend's timeout budget could burn **13 minutes and then fail**,
having asked the same impossible question nine times.

A 504 carrying that body is now answered by **narrowing the page**: 10,000 →
5,000 → 2,000 → 1,000, retried immediately at each step, because a smaller page
is a different request rather than another go at the same one. Consequences:

- A report that previously failed outright on a large version now completes on
  a smaller page size.
- One the backend genuinely cannot serve fails after trying every page size and
  allowing the smallest two paced retries: **90 seconds of retry waits instead
  of 13 minutes of them**, plus the time each of the six timed-out requests
  takes to come back. (Longer if the server sends a large `Retry-After` — the
  floor retries honour it, up to the same 120s ceiling the ladder obeys.)
- **Ordinary overload 5xx are unchanged** — a busy gateway still gets the full
  patient ladder at full page size, since for that failure waiting is exactly
  the right response.

The narrowed size persists for the rest of the fetch *and for the rest of the
run* — the client remembers it per endpoint, so a batched fetch (which issues one
call per version batch) does not re-escalate and re-earn the same timeout on
every batch. Offsets advance by the size actually used, so no row is fetched
twice or missed. All three paginators — SQLite, no-cache, and the legacy
JSON-progress path used by the default `--cache-ttl 0` — share one policy, so
behaviour no longer depends on which cache mode a run happens to be in.

`fetch_data`'s own three inner retries are skipped for this error **when a
paginating caller opts in** (`defer_db_timeout`): only the paginator can narrow,
so retrying in place just delays the one response that can help. Direct callers
(`resolve_project`, `test_connection`, per-component fan-outs) keep their
retries — they have no page to narrow, so dropping them would only fail sooner.

### Failed fetches no longer log a wait they never took

The last line before an abort read `Waiting 120s (attempt 9/8)` — an attempt
number outside the budget, and a wait that never happened, because the warning
was emitted just before the exhaustion check and the abort followed in the same
millisecond. The retry warning is now emitted only when a retry actually
follows.

### Findings by Project: `--attack-vector`

Keep only findings with the CVSS attack vectors you name:

```bash
fs-report run --recipe "Findings by Project" --project MyProject --attack-vector network
fs-report run --recipe "Findings by Project" --folder Products --attack-vector network,adjacent
```

Values are `network`, `adjacent`, `local` and `physical`, comma-separated and
case-insensitive; the CVSS `AV:` letters (`N`/`A`/`L`/`P`) are accepted as
spellings of the same four. Several vectors are a union, unset means no filter,
and an unknown name exits 2 rather than silently narrowing the report to
nothing. On the web UI it is an **Attack vector** multi-select on the report
card's Advanced tab and in the run modal — none ticked means no filter. The
vectors used are disclosed in the HTML "Applied filter" panel, the Markdown
metadata table and JSON `metadata.filters.attack_vector`.

It filters the report's own **Attack Vector** column, which is read from the
NVD-enriched CVSS vector. So a finding NVD published no vector for is excluded,
and under `--no-nvd` every cell is blank and the filter keeps nothing — a
warning says which happened. A CVE only ever scored under CVSS v2 carries the
v2 vocabulary, which has no Physical, so it never matches
`--attack-vector physical`. CVE Impact's identically named column holds the
API's own `attackVector` field instead, so the two reports can disagree about a
finding.

### Customer Brief Detailed: CVE aliases on finding cards

Detailed finding cards for **GHSA, PYSEC, GO and RUSTSEC** findings now list
their CVE aliases. They come from OSV (`api.osv.dev`), cached for 12 hours in
`~/.fs-report/osv_cache.db`. Only public advisory IDs with those four prefixes
are ever sent; `FS-` and other internal IDs never leave the host. If OSV is
unreachable the run stops asking after the first ID and logs one warning.

For air-gapped runs set `osv_enabled: false`: copy
`customer_brief_detailed.yaml` into your recipes directory (`--recipes`), set
the parameter there, and it overrides the bundled recipe. Cards then show no
alias row, as in 2.1.0. (The platform's per-finding `/cves` endpoint, which an
earlier change tried, is not an alias source — it returns the finding's own ID.)

## Version 2.1.0 (September 2026)

### Human Readable SBOM now carries the NTIA Minimum Elements

The shareable default was missing two of NTIA's seven required data fields.
Both are now in every run, which brings the report to six of seven — the
seventh, Dependency Relationship, is explicitly declared a known unknown (see
below) rather than silently omitted, which is what NTIA asks for when the data
is unavailable.

Note that NTIA requires an "other unique identifiers" *field*, not a specific
format. PURL and CPE are two of the identifier types it names as satisfying
that element; they are what SCA tooling and NVD key on, and what the platform
populates.

**Other unique identifiers** — two new default columns, `purl` and `cpe`, read
from the API's `softwareIdentifiers`. These are what let a consumer match a row
against a vulnerability feed; the platform component id never could. They sit at
the end of the row rather than beside name/version — a purl runs 60+ characters
and would otherwise push type, supplier and licenses past readable width.

Identifiers are **never synthesised**. A component with no purl is listed by name
and version only, and the notes say so:

> PURL present for 412 of 795 components; CPE for 0. Components without an
> identifier are listed by name and version only.

A fabricated `pkg:generic/<name>@<version>` would be a false claim where a blank
is an honest gap — and quantifying it means a low-coverage tenant is visible in
the artifact instead of looking like a bug in the report.

**Author of SBOM Data + Timestamp** — a provenance block in every format: an
HTML body line, a Markdown `Generated:` line, a top-level `provenance` key in
JSON, a **Provenance** sheet in XLSX, and a `provenance` object in the CSV's
`<recipe>_schema.json` sidecar. (Not a row inside the CSV: a non-data row
breaks `pd.read_csv` for every consumer.) It is computed once, so all five
formats of one report carry the same timestamp.

**Dependency relationships** remain unavailable — the component API exposes no
component-to-component edges — and every run says so in its notes. NTIA permits
declaring a required element a known unknown; it does not permit omitting one
silently.

On a `--version` run the engine uses `/versions/{id}/components`, which returns
no identifiers at all, so both columns are backfilled from that version's
CycloneDX export. The same report now carries the same columns either way. If
the export fails (it has a documented 503, "SBOM export queue is full") the run
warns and the report says the lookup failed — a blank column with no
explanation would read as "this component has no PURL".

### BREAKING: the `source` column is now opt-in

It described how a component was introduced (Binary SCA, Upload) — scan
methodology rather than inventory, and nothing a recipient of a shared SBOM can
act on. Component List still carries it for internal use. If you script against
the CSV, XLSX or JSON, restore it with:

```bash
fs-report run --recipe "Human Readable SBOM" --project MyProject --source-column
```

It returns to its old position, after `release_date` and ahead of the
identifiers.

### BREAKING: `component_id` is now opt-in

It is a platform-internal UUID with no meaning outside the tenant that issued
it, so it is not the NTIA identifier — `purl` and `cpe` are, and they take its
place in the default row. If you script against the CSV, XLSX or JSON, the
column is gone unless you ask for it:

```bash
fs-report run --recipe "Human Readable SBOM" --project MyProject --component-ids
```

It now appends last, after the identifiers and the review status.

### One-time cache re-fetch after upgrading

`bomRef` was missing from the SQLite component projection, so on any cached run
(the web UI caches by default) Component List's **BOM Reference** column and its
derived **Group** column both went blank — as did Remediation Package's SBOM ref
and Version Comparison's group-based matching. Fixed, along with adding
`softwareIdentifiers`.

Because the cache query hash folds the field projection into its key, **the
first run after upgrading re-fetches every cached `/components` query**: Human
Readable SBOM, Component List, License Report, CVE Component Evidence and
Remediation Package. On a large tenant this is a real one-off cost. It is paid
once, and there is no window in which the new columns come back NULL.

**The second invalidation is the more expensive one.** The per-version
CycloneDX lookup that backs group enrichment gained PURL/CPE fields, so its
cached payload moved from `v: 1` to `v: 3` and every existing entry is a miss.
That means **one full CycloneDX export re-downloaded per project version**, for
every recipe that uses it — Component List, License Report, Findings by Project,
Remediation Package and Human Readable SBOM. This is the same per-version
SBOM fan-out that dominated License Report and Component List runs (hours, on a
large portfolio) before it was cached. Also paid once, but plan the first run
after upgrading accordingly — ideally off-peak, or on a warm cache for the
project versions you care about most.

### BREAKING: Human Readable SBOM is shareable by default

The default output no longer carries any internal security posture. Finding
counts, policy verdicts and the component review status are all opt-in now,
so the report can be handed to a customer or auditor exactly as generated:

```bash
fs-report run --recipe "Human Readable SBOM" --project MyProject
# name, version, type, supplier, license, release date, purl, cpe
```

Add back what you need for an internal view:

- `--policy-status` — violation and warning counts
- `--finding-counts` — total plus Critical/High/Medium/Low
- `--component-status` — review status (NEEDS_REVIEW, CONFIRMED,
  FALSE_POSITIVE…). New flag; this column used to be always present.

- `--component-ids` — the platform component UUID (see above)

With all of them on — including `--source-column` — the report mirrors the
platform's Components table as before. The web UI exposes the same set as
off-by-default toggles.

### Group coverage can drop where an export carries a metadata-less duplicate

A CycloneDX export can carry two components sharing a name and version — a
different architecture or origin. Where one of them has no group, PURL or CPE
at all, neither can be matched to a particular API row, so the pair is reported
with those fields blank rather than with the identified twin's values copied
onto both. Previously the component with no metadata was skipped and its twin's
values were used for both rows.

This is what stops a fabricated PURL reaching an SBOM, and the same rule
applies to `group`, so **Component List** and **Findings by Project** can show a
blank Group where they previously showed a value. The blank is the honest answer
— the previous value was a coin-flip between two components — but it is a
visible change to two reports this one does not otherwise touch.

License Report and Version Comparison are unaffected despite also reading the
SBOM lookup: License Report surfaces no component Group column, and Version
Comparison's match key recomputes the group from `bomRef` and ignores any
pre-existing one.

### Findings by Project: `CVSS Vector` replaces `CVSS v3 Vector`

The column carrying a CVE's CVSS vector was v3-only, so any CVE NVD never
scored under v3 printed an empty cell — which is every CVE from before ~2016,
the point NVD stopped assigning v2 and started assigning v3. `CVSS Vector`
carries the newest vector NVD published for the CVE instead: v4 if it was
scored under v4, else v3 (v3.1 ranked above v3.0), else v2. NVD's own scoring
wins over a CNA-supplied one of the same version.

The version reads off the value, since the string is printed as published: v4
and v3 carry a `CVSS:4.0/` or `CVSS:3.1/` prefix, while a v2 vector has no
prefix and carries an `Au:` (Authentication) metric. CVE-2014-7186 now prints
`AV:N/AC:L/Au:N/C:C/I:C/A:C` where the old column printed nothing, even though
the platform UI showed a vector all along. NVD publishes base metrics only, so
the temporal metrics (`E:`/`RL:`/`RC:`) the UI appends are not in this value.

**The old header ships on as a deprecated column.** `CVSS v3 Vector` is still
in CSV, XLSX and JSON, still carrying the v3 vector and only the v3 vector — so
a consumer parsing it as `CVSS:3.x/…` is never handed a v2 or v4 string it
cannot read. Keeping the header but changing what it carries would have turned
a loud break into a quiet wrong answer. It is removed in 3.0.0; move to
`CVSS Vector` before then.

Two deployment notes:

- Through the **hosted NVD mirror** (the default enrichment backend) you get
  whatever that service has already parsed, so the v4 field appears once the
  mirror emits it. The ranking described above is what fs-report applies on the
  direct NVD API path.
- Rows already in `~/.fs-report/nvd_cache.db` keep their cached contents until
  they expire normally (a day at minimum, longer with a longer `cache_ttl`) —
  they are not force-refreshed, because that cache is shared by every
  NVD-backed report. To pull the new field sooner, run
  `fs-report cache clear --nvd`, or use **Settings > Cache > Clear** on the NVD
  row in the web UI.

### Findings by Project: `CVSS Version` and `Attack Vector` columns

`CVSS Version` reports which scoring version produced the vector in
`CVSS Vector` — `4.0`, `3.1`, `3.0` or `2`. It is blank where the vector does
not declare a version, rather than assuming one; blank means no readable
scoring, never a guess. HTML renders it as a coloured pill.

`Attack Vector` is Network, Adjacent, Local or Physical, read from the `AV:`
metric of that same vector. A v2 vector gives a coarser answer — v2 has no
Physical and scores physical access as Local. Where the winning vector carries
no readable `AV:`, the label falls to the next candidate on the row's ranked
list, which is the one case where this column and `CVSS Vector` can disagree.
Note that CVE Impact has long had an `Attack Vector` column reading the API's
own `attackVector` field: same meaning, different source.

**Three columns are inserted ahead of `NVD URL` this release.** Anything
reading these CSV, XLSX or JSON outputs *by column position* has to re-map.
Reading by header name is unaffected.

### Report notes now survive into XLSX and the CSV sidecar

A transform's disclosure notes — the caveats that qualify what a table does and
does not show — reached HTML, Markdown and JSON but were dropped by the two
formats with nowhere obvious to put them. XLSX now carries a **Notes** sheet,
and the CSV's `<recipe>_schema.json` sidecar a top-level `notes` key.

Human Readable SBOM needs this for its NTIA known-unknown declaration, but
**Reachability VEX Coverage** is the report that changes visibly: its coverage
disclosures now reach the spreadsheet a reviewer actually opens, instead of
only the formats they were least likely to read.

### Command Center: the report picker is grouped by category

The picker listed every report as one flat run of names. Options are now
wrapped in their category — Investigation, Compliance, Remediation, Executive —
so the list is scannable at the length it has grown to.

### The Exploitability Evidence reports are forge-driven

Both members of the Exploitability Evidence family — **Exploitability Report**
and **Exploitability Report (Shareable)** — are now `audience: forge`. They were
never reports you point at a project: each one is fed a forge
`exploitability-dataset/v2` export through `--data-file`, and forge is what
produces that export. Listing them beside reports that query the platform
invited a run that could only fail for want of a dataset.

They are therefore hidden from `fs-report list recipes`, the web launcher and
the Command Center report picker, alongside the other forge-driven recipes
(Customer Brief, Assessment Overview, the CRA Article 14 notifications). Nothing
about running them changed:

```bash
fs-report run --recipe "Exploitability Report" --data-file exploitability-dataset.json
fs-report list recipes --audience forge    # to see them
```

Reports forge has already produced still appear in Report History under their
own Exploitability Evidence category, with the same crimson identity.
### A slow server no longer kills a long run

On a large portfolio a report can spend well over an hour fetching, and a
single failed batch used to throw all of it away. That is what happened to a
root-folder License Report run against a 3,130-project tenant: it completed 410
of 626 batches over 88 minutes, then one batch met a **504 Gateway Timeout** and
the whole report aborted.

The retries meant to absorb exactly that never ran. `fetch_data` reports a
failed request by raising an error whose message carries the status, and the
paginator decided transient-vs-permanent by matching the front of that message —
a test that cannot tell a permanent `400` from a retryable `504`. Every
exhausted status read as permanent, so the run was abandoned after about five
seconds of retrying rather than using the paginator's eight attempts. The same
misreading left the retry counter at zero, which is what the engine consults
before granting a struggling server a long recovery pause — so that never
happened either. One comparison, three defences.

The decision is now made on the status code itself. A retryable status gets the
paginator's full retry budget, paced with the same 30s / 60s / 90s ladder the
other fetch paths use (a gateway timeout takes ~30 seconds to come back, so
asking again one second later just re-asks a server that is still busy), and it
honours `Retry-After` when the server sends one. Permanent failures —
authentication, permission, and client errors such as helix's `limit <= 1000` —
still fail immediately, with no retries.

When retries genuinely run out, the run still **fails loudly**. It does not hand
back the rows it managed to collect: a License Report missing a third of its
components, presented as complete, is worse than no report.

**Patience has a cost worth knowing about.** The retry budget is per request, so
against a server that is failing persistently rather than briefly, one fetch can
now spend several minutes before the run fails, where it used to fail in
seconds. There is no overall cap. For a long portfolio run that already takes an
hour this is noise; for a scheduled job with a tight window, it is the difference
between a fast failure and a slow one, so size the window accordingly.

**This widens slightly beyond server errors.** A network failure that exhausts
its retries — DNS, a dropped connection — previously ended the fetch quietly and
returned whatever had arrived. It now fails the run too, for the same reason. If
you have a job that depended on getting a partial report out of a flaky link, it
will now report the failure instead.

If you hit this, `--batch-size` (default 5) lowers the volume per request, and
`--cache-ttl` enables the SQLite cache so a re-run resumes from what it already
fetched rather than starting over.

## Version 2.0.5 (September 2026)

2.0.5 adds product-scoped executive reporting (`--product-only`), an
exploit-maturity filter for Findings by Project, a readable
`fs-report changelog`, and version-aware component churn in Version
Comparison. See `fs_report/changelog.yaml` for the full per-recipe diff.

### Executive reports — `--product-only`

Leadership dashboards scoped to what you ship, not everything you scan.

```bash
fs-report run --recipe "Executive Dashboard" --product-only
fs-report run --recipe "Executive Summary" --product-only --folder "EU-Routers"
```

- Only projects marked **Product** on the platform appear. Each product's
  dependency projects are rolled up into its row, attributed by the specific
  version the product links — two products linking the same dependency at
  different versions each count their own version's findings.
- `--standalone` turns the roll-up off: products only, own findings only.
- **Honored by Executive Dashboard and Executive Summary only.** Any other
  recipe in the same run ignores the flag and keeps the run's original scope,
  with a per-recipe notice in the log.
- A dependency version linked by more than one product appears in **each**
  product's row (each row states that product's true posture) but is counted
  **once** in the portfolio totals; the report banners the shared items so the
  two views reconcile.
- Where the data carries project ids, relabeled rows preserve the original in
  a `source_project_id` column, so a finding can still be traced to the
  dependency it came from.
- Products with no scanned version are named in a warning and absent from the
  report; a run whose products are all versionless fails fast rather than
  rendering an empty dashboard.
- When `--project` resolves to a single target, the flag is ignored (the run
  says so in the log). A `--project` glob that matches several projects is
  treated like a folder: the match is still narrowed to its product-marked
  projects.

### Findings by Project — `--exploit-maturity`

```bash
fs-report run --recipe "Findings by Project" --exploit-maturity kev,weaponized
```

- Keeps only findings carrying the named exploit-maturity tiers, using the
  same tier vocabulary as CRA Compliance (including the `cisa-kev` / `vc-kev`
  single-catalog tiers added in 2.0.4).
- Applied tiers are disclosed in the HTML and Markdown output and in JSON as
  `metadata.filters.exploit_maturity` (a list).
- Unknown tier names fail the run up front instead of silently matching
  nothing.
- Tiers match the finding's exploit intelligence, not only the displayed
  Exploit Maturity column: `kev` keeps rows by KEV-catalog membership (CISA or
  VulnCheck), so a kept row's Exploit Maturity cell may read `poc` or be
  empty.

### `fs-report changelog` is readable

- One line per entry, with inline Markdown stripped; `--full` / `-f` prints
  complete descriptions with a hanging indent.
- The 2.0.0–2.0.4 history was trimmed from 116 entries to 53 — new and changed
  features, reports, and fixes that change what you must do or know. Release
  notes and git history keep the rest.

### Version Comparison — component churn is version-aware

The report could list components as updated when nothing about them had
changed: churn matched on name alone, so a component carried at more than one
version cross-joined against itself — `tcp_cubic` at `5.10.61` and `2.3` on
both sides reported the phantom pair `5.10.61 → 2.3` *and* `2.3 → 5.10.61` in
the same run, and n versions of one name produced n² − n phantom rows. Common
on embedded images, where kernel modules and vendored libraries routinely ship
at several versions. Fixed:

- **Churn matches on name + version.** A version carried on both sides is
  unchanged; only surplus versions are reported, paired by closeness (`2.3`
  leaving while `2.4` and `3.0` arrive reports `2.3 → 2.4` updated plus `3.0`
  added). Equal-distance ties prefer the upgrade over the downgrade.
- **Names compare case-insensitively** (matching how findings match keys treat
  them, so a casing-only rename is no longer a removal plus an addition), and
  equivalent spellings such as `1.0` and `1.0.0` count as the same release.
  Suffixed versions stay distinct: a revision bump like
  `2.9.1+dfsg1-5 → 2.9.1+dfsg1-6` is still reported as an update. Rows with a
  blank component name are dropped from churn instead of being pooled under
  one empty name.
- **Findings Impact counts the variant that moved**, not every finding on the
  name.
- **Changed: the Components count** (KPI card and per-version progression)
  counts distinct components rather than distinct names, so an inventory
  shipping one name at several versions is no longer undercounted — expect
  this number to rise for firmware carrying duplicate component names.
- Churn, Findings Impact and the Components count share one identity rule
  (lowercased name + normalized version), so they can no longer disagree about
  whether two rows describe the same component.

### Changed

- **A filtered run that matches zero rows now writes a JSON metadata wrapper**
  (`data: []` plus the applied filters) instead of writing no JSON file, so
  automation can tell "filtered to nothing" apart from "report did not run".
  Applies to reports whose output formats include JSON.

### Fixed

- **Executive Dashboard's Highest-Risk panel was hardcoded to "Products".** It
  now says Projects by default and Products under `--product-only`.

## Version 2.0.4 (August 2026)

2.0.4 ships two new reports — **Human Readable SBOM**, a component inventory for
one project version that is meant to be read rather than parsed, and **Platform
Usage**, an org-wide adoption and hygiene view — alongside a cache
tenant-scoping security fix and two CRA Compliance improvements. See
`fs_report/changelog.yaml` for the full per-recipe diff.

### New report — Human Readable SBOM

A component inventory you can hand to someone and have them read.

```bash
fs-report run --recipe "Human Readable SBOM" --project MyProject
```

One row per component in the selected project version, with the same columns as
the platform's Components table — version, policy violation/warning counts,
findings split by Critical/High/Medium/Low, type, supplier, licenses, release
date, source, review status — plus the platform component id last, so any row can
be cross-referenced against the UI or an API call.

No charts, and no truncation. The table is the deliverable, and an SBOM that
silently drops rows is not an SBOM. Outputs HTML, CSV, XLSX, JSON and Markdown;
no PDF, because several hundred rows across fifteen columns is not a document
anyone reads.

**Three options:**

- `--include-file-components` — include `type=file` rows. **Off by default**:
  they are SAST placeholders with no license, supplier or release data, and on a
  firmware project there can be a great many of them. The exclusion
  is applied server-side. The report's notes always state that file components
  were excluded, so a shorter table is never mistaken for a smaller inventory;
  a count appears only when the filtering happened client-side, since
  server-side-filtered rows are never fetched and cannot be counted.
- `--policy-status` — add the violation and warning columns. **Off by default**:
  policy is a tenant-internal judgement, and the default report is a sheet you
  can hand to someone outside the tenant.
- `--finding-counts` — add the finding-count columns (total plus the
  Critical/High/Medium/Low breakdown). **Off by default**, and toggled as one
  group: the platform shows the total and the severity badges as a single
  Findings column, and a total with no breakdown is a half-answer. With them on
  the table sorts worst-first; off, alphabetically. Pass both for the internal
  view this report used to produce by default.

**On the counts:** the four severity columns cover CRITICAL/HIGH/MEDIUM/LOW.
NONE and INFO findings are included in the Findings total but have no column, so
the columns do not always sum to it — the report says so when that happens
rather than inventing a bucket the platform does not show.

**Version strings are shown percent-decoded.** Versions originate from purl
coordinates, where `+` must be escaped, so Debian and ipk components are stored
as e.g. `2.9.1%2Bdfsg1-5%2Bdeb8u6` and are shown as `2.9.1+dfsg1-5+deb8u6`. The
report says how many rows it decoded; the platform's stored value is unchanged.

**Not a replacement for Component List**, which is unchanged: that one is
portfolio-wide, charted, reports findings as a single number, and its "Policy
Status" column means *license* policy. The two share their license and source
resolution code, so a component's license can never differ between them.

### New report — Platform Usage

Answers a superuser's question: **how is this organization actually using the
platform?** It deliberately carries **no per-user or seat-based metric** —
that remains [User Activity](REPORT_GUIDE.md#user-activity)'s job.

```bash
fs-report run --recipe "Platform Usage"
fs-report run --recipe "Platform Usage" --folder "EU-Routers"
fs-report run --recipe "Platform Usage" --cache-ttl 24h   # recommended on large tenants
```

Three layers over four org-wide sweeps (`/folders`, `/projects` twice —
active and archived — and `/versions`, alongside the full scan history):

- **Inventory** — every folder, project and version, with folder labels as
  full breadcrumbs (`Root > Team A`) so same-named folders in different trees
  stay distinguishable.
- **Activity and freshness** — days since each project's most recent
  COMPLETED scan, bucketed Current / Aging / Stale / Dormant / **Never
  scanned** (its own bucket, not the far end of the age scale — a project
  nobody ever scanned has no date to age from), plus trailing-12-month trends
  for scan volume, new projects, new versions, ingestion-method mix, and
  per-folder throughput. A project holding versions but no completed scan of
  its own is usually an **assembly** — the scanning happens in the projects
  it depends on — so its freshness is inherited from that dependency tree
  instead of misreporting it as neglected.
- **Hygiene** — a short needs-attention list explaining anomalies in the
  counts rather than being one: no recorded creator, no folder, empty
  project, never-scanned project, version uploaded but never scanned, active
  project with no new version, and near-duplicate project names.

Report-level integrity is treated the same way a broken data feed anywhere
else in fs-report is: a failed inventory sweep, a scan-to-project join that
matches nothing, or the primary scan fetch hitting its own page/record
ceiling on a very large or old tenant each banner the HTML/Markdown output
above the KPI tiles they invalidate — rather than rendering a confident,
wrong report. Every threshold (freshness buckets, activity windows, the
dependency-walk cap) is a recipe parameter, not a constant.

Outputs: HTML (four tables + six charts), CSV/XLSX (projects plus
`_Folders`/`_Versions`/`_Hygiene` sibling tables), JSON (every table, all six
trend series, resolved thresholds, disclosure notes), and Markdown. (#207)

### Security fix

- **One tenant's cached platform data could be served under another
  tenant's name.** The on-disk API cache identified itself by **domain
  alone** — one shared multi-tenant host fronts every account, so two
  environments pointing at the same domain shared one cache file and one key
  space, and with a TTL set (the web UI and workflows enable a 4h cache by
  default) whichever ran last served its records to the other: findings,
  components, projects and scans alike. The cache filename now carries an
  HMAC-keyed digest of the account, reusing the same tenant-identity helper
  the AI narrative cache has used since 2.0.2. Offline / `--data-file` runs,
  which have no account, are unaffected. Two diagnostic bugs that had made
  this hard to catch are also fixed: `fs-report cache clear` with no flags
  printed a status table and deleted nothing while exiting 0 (reading as
  success), and `cache clear` / `cache status` ignored `~/.fs-report/config.yaml`
  when resolving the domain, so with the environment variable unset they
  reported on a different file than any run would actually read. (#209)

### CRA Compliance

- **New `cisa-kev` and `vc-kev` exploit-maturity tiers**, scoping
  `--exploit-maturity` to a single KEV catalog. `kev` keeps its existing
  CISA-or-VulnCheck union semantics and stays the recipe default;
  `cisa-kev,vc-kev` together is equivalent to it.
- **Fixed:** `--exploit-maturity kev` (or `weaponized`) could 400 the whole
  run — the live `/findings` RSQL dialect is narrower than assumed (no
  grouping parens, no cross-field OR). Only `cisa-kev`/`vc-kev` are pushed as
  a single RSQL clause now; every other tier routes through the existing
  wide-fetch strategy and narrows client-side, returning the same rows. (#208)

### Fixed

- **The per-version component cache no longer mixes component scopes.** The key
  covered only the endpoint and version, so two fetches of the same version
  asking for different component sets shared one entry. Nothing triggered it
  before — every component recipe excluded `type=file` — but
  `--include-file-components` would have quietly returned no file rows whenever
  an ordinary run had warmed the cache first. Existing cache sharing between
  Component List and Component Diff is unaffected.

- **Markdown output named the project by its resolved ID.** The `## Metadata`
  block read the project *filter*, which the engine rewrites to the resolved ID
  during scope resolution, so every Markdown report opened with a line like
  `| Project | 773e6419-4b61-5c46-aaaf-a6b62958f5f8 |` where the reader expects
  `| Project | dd-wrt |`. It now prefers the resolved name and falls back to the
  filter. Affects all fifteen Markdown renderers.

- **Clearing the API cache could delete your report history.** `fs-report
  cache clear` (and the web UI's "Clear API cache") matched every `.db` file in
  the cache directory except a three-name allow-list that omitted `history.db`,
  so clearing the cache also removed the run history. The web UI's clear was
  additionally a silent no-op on self-hosted and preview domains. Both were
  fixed in 2.0.4. *(This note was added retroactively.)*

## Version 2.0.3 (July 2026)

### New report — Reachability VEX Coverage

Answers one question: **how many findings could be auto-resolved right now?**

When binary analysis proves a vulnerable code path is unreachable in the deployed
build, that finding should carry VEX status `NOT_AFFECTED` with justification
`CODE_NOT_REACHABLE`. In practice the analysis produces the evidence and nobody
applies the decision, leaving risk dashboards inflated with findings already known
to be non-exploitable. This report puts a number on that backlog and shows which
project versions hold it.

```bash
fs-report run --recipe "Reachability VEX Coverage" --project MyProject
# Portfolio sweep, CRITICAL+HIGH only, resumable after an interruption:
fs-report run --recipe "Reachability VEX Coverage" \
  --min-severity high --cache-ttl 24h --verbose
```

The headline total leads the report, with its severity breakdown. Below it, one row
per project version: unreachable count, how many already carry the status, how many
a single `--autotriage` run would close, that number split by severity, how many
need human review, and the coverage percentage.

**Individual findings are not listed.** A real run produced 522 of them; a 500-row
table is not something anyone reads. The table is a rollup, not a truncation —
nothing is lost. `vex_recommendations.json` carries every gap that has the platform
ids the VEX API needs — the auto-resolvable ones *and* the needs-review ones, since
`--vex-override` exists to apply the latter — each row tagged with a `gap_class`, so
that file's row count is not the headline. Gaps missing those ids are in neither the
file nor the headline; the `gap_detail` block of the `json` output is the only
complete row-for-row artifact.

Three numbers are kept deliberately distinct:

- **Auto-resolvable** counts unreachable findings that carry *no* stored VEX status
  *and* carry the platform ids the VEX API needs. It is intentionally smaller than
  the raw gap count, and the rule is the applier's own — it equals exactly what a
  default `--autotriage` run closes: the applier skips a finding whose status a
  person or gate already set, and cannot apply one with missing ids. Counting those
  would promise closures that never happen.
- **Needs review** counts unreachable findings already carrying some stored status —
  `EXPLOITABLE` / `FALSE_POSITIVE` / `RESOLVED` / `RESOLVED_WITH_PEDIGREE`, and also
  `IN_TRIAGE`, the open/untriaged platform statuses `OPEN` / `UNKNOWN`, or any
  unrecognized value. They are excluded from the headline and need `--vex-override`.
  `OPEN` / `UNKNOWN` are the counter-intuitive case, and the report says so in its
  notes: nobody has triaged those findings, but the applier's gate is "has a status
  stored at all", so they still count as needs-review. On a tenant whose findings all
  carry `OPEN`, a headline of 0 is the honest answer and the cause is that gate rather
  than anyone's triage decision.
- **Reachability state** is inferred from the finding data, keeping a null score
  (analysis never ran) distinct from `0` (ran but inconclusive). A `NOT_RUN` version
  is excluded from both sides of the coverage ratio and its zero counts mean
  *unknown*, not clean — the report will not print a coverage percentage it didn't
  measure.

Triage Prioritization already emits the same `NOT_AFFECTED` recommendations, but it
can't answer "how much can I close": no rollup, an `already_triaged` flag that is a
single boolean across all statuses, `--triage-n` truncating unreachable findings
first because they score lowest, and no never-ran gate. Triage Prioritization is
unchanged by this release — use it to decide what to fix, and this to see how much
noise you can remove.

**The table is a work list.** A row appears only where there is at least one
auto-resolvable finding — fully-covered versions, needs-review-only versions and
versions where reachability never ran are left out of it. They are still counted in
every KPI and in the coverage percentage, and the number omitted is stated beneath the
table, so a shorter table never reads as a smaller problem. Rows are grouped by folder
first, since folders are the platform's access boundary and each one can be handed to
its owning team as a contiguous section. The complete per-version list is always in the
`json` output's `coverage_by_version`.

**Every input that narrows the audit is disclosed in the output**, so a partial audit is
never presented as a complete one. That covers the severity floor, `--detected-after`,
`--standalone`, whether the current version or every version was audited — and, on an
unscoped portfolio run with no `--period`, that only projects scanned inside the default
30-day window were discovered at all, with the flag to widen it. This matters more than
it sounds: on a large tenant that default silently bounds which projects are audited, so
the headline is a floor rather than a portfolio total unless you widen it.

Project and version names are platform deep links —
`https://<domain>/projects/<project_id>` and
`https://<domain>/projects/<project_id>/versions/<project_version_id>` — in both the
HTML and Markdown output. A cell whose domain or id is missing renders as plain text
rather than a broken link.

Outputs HTML, CSV, XLSX, JSON, MD and PDF (**landscape A4** — the rollup renders
fifteen columns; the CSV and XLSX carry seventeen, adding the two platform ids the
rendered table folds into deep links), and appears in `fs-report list recipes` and as a Command Center tile
under **Remediation**. The severity floor is also settable from the UI — a **Minimum
severity** select on the card's config back, in the prerun modal, and in the Workflow
Builder step inspector.

### New flag

- **`--min-severity`** (`critical`/`high`/`medium`/`low`) scopes Reachability VEX
  Coverage to a severity floor, applied server-side. Any floor excludes
  `none`/`info` — the severity enum's tail has no defined rank — so omit the flag
  to audit every severity. When a floor is set, every coverage figure in the
  report is labelled with it, since the denominator is then severity-scoped
  rather than portfolio-wide.

### Notes

- `--open-only` is **ignored** for Reachability VEX Coverage and logs a warning.
  `NOT_AFFECTED` findings are that report's coverage denominator, so excluding
  them would report 0% coverage on every project.
- On large organizations pass `--cache-ttl 24h`. Findings are cached per project
  version as each batch lands, so an interrupted sweep resumes rather than
  restarting — but that resume is only active when a TTL is set.

### Security fix — web VEX auto-apply

- **The web could apply VEX recommendations for a report it is not permitted to
  auto-apply.** The interactive auto-apply inherited the CLI's apply precedence, which
  includes Configuration Analysis Triage — a report deliberately excluded from the web's
  allow-list. Because it outranks Reachability VEX Coverage, a web run that selected both
  cleared the destructive-write confirmation on the strength of the *permitted* report
  and then wrote the *other* report's recommendations to the platform. The apply set is
  now filtered through the web's own allow-list, and the underlying helper requires every
  caller to state which reports it may apply, so a new call site cannot silently inherit
  a broader scope. Workflow auto-apply remains a False-Positive-Analysis-only carve-out,
  so no saved or unattended workflow can write VEX.

### Changed — `--autotriage` apply precedence

- `--autotriage` now honors a documented precedence — Triage Prioritization → False
  Positive Analysis → Configuration Analysis Triage → Reachability VEX Coverage —
  instead of applying whichever recommendations file happened to be found first. Exactly
  one file is applied per run, so a run that produced more than one prints the reports it
  skipped and points at `--apply-vex-triage <path>` for the rest. The web surfaces the
  same information, including when a confirmed apply turns out to have nothing it is
  permitted to write.

### Fixed — affects every cached run

- **Cached runs no longer exhaust the file-descriptor limit.**
  `sqlite3.Connection.__exit__` commits but does not close, so every cache probe
  leaked a connection and its three WAL file descriptors. A portfolio sweep
  probes the cache once per project version, so on a 1,166-version tenant this
  crossed macOS's 256 soft limit and SQLite started reporting
  `unable to open database file` — which reads like a corrupt cache, so the
  instinctive fix (clear it and retry) only forced a full refetch. Connections
  are now closed on the way out, with commit/rollback semantics unchanged.
  This is not specific to the new report: it affects any run using `--cache-ttl`.
- **One report can no longer receive another's pruned findings data.** The
  in-memory findings cache keyed on the query signature but stored the frame
  *after* per-batch column pruning, so two recipes issuing the same query shared
  an entry while expecting different columns. Triage Prioritization and
  Reachability VEX Coverage collided this way, which would have turned
  "reachability never ran" into "ran, nothing unreachable". The key now includes
  a payload-shape token, closing the whole class.
- **`NaN` and `Infinity` no longer reach JSON output.** They were emitted as bare
  `NaN` / `Infinity` tokens — which Python's own reader accepts but `jq`, Go and
  Postgres reject, so a file looked fine locally and failed in a pipeline. `default=str`
  never caught them because a float is already serializable. They are now scrubbed
  recursively on every JSON write path.
- **A corrupt `+/-Infinity` reachability score no longer reads as certainty.** `NaN` was
  handled but infinities were not, so an infinite score classified a finding as
  REACHABLE or UNREACHABLE with full confidence and entered both the coverage
  denominator and the headline. It now fails closed to never-ran and is flagged, exactly
  as an unparseable value already was.

## Version 2.0.2 (July 2026)

2.0.2 is a fix-and-hardening release on the 2.0 line: a cross-customer AI
remediation-cache leak is closed, the License Report gains SPDX compound
license expressions plus folder/URL/policy detail columns, several web-UI
scope-resolution and folder-breadcrumb fixes land, and a handful of light-mode
contrast and PDF-rendering issues are fixed. See `fs_report/changelog.yaml`
for the full per-recipe diff.

> **Still pending — offline chart-in-PDF.** The chart libraries are **not**
> bundled in 2.0.2. Chart-bearing PDFs still require network access to
> `cdn.jsdelivr.net` at render time; chart-free PDFs render fully offline.
> Air-gapped customers who need chart-in-PDF should continue to stay on
> `release/1.9`. Bundling remains planned for a later release.

### Security fix

- **AI-generated remediation narrative could leak across customers.** The AI
  content cache (`~/.fs-report/cache.db`) keyed cached narrative by CVE/finding
  and provider/model only, with no project or tenant scope, so AI-guided
  remediation text generated during one project's triage run could later be
  served **verbatim** to an unrelated project — including customer-identifying
  text baked into the original prompt. The cache is now scoped by
  `(tenant, project)`: tenant is `hash(domain + auth_token)` (the account is
  the boundary, not the host); project is the stable `project_version_id`. A
  missing or degraded identity forces regeneration rather than a cross-project
  match. The triage prompt no longer includes the literal project name, so the
  shareable `--ai-prompts` file can't name a customer either. A cache
  schema-version bump automatically purges narrative rows cached under the old
  unscoped keys on the first run after upgrading — **no manual cache-clear
  needed.** Library-fact caches that are project-blind by design (CVE
  identity/applicability, NVD detail) are unaffected. (#191)

### License Report: compound expressions + new columns

- **SPDX compound license expressions.** Handles `Apache-2.0 AND
  GPL-3.0-only`, `(A AND B) OR C`, and similar via a precedence-aware
  recursive-descent parser (`WITH` binds tightest, then `AND`, then `OR`;
  parentheses honored). A resolved **Concluded** license is used as-is; an
  unconcluded compound expression is evaluated **worst-case** — `AND` lists
  every branch's obligations, `OR` shows the single most-restrictive branch
  (or the whole winning AND-group, so co-obligations are never dropped). Two
  new columns: **License Expression** (the full compound string) and
  **Attribution Required** (`TRUE`/`FALSE`/blank — `FALSE` only when every
  governing license is in the no-attribution set: `0BSD`, `MIT-0`, `CC0`,
  `CC0-1.0`, `Unlicense`). Applies across the summary table, detail table,
  CSV, and XLSX. (#196, #200)
- **New detail columns + column order:** `Folder, Project, Component,
  Version, Risk Category, License, Policy Status, URL`. **Folder** is each
  component's own project folder breadcrumb (root→leaf), populated even on
  folder/portfolio-scoped runs and distinguishing same-named projects in
  different folders. **Project** is now always populated. **URL** links to
  the platform's own license reference when present, else a synthesized
  `https://spdx.org/licenses/<id>.html` covering every SPDX id (including
  exception-bearing ones) — blank only for free-text names or unresolved
  compounds. A new **License policy distribution** doughnut chart renders
  alongside the existing risk-distribution chart. (#194, #195)
- **Policy Status accuracy fix.** Now reads the platform's resolved
  per-component policy first, falling back to the tenant policy map only when
  absent — fixes deprecated SPDX ids the tenant map keyed wrong (e.g.
  `LGPL-2.0` now correctly shows **Violation**, matching the platform UI,
  instead of `None`). (#194)
- **Cache fix:** a blank **License** on any cached run for components
  licensed only via the legacy `licenses` field (e.g. `jakarta.servlet-api`)
  — the cached field projection had omitted it. Cache keys now fold in each
  endpoint's field projection, so a projection change self-heals with a
  one-time re-fetch on the first run after upgrading rather than silently
  serving stale fields until TTL expiry. (#194)

### Web UI: scope resolution + folder breadcrumbs

- **Fixed report runs failing with `Could not resolve version name`** when
  multiple projects shared a name across different folders and the launch
  scope selected by name (the engine resolved the first same-named match,
  which could be the wrong folder). The web UI now carries the project **ID**
  behind the scenes for resolution — across the run bar, prerun modal, and
  Workflow Builder (including saved specs on reload) — while the project
  **name** remains the only value shown or stored; no IDs on screen. (#193)
- **Report History** and the **Running Reports monitor** (plus `/runs` and
  the run-canvas source node) now show a full folder breadcrumb in their
  scope line — e.g. `Root > 4NEO-1.11.0-QA-SNAPSHOT > Tenere Common
  @ 2026-07-09` — instead of a raw folder ID or a bare project name. (#192,
  #193)

### Fixed

- **Engine:** report runs pinned to a project version whose **name is a bare
  integer** (e.g. a version literally named `1`) no longer 404 — the numeric
  name was mistaken for a literal version ID. The engine now resolves by name
  first, falling back to a literal-ID interpretation only when no version in
  the project matches that name. (#197)
- **CVE Component Evidence:** Evidence File Paths were blank on the Helix
  back-end (the report called a legacy route that 404s there). Match evidence
  now works on both back-ends via try-then-fallback, and nested-archive
  evidence paths now collapse to their top-level archive and dedupe, so a jar
  with hundreds of members renders as a single row instead of thousands.
  Firmware filesystem images are deliberately not collapsed. (#201)
- **Component Diff:** the comparison report's left-only/right-only tables cap
  at 12 rows behind a "Show all N components" button, which can't fire in a
  static PDF — PDF output now force-reveals every row and drops the dead
  button, matching the sibling Finding Diff and Triage Status Diff reports.
  (#202)
- **Light-mode contrast:** the Builder's Run button, the Run page's primary
  actions (Replay, expired-run "Report History" link), report-/workflow-card
  category icons, and run-log text on the dark log surface were all styled
  for the dark canvas and read poorly or were invisible in light mode. All
  now meet WCAG AA / the 3:1 graphical minimum. (#190)

## Version 2.0.1 (July 2026)

2.0.1 is a maintenance-and-feature release on the 2.0 line. It ships a new
**Exploitability Evidence** report family, brings the **CRA Article-14 SRP
notification cascade** live end-to-end, adds **Jira/tracker ticket creation**
from the web UI, and rounds out observability (`--progress-file`, per-run AI
token usage, a `doctor` preflight) alongside a broad batch of report, web-UI,
and security fixes. See `fs_report/changelog.yaml` for the full per-recipe diff.

> **Still pending — offline chart-in-PDF.** The chart libraries are **not**
> bundled in 2.0.1. Chart-bearing PDFs still require network access to
> `cdn.jsdelivr.net` at render time; chart-free PDFs render fully offline.
> Air-gapped customers who need chart-in-PDF should continue to stay on
> `release/1.9`. Bundling remains planned for a later release.

### Breaking changes

- **VEX writes now send only status-valid fields (alloy `{status}` contract).**
  A VEX status update transmits only the fields semantically valid for the
  chosen status — `justification` for `NOT_AFFECTED`; `response` for
  `EXPLOITABLE` / `RESOLVED` / `RESOLVED_WITH_PEDIGREE`; neither for
  `IN_TRIAGE` / `FALSE_POSITIVE`. This removes the old workaround that
  force-filled `response=WILL_NOT_FIX` + `justification=CODE_NOT_PRESENT` on
  every PUT and stamped nonsensical dispositions. Applies to both the CLI/bulk
  apply path and the `--serve` web UI. **BREAKING for helix-backed
  deployments:** fs-report now follows the alloy `{status}`-only contract and
  surfaces a helix HTTP 400 rather than masking it, so **helix users must pin
  to `release/1.9`** until helix relaxes its schema. (#164)

### New: Exploitability Evidence report family

A new evidence-backed CVE-exploitability deliverable, consumed from a forge
dataset via `--data-file`. (#165, #166)

- **Exploitability Report** (internal/console mode) — a standalone,
  evidence-backed CVE-exploitability dossier. Outputs HTML + PDF. It is
  query-less and `auto_run:false`, so it runs only via an explicit
  `fs-report run --recipe`.
- **Exploitability Report (Shareable)** (external/redacted mode, Briefing
  layout) — the same dossier redacted for customers and regulators. Shares one
  transform with the internal recipe; HTML + PDF; `--data-file` required.
- **New `Exploitability Evidence` navigation category** — a fifth
  `nav_category` (joining Executive, Investigation, Remediation, Compliance),
  surfaced across the web Report Launcher, Report History, category-filter
  chips and badges, with a crimson accent and a flask launcher icon.
- **`exploitability-dataset/v2` contract, owned by fs-report.** The recipes
  consume a forge-produced v2 export; fs-report owns the schema
  (`fs_report/schemas/exploitability-dataset-v2.schema.json`) and validates it
  on load with actionable, path-prefixed errors. A single schema carries two
  fill-levels (internal-complete vs shareable-redacted); a legacy v1 export
  still renders via a retained dual path until cutover.
- **Standalone §0–§7 layout** — bucketed by verdict: identity header, decision
  summary with a bucket roll-up and Top-N prioritized actions grouped by shared
  remediation target, must-fix EXPLOITABLE cards, proven-not-affected (trust
  tiers), tested-inconclusive, an affected-by-version compact table,
  could-not-be-assessed, method/honesty notes, and provenance/replay. Evidence
  is prose-first, and supersession keyed on `finding_id` keeps
  same-CVE-different-component findings distinct.
- **`--data-file` extended for object recipes.** Query-less "object" recipes
  (`transform_input: object`) now consume the whole `--data-file` JSON dict
  un-coerced (a forge export) instead of being DataFrame-coerced. Such recipes
  are `auto_run:false` and fail with an actionable contract message if run
  without `--data-file`.

### New: CRA Article-14 SRP notification cascade (live)

The CRA Significant-Risk-Product notification cascade is now a working
end-to-end producer. (#167, #177, #180)

- **Three SRP-cascade producer recipes** — `early_warning_notification` (24 h),
  `vulnerability_notification` (72 h), and `final_report` (14 d). Each is fed
  the forge `exploitability-dataset/v2` export via `--data-file` and emits a
  JSON package conforming to the vendored `cra-stages.schema.json` (consumed by
  the fs-comply SPA). All three run off one shared dataset, giving continuity by
  construction. (There is no `--stage` flag; these replace the earlier
  single-stage generator.)
- **`operator_input` pass-through.** For seven manufacturer-knowledge fields
  (product class, annex category, measures taken, security update, update-
  available-since, automatic update, root cause), an assembler-injected
  `operator_input` string now flows into the filing, letting operator-authored
  answers replace the derived placeholder. `user_actions` and
  `actively_exploited` are deliberately excluded; blank/non-string values fall
  back to the placeholder. (#177)
- **Scope guardrail for direct `--data-file` runs.** `--cve` / `--component` /
  `--version` / `--project` / `--folder` now act as a hard subject filter
  (matched case-insensitively by id/name/label/folder-name). A scope that
  matches nothing raises an error instead of silently picking the wrong
  subject; a multi-subject export emits an ambiguity warning; a structurally
  invalid `--data-file` fails fast with an actionable contract error.
- **Cleaner recipe catalog.** The three SRP-cascade recipes are now
  forge-audience and no longer appear in the default `fs-report list recipes`
  or the web recipe sidebar (still resolvable by explicit `--recipe`, or via
  `list recipes --audience forge|all`). The web `/api/recipes` endpoint now
  filters to audience-None, which also hides four pre-existing forge-consumer
  recipes (Customer Brief, Customer Brief Detailed, Assessment Overview,
  Workflow Summary variants) from the dashboard, matching the CLI default.
  (#180)

### New: Jira / tracker ticket creation from the web UI

Triage Prioritization report pages gain per-row action buttons (Jira, Triage,
Remediation) that create **real** tracker/Jira tickets via a new serve-side
`POST /api/tracker/tickets` endpoint against Customer API v0.3.0. It offers
single / one-per-finding / one-per-component / one-for-all modes, groups the
selection by project version (K versions = K tickets), confirms before creating
more than one, and reports created keys, per-version failures, and platform
degradation honestly. Ticket creation works only under `--serve` with the
server holding credentials — the manual browser-token connect mode is
explicitly unsupported for ticket creation (the modal says so). (#162)

### New: bulk-VEX apply

VEX application now uses the platform's native bulk-set endpoint for integer
project-version/finding IDs (UUID / non-integer IDs still use single-PUT). As a
result, `--vex-concurrency` is redefined from "parallel API requests" to
"parallel VEX-apply work units (1–5)", metering concurrent bulk batches plus
single-PUT fallbacks, and the CLI VEX summary now reports throughput as
items/s instead of req/s. (#161)

### New: `fs-report doctor` and first-run diagnostics

- **`fs-report doctor`** — a read-only first-run preflight that reports the
  fs-report/Python version; whether credentials are present and their source
  (flag → env var → config file, with the token masked); domain normalization;
  DNS resolution; API reachability and token validity (one lightweight probe,
  with targeted hints for 401/403, TLS/corporate-proxy CA errors, 429, and
  captive portals); and run-log directory writability. Accepts
  `--token`/`--domain`. Exit 0 = healthy (warnings allowed), 1 = any failure.
  (#182)
- **Run-log path on failure.** Every `fs-report run` failure exit now prints
  `Full run log: ~/.fs-report/logs/<date>_<run_id>.log` once a run has started,
  so support can request the log file instead of screenshots. Pre-run
  validation failures (bad flags, missing credentials) have no run log and
  print none. (#182)
- **`setup.sh` fixed for modern Debian/Ubuntu (PEP 668).** The customer-shipped
  `setup.sh` now installs pipx via the system package manager (sudo-guarded
  apt/dnf; root needs no sudo) instead of `pip install --user pipx`, which
  fails with `externally-managed-environment` on Debian 12+/Ubuntu 23.04+. It
  falls back to user-level pip on sudo-less/RHEL-without-EPEL hosts; the README
  gains a PEP 668 note and a `doctor` pointer. (#182)

### New: run observability

- **`--progress-file <path>` on `fs-report run`** appends one JSON line per
  engine progress event (`run_start`; `recipe_start`/`recipe_complete` with
  1-based index/total mirroring the web SSE payload;
  `section_start`/`section_complete` for compound children;
  `run_complete`), each stamped with `run_id` + UTC ISO timestamp, so an
  external supervisor can tail live run progress from the plain CLI path. The
  stream is append-only (delimit runs by `run_id`) and best-effort (a failed
  write warns and disables itself, never aborting the run); consumers must not
  assume start/complete pairing, and a missing `run_complete` line means the
  process died. (#172)
- **Per-run AI token usage in `--headless` JSON.** When a recipe's transform
  ran an LLM, its `stats` block now carries `ai_usage`
  (`{input_tokens, output_tokens, models:{…}}`) — raw provider-reported counts
  only (no pricing math), with a per-model breakdown. Compound bundles
  aggregate usage across AI-using children. The key is absent (not empty) when
  no billable usage occurred. (#176)

### New: CRA Compliance exploit-maturity tiers

- **Three new recognized tiers** — `botnet`, `commercial`, and `reported` — are
  now selectable via `--exploit-maturity`. All three are exploitInfo-token
  tiers with no server-side RSQL filter, so they follow
  `--unfilterable-tier-strategy` (like `ransomware`/`threat_actor`), and the
  🆕 Newly-Above snapshot-diff now detects their crossings. The default
  threshold is widened to include `botnet`, so botnet-attributed findings are
  promoted above-threshold by default; `poc`/`commercial`/`reported` stay
  recognized-but-opt-in. (#187)
- **Stricter tier parsing.** `--exploit-maturity` now rejects unknown tier
  names at parse time (exit code 2) instead of silently shrinking the
  notification queue (e.g. the token `botnets` vs. the tier `botnet`), and
  accepts tier names case-insensitively across the CLI, recipe YAML, and
  programmatic entry paths. (#187)

### Reports & web UI

- **CRA Compliance reframed as triage, not a verdict** (HTML + Markdown). The
  SLA-breach banner, 🔥 section callout, "How to use this report" preamble, and
  report intro no longer read "N potential actively-exploited vulnerabilities
  detected"; they now read "N findings flagged for CRA review … a triage list
  to investigate, **not** a determination that a vulnerability is actively
  exploited or reportable." (#187)
- **`Project` column restored** on CRA Compliance HTML/PDF across all five
  sections and on the False Positive Analysis HTML + Markdown candidates table,
  matching the XLSX/CSV so multi-project reports show which project each row
  belongs to. (#185)
- **Command Center deliverable links open in a new tab.** Clicking a finished
  report in Command Center now opens it in a new browser tab instead of
  navigating away from the dashboard; the run canvas and error-log rows still
  open in the same tab. (#184)
- **Sticky run bar docks flush** beneath the fixed topbar on scroll instead of
  leaving a gap where content bled through. (#184)
- **Builder reorder fixed at 6+ steps.** The drag DOM/model desync that made
  saved workflows run in a different order than displayed is fixed, and
  dragging now autoscrolls the canvas on long lists, including the former
  status-bar dead zone at the bottom edge. (#183)
- **Light-mode readability fixed.** The pop-up toast notification no longer
  renders black-on-black, and Builder step cards / compound section rows no
  longer appear as dark-navy blocks with near-black text in the light theme.
  (#170)
- **Command Center KPI/scan-queue trimmed for v0.3.0.** The KPI band drops the
  "Active users / 30d" tile (now three tiles) and the scan-queue rows drop the
  per-version "created by" author chip, because `ScanV0.createdBy` is not
  populated on Customer API v0.3.0. (#161)

### Fixed

- **License Report never finishes (CST-795).** Per-version CycloneDX SBOM
  `group` lookups are now cached in the sqlite raw cache (dedicated,
  fingerprint-invalidated 7-day TTL), so repeat portfolio runs skip redundant
  full-SBOM downloads. Caching activates whenever a cache exists (the web UI
  defaults to 4 h), and the run log now prints "N SBOM(s) fetched, M served
  from cache." First-run cost is still one SBOM download per version. Also
  affects Component List and Findings by Project. (#181)
- **Component List `Group` column frequently empty.** The Group/namespace
  column is now populated from the SBOM bom-ref or PURL when the CycloneDX
  `group` field is absent, and engine-level SBOM group enrichment is no longer
  clobbered by the transform. (#161)
- **Scan Quality & Remediation Package on UUID-ID backends.** These reports
  (including `--ai` / `--ai-prompts`) previously raised `ValueError` and
  produced no output on backends that issue UUID project/version IDs because
  IDs were cast with `int()`. IDs are now string-normalized
  (with float `.0` stripping), restoring the reports on UUID backends while
  preserving int-typed IDs on legacy backends. (#159)
- **CRA SRP verdict text no longer self-contradictory.** Reachability and
  exploit-nature lines are now gated on an affirmative verdict, so a
  NOT_AFFECTED/INCONCLUSIVE finding no longer renders "confirmed reachable" or
  proof-of-crash text; `vuln_nature`/`potential_impact` are sourced from the
  CVE description (else weakness text) instead of a truncated verdict summary.
  (#180)
- **Shareable exploitability redaction fixed.** External/shareable mode now
  re-strips only internal-only fields while **never** redacting the proof
  (evidence summary, backport commit, crash signal/symbol, reachability fact,
  code locus, replay chain), fixing the case where redaction had gutted the
  evidence. (#166)
- **Briefing header "0 records" fixed.** Bucketed object-recipe output now
  prefers a transform-supplied record count over `len(main)` when the primary
  frame is empty. (#166)
- **Bulk VEX batch cap lowered to 500.** A 5000-item PUT tripped the client
  read timeout; the cap now matches the platform limit (500), so large
  re-triage runs complete reliably. (#164)
- **Configuration Analysis Triage** now sets an explicit `NOT_AFFECTED`
  justification on its VEX writes, keeping its dispositions valid under the new
  status-gated body. (#164)
- **`fs-report list projects --filter` help text** corrected from the no-op
  `archived==false` example to `archived==true` (help string only). (#161)
- **Credential redaction in run logs, SSE stream, and bridge.** Run logs, the
  web SSE live-log stream, and the JSON-RPC bridge log handler now redact the
  active AI provider's API key (Anthropic/OpenAI/Gemini/Copilot) and the
  `--compare-token` in addition to the platform auth token — closing a leak in
  the very log files integrations upload for remote debugging. (#173)
- **Copilot short-lived-token gap closed.** A runtime-secret registry lets any
  credential minted mid-run be scrubbed by all already-attached log filters, so
  Copilot's exchanged bearer (and the GitHub token spent to obtain it) are now
  redacted from logs, the SSE stream, and the bridge. (#175)

### Dependencies

Security bump of nine CVE-flagged dependencies for 2.0.1 (repo source-scan
findings dropped from 99 to 43): **starlette 0.52 → 1.3.1** (major; powers
`--serve`), **fastapi 0.129 → 0.139**, **urllib3 2.7.0**, **python-multipart
0.0.32**, plus idna/pygments/python-dotenv floors and a pydantic floor of
`^2.9.0` (dev: pypdf, black, pytest). OSV fixed-in floors are now encoded in
`pyproject.toml` so metadata installs can't select vulnerable versions. No CLI
flags, reports, or behavior changed, and the full suite stayed green across the
starlette major. (#178)

## Version 2.0.0 (June 2026)

2.0.0 is the first major release since the 1.9 line. It pairs a new PDF
engine and the removal of the Helix (v2)
compatibility layer with a fully redesigned web UI and three new ways to build
reports — compound bundles, scope comparisons, and a visual Builder. See
`fs_report/changelog.yaml` for the full per-recipe diff.

### Breaking changes

- **PDF rendering switched from WeasyPrint to Playwright + Chromium** (rip-and-replace; no engine toggle, no fallback). Chart.js charts that previously rendered as blank regions in WeasyPrint PDFs now render live. The public `PDFRenderer().render(...)` API is unchanged. New `fs-report install-engine` subcommand pre-stages the Chromium binary (use `--with-deps` on bare-metal Linux); otherwise it downloads (~150 MB) on first render. **Air-gapped caveat:** until a future release bundles the chart libraries, chart-bearing PDFs need network access to `cdn.jsdelivr.net`; chart-free PDFs render fully offline. Customers needing offline chart-in-PDF should stay on `release/1.9`.
- **Helix (v2) backend auto-detection and all v2-specific branches removed.** fs-report now talks the alloy wire contract to every backend. Notably **reversing** what 1.9.9 shipped (see below): Scan Analysis's `bssMessage`→`errorMessage` normalization is gone, so failed-scan error columns are empty on helix until the platform renames the field back. The `APIClient(is_v2=...)` kwarg is also removed (direct callers get `TypeError`). Helix-backed customers should pin to `release/1.9` until helix reaches contract parity with alloy.
- **Permanent HTTP errors now fail fast.** A permanent 4xx during a paginated fetch (other than the documented 404 end-of-pagination signal) now raises with the wire error attached, instead of silently returning an empty/partial result and producing a blank report.
- **CLI: bare `fs-report --recipe ...` is no longer supported.** Report generation now runs under the `run` subcommand — use `fs-report run --recipe ...`. The old hyphenated `list-recipes` / `list-projects` / `list-versions` commands still work but emit a deprecation warning (canonical: `fs-report list recipes`, etc.). Update any scripts or CI pipelines accordingly.

### New: redesigned web UI ("Command Center")

`fs-report serve` (or bare `fs-report`) now opens a fully redesigned web app:

- **Command Center home** with pinnable reports and a live **Running-Reports monitor**.
- **Per-report card configuration** — a gear/flip card lets you set each report's scope, filters, triage, and AI options and save them as per-report overrides, without touching the CLI. Field visibility is gated per recipe (you only see the inputs a report consumes), with a dedicated AI settings tab.
- **Live Run canvas** at `/run/{id}` that visualizes a run as it executes, a navigable **run history** (`/runs`), and **saved configurations** (`/saved`).
- **Scan Queue** page (`/queue`), and redesigned **Report History** and **Settings** pages.
- **Folder** is now a first-class run target across the UI.

### New: Builder

A visual authoring surface (formerly "Workflow Builder") for multi-step **workflows**, **compound reports**, and **comparison reports**. Build a report definition in the browser, run it, and export it to multiple targets.

### New: Compound Reports

Bundle several recipes into one combined deliverable. Author them in the Builder or from the CLI with the new **`fs-report bundle`** command; they appear in a **Compound** group under `fs-report list recipes`.

### New: Comparison Reports

The new **`fs-report compare`** command diffs two scopes — two project versions, two projects, or two folders — passed as `--left` / `--right` references. Four comparison recipes ship: **Component Diff, Finding Diff, License Diff, Triage Status Diff**. See `REPORT_GUIDE.md` for usage.

### Web report-configuration parity

The web UI now exposes report-config controls that were previously CLI-only:

- Triage tab, universal Filters, and custom date ranges.
- **Destructive VEX-write apply** (autotriage) from the web, gated by a server-enforced confirm with a dry-run preview → apply-for-real flow (interactive surfaces only; not in the Builder).
- File uploads for scoring weights, deployment context, and apply-VEX-file.

### Rendering

All bundled report templates were migrated to a unified "console shell" for consistent chrome and styling; several charts moved from Chart.js to ECharts.

### Licensing

The project license changed from **MIT** to **FSL-1.1-MIT** (Functional Source License).

### Other fixes

- **Executive Dashboard**: the summary-mode components fetch now contains platform "poison-row" 400s (a single malformed row) instead of aborting the whole fetch.
- **Version Comparison (web)**: a stale global scope no longer poisons the config; version selection is now coupled to the chosen project, and an "All versions" toggle was added.
- The output directory is now created before the first fetch-progress write (avoids a first-run error).
- Light-mode accent picker, and assorted Command Center / Builder polish.

## Version 1.9.9 (May 2026)

### CRA Compliance — morning-queue redesign

The CRA Compliance recipe has been rewritten as a structured 5-section morning-queue optimized for daily automation runs and the EU Cyber Resilience Act Article 14 24-hour ENISA notification obligation.

**5-section model:**

| Section | Symbol | Description |
|---------|--------|-------------|
| SLA-Breach Risk | 🔥 | KEV findings whose CISA notification clock has elapsed or is imminent |
| Newly Above Threshold | 🆕 | Findings that crossed an exploit-maturity tier within the `--since` window |
| Re-emerged | 🔁 | Findings that crossed a tier, were previously suppressed, and are now active again |
| Still in Triage | ⏰ | `IN_TRIAGE` findings sorted oldest-first. Section always populates; `--with-triage-age` opts into a per-finding `/activity` fan-out that computes `triage_age_days` from real first-triage timestamps |
| Full Snapshot | 📋 | Full A∪B inventory — audit appendix |

The four queue sections (🔥/🆕/🔁/⏰) are *mutually exclusive* per-row: a finding that qualifies for several appears only in the highest-priority one. 📋 Full Snapshot is *separate from the queue dedup chain* and contains every above-threshold finding — queue rows ALSO appear there, providing the "queue highlight + complete audit-appendix inventory" model the daily briefing delivers.

**New capabilities:**

- **`--since` delta detection** — the `--since` flag (default `24h`) drives the 🆕 and 🔁 sections. Set `--since last-run` to use the previous run's timestamp from snapshot state, ensuring no gap between consecutive automation runs.
- **CISA KEV catalog integration** — KEV findings are joined against the public CISA KEV catalog to derive a `cra_notification_deadline` column (dateAdded + 24 h). Controlled by `--kev-due-date-source` (`cisa` default).
- **EPSS / CVSS prioritization** — each section is sorted by severity then CVSS then EPSS so the highest-urgency rows surface to the top. Implemented as intra-section ordering, not a separate bucket column.
- **Per-finding /exploits and /activity fan-outs (opt-in)** — `--with-triage-age` enables a per-finding call to `/activity` to compute `triage_age_days` for the ⏰ section. Off by default to avoid per-finding API cost.
- **Snapshot-diff state persistence** — `--snapshot-diff on` (default) reads and writes a run-state file so `--since last-run` can reference the previous run's exact timestamp. `read-only` or `off` for environments that don't persist local state.
- **Exploit-maturity tier control** — `--exploit-maturity` overrides the active tiers (`kev,weaponized,poc,ransomware,threat_actor`); `--unfilterable-tier-strategy` controls how tiers the /findings API cannot filter directly are handled (`wide-fetch` default, `drop-tier`, `require-rsql`).
- **VEX status filtering** — `--include-status` / `--exclude-status` control which VEX statuses enter Fetch A; `--reachable-only` restricts output to `reachability_label==REACHABLE`.

**Output formats:** CSV, XLSX, HTML, MD. The Markdown output is the emailable artifact for compliance teams.

**New CLI flags (CRA Compliance only):** `--since`, `--exploit-maturity`, `--include-status`, `--exclude-status`, `--reachable-only`, `--with-triage-age`, `--kev-due-date-source` (`cisa` default; `none` disables the 🔥 section), `--unfilterable-tier-strategy`, `--snapshot-diff`.

### Report-layout changes

If you're upgrading from 1.9.8, expect these visible differences in the CRA Compliance report:

- **New KPI card set.** Replaces P1/P2/P3 and the KEV count with: **Period** (humanized `--since` window), **Total Findings**, **🔥 OVERDUE**, **DUE_SOON**, **Unknown Clock**, **Reachable**, **In Triage**. Counts cover all sections (not just 🔥), so the OVERDUE/DUE_SOON/Unknown headline numbers match what's visible in the queue tables. Note: 📋 Full Snapshot re-shows queue rows (A∪B audit appendix), so `Total Findings` ≠ naive sum of all five section row counts.
- **Breach-clock columns on every section.** 🔥 / 🆕 / 🔁 / ⏰ all show `breach_status`, `hours_until_cra_due`, and `cra_notification_deadline` columns; 📋 Full Snapshot carries the slimmer `breach_status` + `cra_notification_deadline` pair (audit-appendix view). For 🆕 and 🔁 the 24-hour clock starts from this report's run time (the customer is being made aware via this report); for the other sections it starts from when the platform first detected the finding.
- **`KEV Source` column on 🔥** — `CISA`, `VcKEV`, or `CISA+VcKEV`. Makes it obvious why some rows have blank notification deadlines (VcKEV-only rows aren't in the public CISA catalog).
- **`Threat Actors` column on 🔥 / 🆕 / 🔁** — populated from VulnCheck data per finding (rate-limited and retried, so high-volume reports surface evidence reliably). Trails the breach-clock columns because actor lists can be long. Ransomware-family and botnet-name data is fetched into the underlying row but not surfaced as separate columns in the current renderer; available in the raw row data for downstream consumers.
- **Reachability hidden on source-code projects.** The Reachable KPI card and the Reachability column only appear when the platform has reachability data for the project (binary scans). Source-code-scanned projects no longer show empty cells.
- **`🔥 OVERDUE` counts will be higher.** Previously, findings flagged via VulnCheck's KEV catalog (`VcKEV`, rather than CISA's catalog) often showed `Unknown Clock`. They now get a computable CRA Article 14 deadline anchored on the platform's detection time. On real customer data this commonly shifts most KEV findings from `Unknown` to `OVERDUE`.

### Removed

- **`priority` column** (P1/P2/P3) on the CRA Compliance report.
- **`--cra-priority-thresholds`** CLI flag and the corresponding `priority_thresholds` block in `recipes/cra_compliance.yaml`.

Prioritization within each section is still preserved via the existing severity → CVSS → EPSS sort. If you were keying on the `priority` column from CSV/XLSX output, sort by those three fields instead.

### Compound Reports Phase 1 — foundations for multi-recipe bundles

Foundations for the multi-recipe compound-bundle workflow (e.g. a monthly bundle: Executive Summary + CRA Compliance + …). Chart-in-PDF wiring is deferred to a follow-on release.

- **Design tokens (Python ↔ CSS single source of truth)** — `chart_palette.py` + `tokens.css` + `tokens.sha256` for chart/severity/nav colors, typography, plus non-color tokens (spacing, radii, motion, shadows) with explicit Python mirrors and parity tests. `scripts/check-token-drift.sh` guards the two sources from diverging.
- **Server-side chart SVG primitives** — `ChartRenderer.render_chart_svg()` dispatcher + 8 per-type SVG methods (doughnut + radar new; bar/line/pie/pareto/bubble/heatmap reuse existing PNG code paths). `HTMLRenderer._prepare_template_data()` builds `server_svgs: dict[str, str]` keyed by `recipe.output.charts[].name` when `pdf_target` or `fragment_mode` is true. Empty-data charts emit a `chart-unavailable` placeholder (no silent skipping).
- **Fragment-mode rendering** — `HTMLRenderer.render_fragment(recipe, report_data, heading_depth=2)` strips document chrome (no `<html>`, no `<script>`) and scopes every CSS selector under `.fs-section-<slug>` via the new `css_scoper.py` (tinycss2-based). `:root` stays global; `html`/`body` selectors get rewritten. The CRA Compliance template ships fragment-mode-aware out of the gate.

### Executive Dashboard — empty-CSV bug + secondary `Top Risk Products` CSV

- **Empty CSV fix** — Executive Dashboard's CSV output was being written as a single newline (24 bytes) on portfolio-wide, warm-cache, and `--folder` runs because the CSV branch in `report_renderer.py` rendered `report_data.data` (empty for this recipe) while the XLSX branch correctly read per-project rows from `additional_data["transform_result"]["project_table"]`. HTML and XLSX rendered full data; CSV was a near-empty file. Both renderers now share a single helper `_executive_dashboard_tables()` so they can't drift apart again.
- **New secondary CSV** — `<output>/Executive Dashboard/Executive Dashboard_Top_Risk_Products.csv` is now emitted alongside the main CSV, carrying the ranked top-risk list with risk scores. Pairs with the existing `Top Risk Products` XLSX sheet so CSV consumers have the same surface area as XLSX consumers.
- **Forward-compat WARNING** — `_build_charts` and the new helper log a clear WARNING when `transform_result["project_table"]` is missing or empty, so the empty-CSV symptom can no longer reappear silently.
- Caught by a QA pass that surfaced the same bug through three different scopes (portfolio-wide, warm-cache, and `--folder` runs).

### CVE Component Evidence — new recipe + README

- **New recipe** — `CVE Component Evidence` (on-demand). Per-version triage: lists every CVE-bearing component in a project version with the CVE IDs attributed to it and the file paths inside the firmware where the component was detected. Requires `--project` + `--version` (no `--cve` narrowing — the recipe always covers the full set of CVE-bearing components for the version). Uses an internal evidence endpoint for the file paths; `--cache-ttl` recommended for re-runs and `FS_REPORT_EVIDENCE_WORKERS` is an escape hatch if the endpoint is unhappy. Output formats: HTML + CSV.
- **README docs** — added a row to the Available Reports table and a CLI usage example block alongside the other per-recipe examples.

### Scan Analysis — helix `bssMessage` field rename handled

The platform's helix v2 backend renames the `/scans` endpoint's `errorMessage` field to `bssMessage`. Without handling this, failed-scan error columns were empty in Scan Analysis reports run against helix. fs-report now normalizes both names to `errorMessage` at the cache boundary and again at the transform layer, so the column populates regardless of backend. Alloy `errorMessage` wins when both happen to be present.

### HTML Reports — unified brand chrome

A QA pass surfaced three independent rendering bugs across every recipe that extends `base.html` (Executive Summary, Assessment Overview, User Activity, Findings by Project, False Positive Analysis, Workflow Summary):

- **Broken logo.** The embedded Finite State fallback in `base.html` had invalid base64 padding (3693 data chars + 1 `=` — not divisible by 4) so no browser could decode it and the header showed a broken-image icon. Replaced with the canonical valid blob and centralized in a new `_default_logo.html` partial used by every human-audience template.
- **Blank chart canvases.** `base.html` never loaded Chart.js, so `new Chart(...)` calls were swallowed by defensive `typeof Chart !== 'undefined'` guards. Chart.js is now loaded via a new `chart_libs` block (in a new `_chartjs.html` partial) that fires *before* the design-token defaults block, so the token-driven font/color/border settings actually apply. Chart-less recipes (Findings by Project, FPA, Workflow Summary) skip the ~80 kB CDN fetch.
- **Narrow container.** `base.html`'s `.container { max-width: 1024px }` made wide data tables feel cramped on modern displays. Removed on screen to match the standalone-template recipes; `@page` rules still own the printable area for PDF output.

Footer copy is now sourced from a single `_default_footer.html` partial across all 17 standalone templates plus the base-extending ones. Two outlier attribution strings ("Reporting Kit", "Reporting System") are gone. The copyright year is derived from `generated_at` so reports generated next year won't show a stale year.

A regression test guards against the base64-padding bug coming back.

### Findings by Project — Exploit Maturity column, clearer exploit-column names, self-documenting output

Prompted by a customer field question about reconciling the platform GUI's CSV export against the script-generated `Findings by Project` report. Three related changes:

- **New `Exploit Maturity` column.** A single tier string — `poc`, `weaponized`, or empty — read straight from the API, mirroring the platform GUI's `columns.exploitMaturity`. You can now filter by exploit maturity tier directly from the script-generated CSV/XLSX instead of falling back to the GUI export.
- **Two exploit columns renamed to match what they actually contain:**
  - `# of known exploits` → **`# exploit signal categories`** — it counts the distinct exploit-signal *categories* present in `exploitInfo` (maturity tiers, availability, KEV, in-the-wild flags), not a per-source exploit count. It caps around 7–9 and does **not** equal the platform UI's "Exploits" tally.
  - `# of known weaponization` → **`# in-the-wild exploitation signals`** — it counts botnet / ransomware / threat-actor reports, **not** the weaponized maturity tier. A CVE can be `weaponized` with zero in-the-wild signals.
  - If you key automation off the old CSV/XLSX headers, switch to the new names.
- **Self-documenting output.** Every column is now described in-place so nobody has to read source to interpret the report. XLSX gains a `Schema` sheet, HTML and Markdown gain a collapsible **Column reference** section, and CSV/JSON consumers get a machine-readable `Findings by Project_schema.json` sidecar next to the data file — all sourced from a single `output.columns` block in the recipe.

### Scan Quality — `unpacking_score = -1` renders as "Not Applicable"

When the platform reports an unpacking score of `-1` (unpacking doesn't apply to the artifact type), the report now shows **`Not Applicable`** across tables, the rating-distribution chart, and exports, instead of a bare em-dash. This makes "not applicable" clearly distinguishable from missing or failed scan data.

---

## Version 1.9.8 (May 2026)

### License Report — concluded-license precedence + accurate copyleft classification

- **`concludedLicenses` now drives License extraction** — the recipe reads `concludedLicenses` (the user-curated license that takes precedence over auto-detected `declaredLicenses`, per the field comments in `sqlite_cache.py`) and falls back to the structured `concludedLicenseDetails` / `declaredLicenseDetails` / `licenseDetails` arrays — mirroring the precedence already used by Component List and Customer Brief. Previously, components whose license was set only as a concluded license were classified as `Unknown` and dropped by `--license="…"`, so a portfolio-wide `--license="Sleepycat"` could surface a single project even when dozens carried the license. List-of-strings and list-of-dicts shapes (e.g. `[{"spdx": "Sleepycat"}]`, `[{"name": "Sleepycat"}]`) are now coerced to a proper SPDX string instead of leaking a Python repr into the License column.
- **Risk Category reads `copyleftFamily` from the API** — classification now reads `copyleftFamily` directly from the `*LicenseDetails` arrays (concluded > declared > generic), so it matches the platform UI exactly. The report previously relied solely on the in-repo `COPYLEFT_LOOKUP` SPDX table — Sleepycat (and any other licenses absent from that table) was silently classified as `Unknown` even though the platform marked it `Strong Copyleft`. The lookup table is still consulted as a fallback when a component's record has no `licenseDetails`, and `Sleepycat` has been added to it as belt-and-suspenders.

### Web UI

- **`WebAppState.save()` no longer drops resets-back-to-default on the floor** — keys whose value matched `DEFAULTS` were skipped during serialization and then merged on top of the existing on-disk config, so resetting a previously-customised setting (e.g. selecting `(default Finite State logo)`, or toggling a boolean back off) silently left the stale non-default value behind. Default-valued keys are now explicitly dropped from the merged dict before write so resets stick. New regression tests cover both string and boolean defaults.

### Docs

- **README — Windows PowerShell install instructions** — README now includes a Windows PowerShell `irm | iex` one-liner alongside the existing bash one-liner, plus local-clone usage of `setup.ps1 -FromSource`, current-session and persistent (`[Environment]::SetEnvironmentVariable`) env-var setup, and the `Set-ExecutionPolicy -Scope Process` workaround for execution-policy errors.

---

## Version 1.9.7 (April 2026)

### License Report — per-component detail + license filter

Two customer-facing changes:

- **Per-component Detail table** — the recipe now emits `License Report_Detail.csv` (one row per component: License, Risk Category, Project, Component, Version) alongside the existing per-license summary. XLSX is a two-sheet workbook (`Summary` + `Detail`) and HTML renders both tables on one page. Replaces the prior approach of cramming a comma-separated component list into a single summary cell, which hit Excel's 32,767-char-per-cell limit on long-tail licenses (e.g. Apache-2.0 across thousands of components).
- **`--license "GPL,AGPL"` flag** — comma-separated, case-insensitive substring match. Filters the summary, detail table, pie chart, and KPIs. Lets you narrow to violation licenses (e.g. strong copyleft) and list every project + component carrying them. Filtering is client-side; the full component list is still fetched from `/public/v0/components`.

### False Positive Analysis — identity-first pipeline + correctness fixes

- **Component-identity pipeline + narrative→VEX propagation** — FPA now fronts an identity-first verdict (`not_affected` / `affected` / `ambiguous`) ahead of the residual-candidate list, with a per-CVE applicability fan-out for ambiguous components. Triage Prioritization picks up the structured component verdicts at both `--ai-depth=summary` and `--ai-depth=full` so the VEX override loop can flip `IN_TRIAGE` → `NOT_AFFECTED` consistently. A summary-depth banner makes it explicit that per-finding narrative is non-authoritative when AI runs in summary mode. The TP narrative-fallback matcher now includes a hedge-word guard so phrases like "most versions" don't trigger blanket `NOT_AFFECTED`.
- **Context-window safety on huge components** — components with thousands of attributed CVEs (e.g. Linux kernel) blew past the LLM context window, the exception was swallowed, and the entire AI tier silently produced `ai_detections=0` / `identity_assertions=[]`. The identity prompt's NVD snippet is now scoped to the same 15-CVE sample shown in the prompt, the per-CVE applicability fan-out is chunked into batches of 50, and each component is wrapped in its own `try`/`except` so one bad component no longer aborts the whole tier.
- **Cross-project propagation downgraded HIGH → MEDIUM** — the same CVE+component pair can legitimately be FP in one project and exploitable in another, so cross-project hits are now a hint that needs corroboration before producing a VEX recommendation (which is gated to HIGH confidence).
- **Finding-level fallback removed** — FPA was carved out of Triage Prioritization to be the focused FP-detection action, but the AI tier was re-running the full triage prompt on top-200 findings for confirmed/ambiguous components and discarding everything except the APPLICABILITY field. Per-finding triage belongs in TP, not here.
- **Historical-pattern signal removed** — the `historical_component_pattern` signal extrapolated from ~10 prior triaged findings to thousands of new ones with no lookback window. Pulling it out to rethink the design rather than ship a flaky over-generalisation.
- **VEX gated on HIGH confidence only** — `_build_vex_recommendation` previously hardcoded `recommended_vex_status=NOT_AFFECTED` regardless of the rolled-up confidence, so MEDIUM/LOW candidates flagged as "Review" in the CSV were simultaneously written as `NOT_AFFECTED` in `vex_recommendations.json` — any autotriage consumer would auto-apply them. MEDIUM/LOW now surface in the report as review notes but produce no VEX artifact.

### Triage Prioritization

- **AI guidance tables now render markdown** — Rationale / Guidance / Workaround / Action cells render through the existing `marked.parse` + DOMPurify pipeline so bold, inline code, and headings in LLM prose display correctly instead of as literal `**` and backticks. The structured-response parser also tolerates markdown-bolded field prefixes (e.g. `**FIX_VERSION:**`) — the LLM's multi-CVE markdown output was triggering the fallback that dumps the raw response into the guidance column. The component prompt includes an explicit output contract forbidding per-CVE sections, bolded labels, or repeated labels.

---

## Version 1.9.6 (April 2026)

### Executive Dashboard — summary mode + warm-cache correctness

- **Summary mode by default** — 13-panel dashboard now renders portfolio-wide in under 10 minutes using platform summary-count endpoints. The legacy per-finding pipeline (10+ hours on large portfolios) is still available via `--detailed`.
- **Batched `/components` and `/versions`** — summary mode prefetches both via RSQL `=in=(...)` batches (batch size 15 for >200 ids, else 25), cutting round-trip count by 10-50x. Each batch logs a progress line so long fetch phases aren't silent.
- **Warm-cache reruns skip the batch phases** — per-PV cache lookup before the batch fetch; if every requested id is already cached, no API call is issued.
- **KPIs derive from live data** — Components, Total Findings, Policy Violations, Policy Warnings tiles now come from `summary_counts.severities.total` and the fetched component list, not the `/projects` cache rollups (which the structured cache strips on write). Fixes "Components: 0 / Total Findings: 0" on warm-cache runs.
- **`--period` scopes the dashboard** — when `--period`, `--start`, or `--end` is explicit, summary mode restricts KPIs and charts to projects whose current version was scanned in that window. Default runs (no explicit period) continue to aggregate the entire portfolio. Pass `--period 10y` to force all-time aggregation.
- **Severity Trends title reflects the window** — a 30-day window that crosses a month boundary no longer renders as "Severity Trends (2 Months)"; the title now shows the actual period (e.g. `Severity Trends (2026-03-21 to 2026-04-20)`).
- **Finding Age works on warm cache** — previously all five age buckets rendered zero because the finding-count lookup hit a stripped cache field. Now sourced from summary counts with a rollup fallback.
- **Concurrency knob** — `FS_REPORT_EXEC_DASHBOARD_WORKERS` (default 1) controls the summary-count fan-out parallelism. Raise to 10 on environments with generous API quotas; keep at 1 when the platform rate-limits aggressively.

### Recipe Fixes

- **Security Progress** — recipe was issuing `sort=detectedDate:asc` which the `/findings` API rejects with HTTP 400, causing every run to return no data. Fixed to `detected:asc`. Two follow-on bugs surfaced once data started flowing and are fixed in this release:
  - `_fetch_cve_updates` called `api_client.get(...)` on a class that has no `get` attribute — every CVE-update fetch silently returned `[]`. Now routes through `api_client.client.get(...)` with `raise_for_status()` + `.json()`, the pattern used elsewhere in the codebase.
  - The tz-naive `NaT` fallback in `_parse_detected_at` raised `Invalid comparison between dtype=datetime64[ns] and Timestamp` against the tz-aware `start_date` cutoff. Fallback is now initialised as tz-aware UTC so the comparison returns an all-False mask instead of raising.
- **Component Remediation Package** — HTML renderer no longer crashes with `'summary' is undefined` when the component search returns zero matching versions. Template now defaults missing keys so empty-result runs produce a valid page.
- **Component List / License Report** — `--folder <empty-folder>` no longer silently processes the entire portfolio. The empty-set fall-through case now short-circuits to an empty report in seconds (observed going from 10+ minutes on a 155-project env to <10 seconds).
- **Customer Brief (forge)** — five PDF rendering issues in the Security Overview / cover / tables, all fixed in this release after end-to-end visual review on a real project (one that exercises the Reachability column):
  - **KPI cards**: flex layout overflowed the right margin, then `grid auto-fit minmax(140px, 1fr)` collapsed to one card per row in WeasyPrint print output (auto-fit keyword has limited support). Switched to an explicit `repeat(5, 1fr)` grid that lays the cards out as 2 rows of 5 and renders identically in browser and PDF.
  - **KPI ordering**: cards are now ordered as size → severity (descending) → exposure → posture (Total Open, Critical, High, Medium, Low, KEV Listed, With Exploits, Components, % Triaged). Prior order interleaved % Triaged and KEV between Critical and Medium.
  - **Cover page footer overlap**: the global `@bottom-center` page footer rendered underneath the cover image and overlapped the "CONFIDENTIAL — ..." banner. Cover now uses a named `@page cover` rule with no `@bottom-center` and runs full-bleed (margin: 0).
  - **Table headers shattering mid-word**: `word-break: break-word` was applied to both `th` and `td`, so short headers like "Severity" and "Reachability" broke as "Severi"/"y" and "Reachabili"/"ty" in the PDF. `th` now uses `word-break: normal`; `td` keeps `break-word` so long unbreakable strings (purls, CVE IDs) still wrap inside cells.
  - **Severity badges shattering**: the `td` `break-word` cascaded into `.badge`, splitting "CRITICAL" into "CRITICA"/"L". `.badge` now has `white-space: nowrap`.
  - **Risk Overview empty**: the section used a Chart.js `<canvas>` with JavaScript, but WeasyPrint does not execute JS so the canvas left an empty section in the PDF. Replaced with a server-rendered horizontal stacked severity bar (`.sev-bar` + segments) that matches the existing Triage Status pattern and renders identically in browser and PDF, with a labeled legend underneath.

### CLI Fixes

- **`--scoring-file`** — missing, unreadable, malformed, empty, or non-dict YAML now fails fast with a red error at CLI startup. Previously these all silently fell back to default scoring weights, leaving users unaware their custom profile wasn't being applied.
- **`--ai-export`** — no longer a silent no-op when used without `--ai-prompts`. The export block lives inside the `--ai-prompts` path; the CLI now implies `--ai-prompts=True` when `--ai-export` is set so the airgap workflow ("export prompts, process offline, import responses") works as documented.
- **`--finding-types` multi-type filter** — requests like `--finding-types cve,sast,thirdparty,binary_sca,source_sca` previously fetched all findings then post-filtered them to zero rows (silent failure: empty report, no error). Three stacked defects: the post-filter matched on a `category` field that the API always returns null; `binary_sca` / `source_sca` were never functional finding-type filters (they're scan types — the API has no equivalent); and the `type` post-filter expected underscored values (`binary_sca`) when the API returns dashed (`binary-sast`). Fixed by stripping `binary_sca` / `source_sca` at the CLI with a deprecation warning, dropping the broken post-filter entirely, and resolving every multi-type request to a single API-level `category=in=(...)` query. `thirdparty` cannot be combined with category-mappable types in one query; mixed requests log a warning and drop `thirdparty` (use `--finding-types thirdparty` alone or `--finding-types all` to include thirdparty findings).
- **Negative int64 project/version IDs** — every project-scoped recipe (`Findings by Project`, `Triage Prioritization`, `Remediation Package`, `Version Comparison`, `Configuration Analysis Triage`, `Component Vulnerability Analysis`, `Scan Quality`, `CRA Compliance`, `Customer Brief`, `Assessment Overview`, `Component Remediation Package`) failed on tenants whose project IDs are negative int64s (e.g. `-3483615751038881210`). Root cause: `_is_id_like` used `value.isdigit()` which returns False for any string starting with `-`, so the version-resolution step rejected freshly-resolved IDs with `project filter '-...' is not an ID.` Fixed by relaxing the validator to `re.fullmatch(r"-?\d+", value)`.

### AI Cache Correctness

- **Cache keys include provider and model** — `cve_remediations` + summary caches now key on `{provider}:{model}` so swapping `--ai-model-high` or `--ai-model-low` forces a fresh LLM call instead of returning another model's cached answer.
- **Model flags reach all four AI recipes** — Remediation Package, Component Remediation Package, False Positive Analysis, and Triage Prioritization now correctly pass `--ai-provider` / `--ai-model-high` / `--ai-model-low` through to `LLMClient`. Previously three of these ignored the flags entirely; the fourth (False Positive Analysis) was reading from non-existent config fields.
- **`generated_by` records the actual model** — was hard-coded to the literal string `"llm"`.

### Internal

- **SQLite cache preserves `defaultBranch.latestVersion.created`** — projects table schema now stores the latest-version scan timestamp, needed by the Executive Dashboard period filter to survive warm-cache rebuilds.
- **Dependency security updates** — bumped `pillow` 12.1.0 → 12.2.0 (CVE-2026-25990, GHSA-cfh3-3jmp-rvhc), `requests` 2.32.5 → 2.33.1 (CVE-2026-25645), `python-multipart` 0.0.22 → 0.0.26 (CVE-2026-40347). WeasyPrint came along for the ride (60.2 → 68.1); Customer Brief PDF rendering verified against the new version.
- **Windows CI** — tests that read rendered HTML/MD output (or the UTF-8 `customer_brief.html` template) now pass `encoding="utf-8"` to `Path.read_text()`. The `windows-latest` runner defaults to cp1252, so the em-dash and `⚠` glyphs in rendered output mojibaked or failed to decode, surfacing as spurious assertion failures on Windows.

### Version Comparison (from earlier in the 1.9.6 cycle)

- `--folder` + `--project` now narrows to the named project within the folder instead of scanning every project.
- `--baseline-version` / `--current-version` accept version names, not just IDs.
- `--period` trims single-project runs to versions created in the window, with the most recent pre-window version as implicit baseline.
- Per-version fetch failures no longer abort the run; failed versions appear as placeholders with a banner naming them.
- `_Progression.xlsx` no longer crashes on nested-dict columns.

---

## Version 1.9.5 (April 2026)

### Bug Fixes

- Fixed CLI `--json` output being corrupted by log messages written to stdout.
- Improved API compatibility and performance for various backend configurations.

---

## Version 1.9.3 (April 2026)

### New Recipes

- **Configuration Analysis Triage** — Triages CREDENTIALS, CONFIG_ISSUES, and CRYPTO_MATERIAL findings using a tiered-gates scoring model tuned for config/secrets severity. Parses structured fields from `includeAdditionalDetails` to distinguish private keys from public keys/certs. Gate 1: Private keys → CRITICAL. Gate 2: High-severity credentials → HIGH. Gate 3: High-severity config issues → MEDIUM. Generates VEX recommendations (public keys → NOT_AFFECTED). Dedicated HTML template with category badges, gate funnel, and findings detail table.

### New Features

- **`includeAdditionalDetails` API parameter** — Recipes can now request extended finding details (description, remediation, mitigation) from the API by setting `includeAdditionalDetails: true` in their query params. Used by Configuration Analysis Triage to parse structured fields for gate classification.
- **Recipe `default_finding_types` parameter** — Recipes can now declare their own default finding type filter via `default_finding_types` in recipe parameters, overriding the CLI default (`cve`) without requiring the user to pass `--finding-types` explicitly.

### Bug Fixes

- **`_fetch_with_version_batching` dropped `include_additional_details`** — Per-batch queries in version-batched fetch now correctly forward the `includeAdditionalDetails` parameter from the base query.
- **`--top=0` treated as "show 0 rows"** — The CLI default of `top=0` (meaning no limit) was incorrectly truncating output to zero rows. Now treats `0` as no limit.

---

## Version 1.9.0 (March 2026)

### New Recipes

- **Security Progress** — Tracks security posture improvement over time, showing how finding counts and severity profiles change across successive scans.
- **CRA Compliance** — Reports on EU Cyber Resilience Act compliance exposure by surfacing exploited and KEV-listed vulnerabilities across the portfolio.
- **Scan Quality** — Per-asset scan coverage and quality signals: detects shallow scans, low component counts, missing SBOM data, and other indicators of scan health.
- **False Positive Analysis** — Runs mechanical checks (binary architecture mismatch, OS incompatibility, platform exclusion) and optional AI-powered applicability analysis to identify likely false positives. Use `--ai` for live LLM analysis of each finding.
- **Customer Brief (forge audience)** — External-facing project brief for customer delivery, with PDF export support. Available in the `forge/` audience subdirectory.
- **Assessment Overview (forge audience)** — Internal management snapshot summarizing assessment scope, findings, and risk posture. Available in the `forge/` audience subdirectory.
- **Workflow Summary (forge audience)** — Session and journal-based workflow step summary for tracking analyst activity. Available in the `forge/` audience subdirectory.

### New Features

- **Component search optimization** — `--component` on Remediation Package, Component Remediation Package, and Component Impact now uses the `/public/v0/components/search` endpoint to scope findings queries to only the relevant component versions. This eliminates the need to fetch all portfolio findings, making component-scoped runs approximately 10x faster and using ~80% less memory. Large portfolios that previously required fetching 50k+ findings now complete in seconds.
- **Component Remediation Package zero-day support** — CRP now builds action cards from component search results even when no CVE findings exist. This enables zero-day response workflows where the vulnerability is known but hasn't yet been assigned a CVE or ingested by the scanner.
- **`--ai` on Component Remediation Package** — Live LLM calls per action card generate detailed remediation guidance covering upgrade paths, breaking changes, ecosystem health, interim mitigations, and isolation recommendations. Requires an AI provider configured via `--ai-provider`.
- **`--ai-prompts` on Component Remediation Package** — Generates copy-paste prompts for each action card for manual LLM use. No API key needed — useful for airgapped environments or one-off investigations.
- **`--context` flag** — Inject free-form threat or vulnerability context into CRP AI prompts for targeted zero-day guidance. Example: `--context "Component is vulnerable to RCE via crafted input in the XML parser"`. Context is passed to all action card prompts.
- **Component Impact Markdown renderer** — Component Impact now supports `--format md`, producing a Markdown document with an affected projects table, version distribution summary, and top CVEs.
- **Component Remediation Package Markdown renderer** — CRP now supports `--format md`, producing a Markdown document with action cards, interim mitigations, AI guidance sections, and copy-paste prompts.
- **Component Impact CSV project locations** — The CSV output now includes component, version, project, and CVE count columns for all matching versions, regardless of whether CVE findings exist.
- **Audience subdirectory support** — Recipes can be organized into audience-specific subdirectories (e.g. `forge/`) so consumer-specific recipes don't appear in the default `list recipes` output.
- **`--baseline` / `--current` CLI aliases** — The Version Comparison flags `--baseline-version` and `--current-version` now have shorter aliases `--baseline` and `--current`.
- **`--autotriage` boolean flag** — `--autotriage` is now a simple boolean flag (no argument needed). Applies high-confidence candidates by default.
- **`ANTHROPIC_API_KEY` environment variable** — The standard `ANTHROPIC_API_KEY` env var is now the preferred way to supply the Anthropic API key. `ANTHROPIC_AUTH_TOKEN` is deprecated but still accepted.
- **`list recipes` grouped by category** — Output is now grouped by recipe category and includes description and scope columns for easier discovery.
- **`list projects` sort/limit/offset/filter** — Supports `--sort`, `--limit`, `--offset`, and `--filter` flags for pagination and searching large project lists.
- **`list versions` case-insensitive matching** — Project name matching in `list versions` is now case-insensitive.
- **Version Comparison surfaces external CVE changes** — The progression table now highlights CVEs that changed severity or exploit maturity between versions, even if the finding count is unchanged.
- **Web UI: 16 workflow cards** — The dashboard now shows 16 workflow cards. Recipe-specific configuration is exposed inline: AI settings (provider, model, confidence) for False Positive Analysis and CRP; component name filter for component-scoped recipes.
- **Web UI: prerun panel visibility tests** — Test coverage verifies that recipe-specific configuration panels show and hide correctly based on the selected recipe.

### Changes

- **`--autotriage` simplified to boolean flag** — No longer requires a string argument. Just use `--autotriage` to auto-apply VEX recommendations after report generation.
- **`ANTHROPIC_AUTH_TOKEN` deprecated** — Rename to `ANTHROPIC_API_KEY` in your environment or config file. The old name continues to work but will be removed in a future release.

### Bug Fixes

- **`--ai` / `--ai-analysis` on CRP** — AI flags were not being injected into the recipe's `additional_data`, so CRP never received AI parameters. Fixed.
- **Component search partial name matching** — Search results are now filtered to exact component name matches, preventing false positives (e.g. searching for `typer` no longer returns results for `media-typer`).
- **Folder/default branch clobbering** — Folder and default branch fetch paths no longer overwrite findings already scoped via component search.
- **Per-recipe state isolation** — Recipe state is now reset between runs, preventing stale component search results from leaking into subsequent recipe executions in the same session.
- **NVD enrichment on component search results** — The NVD enrichment pipeline is now correctly fed records fetched via component search.

---

## Version 1.8.3 (March 2026)

### New Features

- **`latest` indicator in `list versions`** — The latest version for each project is now marked with a `(latest)` tag, making it easy to identify current versions at a glance.
- **`--project` scoping for `--apply-vex-triage`** — Limit VEX triage application to a single project instead of applying across all projects in the recommendation file. Example: `fs-report run --apply-vex-triage vex_recommendations.json --project "My Device"`.
- **Group/Namespace column** — Component List and Findings by Project now include the component group/namespace for clearer identification of scoped packages (e.g., `@angular/core`, `org.apache.commons`).
- **Smart cache invalidation for VEX triage** — Cache entries for projects affected by `--apply-vex-triage` are automatically invalidated so subsequent report runs reflect the updated triage statuses. Use `--refresh` to force a re-fetch after making VEX changes outside of fs-report.
- **Deployment context example** — Added an annotated `examples/deployment-context.yaml` showing all available fields (`product_type`, `network_exposure`, `regulatory`, `deployment_notes`) for customizing AI-powered remediation guidance.

### Bug Fixes

- **VEX recommendations built before `--top N` truncation** — The VEX recommendation JSON file now includes all eligible findings, not just the top N displayed in the report. Previously, using `--top 10` would also limit recommendations to 10.
- **AI analysis token budget scaling** — The token budget for AI remediation analysis now scales with CVE count, preventing truncation of guidance text when analyzing large finding sets.

---

## Version 1.8.2 (March 2026)

### New Features

- **Google Gemini AI provider** — Use `--ai-provider gemini` with `GEMINI_API_KEY` or `GOOGLE_API_KEY` for AI-powered triage and remediation guidance.
- **GitHub Copilot interactive OAuth** — `--ai-provider copilot` now supports device flow authentication. Run the command and follow the browser prompt — no `GITHUB_TOKEN` environment variable required.
- **`list components` subcommand** — Browse SBOM components for a project with `--search` substring filter and `--json` machine-readable output. Example: `fs-report list components openwrt --search busybox`.
- **`--json` on all list subcommands** — `list projects`, `list folders`, and `list versions` now support `--json` for machine-readable output, completing `--json` coverage across all list commands.
- **`--component` filtering** — Filter findings to specific components on Findings by Project, Triage Prioritization, and Component Vulnerability Analysis. Pair with `--component-match` (`contains` for case-insensitive substring, `exact` for exact name match). Discover available components with `fs-report list components`.
- **`--no-nvd` flag** — Skip NVD enrichment for faster runs when CVE descriptions and reference data aren't needed.
- **Headless JSON summary** — `--headless` mode now prints a JSON summary to stdout with output paths, generated files, and stats for CI/CD integration.
- **Folder-scoped Remediation Package** — Running Remediation Package with `--folder` generates per-project subdirectories under the output directory.
- **JSON output format** — Findings by Project and Triage Prioritization now support `--format json` for programmatic consumption.

### Improvements

- **Executive Dashboard performance** — Vectorized iterrows loops and batched portfolio component fetch reduce generation time on large portfolios.

### Bug Fixes

- 15 fixes across CLI parameter wiring, report engine (NVD pipeline, RunResult, folder failure propagation), transforms (component filter, JSON serialization), and renderers.

---

## Version 1.8.0 (March 2026)

### New Reports

- **License Report** — New recipe that analyzes component licenses and classifies them into risk categories: Permissive, Weak Copyleft, Strong Copyleft, Proprietary/Restricted, and Unknown. Includes KPI cards, a risk distribution doughnut chart, and a tabular breakdown by license name with component counts and affected projects. Outputs in HTML, CSV, and XLSX. Run with `fs-report run --recipe "license report"`.

### New Features

- **Airgapped AI workflow (`--ai-export` / `--ai-import`)** — Generate AI-powered triage reports in environments without internet access. Phase 1 exports all AI prompts to a JSON file (`--ai-export prompts.json`); Phase 2 imports responses from a completed JSON file (`--ai-import responses.json`) and injects them into the report. No API key required for either phase. Works with portfolio, project, component, and finding-level prompts.
- **`--top N` flag** — Limit Triage Prioritization output to the top N findings by score. Applied after scoring and sorting. Available via CLI and web UI. `0` = show all (default).
- **`--triage N` flag** — Limit VEX triage recommendation generation to the top N findings while still displaying the full findings list. Available via CLI and web UI. `0` = all eligible (default).
- **`--tp-gate` flag** — Filter Triage Prioritization findings to a specific gate tier (`GATE_1`, `GATE_2`, or `NONE`) before rendering. Useful for scoping triage sessions to a single priority tier.
- **KEV column in Findings by Project** — The `inKev` field from the API is now mapped to a "KEV" column (Yes/empty) in all output formats.
- **KEV indicators in Executive Dashboard** — "Top Risk Products" and "Project Findings Summary" tables now include a KEV column showing Known Exploited Vulnerability counts per project with critical badges.
- **Executive Dashboard CSV/XLSX export** — The Executive Dashboard now supports CSV and XLSX output formats. Exports the aggregated project summary table with sortable columns. XLSX includes multi-sheet output (Project Summary + Top Risk Products).
- **Component List HTML format** — The Component List recipe now supports HTML output with KPI cards, charts, and a tabular view (truncated to 500 rows with a notice directing to CSV/XLSX for full data).
- **Deployment Context in web UI** — The pre-run form and settings page now include a Deployment Context section for setting product type, network exposure, regulatory frameworks, and deployment notes directly in the browser.

### Improvements

- **Executive Summary pivot table** — The Executive Summary table now shows severity counts as pivoted columns (Critical | High | Medium | Low | Total) per project instead of one row per project-severity combination, matching the chart layout.
- **Executive Dashboard layout** — The Project Findings Summary table is now positioned at the bottom of the report, below charts and analysis sections, putting high-level visuals first.
- **Executive Dashboard auto-logarithmic scale** — The Findings by Group bar chart automatically switches to a logarithmic Y-axis when the ratio between largest and smallest group totals exceeds 100x, preventing small groups from being invisible.
- **Executive Dashboard configurable grouping** — New `max_projects` recipe parameter controls how many groups are shown in the Findings by Group chart. Set to `0` (default) to show all groups with no binning.
- **Executive Dashboard license chart** — The license distribution chart now shows all licenses instead of only the top 10.
- **Triage score breakdown tooltip** — Hovering over a finding's triage score in the Findings Detail table shows a tooltip with the scoring breakdown: Reachability, Exploit/KEV, Attack Vector, EPSS, CVSS, and Gate Bonus. Adapts to custom scoring weights.
- **Triage scoring: additive gate bonus** — Gate-assigned findings now receive the gate score as an additive bonus on top of their computed score, allowing differentiation among findings within the same gate tier. Previously all GATE_1 findings had an identical score of 100.
- **Collapsible tables in Triage Prioritization** — Tables with more than 10 rows are collapsed by default with a "Show N more..." button. Affects AI Component Guidance, AI Finding Guidance, Project Risk Summary, Top Riskiest Components, and Findings Detail tables. All rows expand in print mode.
- **Version Comparison project column** — The progression table now always shows the Project column regardless of comparison mode.
- **Cache TTL duration strings in web UI** — The Cache TTL input in the web UI now accepts human-readable durations (`4h`, `2d`, `30m`, `1h30m`) matching CLI behavior, instead of requiring a bare integer.
- **GHSA/PYSEC advisory links** — GHSA and PYSEC findings in Findings by Project now link to `github.com/advisories/` instead of incorrectly linking to NVD.
- **Formula injection protection** — XLSX exports now disable `strings_to_formulas` to prevent formula injection from untrusted data.

### Bug Fixes

- Resolved 25+ bugs across report engine, transforms, and renderers including: HTML renderer DataFrame mutation, API `risk` field scaling (0–100 → 0–10), `type=cve` URL parameter omitting reachability scores, Executive Dashboard exploit intelligence and findings-by-type chart data, SQLite cache table initialization errors, and large-folder HTTP 414 URL-too-long errors.

---

## Version 1.7.1 (March 2026)

### Bug Fixes

- **Executive Dashboard policy violations/warnings** — Policy violation and warning KPI counts were always 0 because the SQLite cache stripped `licenseDetails` arrays from component records. License detail fields are now preserved through the cache.
- **Batch fetch HTTP 400** — Large portfolios (100+ projects) could exceed URL length limits when fetching findings. Reduced project batch size from 50 to 25 (10 for 200+ projects) to keep URLs under server limits.
- **Exploit detail 404 noise** — Suppressed noisy warnings when the API returns 404 for findings without exploit data (expected and harmless).
- **"Warnings" label** — Renamed to "Policy Warnings" in the Executive Dashboard for clarity.

---

## Version 1.7.0 (March 2026)

### New Features

- **Deployment Context for AI prompts** — New `--product-type`, `--network-exposure`, and `--context-file` flags tailor AI remediation guidance to your product's deployment environment. Selects a product-specific AI persona (e.g. firmware security analyst, cloud security analyst) and shapes workaround recommendations for the target platform. Supported product types: `firmware`, `web_app`, `mobile_app`, `library`, `device_driver`, `container`, `desktop_app`. Network exposure levels: `air_gapped`, `internal_only`, `internet_facing`, `mixed`. Deployment context can also include regulatory frameworks and free-text notes. Context is included in cache keys so different contexts produce distinct AI results.
- **Scanner Accuracy analysis script** — New `scripts/analysis/scanner_accuracy.py` for evaluating scanner detection accuracy against known-vulnerable SBOMs.
- **Project glob patterns** — `--project` now accepts `*`, `?`, and `[…]` wildcards for matching multiple projects by name (case-insensitive). A single match scopes to that project; multiple matches scope to all matched projects. Cannot be combined with `--version`.

### Improvements

- **Executive Dashboard enhancements** — Additional metrics and visualizations for the Executive Dashboard report.
- **Findings by Project table improvements** — Richer finding detail columns.
- **Triage & Remediation Package rendering** — Bold subject CVE and expand arrow indicators on clickable CVE detail badges in both Triage Prioritization and Remediation Package reports.
- **Docker base image upgraded to Python 3.13** — Eliminates active CPython 3.11 CVEs. Added `Pillow >=11.1.0` lower-bound pin to prevent vulnerable transitive versions.

### Bug Fixes

- **Web UI SSE JSON escaping** — Replaced hand-rolled JSON escaping with `json.dumps()` to correctly handle tab characters and other control characters in log messages.
- **Web UI stderr race condition** — Concurrent report runs no longer clobber each other's stderr redirect via a serialization lock.
- **Deployment context validation** — Unknown fields are rejected and empty strings are normalized to defaults.
- **Markdown renderer Triage table** — Corrected column alignment in the Triage Prioritization findings table for Markdown output.

---

## Version 1.5.4 (February 2026)

### Bug Fixes

- **CVE Impact version filter** — The version filter used `max(version_id)` to guess the latest version per project, which is wrong when IDs aren't monotonically increasing. Now uses the authoritative `defaultBranch.latestVersion.id` from the project API — the same source of truth used by all other reports. Includes a graceful fallback so reachability never shows all UNKNOWN due to incomplete version data.

---

## Version 1.5.3 (February 2026)

### New Features

- **VEX Import** — Apply VEX triage recommendations directly from the CLI with `fs-report run --apply-vex-triage recommendations.json`. Supports `--dry-run` for previewing changes, `--filter-band CRITICAL` to limit scope, and `--vex-concurrency` for throughput control. Use `--autotriage` to generate a Triage report and apply recommendations in one step.
- **Custom logo support** — Add your organization's logo to all HTML reports with `--logo path/to/logo.png`, via the web UI settings page, or in your config file.
- **AI guidance in CSV/XLSX** — Triage Prioritization CSV and XLSX exports now include `ai_fix_version`, `ai_guidance`, `ai_workaround`, and `ai_confidence` columns when `--ai` is enabled.

### Improvements

- **Rationalized CSV/XLSX column ordering** — All tabular reports now follow a consistent layout: identity columns first, then severity/risk, triage outputs, context, threat intel, and wordy/internal columns last. This makes CSV and XLSX exports easier to scan and more consistent across reports.
- **Smarter AI guidance** — NVD fix version data and component-level AI guidance now cascade upward into project and portfolio prompts, producing more grounded remediation advice. Component ranking uses multi-signal scoring (CRITICAL/HIGH count + score sum). Per-finding guidance covers the top 100 findings.

### Bug Fixes

- **CVE Impact version scoping** — Fixed a bug where CVE reachability data included findings from all versions instead of just the latest version per project.
- **AI parser hardening** — Fixed a parser bug where LLM output after the CONFIDENCE field corrupted results. Confidence values are now validated to known levels (high/medium/low).
- **Scan queue stability** — Fixed a rate-limit spiral in the scan queue monitor that could cause cascading 429 errors.

---

## Version 1.5.2 (February 2026)

### New Features

- **Scan Queue dashboard** — Live scan monitoring panel in the web UI showing queued/processing counts, per-version grouping, stuck scan detection, and auto-refresh every 30 seconds.
- **Configurable AI models** — `--ai-model-high` / `--ai-model-low` CLI flags and `ai_model_high` / `ai_model_low` config keys let users override default LLM models per provider.

### Bug Fixes

- **Triage reachability regression** — Reachability labels no longer replaced with UNKNOWN in HTML reports (DataFrame mutation in `_prepare_table_data` now operates on a copy).
- **Stable model alias IDs** — Prevent 404 errors when Anthropic retires date-pinned model versions.
- **SQLite cache preserves nested reachability data** — Alternate API format with nested reachability fields is now correctly persisted.
- **`serve` command accepts `--port` in any position** — Interspersed argument parsing fixed.
- **Fixed infinite recursion in `_design_system.html`** — Template include loop resolved.

---

## Version 1.5.0 (February 2026)

### New Features

- **Executive Dashboard** — 11-section executive-level security report with KPI cards, findings by folder/project, severity trends, risk donut, open issues, license distribution, exploit intelligence, findings by type, finding age, and project table. Supports portfolio-wide and `--folder`-scoped views. HTML-only output.

### Improvements

- **Enhanced web UI** — Directory browser, scope dropdowns, and improved dashboard layout.
- **Exploit intelligence refactored** — Derived from findings-level booleans (KEV, Known Exploits) instead of a separate CVE fetch, significantly improving performance.
- **Scoped component fetch** — Prevents timeout on large portfolios by scoping component queries to relevant projects.

### Bug Fixes

- **Combined finding-types filter** — `--finding-types cve,sast` now works correctly when multiple types are specified.
- **Date validation and XLSX rendering errors** — Resolved timezone-aware datetime comparisons and Excel formatting issues.
- **Jira "not configured" notice** — Only shown on reports that actually use Jira integration.

---

## Version 1.4.2 (February 2026)

### Improvements

- **Cross-directory report history** — Report history is now shared across working directories.
- **Reports UI distinguishes file types** — HTML, CSV, and XLSX files are visually differentiated in the reports browser.
- **View Report button** — Links directly to the generated file after a run.
- **Middleware hardening** — Improved security and error handling in web middleware.

### Bug Fixes

- **Jira integration fixes** — Resolved issues with Jira ticket creation and session management.
- **Relative path resolution** — `generated_files` paths are now resolved before being recorded in history.

---

## Version 1.4.0 (February 2026)

### Improvements

- **Enhanced logging and session management** — Improved logging utilities and web session handling.
- **Updated report command syntax** — CLI commands updated to use `fs-report run` subcommand pattern consistently.

---

## Version 1.3.2 (February 2026)

### Bug Fixes

- **Token login in web UI** — The setup wizard now correctly persists the API token to `~/.fs-report/config.yaml`. Previously the token was set in memory but never saved to disk, causing the setup to loop.
- **Cancel button during NVD lookups** — Cancel now responds within ~0.5 seconds regardless of where the run is in the NVD fetch cycle. Previously, cancel was ignored until all NVD API calls completed (potentially 10+ minutes without an API key).

### Improvements

- **Direct report linking** — After a successful single-recipe run, the "View Report" button opens the generated HTML directly instead of navigating to the reports listing page.
- **One-line curl installer** — Customers can install with a single command: `bash -c "$(curl -fsSL https://raw.githubusercontent.com/FiniteStateInc/customer-resources/main/05-reporting-and-compliance/fs-report/setup.sh)"`

### New Features

- **Changelog CLI** — `fs-report changelog` shows per-report change history with optional `--report` filter.
- **Upgrade notification** — A one-line notice appears after CLI runs when a newer PyPI version is available.

---

## Version 1.3.0 (February 2026)

### New Features

- **Web UI** — Launch with bare `fs-report` to open an interactive browser-based interface
  - Dashboard with workflow cards for common report scenarios
  - Real-time progress streaming during report generation
  - Settings management and reports browser
  - Runs on `http://localhost:8321` with CSRF protection

- **CLI v2 — Organized command groups** for better discoverability
  - `fs-report run` — generate reports (all existing flags work)
  - `fs-report list {recipes,projects,folders,versions}` — explore resources
  - `fs-report cache {clear,status}` — manage cached data
  - `fs-report config {init,show}` — manage configuration
  - `fs-report serve [directory]` — serve reports via local HTTP server
  - Old command names (`list-recipes`, `show-periods`, bare `fs-report --recipe ...`) still work

- **Config file support** — Set defaults in `.fs-report.yaml` or `~/.fs-report/config.yaml`
  - Create interactively: `fs-report config init`
  - View resolved config: `fs-report config show`
  - Priority: CLI flags > environment variables > config file > defaults

- **Enhanced Findings by Project report** — 7 new columns for richer vulnerability context
  - Severity (color-coded badge), Description (from NVD), CVSS v2/v3 Vector strings
  - NVD URL and FS Link for direct navigation to NVD and Finite State platform
  - CVE details fetched in parallel with deduplication (1 API call per unique CVE)

### Changes

- Default invocation (`fs-report` with no arguments) now launches the web UI instead of the TUI
- TUI moved to optional dependency (`poetry install --with tui`)
- Version bumped to 1.3.0

---

## Version 1.1.4 (February 2026)

### New Features

- **CVE Impact Report** - Investigate specific CVEs across your portfolio with detailed dossiers
  - See which projects are affected, with per-project reachability status, known exploits, EPSS scores, and CWE details
  - Single CVE analysis: `--cve CVE-2024-1234`
  - Multi-CVE analysis: `--cve CVE-2024-1234,CVE-2024-5678`
  - Narrow to one project: `--cve CVE-2024-1234 --project myproject`
  - AI prompt export: Use `--ai-prompts` to generate structured LLM prompts alongside the report (no API key required)
  - AI remediation guidance: Use `--ai` for live AI-powered remediation advice (requires `ANTHROPIC_API_KEY`)

### Improvements

- **Faster CVE queries** - Portfolio-level CVE data is now fetched via a single optimized query instead of per-version batching
- **Finding titles in cache** - The `title` field is now persisted in the SQLite cache (existing caches auto-migrate)

---

## Version 1.1.2 (February 2026)

### Improvements

- **Large instance stability** - Reports with 1M+ findings no longer crash due to memory exhaustion
- **Improved API throttling** - Smarter batch cooldowns prevent server overload (500/502/503 errors) on large instances
- **Dramatically reduced cache size** - Cache files are ~97% smaller, improving disk usage and startup time
- **Faster version resolution** - Project version lookup now uses a single batch call instead of per-project requests

### New Features

- `--batch-size` flag (1-25, default 5) to control how many project versions are fetched per API batch. Lower values reduce server load on large instances.

### Bug Fixes

- `--clear-cache` now properly reclaims disk space (previously the database file remained large after clearing)

---

## Version 1.1.0 (February 2026)

### New Features

- **Triage Prioritization Report** - New risk-based vulnerability triage report
  - Tiered-gates scoring model with additive scoring across reachability, exploitability, and severity
  - Risk bands (CRITICAL ≥ 85, HIGH ≥ 70, MEDIUM ≥ 40, LOW ≥ 25, INFO < 25) for prioritization
  - CVSS vs. Priority Band heatmap visualization
  - Top Riskiest Components analysis
  - Detailed findings table with clickable links to Finite State platform
  - AI-powered remediation guidance (optional, requires `--ai` flag)
  - VEX status recommendations with exportable JSON

- **Clickable Entities in Reports** - Findings, projects, versions, and components in the Triage report link directly to the Finite State platform
  - Finding IDs link to finding detail pages
  - Project names link to project overview
  - Version names link to version overview
  - Components link to Bill of Materials with specific component selected

- **AI Cache Management** - New `--clear-ai-cache` flag to clear AI-generated content (LLM summaries, remediation guidance) independently of API data cache

- **Assessment / Operational Report Classification** - Reports are now formally classified:
  - **Operational** reports (Executive Summary, Scan Analysis, User Activity) are period-bound — `--period` filters data to events within the time window
  - **Assessment** reports (CVA, Findings by Project, Component List, Triage) show current state — `--period` identifies active projects but always shows the latest version
  - New `--detected-after YYYY-MM-DD` flag lets users opt Assessment reports into date filtering
  - Component List no longer applies date filters by default (shows full current inventory)
  - Recipe YAML files include a `category: assessment|operational` field

### Improvements

- **Folder-Scoped Version Filtering** - `--current-version-only` (default) now works correctly with `--folder` scoping, fetching only findings for the latest version of each project
- **Accurate Version Resolution** - Uses `defaultBranch.latestVersion.id` from the project object for authoritative current version detection

### Bug Fixes

- Fixed `--clear-cache` and `--clear-ai-cache` not working when both specified together
- Fixed controlled exit errors showing unnecessary stack traces
- Fixed component deep links using wrong ID (now uses `vcId` for version-specific BOM links)
- Fixed SQLite cache not preserving `component.vcId` field

---

## Version 1.0.5 (February 2026)

### New Features

- **Persistent Cache (Beta)** - Dramatically faster report generation when running multiple times
  - Cache your API data and reuse it across runs with `--cache-ttl 1h` (or `30m`, `1d`, etc.)
  - Reduces storage by ~80% compared to previous caching
  - Automatic crash recovery - interrupted fetches resume where they left off
  - Default behavior unchanged - fresh data fetched each run unless you opt-in

- **New Cache Control Flags**:
  - `--cache-ttl DURATION` - Enable persistent cache (e.g., `--cache-ttl 1h`)
  - `--no-cache` - Force fresh data fetch, ignore any cached data
  - `--clear-cache` - Delete all cached data and exit

---

## Version 1.0.4 (February 2026)

### Important Changes

- **Faster Default Performance** - Reports now default to analyzing only the latest version of each project
  - Reduces data volume by 60-70% for most portfolios
  - Use `--all-versions` flag if you need historical data from all versions

### Improvements

- **Scan Analysis Report**: Improved failure visualization
  - New time-series chart showing failure trends by scan type
  - Easier to identify problematic periods and scan types

### Bug Fixes

- Fixed success rate calculation to show actual success rate
- Fixed date filtering for several Scan Analysis metrics

---

## Version 1.0.3 (February 2026)

### Important Changes

- **Better Vulnerability Coverage** - Findings reports now show ALL current findings for recently-scanned projects
  - Previously only showed newly-detected findings during the period
  - Now shows complete vulnerability picture for any project scanned in your date range

### Bug Fixes

- Fixed Open Issues count in Executive Summary (now includes un-triaged findings)

---

## Version 1.0.2 (February 2026)

### New Features

- **Finding Type Filter** - Control which findings appear in reports
  - New `--finding-types` flag (default: `cve` for vulnerabilities only)
  - Options: `cve`, `sast`, `thirdparty`, `credentials`, `config_issues`, `crypto_material`, `all`
  - Example: `--finding-types cve,credentials`

### Improvements

- Component List report now excludes placeholder FILE components for cleaner output

---

## Version 1.0.1 (February 2026)

### Bug Fixes

- Fixed date filtering for Executive Summary, CVA, and Findings by Project reports
- Component List now respects date range filters

---

## Version 1.0.0 (February 2026)

### First Stable Release

Complete reporting solution with 6 report types:
- **Executive Summary** - High-level security posture overview
- **Component Vulnerability Analysis (CVA)** - Detailed component risk analysis
- **Findings by Project** - Project-level vulnerability breakdown
- **Scan Analysis** - Operational metrics and scan throughput
- **Component List** - Complete software inventory
- **User Activity** - Platform usage and engagement tracking

---

## Version 0.9.0 (January 2026)

### Scan Analysis Enhancements

- Version tracking to identify which project versions were scanned
- New/Existing project classification
- Failure type distribution chart
- Moving average trendlines for trend analysis

---

## Version 0.2.0 (January 2026)

### New Reports

- **Component List** - Comprehensive inventory of all software components
- **User Activity** - Platform usage tracking and engagement metrics

### CLI Improvements

- Portfolio-wide version listing without specifying a project
- `--top N` option to show only top N projects

---

## Version 0.1.x (October 2025)

### Initial Release

- Core reporting infrastructure
- Four initial report types: CVA, Executive Summary, Findings by Project, Scan Analysis
- Multiple output formats: CSV, XLSX, HTML
- Docker support
