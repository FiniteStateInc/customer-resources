# Finite State Reporting Kit — Report Guide

This guide explains each report available in the Finite State Reporting Kit, what insights they provide, and how to use them effectively.

---

## Table of Contents

1. [Quick Start](#quick-start)
2. [Report Categories](#report-categories)
3. [Available Reports](#available-reports)
   - [Executive Summary](#executive-summary) *(Operational)*
   - [Security Progress](#security-progress) *(Operational, on-demand: posture improvement tracking)*
   - [Scan Analysis](#scan-analysis) *(Operational)*
   - [User Activity](#user-activity) *(Operational)*
   - [Component Vulnerability Analysis](#component-vulnerability-analysis) *(Assessment)*
   - [Findings by Project](#findings-by-project) *(Assessment)*
   - [Human Readable SBOM](#human-readable-sbom) *(Assessment, on-demand: shareable component inventory for one version)*
   - [SBOM Export](#sbom-export) *(Assessment, on-demand: CycloneDX / SPDX SBOM with VEX for one version)*
   - [Component List](#component-list) *(Assessment)*
   - [License Report](#license-report) *(Assessment, on-demand: license risk by category)*
   - [Triage Prioritization](#triage-prioritization) *(Assessment)*
   - [Reachability VEX Coverage](#reachability-vex-coverage) *(Assessment, on-demand: how many findings could be auto-resolved)*
   - [Platform Usage](#platform-usage) *(Assessment, on-demand: org-wide inventory, freshness, and hygiene)*
   - [Configuration Analysis Triage](#configuration-analysis-triage) *(Assessment, on-demand: config/secrets/crypto triage)*
   - [False Positive Analysis](#false-positive-analysis) *(Assessment, on-demand: FP candidate identification)*
   - [Scan Quality](#scan-quality) *(Assessment, on-demand: per-asset coverage and quality signals)*
   - [CRA Compliance](#cra-compliance) *(Assessment, on-demand: EU CRA Article 14 morning-queue with breach clocks)*
   - [Component Impact](#component-impact) *(Assessment, on-demand: portfolio blast radius for a named component)*
   - [CVE Impact](#cve-impact) *(Assessment, on-demand: CVE dossier with affected projects)*
   - [CVE Component Evidence](#cve-component-evidence) *(Assessment, on-demand: per-version triage of CVE-bearing components with file-level evidence)*
   - [Version Comparison](#version-comparison) *(Assessment, on-demand: full version & component changelog)*
   - [Executive Dashboard](#executive-dashboard) *(Assessment, on-demand: executive-level security overview)*
   - [Component Remediation Package](#component-remediation-package) *(Assessment, on-demand: zero-day component remediation)*
   - [Remediation Package](#remediation-package) *(Assessment, on-demand: actionable remediation plan)*
4. [Output Formats](#output-formats)
5. [Filtering Options](#filtering-options)
6. [Using Reports Together](#using-reports-together)
7. [Recommended Cadence](#recommended-cadence)

---

## Quick Start

```bash
# Launch the web UI (default)
fs-report

# Generate all reports for the last 30 days
fs-report run --period 30d

# Generate a specific report
fs-report run --recipe "Executive Summary" --period 30d

# List available reports
fs-report list recipes

# Filter to a specific project
fs-report run --project "MyProject" --period 30d
```

Reports are saved to the `output/` directory in HTML, CSV, XLSX, and Markdown formats.

---

## Report Categories

Reports are classified into two categories that determine how the `--period` (or `--start`/`--end`) time window is applied:

### Operational Reports

**"What happened during this period?"**

Operational reports show activity and trends within the specified time window. The `--period` flag filters the data to only include events that occurred during that window.

| Report | What it measures over the period |
|--------|----------------------------------|
| **Executive Summary** | Findings detected during the window |
| **Security Progress** | Version-over-version progression — CVEs resolved, new, net change per project (on-demand) |
| **Scan Analysis** | Scans run during the window |
| **User Activity** | User actions during the window |

### Assessment Reports

**"What does the target look like today?"**

Assessment reports show the current security state of the target — the latest version of each project, as it exists right now. The `--period` flag is used only to identify which projects were active (scanned) during the window; the actual findings and components shown are from the current (latest) version, not filtered by date.

| Report | What it shows |
|--------|---------------|
| **Component Vulnerability Analysis** | Current vulnerability posture by component |
| **Findings by Project** | Current findings inventory per project |
| **Component List** | Current software component inventory with license analysis |
| **Human Readable SBOM** | Shareable component inventory for one project version (on-demand) |
| **SBOM Export** | CycloneDX / SPDX SBOM with VEX for one project version; writes SBOM files, not a report (on-demand) |
| **License Report** | License risk distribution by category (on-demand) |
| **Triage Prioritization** | Current triage priorities based on today's data |
| **Reachability VEX Coverage** | How many findings could be auto-resolved right now — unreachable findings still missing NOT_AFFECTED, rolled up per project version with severity breakdown (on-demand) |
| **Platform Usage** | Org-wide platform footprint — folders, projects and versions, days since each project's last completed scan, trailing-12-month activity trends, and a hygiene list of unowned / orphaned / empty / never-scanned / duplicate-named objects (on-demand) |
| **Configuration Analysis Triage** | Config/secrets/crypto triage with tiered gates (on-demand) |
| **False Positive Analysis** | FP candidates identified by mechanical signals and AI (on-demand) |
| **Scan Quality** | Per-asset scan type coverage and unpack quality scores (on-demand) |
| **CRA Compliance** | EU CRA Article 14 morning-queue (🔥/🆕/🔁/⏰/📋) with breach-clock columns + VulnCheck threat-actor evidence; designed for daily automation (on-demand) |
| **Component Impact** | Portfolio blast radius for a named component (on-demand) |
| **CVE Component Evidence** | Per-version triage: every CVE-bearing component with its CVE IDs and file paths inside the firmware (on-demand) |
| **Version Comparison** | Full version and component changelog across all version pairs (on-demand) |

> **Tip:** If you need to date-filter an Assessment report (e.g., "only show findings detected after January 1"), use the `--detected-after YYYY-MM-DD` flag. This injects a date floor without changing the report's current-state nature.

### Comparison Reports

**"What changed between these two scopes?"**

Comparison reports diff two scopes — two project versions, two projects, or two
folders — and render the result to HTML. They are run with the dedicated
`fs-report compare` command (not `fs-report run`), passing a `--left` and
`--right` scope reference such as `project:My Device@v3.2.1`, `project:My Device`
(latest version), or `folder:EU-Routers`.

| Report | What it shows |
|--------|---------------|
| **Component Diff** | Components added, removed, and version-changed between the two scopes |
| **Finding Diff** | Findings (CVEs) introduced, resolved, and carried over |
| **License Diff** | License classification changes across the two scopes |
| **Triage Status Diff** | VEX/triage status changes per finding |

```bash
# Diff findings between two versions of a project
fs-report compare "Finding Diff" --left "project:My Device@v3.2.1" --right "project:My Device@v3.3.0"
```

> For version-over-version trends *within* a single project, use the **Version Comparison** report (an Assessment report run with `fs-report run`) instead.

---

## Available Reports

### Executive Summary

**Category:** Operational — data is filtered to the specified time period.

**Purpose:** High-level security dashboard for leadership and stakeholders.

**Who should use it:** Executives, security leadership, program managers

**What it shows:**
- Overall security posture across all projects
- Distribution of findings by severity
- Security trends over time
- Project-level risk breakdown

**Key visualizations:**
- **Project Breakdown Chart** — How findings are distributed across projects
- **Open Issues Distribution** — Unresolved findings by severity level
- **Security Findings Over Time** — Monthly discovery trends

**What to look for:**
| Healthy | Needs Attention |
|---------|-----------------|
| Majority low/medium severity | High concentration of critical findings |
| Open issues decreasing | Growing backlog of unresolved issues |
| Consistent discovery trends | Sudden spikes in findings |
| Risk spread across projects | One project dominates risk |

**Example command:**
```bash
fs-report run --recipe "Executive Summary" --period 90d
```

---

### Security Progress

**Category:** Operational (on-demand) — data is filtered to the specified time period.

**Purpose:** Communicate security progress to management and product teams. Walks each project's version timeline within the period, tracking CVE lifecycle — which vulnerabilities were resolved (by triage or component removal), which are new, and the net change. Shows what teams accomplished.

**Who should use it:** Security leads, programme managers, product team leads, management briefings

**Important:** This report does **not** run by default. You must explicitly request it:

```bash
fs-report run --recipe "Security Progress" --period 2m --project openwrt
```

**Skipping intermediate versions:** if your version names mark interim builds (for example `2.4.1-checkpoint-2026-08-28`), drop them with `--exclude-versions '*checkpoint*'`. Keep one release line with `--include-versions '2.4.*'`. Matching is a case-insensitive glob on the whole version name, the same as `--project`, so a bare `checkpoint` would match nothing. Changes made in a skipped version count toward the next version that is kept. The report header shows a **Versions** chip naming the filter.

**What it shows:**
- **Portfolio KPI cards** — Total Resolved, Total New, Net Change, Projects Improved
- **Per-project progress table** — Baseline (open at period start), Current (open now), Resolved, New, Net Change — sorted by most improved
- **Portfolio trend chart** — line chart of open CVE count over time across all projects
- **CVE change tracking** — new CVEs, retracted CVEs, severity escalations/downgrades, exploit maturity changes (from `/public/v0/cves/updates`)
- **Per-project detail** (collapsible) — version-by-version progression with severity breakdown
- **CSV export** — Project, Version, Date, Open, Resolved, New, Net per version step

**Key visualizations:**
- **Open CVEs Over Time** — line chart showing portfolio-wide open CVE count across version releases
- **CVE Changes This Period** — bar chart of CVE-level changes (added, retracted, severity ↑/↓, exploit gained)

**CVE resolution tracking:** A CVE is counted as "resolved" when it either (a) receives a VEX triage status (NOT_AFFECTED, RESOLVED, FALSE_POSITIVE, etc.) or (b) disappears from detection (component upgraded or removed). Both count as progress.

**Single-version fallback:** If a project has only one version in the period, the report falls back to a flat snapshot view.

**CVE change categories:**

| Category | Meaning |
|----------|---------|
| **Added** | New CVEs introduced to the NVD database during the period |
| **Retracted** | CVEs removed or retracted |
| **Severity Escalated** | CVSS severity increased (e.g. HIGH → CRITICAL) |
| **Severity Downgraded** | CVSS severity decreased |
| **Exploit Gained** | Exploit maturity increased (e.g. POC → WEAPONIZED) |

**Formats:** HTML, CSV, XLSX, Markdown

**Example commands:**
```bash
# Portfolio-wide progress for the last 30 days
fs-report run --recipe "Security Progress" --period 30d

# Scoped to a specific project
fs-report run --recipe "Security Progress" --project "MyProject" --period 30d

# Scoped to a folder
fs-report run --recipe "Security Progress" --folder "Product Line A" --period 90d
```

---

### Component Vulnerability Analysis

**Category:** Assessment — shows current vulnerability posture regardless of time period.

**Purpose:** Identify which software components create the most risk across your portfolio.

**Who should use it:** Security teams, architects, remediation planners

**What it shows:**
- Highest-risk components across all projects
- Which components affect the most projects
- Composite risk scores combining severity and impact
- Strategic remediation priorities

**Key visualizations:**
- **Pareto Chart** — Component risk ranking with cumulative percentage (focus on the left side)
- **Bubble Chart** — Risk score vs project impact (look for items in upper right)

**How to prioritize:**

| Priority | Criteria | Action |
|----------|----------|--------|
| **Immediate** | High risk + many projects | Fix first for maximum impact |
| **Quick wins** | Very high risk + few projects | Easy to remediate |
| **Strategic** | Medium risk + many projects | Plan coordinated updates |
| **Monitor** | Low risk + few projects | Track but don't prioritize |

**Example command:**
```bash
fs-report run --recipe "Component Vulnerability Analysis" --period 30d
```

---

### Findings by Project

**Category:** Assessment — shows current findings inventory regardless of time period.

**Purpose:** Detailed security findings inventory organized by project.

**Who should use it:** Development teams, project managers, security analysts

**What it shows:**
- Complete list of security findings per project
- CVSS scores and severity levels (color-coded badges)
- CVE descriptions sourced from the NVD
- CVSS v3 vector strings for detailed analysis
- Direct links to NVD detail pages and the Finite State platform
- Affected components, versions, and folder paths
- CVE identifiers and exploit information

**Key data columns:**
- **CVSS Score** — Vulnerability severity (0-10 scale)
- **Severity** — Color-coded badge (Critical/High/Medium/Low)
- **Description** — CVE description from NVD (truncated in table, hover for full text)
- **Component & Version** — Specific vulnerable software
- **Project Name** — Which project contains the finding
- **Exploit/Weaponization Count** — Known active threats
- **CVSS Version** — Which CVSS version the vector on that row was scored under: `4.0`, `3.1`, `3.0` or `2`. The `CVSS:` prefix arrived with v3, so an unprefixed vector is v2 when NVD published it as v2. Empty when the row has no vector, and when the printed vector carries no readable version — a prefix-less value in the v3/v4 field, a prefixed value NVD published as v2, a `CVSS:` that does not lead the string, or an unparseable prefix. Blank never means an assumed version. A CVSS major this column has never seen is reported as published, so a future `5.0` vector reads `5.0`. It describes the `CVSS Vector` cell; on a row where the `Attack Vector` label took its label from the next candidate on the row's ranked list, it does not describe that label. In HTML it is a pill beside the attack-vector badge — deep blue for 2, burnt orange for 3.x, lavender for 4, neutral for an unrecognized major
- **Attack Vector** — Network / Adjacent / Local / Physical, read from the `AV:` metric of the vector in the `CVSS Vector` column beside it. A v2 vector gives a coarser label — v2 has no Physical value and scores physical access as Local. If the vector in that column carries no readable `AV:`, the next candidate on the row's ranked list supplies the label instead of the cell going blank — usually an older version's vector, but a demoted one when the winner is a lower-ranked field. That is the one case where the label and the vector shown beside it can differ. Sits immediately left of the vector column (in HTML, a badge on its own colour palette — blue / teal / purple / bronze — kept off the severity colours on purpose). CVE Impact uses the same header for the API's `attackVector` field — same meaning, different source
- **CVSS Vector** — The newest vector string NVD published for the CVE: v4 if scored under v4, else v3, else v2, preferring NVD's own scoring over a CNA-supplied one of the same version. As published (only surrounding whitespace trimmed), so the version reads off the value — v4/v3 carry a `CVSS:4.0/` or `CVSS:3.1/` prefix, a v2 vector has no prefix and carries `Au:`. NVD publishes base metrics only, so the temporal metrics (`E:`/`RL:`/`RC:`) the platform UI appends are not here. The v2 fallback is what fills this column for older CVEs never rescored under v3 (CVE-2014-7186, for one). Blank for GHSA / PYSEC / `FS-…` finding IDs, which are never looked up in NVD, and for a value that carries no CVSS metric field at all (`n/a`, `unknown`, a bare `CVSS:3.1`) — such a placeholder is dropped before the version pick, so it cannot replace a good older vector. A vector with a readable version also outranks one without, so a v2-shaped string mis-filed into the v4 field loses to the correctly filed v3 vector NVD sent alongside it; a value with no readable version is demoted, never dropped, and still prints when it is the only one NVD sent. Among vectors that do declare a version, the newest declared version wins whatever field it arrived in, so a `CVSS:3.0/…` value mis-filed into the v4 field loses to a correctly filed `CVSS:3.1/…` one; field order only breaks a tie between equal versions. A vector is still taken at its word about its own version — that misfiled value reports `3.0`, not `4.0` — because the vector text is the more specific statement and the field assignment is the part this code cannot see. Replaces the earlier `CVSS v3 Vector` and `CVSS v2 Vector` columns — one column now carries whichever version exists. A deprecated `CVSS v3 Vector` column ships alongside this one in CSV, XLSX and JSON, carrying only a vector that declares itself `CVSS:3.x`, so a consumer parsing it as `CVSS:3.x/…` is never handed a v2 or v4 string — including one misfiled into the v3 field, which reads blank here rather than passing through. Removed in 3.0.0; move to this column for the newer versions.
  (Present in the Markdown findings table too; earlier Markdown output omitted it.)
- **CVSS** — The numeric score column is the platform's own `risk` score, not a score computed from `CVSS Vector`; on a v2- or v4-sourced row the two are from different scoring versions
- **NVD URL** — Direct link to NVD detail page (CVE ID is also clickable in HTML)
- **FS Link** — Direct link to the finding in the Finite State platform
- **Folder** — Folder path (when folder filtering is active)

**Project health indicators:**
| Status | Indicators |
|--------|------------|
| **Healthy** | Low CVSS scores (<7.0), minimal exploits, manageable count |
| **Needs Attention** | Multiple high CVSS findings, some exploit activity |
| **Critical** | CVSS >8.0, active exploits, large volumes |

**Exploit-maturity filter:** `--exploit-maturity` narrows the inventory to findings carrying at least one of the named exploit tiers (KEV catalogs, maturity tiers, and in-the-wild signals — run `fs-report run --help` for the current values, which are the same ones CRA Compliance uses). Omit the flag for the full inventory. The tiers a run used are stated in the HTML "Applied filter" panel, the Markdown metadata table and the JSON metadata, so a narrowed report can't be mistaken for a complete one.

**Tiers do not imply one another.** The platform stores one exploit-maturity value per finding: its *highest* tier. So `--exploit-maturity poc` returns findings whose highest tier is `poc` and excludes `weaponized` ones — even though a weaponized exploit means a PoC also exists. The platform UI's PoC filter treats the tiers as ordered and *does* show weaponized findings, so **use `--exploit-maturity poc,weaponized` if you are reconciling the report against a PoC-filtered view in the UI.** Enumerate every tier you want; the filter never widens on its own.

**Attack-vector filter:** `--attack-vector` narrows the inventory to findings whose `Attack Vector` cell reads one of the vectors named — `network`, `adjacent`, `local`, `physical` (case-insensitive; the CVSS `AV:` letters `N`/`A`/`L`/`P` are accepted too). Several vectors are a union. Omit the flag for the full inventory. The vectors a run used are stated in the HTML "Applied filter" panel, the Markdown metadata table and the JSON metadata, so a narrowed report can't be mistaken for a complete one.

**The filter matches the column, and the column comes from NVD.** The label is parsed from the `AV:` metric of the vector in the row's `CVSS Vector` cell — not from the platform's own `attackVector` field — so a finding NVD published no vector for has a blank cell and is excluded, and a run with `--no-nvd` (or with NVD enrichment otherwise unavailable) has a blank cell on *every* row and retains nothing. That case logs a warning so an empty report is not mistaken for "no such findings". Note also that a CVE NVD only ever scored under **CVSS v2** labels with the v2 vocabulary, which has no Physical value and scores physical access as `Local` — so `--attack-vector physical` cannot return one. And because **CVE Impact's column of the same name carries the API's `attackVector` field**, the two reports can disagree about one finding; they are different sources, not a discrepancy to reconcile.

**The KEV column means CISA KEV.** That column has always reflected CISA KEV membership only, so a row the filter kept via `vc-kev` (or via `kev` through VulnCheck alone) can show a blank KEV cell. That is the column's meaning, not a filter miss — the row is present because the filter matched, and the tiers it matched on are the ones in the report's filter disclosure.

**Example commands:**
```bash
# All projects
fs-report run --recipe "Findings by Project" --period 30d

# Specific project
fs-report run --recipe "Findings by Project" --project "MyProject"

# Only findings with real-world exploitation signals
fs-report run --recipe "Findings by Project" --folder "Products" --exploit-maturity kev,ransomware,threat_actor

# Only remotely-reachable findings (network or adjacent attack vector)
fs-report run --recipe "Findings by Project" --project "MyProject" --attack-vector network,adjacent
```

---

### Scan Analysis

**Category:** Operational — data is filtered to the specified time period.

**Purpose:** Monitor scanning infrastructure performance and understand team scanning patterns.

**Who should use it:** DevSecOps, operations teams, platform administrators

**What it shows:**
- Scan throughput and completion rates
- Success vs failure rates by day
- Average scan durations
- Queue status and backlogs
- **New:** Version tracking to identify duplicate submissions
- **New:** New vs existing project breakdown
- **New:** Failure type distribution

**Key metrics:**
| Metric | What it tells you |
|--------|-------------------|
| **Total Scans** | Volume of scanning activity |
| **Projects (new/existing)** | Are teams creating new projects or reusing existing ones? |
| **Versions** | Unique artifacts processed |
| **Success Rate** | Reliability of scanning infrastructure |
| **Avg Duration** | Performance health |
| **Failed Scans** | Issues requiring investigation |

**Key visualizations:**
- **Throughput Chart** — Daily scans started vs completed with trend lines
- **Success Rate** — Daily reliability percentages
- **Scan Type Distribution** — Workload balance across SCA, SAST, CONFIG, etc.
- **Failure Type Distribution** — Which scan types fail most often

**Understanding new vs existing projects:**
- **High "new" ratio** — Rapid onboarding of new products
- **High "existing" ratio** — Mature, ongoing security processes
- **All new projects** — May indicate workflow issues (teams not reusing projects)

**Operational health:**
| Status | Indicators |
|--------|------------|
| **Healthy** | >95% success rate, stable durations, minimal queue |
| **Needs Attention** | Declining success, growing durations, queue building |
| **Critical** | <90% success, high variability, large backlogs |

**Example command:**
```bash
fs-report run --recipe "Scan Analysis" --period 14d
```

---

### Human Readable SBOM

**Category:** Assessment — the current component inventory for one project version.

**Purpose:** A component inventory you can hand to someone and have them read it. Carries six of NTIA's seven Minimum Elements (July 2021) out of the box; the seventh is a declared known unknown.

**Who should use it:** Compliance teams, auditors, customers asking "what is in this build?", engineers triaging a specific version.

**What it shows:**
- One row per component in the selected project version
- Version, type, supplier, effective license, upstream release date
- **PURL and CPE** — the NTIA "other unique identifiers", at the tail (a PURL runs 60+ characters, so putting it beside the name would push everything readable off-screen)
- Provenance — who generated the document, when, from which tenant/project/version — in every format
- Behind flags: policy violation/warning counts, finding counts broken out by severity (Critical / High / Medium / Low, colour-coded in HTML with weight reinforcing the colour; zeros stay recessive), review status, and the platform component id

**Scope:** One project version. `--project` is required; `--version` pins a version, otherwise the current version is used. `--all-versions` is **ignored with a warning** and downgraded to the project's current version, rather than producing a mixed-version inventory labelled as one version. The downgrade is scoped to this recipe — other recipes in the same run keep their `--all-versions` scope. Pass `--version` to inventory a specific version.

**Version strings:** shown percent-decoded. Versions come from purl coordinates, where `+` must be escaped, so Debian and ipk components are stored as e.g. `2.9.1%2Bdfsg1-5%2Bdeb8u6` and this report shows `2.9.1+dfsg1-5+deb8u6`. The notes say how many rows were decoded, and the platform's stored value is unchanged — pass --component-ids and look the row up by that id to see it.

**Ignored flags:** `--detected-after` — an SBOM is a point-in-time inventory with no date dimension, so a created-date filter would silently drop components. The engine logs a warning.

**Outputs:** HTML, CSV, XLSX, JSON, MD. No PDF and no charts — the table is the deliverable, and output is never truncated.

**Shareable by default.** The default output has no finding counts, policy verdicts, review status, platform ids or scan source — only name, version, type, supplier, license, release date, purl and cpe — so it can be handed outside the organisation as-is. The five groups below are opt-in; with all on, the report mirrors the platform's Components table.

**NTIA coverage.** Six of the seven elements. Supplier, component name, version and other unique identifiers (purl/cpe — NTIA requires the field, not a named format, and lists both as satisfying it) are per-component columns; **Author of SBOM Data** and **Timestamp** are carried as provenance in every format — an HTML body line, a Markdown `Generated:` line, a top-level `provenance` key in JSON, a **Provenance** sheet in XLSX beside a **Notes** sheet carrying the declarations below, and `provenance` and `notes` objects in the CSV's `<recipe>_schema.json` sidecar (either as a row inside the CSV would break `pd.read_csv`). The timestamp is computed once, so all five formats agree. One caveat worth knowing before you hand an XLSX to an auditor: past ~65k rows the shared renderer skips the workbook entirely, and its Provenance and Notes sheets go with it — on an inventory that large the CSV plus its sidecar is the pair that carries the disclosures. **Dependency relationships** are declared a known unknown in the notes — the component API exposes no component-to-component edges — which NTIA explicitly permits. Identifiers are never invented: a component with no PURL is listed by name and version only, and the notes quantify coverage whenever it is below 100%.

**Options:**
- `--include-file-components` — include `type=file` rows (off by default; they are SAST placeholders with no license or supplier data). The exclusion is always stated in the report's notes; a count is given only when the filtering happened client-side, since the server-side filter means the excluded rows are never fetched and cannot be counted.
- `--policy-status` — add the violation/warning count columns (off by default).
- `--finding-counts` — add the finding-count columns (total + C/H/M/L) as one group (off by default). With them on, the table sorts worst-first; off, alphabetically, since ordering by a hidden column reads as arbitrary.
- `--component-status` — add the component review-status column: NEEDS_REVIEW, IN_REVIEW, CONFIRMED, FALSE_POSITIVE, UNKNOWN (off by default). This is the component's triage status, not a VEX status.
- `--component-ids` — add the platform component id column, last (off by default). It is an internal UUID with no meaning outside the tenant, so it is not the NTIA identifier — purl and cpe are. Turn it on to cross-reference a row against the platform UI or an `affected==<id>` findings filter.
- `--source-column` — restore the `source` column: how the component was introduced (Binary SCA, Upload), multiple sources comma-joined (off by default). Scan methodology rather than inventory, so a shared SBOM omits it; it returns after `release_date`, ahead of the identifiers.

**Note on the counts:** the four severity columns cover CRITICAL/HIGH/MEDIUM/LOW only. NONE and INFO findings are included in the Findings total but have no column, so the columns do not always sum to it — the report says so when it happens.

**How it differs from Component List:** Component List is portfolio-wide, has charts, reports findings as a single number, and its "Policy Status" column is *license* policy. This report is single-version, chartless, has per-severity counts, and its policy columns are violation/warning counts.

```bash
fs-report run --recipe "Human Readable SBOM" --project RBR850 --output ./reports
```

---

### SBOM Export

**Category:** Assessment (on-demand) — a machine-readable SBOM for one project version.

**Purpose:** A standards SBOM to hand to a customer, regulator or tool: components plus VEX, built directly from live platform data rather than from the platform's own SBOM export.

**Who should use it:** Product security and compliance teams that publish SBOMs, and anyone feeding an SBOM into another tool.

**Important:** This report does **not** run by default, and it requires `--project`:

```bash
fs-report run --recipe "SBOM Export" --project "Router FW"
```

**Outputs:** only the SBOM file(s), under `SBOM Export/` in the output directory, plus a Sigstore bundle when signing with cosign (an embedded signature goes inside the SBOM). No HTML, CSV, XLSX or Markdown report is written.

| Standard (`--sbom-standard`) | Encodings (`--sbom-encoding`, first is the default) |
|---|---|
| `cyclonedx-1.6` (default), `cyclonedx-1.7` | `json`, `xml`, `protobuf` |
| `spdx-2.3` | `json`, `yaml`, `xml`, `rdf-xml`, `tag-value` |
| `spdx-3.0` | `json-ld` |

Every combination passed the official validators (CycloneDX CLI, pyspdxtools, SPDX tools-java) when it shipped. An invalid standard/encoding pair fails before any API call.

**Scope:** `--project` is required and must match exactly one project; a name shared by several fails and lists each with its folder (narrow with `--folder`, or pass the ID). The project's current version is used unless `--version` pins one. Dependency projects are nested in by default; `--standalone` drops them, and `--sbom-split` writes one document per project version instead of one bundle. Each project version (the root and any dependency project) takes its image SHA-256 from its folded image record when that has one; a version without one costs one filesystem-tree call and carries the uploaded file's own SHA-256, which the platform records at the root of the unpacked filesystem (checked against the uploaded file for raw and encrypted `.bin`, `.img.gz` and multi-file `.zip` uploads; written only when that root is a file, not a directory). A version whose scans are all SBOM imports or source scans has no unpacked filesystem: it gets no tree hash and costs no call. `--sbom-file-evidence` adds, per component, the firmware files it was matched in, with each file's SHA-256 where the platform reports one (one extra API call per component, two when a fallback route is tried; components that come only from an SBOM import, a source scan, SPDX or a user have no match evidence and are skipped, and the run log says how many). The lookups run five at a time (`FS_REPORT_EVIDENCE_WORKERS`), or one at a time, `--request-delay` apart, when `--request-delay` is raised above 0.5 s or the platform has shown signs of overload. A failed lookup is logged with the component's ID.

**What it carries:**
- **Components** with purl, CPE, licences (declared and concluded), supplier and hashes where the platform has them. A missing value is omitted (CycloneDX) or `NOASSERTION` (SPDX), never invented; package namespaces such as `generic` or `ipkg` are not treated as suppliers.
- **VEX** for CVE-type advisories only (CVE, GHSA, PYSEC and the like; no `FS-*`, config, SAST, credential or crypto findings). A finding nobody has triaged carries no analysis: the export never claims `in_triage` on the platform's behalf. `--no-vex` writes components only.
- **Exploit data** where the platform has it: CISA KEV, VulnCheck KEV, EPSS and exploit maturity. It never sets a VEX status.
- **Author:** the API token's user by default, or `--sbom-author "Acme PSIRT"`.

**Your own metadata** (optional, never derived from platform data): `--sbom-supplier` (plus `--sbom-supplier-url`, `--sbom-supplier-email`), `--sbom-data-license`, `--sbom-completeness complete|incomplete|unknown`, `--sbom-primary-license` and `--sbom-primary-copyright`. Two format limits: SPDX 2.3 has no field for completeness or a supplier URL, so neither is written there; and SPDX documents are always CC0-1.0, so any other `--sbom-data-license` is rejected for them.

**Signing** (off by default): `--sign-key cosign.key` writes a Sigstore bundle beside the file without a public log entry; `--sign-keyless` publishes to Rekor (CLI only); `--sign-key key.pem --sign-embedded` embeds a JSF (CycloneDX JSON) or XML-DSig (CycloneDX XML) signature. Key passwords come only from `COSIGN_PASSWORD`.

**Completeness:** the fetch fails rather than writing an SBOM from a short list. A Stop in the web UI takes effect between pages and before writing or signing.

**Web UI:** the SBOM Export tile under Compliance has the same options, with key-based signing only.

```bash
fs-report run --recipe "SBOM Export" --project "Router FW"                     # CycloneDX 1.6 JSON
fs-report run --recipe "SBOM Export" --project "Router FW" --sbom-standard spdx-2.3 --sbom-encoding tag-value
fs-report run --recipe "SBOM Export" --project "Router FW" --sbom-split        # one file per project version
fs-report run --recipe "SBOM Export" --project "Router FW" --no-vex --standalone
```

---

### Component List

**Category:** Assessment — shows the current component inventory regardless of time period.

**Purpose:** Complete software inventory (SBOM) with license analysis across your portfolio.

**Who should use it:** Compliance teams, legal, engineering leadership, security auditors

**What it shows:**
- All software components in the current (latest) version of each project
- Component versions, types, and suppliers
- **Declared and concluded license information** with copyleft classification
- **License policy compliance** (Permitted, Warning, Violation)
- **Source type** — how each component was discovered (Source SCA, Binary SCA, SBOM Import, etc.)
- Associated projects, versions, and branches
- Risk metrics per component (findings, warnings, violations)
- BOM references (PURLs, CPEs)
- Release dates (when available)

**HTML report features:**
- **KPI cards** — Total components, unique licenses, unlicensed count, policy violations, copyleft count
- **License distribution chart** — Top 15 licenses by component count (horizontal bar)
- **Policy status chart** — Permitted/Warning/Violation breakdown (doughnut)
- **Copyleft classification chart** — Permissive/Weak/Strong/Unknown (doughnut)
- **Source type chart** — Discovery method breakdown (bar)
- **Interactive table** — Grouped by project, with show-more pagination for large datasets

**Date Filtering:**
By default, no date filtering is applied — the report shows the full current inventory. To restrict to components discovered after a specific date, use `--detected-after YYYY-MM-DD`.

**Key data columns:**
| Column | Description |
|--------|-------------|
| **Component** | Software component name |
| **Version** | Specific version in use |
| **Type** | Library, framework, application, etc. |
| **Source** | How discovered: Source SCA, Binary SCA, SBOM Import, etc. |
| **Declared License** | Automatically detected license (SPDX) |
| **Concluded License** | Human-reviewed/confirmed license (SPDX) |
| **Copyleft Status** | Permissive, Weak Copyleft, or Strong Copyleft — the platform's `copyleftFamily`, else classified from the component's effective license — the one the license distribution chart counts (the shared precedence: concluded, then declared, then generic) |
| **Policy Status** | PERMITTED, WARNING, or VIOLATION per license policy |
| **License URL** | Link to license text (when available) |
| **Release Date** | Component release date (when available) |
| **Project/Version/Branch** | Where the component is used |
| **BOM Reference** | PURL or CPE identifier |
| **Findings** | Number of associated vulnerability findings |
| **Component Status** | Triage status: Confirmed, Needs Review, In Review, False Positive |

**XLSX output:**
When exported as XLSX, the report contains multiple sheets:
- **Summary** — KPI metrics and aggregated distributions
- **Detail** — Full component inventory with all columns
- **License Distribution** — License-by-count breakdown
- **Policy Distribution** — Policy status counts
- **Copyleft Distribution** — Copyleft classification counts

**Use cases:**
- **SBOM Compliance** — Export for regulatory requirements (CSV/XLSX)
- **License Reviews** — Filter by license type and copyleft classification for legal review
- **License Policy Enforcement** — Identify components violating license policy
- **Copyleft Risk Assessment** — Find strong copyleft licenses requiring source disclosure
- **Standardization** — Identify version fragmentation across projects
- **Risk Assessment** — Focus on high-finding components
- **New Components Report** — Track what new software entered the portfolio this period
- **Audit Preparation** — Comprehensive report with all license obligations

**Example commands:**
```bash
# Full current component inventory
fs-report run --recipe "Component List"

# Specific project
fs-report run --recipe "Component List" --project "MyProject"

# Only components discovered since a date
fs-report run --recipe "Component List" --detected-after 2026-01-01

# Specific version
fs-report run --recipe "Component List" --version "1234567890"
```

---

### License Report

**Category:** Assessment (on-demand) — shows the current license risk posture regardless of time period.

**Purpose:** Focused license risk analysis that groups all components by license risk category. Complements the Component List report's per-component view with an aggregated, risk-first perspective suitable for legal and compliance reviews.

**Who should use it:** Legal teams, compliance officers, open-source programme offices, security auditors

**Important:** This report does **not** run by default. You must explicitly request it:

```bash
fs-report run --recipe "License Report"
```

**What it shows:**
- All components grouped by declared license and risk category
- Risk categories: Strong Copyleft, Weak Copyleft, Proprietary/Restricted, Unknown, Permissive
- Component count per license with associated projects
- Two doughnut charts: **License risk distribution** and **License policy distribution** (Permitted / Warning / Violation / Unknown)
- Per-component detail table (one row per component) for finding every project/component carrying a given license, with each row's own **Folder** breadcrumb (root→leaf) so same-named projects in different folders stay distinguishable
- **Compound SPDX license expressions** (`Apache-2.0 AND GPL-3.0-only`, `(A AND B) OR C`) are parsed and evaluated **worst-case** when unconcluded — an `AND` expression lists every branch's obligations, an `OR` expression shows the single most-restrictive branch. A resolved **Concluded** license is always used as-is.

**Risk categories:**

| Category | Examples | Risk |
|----------|---------|------|
| **Strong Copyleft** | GPL-2.0, GPL-3.0, AGPL-3.0 | Source-disclosure obligations apply |
| **Weak Copyleft** | LGPL-2.1, MPL-2.0 | Limited disclosure obligations |
| **Proprietary/Restricted** | Commercial, EULA | Usage restrictions may apply |
| **Unknown** | Unlicensed, non-SPDX names | Cannot assess risk |
| **Permissive** | MIT, Apache-2.0, BSD-2-Clause | No disclosure obligations |

**Output files:**

| File | Shape | Purpose |
|------|-------|---------|
| `License Report.csv` | one row per license | Summary: License Expression, License, License Source, Policy Status, Attribution Required, URL, Risk Category, Component Count, Projects |
| `License Report_Detail.csv` | one row per component | Detail: Folder, Project, Component, Version, Risk Category, License Expression, License, License Source, Policy Status, Attribution Required, URL |
| `License Report.xlsx` | two sheets (`Summary`, `Detail`) | Same data as the two CSVs in one workbook |
| `License Report.html` | both tables on one page | License Breakdown summary + scrollable Component Detail section |

The flat detail rows are bounded by component count, not per-license cardinality, so they pivot/auto-filter cleanly in Excel.

**Column notes:**
- **License Expression** — the full compound string when the license is an SPDX `AND`/`OR` expression (blank only for an unlicensed component); mirrors **License** for a non-compound row.
- **License Source** — where the License came from: `Concluded` (set by an analyst on the platform; it wins over the detected license), `Declared` (as originally detected from the package), or `Unspecified` (the platform's generic license field, which doesn't say which); blank for an unlicensed component. A summary row lists every source among that license's components, e.g. `Concluded, Declared`. Concluded fields are read before declared ones, and declared before the generic ones (each kind's string field before its details array) — the same order Policy Status and URL use, shared with every report that names one license per component (License Diff, Component List, Human Readable SBOM, Assessment Overview, Customer Brief, Executive Dashboard, CVE Component Evidence, the Remediation Package's component detail and `fs-report list components`).
- **Policy Status** (Permitted / Warning / Violation / None) — the platform's resolved per-component policy, falling back to the tenant policy map only when the component carries no per-component policy.
- **Attribution Required** — `TRUE`/`FALSE`/blank; `FALSE` only when every governing license is in the no-attribution set (`0BSD`, `MIT-0`, `CC0`, `CC0-1.0`, `Unlicense`).
- **URL** — the platform's own license reference link when present, else a synthesized `https://spdx.org/licenses/<id>.html` (covers every SPDX id); blank only for free-text names or unresolved compound expressions.

**Optional flags:**
- `--license "GPL,AGPL"` — restrict to license name(s) matching any of the comma-separated terms (case-insensitive substring). Filters both tables, the pie chart, and the KPIs. Use this to narrow the report to violation licenses (e.g. strong copyleft) and list every project + component that carries them. Note: filtering is client-side; the full component list is still fetched from the API.

**Formats:** HTML, CSV, XLSX

**Example commands:**
```bash
# Full portfolio license risk summary
fs-report run --recipe "License Report"

# Scoped to a specific project
fs-report run --recipe "License Report" --project "MyProject"

# Scoped to a folder
fs-report run --recipe "License Report" --folder "Product Line A"

# Find every project + component carrying a violation license
fs-report run --recipe "License Report" --folder "Product Line A" --license "GPL,AGPL"
```

---

### User Activity

**Category:** Operational — data is filtered to the specified time period.

**Purpose:** Track platform adoption and user engagement.

**Who should use it:** Platform administrators, management, security operations

**What it shows:**
- Daily active user counts
- Average daily users over the period
- Activity breakdown by event type
- Most active users (power users)
- Activity trends over time

**Key metrics:**
| Metric | What it tells you |
|--------|-------------------|
| **Unique Users** | Total distinct users with activity |
| **Days with Activity** | Platform usage consistency |
| **Avg Daily Users** | Typical daily engagement level |

**Key visualizations:**
- **Daily Activity Chart** — Users and events over time (dual-axis)
- **Activity by Type** — What actions users perform most
- **Top Users** — Power users and champions

**What to look for:**
| Healthy | Concerning |
|---------|------------|
| Consistent daily active users | Sharp drops in activity |
| Growing or stable engagement | Declining user counts |
| Diverse activity types | Activity concentrated in 1-2 users |
| Multiple active users | Long periods with no activity |

**Example command:**
```bash
fs-report run --recipe "User Activity" --period 30d
```

---

### Triage Prioritization

**Category:** Assessment — shows current triage priorities regardless of time period.

**Purpose:** Risk-based vulnerability triage that goes beyond CVSS to prioritize findings using reachability, exploit intelligence, attack vectors, and EPSS.

**Who should use it:** Security teams, vulnerability managers, remediation planners

**Important:** This report does **not** run by default. You must explicitly request it:

```bash
fs-report run --recipe "Triage Prioritization" --period 30d
```

**What it shows:**
- Priority bands (CRITICAL, HIGH, MEDIUM, LOW, INFO) based on real-world exploitability
- Gate classification: findings that short-circuit to CRITICAL/HIGH via exploit+reachability
- CVSS vs Priority Band heatmap showing where traditional scoring diverges from context-aware triage
- Per-project risk breakdown with band distribution
- Top 15 riskiest components with remediation priority
- Risk factor radar profiles per project

**Scoring Model:**

The triage prioritization engine uses a two-tier system: fast-track gates for the highest-risk findings, then additive scoring for everything else.

**Tiered Gates (short-circuit classification):**

Gates are evaluated in order. Once a finding matches a gate it is excluded from subsequent gates. The default gates are:

| Gate | Criteria | Result |
|------|----------|--------|
| **GATE_1** | reachability_score > 0 AND (has_exploit OR in_kev) | → CRITICAL (score=100) |
| **GATE_2** | reachability_score >= 0 AND attack_vector in [NETWORK] AND epss_percentile > 0.9 | → HIGH (score=85) |

Gate definitions use a **DSL (domain-specific language)** with `all` (AND) and `any` (OR) combinators, plus leaf conditions with `field`, `op`, and `value`. See **Customizing Gates** below.

**Additive Scoring (findings that don't hit a gate):**

Each finding accumulates points from five factors:

| Factor | Condition | Points |
|--------|-----------|--------|
| **Reachability** | Reachable (score > 0) | +30 |
| | Inconclusive (score = 0) | 0 |
| | Unreachable (score < 0) | -15 |
| **Exploit/KEV** | Has known exploit | +25 |
| | In CISA KEV (no exploit info) | +20 |
| **Attack Vector** | NETWORK | +15 |
| | ADJACENT | +10 |
| | LOCAL | +5 |
| | PHYSICAL | 0 |
| **EPSS** | Scaled by percentile (0-1) | 0-20 |
| **CVSS** | CVSS base score (CVSS 6.9 → 6.9 points) | 0-10 |
| **VEX Status** | NOT_AFFECTED, RESOLVED, or RESOLVED_WITH_PEDIGREE | -50 |

**VEX Status Penalty:**

Findings with a resolved VEX status (`NOT_AFFECTED`, `RESOLVED`, or `RESOLVED_WITH_PEDIGREE`) receive a **-50 point penalty** applied after gate scoring. This demotes previously triaged findings out of the critical gates (e.g. GATE_1 score 100 → 50 = MEDIUM) without removing them from the report entirely.

**Band Thresholds:**

| Band | Score Range | Action |
|------|-------------|--------|
| CRITICAL | Gate-assigned (default 100) | Fix immediately |
| HIGH | Gate-assigned (default 85) or additive >= 70 | Fix this week |
| MEDIUM | 40-69 | Fix this month |
| LOW | 25-39 | Plan remediation |
| INFO | < 25 | Track only |

**VEX Recommendation Mapping:**

| Condition | Recommended Status |
|-----------|--------------------|
| Unreachable (any band) | NOT_AFFECTED |
| CRITICAL (not unreachable) | IN_TRIAGE |
| All other bands (not unreachable) | No recommendation (skipped) |

Findings that already have a VEX status are skipped by default. Use `--vex-override` to include them.

**Customizing Gates:**

Gate definitions live in `recipes/triage_prioritization.yaml` under `parameters.gates`. Each gate has a `name`, `band`, `score`, and a `conditions` tree using `all`/`any` combinators:

```yaml
parameters:
  gates:
    - name: GATE_1
      band: CRITICAL
      score: 100
      conditions:
        all:
          - field: reachability_score
            op: ">"
            value: 0
          - any:
              - field: has_exploit
                op: "=="
                value: true
              - field: in_kev
                op: "=="
                value: true

    - name: GATE_2
      band: HIGH
      score: 85
      conditions:
        all:
          - field: reachability_score
            op: ">="
            value: 0
          - field: attack_vector
            op: in
            value: ["NETWORK"]
          - field: epss_percentile
            op: ">"
            value: 0.9
```

Supported operators: `>`, `>=`, `<`, `<=`, `==`, `!=`, `in` (value is a list).

Available fields for gate conditions include: `reachability_score`, `has_exploit`, `in_kev`, `attack_vector`, `epss_percentile`, `cvss_score` (CVSS, 0–10), `risk` (the platform's value, CVSS × 10, so 0–100), `severity`, and any other column present after normalization. Use `cvss_score` for a CVSS threshold: `risk > 9` matches CVSS above 0.9.

Examples of customization:
- **Include ADJACENT vector in Gate 2**: change `value: ["NETWORK"]` to `value: ["NETWORK", "ADJACENT"]`
- **Lower EPSS threshold**: change `value: 0.9` to `value: 0.5`
- **Add a third gate**: append another gate definition to the list
- **Disable all gates**: set `gates: []` (all findings go through additive scoring)

**Customizing Scoring Weights:**

Additive scoring weights are defined under `parameters.scoring_weights`:

```yaml
parameters:
  scoring_weights:
    reachable: 30
    unreachable: -15
    exploit: 25
    kev_only: 20
    vector_network: 15
    epss_max: 20
    cvss_max: 10
    band_high_threshold: 70
    band_medium_threshold: 40
    band_low_threshold: 25
    vex_resolved: -50
```

To override at runtime without editing the recipe, create a YAML file and pass it via `--scoring-file`:

```bash
fs-report run --recipe "Triage Prioritization" --scoring-file my_scoring.yaml --period 30d
```

The scoring file can contain just the weights and/or gates you want to change:

```yaml
# Override additive weights only
scoring_weights:
  reachable: 40
  band_high_threshold: 60

# Override gate definitions (replaces all gates)
gates:
  - name: GATE_1
    band: CRITICAL
    score: 100
    conditions:
      all:
        - field: reachability_score
          op: ">"
          value: 0
        - field: has_exploit
          op: "=="
          value: true
```

**AI Prompts (offline, no API key required):**

Export structured LLM prompts for triage guidance with `--ai-prompts`:

```bash
fs-report run --recipe "Triage Prioritization" --ai-prompts --period 30d
```

This generates a `Triage Prioritization_prompts.md` file and adds inline AI Prompt columns to the HTML report tables. Prompts are generated at four scopes:

- **Portfolio** — strategic remediation prompt (multi-project only), shown after Scoring Methodology
- **Project** — per-project remediation prompt, shown in the Project Risk Summary table
- **Component** — per-component fix guidance prompt for every listed component, shown in the Top Riskiest Components table
- **Finding** — per-finding triage prompt for the top 100 findings by priority, shown in the Findings Detail table

Each prompt includes a Copy button for pasting into any LLM. No API key required.

**AI Remediation Guidance (optional, requires API key):**

Enable AI-powered remediation guidance with the `--ai` flag:

```bash
# Summary mode (portfolio + project summaries)
fs-report run --recipe "Triage Prioritization" --ai --period 30d

# Full mode (+ component-level fix guidance for Critical/High)
fs-report run --recipe "Triage Prioritization" --ai --ai-depth full --period 30d

# Explicit provider override (default: auto-detect from env vars)
fs-report run --recipe "Triage Prioritization" --ai --ai-provider openai --period 30d
```

Supports multiple LLM providers (auto-detected from environment variables):

| Provider | Env Variable | Summary Model | Fast Model |
|----------|-------------|---------------|------------|
| **Anthropic** (default) | `ANTHROPIC_API_KEY` | Claude Sonnet 5.5 | Claude Sonnet 5.5 |
| **OpenAI** | `OPENAI_API_KEY` | GPT-4o | GPT-4o-mini |
| **GitHub Copilot** | `GITHUB_TOKEN` | GPT-4o | GPT-4o-mini |
| **Google Gemini** | `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) | Gemini 2.5 Pro | Gemini 2.5 Flash |

Set one of the environment variables above, or use `--ai-provider` to choose explicitly. Results are cached in `~/.fs-report/cache.db`.

On Anthropic, summary calls ask for medium thinking effort and fast-model calls for low, when the model accepts it (Sonnet 4.6 and later, Opus 4.5 and later, Haiku 5.5); older models such as Haiku 4.5 or Sonnet 4.5 get the API default. Change either tier with `--ai-effort-high` / `--ai-effort-low` (or the `ai_effort_high` / `ai_effort_low` config keys): `low`, `medium`, `high`, `xhigh`, `max`, or `off` to send no effort setting, for a proxy that rejects it. Higher effort reasons more but runs slower and costs more. The effort is part of the AI cache key, so changing it regenerates cached guidance.

**NVD Fix Version Enrichment:**

When AI remediation is enabled (`--ai`), the tool automatically queries the [NVD API](https://nvd.nist.gov/developers/vulnerabilities) to fetch known fix versions for each CVE. This data is injected into LLM prompts so the AI can recommend specific, verified upgrade targets instead of generic "upgrade to latest" advice.

NVD lookups work without any configuration, but the public rate limit (5 requests per 30 seconds) can be slow for large reports. Register for a **free NVD API key** to get 10x throughput:

1. Go to <https://nvd.nist.gov/developers/request-an-api-key>
2. Enter your organisation name, email address, and organisation type
3. Accept the Terms of Use and submit
4. Click the activation link in the confirmation email (must activate within 7 days)
5. Save the API key — provide it via environment variable or CLI flag:

```bash
# Option A: Environment variable (recommended)
export NVD_API_KEY="your-key-here"
fs-report run --recipe "Triage Prioritization" --ai --ai-depth full --period 30d

# Option B: CLI flag
fs-report run --recipe "Triage Prioritization" --ai --ai-depth full --nvd-api-key "your-key-here" --period 30d
```

| | Without API Key | With API Key |
|---|---|---|
| **Rate limit** | 5 requests / 30 seconds | 50 requests / 30 seconds |
| **50 CVEs** | ~5 minutes | ~30 seconds |
| **Cost** | Free | Free |
| **Setup** | None | 2-minute registration |

NVD results are cached locally (24-hour TTL) so subsequent runs are fast regardless of rate limits.

> **Note:** Per NVD Terms of Use, API keys are per-requestor and must not be shared with other individuals or organisations. This product uses the NVD API but is not endorsed or certified by the NVD.

**Deployment Context (product-aware AI guidance):**

Tailor AI remediation guidance to your product's deployment environment with `--product-type` and `--network-exposure`. This selects a product-specific AI persona and shapes workaround recommendations:

```bash
# Firmware deployed on air-gapped network
fs-report run --recipe "Triage Prioritization" --ai \
  --product-type firmware --network-exposure air_gapped --period 30d

# From a YAML file (includes regulatory and free-text notes)
fs-report run --recipe "Triage Prioritization" --ai \
  --context-file deployment.yaml --period 30d
```

Example `deployment.yaml`:

```yaml
product_type: firmware
network_exposure: internal_only
regulatory: "IEC-62443, FDA"
deployment_notes: "Edge gateway deployed in hospital network"
```

| Product Type | AI Persona |
|---|---|
| `firmware` | Firmware security analyst specializing in embedded device remediation |
| `web_app` | Application security analyst specializing in web application remediation |
| `mobile_app` | Mobile security analyst specializing in mobile application remediation |
| `container` | Cloud security analyst specializing in container and microservice remediation |
| `library` | Software security analyst specializing in library and dependency remediation |
| `device_driver` | Systems security analyst specializing in driver and kernel-level remediation |
| `desktop_app` | Application security analyst specializing in desktop application remediation |
| `generic` (default) | Security analyst specializing in vulnerability remediation |

Network exposure levels: `air_gapped`, `internal_only`, `internet_facing`, `mixed`, `unknown` (default).

Deployment context is included in the AI cache key, so different contexts produce distinct cached results. When no context is specified, prompts use the generic persona (existing behaviour).

**VEX Integration:**

The report generates a `vex_recommendations.json` file that can be used to update finding statuses in the platform:

```bash
# Preview changes (dry run)
fs-report run --apply-vex-triage output/Triage_Prioritization/vex_recommendations.json --dry-run

# Apply all recommendations
fs-report run --apply-vex-triage output/Triage_Prioritization/vex_recommendations.json

# Or generate and apply in one step
fs-report run --recipe "Triage Prioritization" --autotriage --period 30d
```

**Example commands:**

```bash
# Basic triage report
fs-report run --recipe "Triage Prioritization" --period 30d

# Single project
fs-report run --recipe "Triage Prioritization" --project "MyProject"

# With AI guidance
fs-report run --recipe "Triage Prioritization" --ai --period 30d

# Full AI depth (includes component-level fix guidance)
fs-report run --recipe "Triage Prioritization" --ai --ai-depth full --period 30d

# Full AI depth with NVD fix version enrichment (faster with API key)
fs-report run --recipe "Triage Prioritization" --ai --ai-depth full --nvd-api-key "$NVD_API_KEY" --period 30d

# Export AI prompts (no API key needed)
fs-report run --recipe "Triage Prioritization" --ai-prompts --period 30d

# With deployment context (firmware on air-gapped network)
fs-report run --recipe "Triage Prioritization" --ai --product-type firmware --network-exposure air_gapped --period 30d

# Custom scoring weights
fs-report run --recipe "Triage Prioritization" --scoring-file custom.yaml --period 30d

# Override existing VEX statuses
fs-report run --recipe "Triage Prioritization" --vex-override --period 30d

# Generate reports and serve via local HTTP server (enables interactive buttons)
fs-report run --recipe "Triage Prioritization" --ai --ai-depth full --serve
```

**Interactive Action Buttons:**

The Triage Prioritization HTML report includes interactive buttons that let you take action directly from the report:

- **Create Jira Ticket** — Available on both findings and components. Pre-fills the ticket with severity, component, fix version, and AI guidance (when available). Uses your Jira integration configured in the Finite State platform.
- **Set IN_TRIAGE** — Available on individual findings. Sets the finding status to `IN_TRIAGE` in the platform (a status-only update — no response or justification is sent), so your team knows it's being worked.

**How to connect:**

1. Open the HTML report in your browser.
2. Click any action button (or the "Connect to Finite State" button in the header).
3. Enter your Finite State domain (e.g., `platform.finitestate.io`) and API token.
4. Click **Connect** — the report verifies connectivity and fetches your Jira projects.
5. A green "Connected" badge appears in the header. In this manual browser-token mode you can update finding statuses (Set IN_TRIAGE), but Jira/tracker ticket creation is not available — clicking Create Jira Ticket will report that ticket creation requires the server to hold the credentials.

> Ticket creation requires running the report under `--serve` with a server-configured Finite State token. In that mode the report auto-connects (no prompt) and routes ticket requests through the local serve-side `/api/tracker/tickets` proxy; only then can you create tickets (single finding/component, one-per-finding, one-per-component, or one-for-all). Entering a domain + token directly in the browser (under `--serve` when the server was not given a token) grants status updates only. A report opened directly as a local file (`file://`) has no interactive actions at all — the action buttons and the connect UI are hidden; re-run under `--serve` to use them.

**Security model:**

- Credentials are stored in `sessionStorage` — they are **never written to disk** and are cleared when you close the browser tab.
- API calls happen directly from your browser to the Finite State API. No data passes through any intermediary.
- The report HTML file does not contain any credentials or secrets.

**CORS note:**

When opening the report as a local file (`file://` protocol), some browsers may block API requests due to CORS restrictions. If you encounter this:

```bash
# Use --serve to start a local HTTP server after report generation
fs-report run --recipe "Triage Prioritization" --serve

# Custom port
fs-report run --recipe "Triage Prioritization" --serve --serve-port 9090
```

The `--serve` flag starts a lightweight local server on `http://localhost:8321` (or custom port), which provides a proper HTTP origin and avoids CORS issues. Press `Ctrl+C` to stop the server.

---

### Reachability VEX Coverage

**Category:** Assessment (on-demand) — audits the current triage state, regardless of time period.

**Purpose:** Answers one question — *how many findings could be auto-resolved right now?* When reachability analysis proves a vulnerable code path is not reachable in the deployed build, that finding should carry VEX status `NOT_AFFECTED` with justification `CODE_NOT_REACHABLE`. In practice the analysis produces the evidence and nobody applies the decision, leaving risk dashboards inflated with findings already known to be non-exploitable. This report puts a number on that backlog and shows which project versions hold it.

**Who should use it:** Security teams and CSMs about to present a risk number that reachability analysis should already have reduced.

```bash
fs-report run --recipe "Reachability VEX Coverage" --project MyProject
```

**Scope.** Portfolio-capable. With `--project` it audits that project's current version (`--version` pins another); with no scope it sweeps every project's latest version.

**What it shows.** The headline is the total that could be auto-resolved, with its severity breakdown. Below it, one row per project version:

| Column | Meaning |
|---|---|
| **Folder** | Full folder path (root→leaf). The table is grouped by it |
| **Unreachable** | Findings binary analysis proved unreachable — the coverage denominator |
| **Already NOT_AFFECTED** | Correctly triaged already; nothing to do |
| **Auto-resolvable** | What one `--autotriage` run would close on this version |
| **Critical / High / Medium / Low** | Severity mix of the auto-resolvable findings |
| **Needs review** | Unreachable but already carries a stored status (a person or gate set it) |
| **Coverage %** | Already-NOT_AFFECTED ÷ unreachable, or `—` when there's no denominator |

**Only versions with work are listed.** A row appears only where there is at least one auto-resolvable finding. Versions that are already fully covered, that hold only needs-review conflicts, or where reachability never ran are omitted from the table — but still counted in every KPI and in the coverage percentage, with the omitted count stated beneath the table so a shorter table is never mistaken for a smaller problem.

**Grouped by folder.** Folders are the platform's access boundary, so rows are ordered by folder first and then by how much each version can shed — each folder is a contiguous section you can hand to its owning team or folder owner. Projects outside any folder sort last.

**Individual findings are not listed.** A real run produced 522 gaps; a 500-row table is not something anyone reads, and it made the PDF 38 pages with the evidence column running off the edge. The table is a rollup, not a truncation — nothing is lost. `vex_recommendations.json` carries every gap that has the platform ids the VEX API needs — the auto-resolvable ones *and* the needs-review ones, since `--vex-override` exists to apply the latter — each row tagged with a `gap_class` so the file's row count is not the headline. Gaps missing those ids are in neither the file nor the headline; the `gap_detail` block of the `json` output is the only complete row-for-row artifact.

**Three numbers, and the differences are deliberate:**

1. **Auto-resolvable** counts unreachable findings that carry *no* stored VEX status *and* carry the platform ids the VEX API needs. It is intentionally smaller than the raw gap count, and the rule is the applier's own — it equals exactly what a default `--autotriage` run closes: the applier skips a finding whose status a person or gate already set, and cannot apply one with missing ids. Counting those would promise closures that never happen.
2. **Needs review** counts unreachable findings already carrying some stored status — `EXPLOITABLE`/`FALSE_POSITIVE`/`RESOLVED`/`RESOLVED_WITH_PEDIGREE`, and also `IN_TRIAGE` or any unrecognized value. They conflict with an existing decision, are excluded from the headline, and need `--vex-override` to overwrite.
3. **Reachability state** is inferred from the finding data, not scan history. A null reachability score means analysis never ran; `0` means it ran and was inconclusive. A `NOT_RUN` version is excluded from both sides of the coverage ratio and its zero counts mean *unknown*, not clean — the report will not print a coverage percentage it didn't measure.

The `justification` value on findings that already are `NOT_AFFECTED` is **not** audited — status only.

**How it differs from Triage Prioritization.** Triage Prioritization already emits the same `NOT_AFFECTED` recommendations, but it can't answer "how much can I close": it has no rollup, its `already_triaged` flag is a single boolean across all statuses, `--triage-n` truncates unreachable findings first because they score lowest, and it has no never-ran gate. Use Triage Prioritization to decide what to fix; use this to see how much noise you can remove. Triage Prioritization is unchanged.

**Closing the findings.** The report writes `vex_recommendations.json` and never writes to the platform itself:

```bash
# Preview first:
fs-report run --recipe "Reachability VEX Coverage" --project MyProject \
  --autotriage --autotriage-status NOT_AFFECTED --dry-run
# Then for real:
fs-report run --recipe "Reachability VEX Coverage" --project MyProject \
  --autotriage --autotriage-status NOT_AFFECTED
```

**Large organizations.** Pass `--cache-ttl 24h` on a portfolio sweep — each batch of findings is cached once its fetch completes, so a re-run after an interruption reuses every batch that finished and fetches only the interrupted one again, from its first page. That reuse needs a TTL. Add `--verbose` for a per-version progress line. Use `--min-severity high` to scope to CRITICAL and HIGH; when a floor is active every figure is labelled with it, because the denominator is then severity-scoped rather than portfolio-wide.

**`--open-only` is ignored** for this report. `NOT_AFFECTED` findings are its coverage denominator, so excluding them would report 0% coverage on every project. The run logs a warning and the report renders a banner.

**Charted by folder.** The lead chart plots auto-resolvable findings per folder,
not per project — folders are the access boundary, so each bar is a team's queue,
and there are few enough of them to stay legible where a per-project chart (a real
sweep put 493 projects on one axis) overprinted into a smear. Versions where
reachability never ran contribute nothing; unfoldered versions bucket under
"(no folder)". A category-count backstop still suppresses even the folder chart in
the rare event a tenant has more than 25 folders, pointing at the table instead.

**Deep links.** Project and version names link into the platform — `https://<domain>/projects/<project_id>` and `https://<domain>/projects/<project_id>/versions/<project_version_id>` — in both HTML and Markdown. A cell with a missing id renders as plain text rather than a broken link.

**Web UI.** A Command Center tile under **Remediation**. The severity floor is a **Minimum severity** select on the card's config back, in the prerun modal, and in the Workflow Builder step inspector.

**Outputs:** HTML, CSV, XLSX, JSON, MD, PDF (**landscape A4** — the rollup renders fifteen columns; the CSV and XLSX carry seventeen, adding `project_id` and `project_version_id`, which the rendered table folds into deep links), plus `vex_recommendations.json`.

---

### Platform Usage

**Category:** Assessment (on-demand) — describes the platform footprint as of the report run time, regardless of `--period`.

**Purpose:** Gives a superuser one page answering "how is this organization actually using the platform?" — what exists, how fresh it is, and what is misfiled. It deliberately contains **no per-user or seat-based metric**; that is [User Activity](#user-activity)'s job. Use this when you need to know whether the platform is being used, not who is using it.

**Who should use it:** Platform administrators, internal ops, CSMs preparing an adoption or renewal review.

```bash
# Whole organization
fs-report run --recipe "Platform Usage"

# One business unit
fs-report run --recipe "Platform Usage" --folder "EU-Routers"

# Large tenant: a re-run after an interruption reuses the fetches that completed
fs-report run --recipe "Platform Usage" --cache-ttl 24h
```

**Scope.** Portfolio by default. `--folder` narrows to a folder tree and `--project` to one project; both are stated in the report's own disclosure block, because they change what every tile counts. `--period` is **ignored** — freshness is measured against the run time.

**Three layers.**

*Inventory.* Every folder, project and version, with folder labels rendered as full breadcrumbs (`Root > Team A`) so same-named folders in different trees stay distinguishable. Active and archived projects are both counted; the `/projects` endpoint returns one or the other, so the report sweeps it twice.

*Activity and freshness.* Days since each project's most recent **completed** scan, bucketed:

| Bucket | Meaning |
|---|---|
| **Current** | ≤ `current_days` (default 30) since the last completed scan |
| **Aging** | ≤ `aging_days` (default 90) |
| **Stale** | ≤ `stale_days` (default 180) |
| **Dormant** | Beyond that |
| **Never scanned** | No completed scan, ever — *not* the far end of the age scale |

"Never scanned" is a separate bucket on purpose. A project nobody ever scanned has no date to age from, so folding it into Dormant would report a measurement that was never taken. The `days_since_last_scan` column is blank there rather than `0`, which would read as "scanned today".

Only **completed** scans count toward freshness. An in-flight or failed scan is still an attempt — it appears in the lifetime and windowed scan counts — but it does not make a project fresh.

**Project dependencies count.** A project holding versions but never scanned itself is usually an **assembly** — the scanning happens in the projects it is built from. Read dependency-blind, every one of those came out "Never scanned / Stale / Dormant", which is the opposite of true. So for exactly those projects the dependency tree is walked transitively, and the last-scan date, days-since and freshness bucket come from the newest completed scan anywhere in it. The **Source** column says which side supplied them — `own`, `dependencies`, or blank when neither has a completed scan — so a fresh date is never mistaken for a scan of the project itself. **Dep. scans** shows the volume underneath; it is deliberately *not* added to the project's own scan counts, the folder chart or any org total, because each dependency has its own row in the report and folding it up would count those scans twice. A project with its own completed scan is not walked at all: the platform exposes dependencies per version only, so confirming what is already known would cost a request per version across the tenant. The walk stops after `dependency_lookup_versions` (default 250) and says so in the notes rather than leaving the remainder silently "Never scanned"; on a `--folder` or `--project` run, dependencies filed outside the scope have their scan history fetched by project id so the narrowing does not reintroduce the very mislabelling this fixes.

*Hygiene.* The short "needs attention" list, which exists to explain anomalies in the counts rather than to be one:

| Flag | What it means |
|---|---|
| **No creator recorded** | No `createdBy` on the project |
| **Orphaned (no folder)** | Filed under no folder, so it inherits no folder-level access grant |
| **Empty project** | Zero versions — nothing has been uploaded |
| **Never scanned** | Has versions, no completed scan — on the project *or* on anything it depends on |
| **Version never scanned** | An individual version with no scan record of any status, and no scanned dependency behind it |
| **Empty folder** | A folder with no projects in scope |
| **No new version in 180d** | Still marked active, but nobody has shipped a version (configurable) |
| **Near-duplicate project names** | Names differing only by case, separators or punctuation — sprawl from teams creating projects instead of reusing them |

**Three columns mean less than their names suggest,** and the report says so in its own output rather than leaving you to assume:

1. **The platform has no owner field.** "Created by" is `createdBy`, the recording user. "No creator recorded" is a metadata gap, not an unowned asset.
2. **Projects carry no tags or labels.** The API exposes `type` (`application` / `firmware` / `container` / …), which is what the report shows in their place.
3. **A version stores neither artifact type nor ingestion method.** Both are derived from that version's scans — `scan.type` and `scan.mechanism`. A version showing neither is precisely the "Version never scanned" flag.

**Labels in the HTML.** Artifact type and ingestion render as coloured chips, like the freshness bucket, with the platform's raw enums substituted for readable labels: `SAST` → **Binary SAST**, `VULNERABILITY_ANALYSIS` → **Reachability**, `SBOM_IMPORT` → **SBOM**, `SOURCE_SCA` → **Source SCA**, `FS` → **NGP** (red), `UI_UPLOAD` → **GUI**, `API_UPLOAD` → **API**. `CONFIG` and `SCA` keep their names. Any other value — a scan type or upload mechanism the platform adds later, e.g. `CLT_UPLOAD`, `SPDX`, `SARIF` — renders as a neutral chip showing the raw value, so nothing is dropped or mislabelled. The substitution is presentation-only: **CSV, XLSX, JSON and Markdown keep the raw enums**, so a consumer joining against the API or another report still matches. The ingestion-mix chart carries the same **API** / **GUI** names its bars share with the tables beside it — the labels ride a derived `label` column, so the raw `mechanism` stays on every exported row.

**Overlapping tiles, stated rather than hidden.** The KPI tile is labelled **Inactive**, not Stale — that name is reserved for the freshness bucket above, which uses a different threshold (`stale_days`, default 180d) over a different population (every project, including archived and empty ones) than the tile's `stale_project_days` (default 90d, active projects with at least one version). A never-scanned project also has zero scans in the last 90 days, so it satisfies the Inactive definition too. Empty projects are excluded from both — they have nothing to scan — but they *do* land in the freshness chart's "Never scanned" slice, so that slice exceeds the "Never scanned" tile by the number of empty projects. All of this is in the report's disclosure block.

**Failed-scan rate is charted next to the volume trend,** not tucked away: a broken CI integration makes every usage number above it untrustworthy, and a volume dip caused by a pipeline failure should not read as reduced adoption. A month with no finished scans leaves a **gap** in the rate line rather than plotting 0%, which would claim a clean month that was simply idle.

**Configurable thresholds.** Every window is a recipe parameter in `fs_report/recipes/platform_usage.yaml` — `current_days`, `aging_days`, `stale_days`, `activity_window_days`, `scan_window_days`, `stale_project_days`, `no_new_version_days`, `trend_months`, `dependency_lookup_versions`. A fleet that is re-scanned quarterly should raise `stale_project_days` rather than read an over-flagged report. A non-numeric, non-positive, or non-increasing freshness triple is refused with a warning and the default used, so a bad override cannot create a bucket nothing lands in.

**Filtering.** The HTML's freshness and archived chips filter the rendered projects table client-side. The Folders, Versions and Hygiene tables are deliberately unfiltered — they have different grains, so a projects-level bucket filter has no meaning on them, and filtering them independently would let three tables disagree about the same scope. Hard scoping belongs on the CLI (`--folder`, `--project`), because it changes what was fetched and therefore what every tile means.

**Cost.** Four org-wide inventory sweeps (folders, active projects, archived projects, versions) on top of the full scan history, plus one dependency request per version — but only for projects with no completed scan of their own, capped at `dependency_lookup_versions`. Pass `--cache-ttl 24h` on a large tenant.

**Outputs:** HTML (all four tables plus six charts), CSV (`Platform Usage.csv` = projects, plus `_Folders.csv`, `_Versions.csv` and `_Hygiene.csv` — a table with no rows is omitted rather than written as a header-only file, so a missing `_Hygiene.csv` means nothing was flagged), XLSX (one sheet per non-empty table plus a Schema sheet), JSON (every table, the trend series, the thresholds, and the disclosure notes), MD (the same four tables, the summary and the disclosure notes). HTML and MD both cap the version table at 500 rows with the total stated; the exports carry every row.

---

### Configuration Analysis Triage

**Category:** Assessment (on-demand) — triages current config/secrets/crypto findings regardless of time period.

**Purpose:** Separates signal from noise in CREDENTIALS, CONFIG_ISSUES, and CRYPTO_MATERIAL findings. Parses structured fields from the API's `additionalDetails` to distinguish private keys (critical) from public keys/certs (noise), and ranks all findings using a tiered-gates scoring model.

**Who should use it:** Security teams, firmware analysts, compliance auditors reviewing configuration and secrets hygiene.

**Important:** This report does **not** run by default. You must explicitly request it:

```bash
fs-report run --recipe "Configuration Analysis Triage" --project mydevice
```

The recipe automatically sets `--finding-types credentials,config_issues,crypto_material` — you don't need to pass it manually.

**What it shows:**
- Priority bands (CRITICAL, HIGH, MEDIUM, LOW, INFO) based on finding category and severity
- Gate classification: private keys short-circuit to CRITICAL, high-severity credentials to HIGH
- Category breakdown showing CRYPTO_MATERIAL vs CREDENTIALS vs CONFIG_ISSUES distribution
- Per-project risk summary with band distribution
- VEX recommendations (public keys/certs → NOT_AFFECTED, gate matches → IN_TRIAGE)

**Scoring Model:**

| Gate | Criteria | Result |
|------|----------|--------|
| **GATE_1** | CRYPTO_MATERIAL AND private_key=True | → CRITICAL (score=100) |
| **GATE_2** | CREDENTIALS AND severity in (critical, high) | → HIGH (score=85) |
| **GATE_3** | CONFIG_ISSUES AND severity in (critical, high) | → MEDIUM (score=70) |

**Additive Scoring (findings that don't hit a gate):**

| Factor | Points |
|--------|--------|
| Severity critical | +30 |
| Severity high | +20 |
| Severity medium | +10 |
| Severity low | +5 |
| Risk score (scaled) | 0–10 |
| VEX resolved status | -50 |

Bands: HIGH ≥ 70, MEDIUM ≥ 40, LOW ≥ 25, INFO < 25.

Gates and weights are customizable via `--scoring-file` (same YAML format as Triage Prioritization).

**VEX Recommendations:**

```bash
# Generate report with VEX recommendations:
fs-report run --recipe "Configuration Analysis Triage" --project mydevice --output ./reports

# Auto-apply NOT_AFFECTED for public keys:
fs-report run --recipe "Configuration Analysis Triage" --project mydevice \
  --autotriage --autotriage-status NOT_AFFECTED --output ./reports

# Filter to critical gate only (private keys):
fs-report run --recipe "Configuration Analysis Triage" --project mydevice \
  --tp-gate GATE_1 --output ./reports
```

**Output formats:** HTML, CSV, XLSX, JSON, Markdown

---

### False Positive Analysis

**Category:** Assessment (on-demand) — evaluates current findings regardless of time period.

**Purpose:** Identify likely false positives in your open findings inventory using mechanical signal checks and optional AI applicability analysis. Produces VEX recommendations for confirmed candidates so teams can suppress noise quickly and focus on real risk.

**Who should use it:** Security analysts, triage leads, vulnerability management teams

**Important:** This report does **not** run by default. You must explicitly request it:

```bash
fs-report run --recipe "False Positive Analysis" --period 30d
```

**Tier 1 — mechanical checks (no API key needed):**

| Signal | Confidence | Description |
|--------|-----------|-------------|
| **Cross-project propagation** | HIGH | Same CVE + component already triaged FP in another project |
| **Historical component pattern** | MEDIUM | Component version has a high FP ratio in triage history |
| **NVD version-range mismatch** | MEDIUM | Component version falls outside the NVD-specified affected range |
| **Rejected/Disputed CVE** | HIGH / MEDIUM | NVD vulnerability status is Rejected or Disputed |
| **Unreachable code** | HIGH | Negative reachability score — code path cannot be reached |

**Tier 2 — AI applicability analysis (requires `--ai`):**

| Signal | Description |
|--------|-------------|
| **AI component not affected** | LLM determines the component is not affected by the CVE(s) |
| **AI finding not affected** | LLM determines the individual finding is not applicable |

Component-level prompts are evaluated first; if the AI marks a component `not_affected`, all findings on that component are flagged without running individual finding prompts.

**Key outputs:**
- **FP Review Queue** — open findings that triggered one or more signals, grouped by component, with rolled-up confidence (HIGH / MEDIUM / LOW) and inline AI prompts
- **Component Applicability Analysis** — per-component table showing AI verdict, confidence, rationale, guidance, fix version, and workaround
- **VEX Recommendations** — `NOT_AFFECTED` recommendations with justification codes for batch triage
- **Signal detail** — per-signal breakdown for analyst review
- **Charts** — FP candidates by detection method, by severity, and by component

**Formats:** HTML, CSV, XLSX, Markdown

**Example commands:**
```bash
# Mechanical checks only (no API key needed)
fs-report run --recipe "False Positive Analysis" --project "MyProject"

# With AI applicability analysis
fs-report run --recipe "False Positive Analysis" --project "MyProject" --ai

# AI analysis + auto-apply VEX recommendations
fs-report run --recipe "False Positive Analysis" --project "MyProject" --ai --autotriage

# Preview VEX changes without applying
fs-report run --recipe "False Positive Analysis" --project "MyProject" --ai --autotriage --dry-run

# Export AI prompts for manual review (no API key needed)
fs-report run --recipe "False Positive Analysis" --project "MyProject" --ai-prompts
```

---

### Scan Quality

**Category:** Assessment (on-demand) — evaluates scan coverage for assets active in the period.

**Purpose:** Surface customer-facing scan quality signals — which scan types cover each asset (SCA, SAST, CONFIG), where coverage gaps exist, and what the binary unpack quality score is for binary SCA scans. Distinct from Scan Analysis (which tracks throughput and failure rates): this report asks "how good is the scanning we do have?"

**Who should use it:** DevSecOps teams, platform administrators, security engineers

**Important:** This report does **not** run by default. You must explicitly request it:

```bash
fs-report run --recipe "Scan Quality" --period 30d
```

**What it shows:**
- Per-asset scan type coverage matrix (SCA, SAST, CONFIG, Binary SCA, Vulnerability Analysis)
- Coverage score per asset (0–5, one point per scan type present)
- Aggregate coverage breakdown across the portfolio
- Binary SCA unpack evaluation scores (1–100) with short summaries and potential issues, for the 10 most-recent binary SCA scans
- Scan type distribution bar chart

**Key metrics:**

| Metric | What it tells you |
|--------|-------------------|
| **Coverage Score** | How many distinct scan types cover an asset (0 = none, 5 = all types) |
| **Avg Coverage Score** | Portfolio-wide average — lower values indicate coverage gaps |
| **Unpack Score** | Binary firmware unpack quality (1–100); low scores mean poor extraction and missed components |
| **Scan Type Breakdown** | Which scan types dominate the portfolio |

**Formats:** HTML, CSV, XLSX, Markdown

**Example commands:**
```bash
# Portfolio-wide scan quality
fs-report run --recipe "Scan Quality" --period 30d

# Scoped to a specific folder
fs-report run --recipe "Scan Quality" --folder "Product Line A" --period 30d
```

---

### CRA Compliance

**Category:** Assessment (on-demand) — structured morning-queue briefing optimized for daily automation runs.

**Purpose:** Surface vulnerabilities that may trigger an EU Cyber Resilience Act Article 14 notification obligation. Under the CRA, manufacturers must notify ENISA within 24 hours of becoming aware of an actively exploited vulnerability in a product with digital elements. The report organizes findings into five priority sections so a compliance operator can scan the highest-urgency rows first and dig into the audit appendix when needed.

**Who should use it:** Compliance teams, legal counsel, CISOs, product security officers

**Important:** This report does **not** run by default. You must explicitly request it:

```bash
fs-report run --recipe "CRA Compliance" --since 24h
```

**Five sections (in priority order):**

| Section | Symbol | Description |
|---------|--------|-------------|
| SLA-Breach Risk | 🔥 | KEV findings whose CISA 24-hour notification clock has elapsed or is imminent |
| Newly Above Threshold | 🆕 | Findings whose CVE crossed an active-exploit tier within the `--since` window |
| Re-emerged | 🔁 | Previously resolved findings that gained a new exploit signal — re-verify mitigation |
| Still in Triage | ⏰ | `IN_TRIAGE` findings sorted oldest-first |
| Full Snapshot | 📋 | Complete A∪B inventory of all above-threshold findings (audit appendix) |

The four queue sections (🔥/🆕/🔁/⏰) are mutually exclusive per row — a finding that qualifies for several appears only in the highest-priority one. 📋 contains every above-threshold finding (queue rows also appear there).

**KPI cards** (action-driven, replaces the previous P1/P2/P3 buckets):

- **Period** — humanized `--since` window (`24h`, `7d`, `30d`)
- **Total Findings**
- **🔥 OVERDUE** — past the CRA notification deadline
- **DUE_SOON** — within 24h of the deadline
- **Unknown Clock** — no awareness timestamp available
- **Reachable** — binary scans only (auto-hidden for source-code projects)
- **In Triage**

**Key data columns** (vary by section):

| Column | Description |
|--------|-------------|
| **CVE / Component / Severity / CVSS** | Standard identification |
| **Project** | Which project the finding belongs to (all five sections; relevant for multi-project runs) |
| **Maturity** | Raw platform exploit-maturity (`poc` / `weaponized`, or empty). The derived CRA tiers (kev, cisa-kev, vc-kev, ransomware, threat_actor, botnet, commercial, reported) drive section routing / threshold retention but are **not** shown in this column — see `Crossed To` and the `--exploit-maturity` flag. |
| **KEV Source** | `CISA` (in public CISA KEV catalog), `VcKEV` (in VulnCheck's KEV catalog, broader than CISA's), or `CISA+VcKEV` (both). Only on 🔥. |
| **Breach Status** | `OVERDUE` / `DUE_SOON` / `UPCOMING` / `UNKNOWN` |
| **Hours Until Due / Notification Deadline** | CRA Article 14 24-hour clock |
| **CISA Remediation Due** | US federal BOD 22-01 deadline (separate from CRA clock). Only on 🔥. |
| **Threat Actors** | Comma-joined VulnCheck threat-actor names (per-finding `/exploits` fan-out). On 🔥 / 🆕 / 🔁. |
| **Crossed To / Source** | Tier crossed into + provenance (`updates` from `/cves/updates` or `snapshot-diff`). On 🆕 / 🔁. |
| **Triage Age (days)** | Time since detection or first-triage (opt-in via `--with-triage-age`). On ⏰. |
| **Status / Reachability** | VEX status / reachability label (binary scans only) |

**Forge Workflow 13 (EU CRA Exploit Monitor):** forge's built-in CRA workflow runs `run_cra_assessment` and emails the Markdown output to the compliance team. The MD output is the canonical artifact for that path.

**Formats:** HTML, CSV, XLSX, Markdown

**Key CLI flags** (CRA-specific; full list in [fs-report CLI skill doc](.claude/skills/fs-report-cli/SKILL.md#cra-compliance)):

- `--since` — delta window for 🆕/🔁 sections (`24h` default; also `7d`, ISO 8601 datetime, or `last-run`). Windows longer than 90 days are fine — they are looked up in 90-day slices. If the CVE-updates lookup for the window fails, the report **stops with an error** instead of rendering without that window's changes, and `last-run` stays where it was so the next run covers the gap.
- `--exploit-maturity` — override active tiers (default: `kev,ransomware,threat_actor,weaponized,botnet`; `poc`, `commercial`, and `reported` are recognized but opt-in). `kev` covers CISA KEV **or** VulnCheck KEV; `cisa-kev` and `vc-kev` narrow to a single catalog (they replace `kev` rather than adding to it — `cisa-kev,vc-kev` is equivalent to `kev`).
- `--include-status` / `--exclude-status` — VEX status filters
- `--reachable-only` — restrict to reachable findings
- `--with-triage-age` — opt-in per-finding `/activity` fan-out for `triage_age_days`
- `--kev-due-date-source` — `cisa` (default), `none` (disables 🔥 SLA-Breach section), or `api` (reserved)
- `--unfilterable-tier-strategy` — `wide-fetch` (default), `drop-tier`, or `require-rsql`. Only `cisa-kev` is pushed into the /findings query (as `inKev==true`); every other tier — `vc-kev`, the `kev` union, `weaponized`, `poc`, and the exploitInfo-token tiers — is narrowed client-side, because the endpoint exposes no filter field for them (`inVcKev`, `exploitMaturity` and `exploitInfo` were each rejected with 400 "not a supported filter field" on the deployment this was verified against; field availability may vary by deployment, so fs-report emits only the fields it has verified). Same rows either way, just a wider fetch. `drop-tier` requires a pushable `cisa-kev` tier in the threshold and errors otherwise — including for the default threshold, which has none — since dropping every tier would retain nothing and render an empty queue that reads as "nothing to report".
- `--snapshot-diff` — `on` (default), `read-only`, or `off`

**Example commands:**
```bash
# Default daily-automation run (24h window)
fs-report run --recipe "CRA Compliance" --since 24h

# 7-day look-back scoped to a folder, KEV+weaponized tiers only
fs-report run --recipe "CRA Compliance" --folder "EU Products" \
  --since 7d --exploit-maturity kev,weaponized

# Continuous automation — use the previous run's timestamp
fs-report run --recipe "CRA Compliance" --since last-run

# Reachable findings only, with triage age for ⏰ section
fs-report run --recipe "CRA Compliance" --reachable-only --with-triage-age

# Scoped to a specific project
fs-report run --recipe "CRA Compliance" --project "MyProduct"
```

---

### CVE Component Evidence

**Category:** Assessment (on-demand) — per-version triage of CVE-bearing components with file-level evidence.

**Purpose:** For a single project version, list every CVE-bearing component along with the CVE IDs attributed to it AND the firmware file paths where the component was detected. Useful when scoping a patch, verifying applicability, or answering *"where exactly in our shipped binary does this vulnerable component live?"* Components with no CVEs are excluded (no triage needed). Uses the same `affected==<componentId>` findings join the platform UI uses.

**Who should use it:** Triage engineers, security researchers, vulnerability response teams.

**Important:** Requires both `--project` and `--version` (the recipe is per-project-version by design — there's no `--cve` narrowing).

```bash
fs-report run --recipe "CVE Component Evidence" \
    --project "MyProduct" --version "2.3.1" --cache-ttl 4h
```

**What it shows:**
- Each CVE-bearing component in the project version
- The CVE IDs attributed to that component
- File paths inside the firmware where the component was detected (`Evidence File Paths` column). Fetched from the platform's match-evidence endpoint, which differs by back-end — Helix serves it from `/public/v0/components/{pvid}/{cid}/evidence`, legacy Alloy from `/fs/v1/projects/versions/{pvid}/components/{cid}/evidence`; the report tries one then falls back to the other so the column is populated on both. Paths that descend into a nested archive (e.g. a `.jar` unpacked inside another `.jar`) are collapsed to the outermost archive and deduped, so a component with hundreds of archive members renders as a single path instead of an unreadable wall of entries; firmware filesystem images (squashfs, ext, etc.) are not collapsed, since their inner paths are the real file locations.

**Key flags:**
- `--cache-ttl` — recommended for re-runs, but only speeds up the CVE **findings** lookup (SQLite-cached across runs); per-component **evidence** calls use an in-memory, per-run cache only and are re-fetched every run.
- `FS_REPORT_EVIDENCE_WORKERS` (env var, default `5`) — escape hatch to reduce worker count if the evidence endpoint starts returning 500s.

**Formats:** HTML, CSV (no XLSX or MD output for this recipe).

**Example:**
```bash
# Per-version triage — accepts version ID or version name
fs-report run --recipe "CVE Component Evidence" \
    --project "MyProduct" --version 1234567890 --cache-ttl 4h

fs-report run --recipe "CVE Component Evidence" \
    --project "MyProduct" --version "v1.2.3" --cache-ttl 4h

# Quiet the evidence endpoint if it's complaining
FS_REPORT_EVIDENCE_WORKERS=1 fs-report run \
    --recipe "CVE Component Evidence" \
    --project "MyProduct" --version "v1.2.3"
```

---

### Component Impact

**Category:** Assessment (on-demand) — shows current portfolio exposure for a named component.

**Purpose:** Answer "where in our portfolio do we have component X, and what CVEs affect it?" Useful for zero-day response when a component is reported compromised before a CVE is published, or for supply-chain impact analysis.

**Requires `--component`** to specify the component name to analyse.

**Who should use it:** Security incident responders, security engineers, supply-chain risk teams

**Important:** This report does **not** run by default. You must explicitly request it:

```bash
fs-report run --recipe "Component Impact" --component "openssl"
```

**How it works:** The report uses the component search API (`/public/v0/components/search`) for fast portfolio-wide lookup, then enriches each location with CVE findings context (count, severity breakdown, top 3 CVEs). Projects with active CVE findings are listed first, sorted by severity.

**What it shows:**
- Every project in the portfolio that contains the named component, with detected version(s)
- CVE count, Critical/High/Medium counts, and top 3 CVEs per project
- Portfolio-level blast radius summary: projects with component, projects with findings, total CVEs
- Optional version range filtering to scope to affected versions only

**Key outputs:**

| Section | Details |
|---------|---------|
| **Summary header** | Component name, version range, projects affected, total CVEs |
| **Location table** | One row per project: detected versions, CVE count, severity breakdown, top CVEs |
| **CSV export** | One row per project with component, version(s), project, CVE count, Critical/High/Medium |

**Formats:** HTML, CSV, XLSX, Markdown

**Example commands:**
```bash
# All projects containing openssl
fs-report run --recipe "Component Impact" --component "openssl"

# Scope to a specific version range (affected versions only)
fs-report run --recipe "Component Impact" --component "openssl" --component-version ">=3.0,<3.0.7"

# Scope to a specific exact version
fs-report run --recipe "Component Impact" --component "log4j-core" --component-version "2.14.1"

# Scope to a folder
fs-report run --recipe "Component Impact" --component "busybox" --folder "IoT Products"
```

---

### CVE Impact

**Category:** Assessment (on-demand) — CVE-centric dossier showing affected projects, reachability, and exploit details.

**Purpose:** Answer "which projects does this CVE affect and where is it reachable?" Useful for incident response and vulnerability triage across a portfolio.

**Requires `--cve`** to specify which CVE(s) to analyse. Running against an entire project is not supported because a single project can contain thousands of CVEs (e.g. 4 000 CVEs → ~12 000 API calls for dossier enrichment).

Produces a detailed dossier for each specified CVE — description, CWE, known exploits, EPSS, KEV status, and a per-project table with reachability status. Enriches with per-finding reachability data from `/findings`. Optionally combine with `--project` to narrow results to a single project.

**Key outputs:**

| Section | Details |
|---------|---------|
| **CVE header** | CVE ID (NVD link), severity badge, CVSS score |
| **Description** | Finding title (dossier mode only, from findings enrichment) |
| **Vulnerability details** | CWE (MITRE link), EPSS percentile, KEV status |
| **Known exploits** | Source, URL, description from exploit data |
| **Reachability summary** | "Reachable in N of M projects" (dossier mode only) |
| **Affected projects** | Per-project reachability (REACHABLE/UNREACHABLE/INCONCLUSIVE), component, detected date |

**When a CVE's lookup fails:** reachability and exploit details come from one findings lookup per CVE. If it fails (for example on a 504), the CVE still appears with its severity, EPSS, KEV and affected projects, but its projects read `UNKNOWN` and its exploits may be missing. The dossier then carries an amber "could not be fetched" banner, its exploits read "Not available", the failed CVEs are named above the dossiers, and CSV/XLSX mark the row `Reachability Lookup Failed`. Re-run to fill them in; the flag means the data is missing, not that the code is unreachable.

**Formats:** HTML, CSV, XLSX, MD

**Examples:**

```bash
# Dossier for a specific CVE (across all projects)
fs-report run --recipe "CVE Impact" --cve CVE-2024-1234

# Dossiers for multiple CVEs
fs-report run --recipe "CVE Impact" --cve CVE-2024-1234,CVE-2024-5678

# Narrow to a specific project
fs-report run --recipe "CVE Impact" --cve CVE-2024-1234 --project "MyFirmware"

# With AI remediation guidance and deployment context
fs-report run --recipe "CVE Impact" --cve CVE-2024-1234 --ai \
  --product-type firmware --network-exposure air_gapped
```

---

### Version Comparison

**Category:** Assessment (on-demand) — full version and component changelog for every active project.

**Purpose:** Show the complete progression of each project across *all* its versions: for every version pair (v1→v2, v2→v3, …), what was fixed, what was new, and which component changes drove the difference. It’s a full changelog, not just a single two-version snapshot.

**Who should use it:** Development teams, security engineers, release managers

**How it works:** The report discovers every project that had scan activity in the period and loads *all* scanned versions for each project. It then builds a version-by-version progression: for each step (e.g. 3.14 → 3.15), it shows fixed findings, new findings, and component churn. You can scope to `--project` or `--folder`, or use `--baseline-version` and `--current-version` to limit to a single version pair.

**What it shows:**
- Project summary table (multi-project mode): per-project deltas at a glance
- KPI delta cards: total findings, critical, high, and component counts (before → after). Component counts are distinct components — lowercased name + normalized version, the same identity churn matching uses — so an inventory shipping one name at several versions counts each version, not each name once
- Severity comparison: grouped bar chart showing each severity level side by side
- **Changes (latest pair):** Fixed findings table (resolved issues) and New findings table (regressions), side by side with severity summaries
- **Status Changes (latest pair):** Findings present in both versions whose VEX status changed — **Reopened** (needs action again, e.g. a `NOT_AFFECTED` triage that did not carry over to the new version), **Closed** (no longer needs action, e.g. `OPEN` → `NOT_AFFECTED`), or **Reclassified** (status moved without changing whether it needs action, e.g. `OPEN` → `EXPLOITABLE`)
- **Component Changes (latest pair):** Added, removed, and updated components with finding impact
- **Version changelog:** One collapsible entry per version pair (e.g. 3.14 → 3.15) with Fixed | New findings tables, **Status changes** and **Component changes** for that pair. The first entry is expanded by default; click a row to expand others. Each table in an entry shows at most 50 rows and says how many more there are; every row is in the matching CSV/XLSX export (re-run with CSV or XLSX output after an HTML-only run). The latest-pair panels above list everything.

**Key visualizations:**
- **Project Summary** (multi-project) — One row per project with version names and deltas
- **KPI Delta Cards** — At-a-glance before/after for total, critical, high, and components
- **Severity Comparison** — Grouped bar chart (baseline vs current)
- **Fixed / New Findings** — Side-by-side tables with severity summary line
- **Component Churn** — Added, removed, updated components with finding impact
- **Version changelog** — Per-version-pair fixed/new findings and component changes (expand to see)

**"Fixed" Definition:** A finding is fixed if it is present in the baseline version but **absent from the current version**. A finding is identified by its component name plus CVE ID (case-insensitive), so the same CVE on two components is two findings; findings without a CVE fall back to component name plus title. The same identity decides Fixed, New and Status Changes.

**Status changes vs. Fixed:** A finding triaged to `RESOLVED` or `NOT_AFFECTED` is still present in the version, so it is a **status change** (Closed), not a fix. "Needs action" follows the platform taxonomy: `NOT_AFFECTED`, `FALSE_POSITIVE`, `RESOLVED` and `RESOLVED_WITH_PEDIGREE` do not need action; everything else (untriaged, `IN_TRIAGE`, `EXPLOITABLE`, unknown statuses) does. A finding can appear at several component versions in one version (same CVE and component); status is compared per component version, and each such version is its own row (the counts are rows, not distinct findings). The same component version on both sides is compared directly (`1.0` and `1.0.0` count as one). When exactly one version is left over on each side — an upgrade such as `1.0` → `1.1` — those two are compared, so triage that did not follow the upgrade reads as Reopened. Any other component version newly carrying the finding has no like-for-like counterpart: it is compared with the finding's baseline status and listed only when it reopens the finding (needs action where the finding did not), so a new untriaged occurrence of a triaged finding is never hidden. A component version that stops carrying the finding is not a status change; it still shows in Findings Detail. When two rows of a finding at the same component version disagree, the status that still needs action represents them, so a partial triage never reads as Closed.

**CSV and XLSX (detail exports):**  
In addition to the **Summary** (one row per version), the report produces detail exports:

| Export | Content |
|--------|---------|
| **Summary** | One row per version: Project, Version, Date, Total/Critical/High/Medium/Low, Fixed (vs prev), New (vs prev), Components, Status Changes (vs prev) (status-change rows, one per finding per component version) |
| **Findings Detail** | One row per finding per version: Project, Version, Date, ID, Severity, Component Name/Version, Score, Title, Status |
| **Findings Churn** | One row per finding that was fixed or new in some version pair: Project, From Version, To Version, Change Type (Fixed/New), ID, Severity, Component, Score, Title, External Change Note (on New rows whose CVE was escalated by a platform update, not a developer change) |
| **Component Churn** | One row per component change (added/removed/updated) across version pairs: Project, From Version, To Version, Change Type, Component Name, Version Baseline/Current, Findings Impact |
| **Status Changes** | One row per finding (per component version) whose VEX status changed in some version pair: Project, From Version, To Version, Change Type (Reopened/Closed/Reclassified), ID, Severity, Component, Status Before, Status After, Title |
| **External Changes** | One row per finding present in both versions of a pair whose CVE severity or exploit status was changed by a platform intelligence update in that window: Project, From/To Version, Window Start/End, CVE ID, Component Name/Version, Change Type (Severity Escalated / Exploit Gained / Exploit Subsided), Old/New Severity, Old/New Exploit |

- **CSV:** Main file `Version Comparison.csv` (summary) plus `Version Comparison_Detail_Findings.csv`, `Version Comparison_Detail_Findings_Churn.csv`, `Version Comparison_Detail_Component_Churn.csv`, `Version Comparison_Detail_Status_Changes.csv`, and `Version Comparison_Detail_External_Changes.csv` when data exists.
- **XLSX:** Single workbook with sheets **Summary**, **Findings Detail**, **Findings Churn**, **Component Churn**, **Status Changes**, and **External Changes** (sheets omitted if empty).
- **Progression:** `Version Comparison_Progression.csv` and `_Progression.xlsx` — one row per version with its counts and fetch status (see `docs/COLUMN_REFERENCE.md`). Per-version lists are not repeated there; they are the detail exports above.
- **A latest pair across a failed version:** when a failed version sits between the last two fetched versions, the latest pair (shown in the latest-pair panels) is not one of the version-to-version steps, so its rows are added to each detail export with that pair's From/To versions and `Pair Type` = `Latest across failed version` (every other row says `Consecutive`). Pairs are matched to steps by version ID, so reused version names never hide these rows.
- **Markdown:** New and Fixed findings sections list the Findings Churn rows for each version pair, followed by Status Changes, External CVE Changes and Component Churn.

**Note on "new" findings:** A finding may appear as "new" in a version even when the component was not updated, because the CVE itself was published or had its severity changed externally (NVD update). Such New findings carry an External Change Note, and findings present in both versions whose CVE severity or exploit maturity changed in the window are listed under **Externally changed** (and in the External Changes export). The report makes one `/public/v0/cves/updates` lookup per version pair for this (a busy window can take more than one page of results); each pair's lookup after the first waits `--request-delay`, and the run log reports progress every 25 lookups plus a total. `--no-external-changes` (config key `external_changes: false`; in the web UI, the **Look up external CVE changes** toggle) skips them, and the HTML and Markdown then say external changes were not looked up; if any lookup fails they say the external changes may be incomplete. Use the [Security Progress](#security-progress) report to track CVE-level changes across the whole portfolio for a period.

**What to look for:**
| Healthy | Needs Attention |
|---------|-----------------|
| More fixed than new | More new than fixed |
| Critical count decreasing | New critical findings |
| Component updates reducing findings | Component additions bringing new findings |

**Example commands:**
```bash
# Portfolio-wide: full version changelog for every active project
fs-report run --recipe "Version Comparison" --period 90d

# Scope to a single project
fs-report run --recipe "Version Comparison" --project "Router Firmware"

# Scope to a folder (product group)
fs-report run --recipe "Version Comparison" --folder "Toy Cars"

# Explicit version pair (advanced)
fs-report run --recipe "Version Comparison" \
  --baseline-version 12345 --current-version 67890
```

---

### Executive Dashboard

**Category:** Assessment (on-demand) — executive-level security overview of the current portfolio state.

**Purpose:** Provide a single-page, visual executive briefing that summarises the security posture of an entire portfolio or a specific folder. Designed for leadership reviews, board decks, and stakeholder updates.

**Who should use it:** Executives, CISOs, program managers, customer-facing solutions engineers

**Important:** This report does **not** run by default. You must explicitly request it:

```bash
fs-report run --recipe "Executive Dashboard"
```

**Modes:** summary (default) and detailed (`--detailed`).

- **Summary mode** uses platform summary-count endpoints to render all 13 panels in under 10 minutes portfolio-wide. No per-finding data is fetched. RSQL-batched `/components` and `/versions` prefetching cuts round-trip count by 10–50x; warm-cache reruns skip the batch phases entirely when every id is already cached.
- **Detailed mode** (`--detailed`) runs the legacy per-finding fetch pipeline. Slower (10+ hours on large portfolios) but enables per-severity Critical/High trend lines and per-finding detection histograms.

**Period scoping:** when `--period`, `--start`, or `--end` is explicit, summary mode restricts KPIs and charts to projects whose current version was scanned within that window. Default runs (no explicit period) aggregate the entire portfolio. Pass `--period 10y` to force all-time aggregation with an explicit window.

**What it shows (13 panels):**

| Panel | Description |
|-------|-------------|
| **SCA Summary KPIs** | Projects, Components, Total Findings, Policy Violations, Policy Warnings. Sourced from live summary counts + fetched components list, not cached rollups. |
| **Findings by Folder** | Stacked bar chart of severity distribution across folders (portfolio view) |
| **Findings by Project** | Stacked bar chart of severity distribution across projects (`--folder` view) |
| **Severity Trends** | Summary mode: single "Total Findings" line, month-end inventory from `/versions` history, titled with the actual period window. Detailed mode: per-severity Critical & High lines. |
| **Highest-Risk Products (Risk Donut)** | Doughnut chart + table with a composite risk score (Critical×10 + High×5 + Medium×2 + Low×0.5) |
| **Findings by Triage Status** | Summary mode: 7-slice pie of VEX statuses (No Status, Not Affected, False Positive, In Triage, Resolved, Resolved w/ Pedigree, Exploitable). Detailed mode keeps the original "Open Issues by Severity" title. |
| **License Distribution** | Horizontal bar chart of top licenses by component count |
| **License KPIs** | Strong Copyleft, Permissive, No License counts + Copyleft % |
| **Exploit Intelligence** | 9-bucket horizontal bar: KEV, VC KEV, PoC, Weaponized, Ransomware, Botnets, Threat Actors, Commercial, Reported |
| **Findings by Type** | Horizontal bar of CVE, Config Issues, Credentials, Crypto Material, SAST |
| **Finding Age Distribution** | Summary mode: bucketed by *version age* (how old is the code these findings live in) — 0-30d / 30-90d / 90-180d / 180d-1y / 1y+. Detailed mode uses per-finding detection date. |
| **Policy Health** | Component policy status rollup — Permitted / Warning / Violation counts |
| **Project Findings Summary** | Full-width table listing every project with per-severity counts, KEV indicator, risk score |

**Portfolio vs folder scope:**

- Without `--folder`: groups findings by **folder** (portfolio-level view).
- With `--folder "Product Line A"`: groups findings by **project** within that folder.
- Empty-folder handling: if `--folder` resolves to zero projects, the dashboard produces an empty report in seconds instead of silently scanning the entire portfolio.

**Finding types:** The report automatically uses all finding categories regardless of `--finding-types`.

**Partial-data resilience:** per-project summary-count failures no longer abort the run. The dashboard renders with remaining data and names the failed projects in a banner.

**Concurrency:** `FS_REPORT_EXEC_DASHBOARD_WORKERS` env var (default `1`) controls the per-version summary-count fan-out. Raise to `10` on environments with generous API quotas; keep at `1` when the platform rate-limits aggressively.

**Output format:** HTML, CSV, XLSX (all produced together).

**Example commands:**

```bash
# Portfolio-wide summary-mode dashboard (fast path)
fs-report run --recipe "Executive Dashboard"

# Scoped to a specific folder
fs-report run --recipe "Executive Dashboard" --folder "Product Line A"

# 30-day window — restricts KPIs to recently-scanned projects
fs-report run --recipe "Executive Dashboard" --period 30d

# Force full-portfolio aggregation with an explicit window
fs-report run --recipe "Executive Dashboard" --period 10y

# Legacy per-finding pipeline (slow; enables Critical/High severity lines)
fs-report run --recipe "Executive Dashboard" --detailed --period 90d

# Tune concurrency for a generous-quota environment
FS_REPORT_EXEC_DASHBOARD_WORKERS=10 fs-report run --recipe "Executive Dashboard"
```

---

### Component Remediation Package

**Category:** Assessment (on-demand) — component-centric zero-day remediation guidance.

**Purpose:** Produce actionable remediation guidance for a vulnerable component across your portfolio, without requiring a CVE. Designed for zero-day scenarios where a component is known to be compromised before any CVE is published. Groups findings by (component, version) and provides upgrade paths, ecosystem health context, and interim mitigations.

**Who should use it:** Security teams, incident responders, remediation planners

**Important:** This report does **not** run by default. You must explicitly request it with `--component`:

```bash
fs-report run --recipe "Component Remediation Package" --component "openssl"
```

**What it shows:**

| Section | Details |
|---------|---------|
| **Summary** | Component name/version, affected project count, severity breakdown, suppressed count |
| **Remediation actions** | Per-component-version: blast radius, severity counts, affected projects, AI guidance |
| **Suppressed findings** | Findings excluded by VEX status (FALSE_POSITIVE / NOT_AFFECTED) |

**Key differences from Remediation Package:**
- No CVE-centric scoring or OSV fix-version lookup — works with zero CVEs
- Component-scoped view: one action per (component, version) pair across the portfolio
- Priority based on severity × blast-radius (not CVSS + OSV validation)
- AI prompts framed as zero-day guidance

**AI enrichment (optional):**

```bash
# Live AI guidance (requires API key)
fs-report run --recipe "Component Remediation Package" --component "openssl" --ai

# Deep analysis with high-capability model
fs-report run --recipe "Component Remediation Package" --component "openssl" --ai --ai-analysis

# Export AI prompts for manual review (no API key needed)
fs-report run --recipe "Component Remediation Package" --component "openssl" --ai-prompts

# With deployment context
fs-report run --recipe "Component Remediation Package" --component "openssl" --ai \
  --product-type firmware --network-exposure air_gapped

# From a context file
fs-report run --recipe "Component Remediation Package" --component "openssl" --ai \
  --context-file deployment.yaml
```

**Formats:** HTML, CSV, XLSX, Markdown

**Example commands:**
```bash
# All versions of a component across the portfolio
fs-report run --recipe "Component Remediation Package" --component "openssl"

# Scope to a specific version range
fs-report run --recipe "Component Remediation Package" --component "openssl" \
  --component-version ">=3.0,<3.0.7"

# Scope to a folder
fs-report run --recipe "Component Remediation Package" --component "busybox" \
  --folder "IoT Products"
```

---

### Remediation Package

**Category:** Assessment (on-demand) — actionable remediation plan with validated fix versions and structured options.

**Purpose:** Produce a ready-to-execute remediation plan for a project or folder. Each vulnerable component gets validated upgrade targets (checked against OSV to ensure the fix version isn't itself vulnerable), plus optional workaround and code-mitigation alternatives.

**Who should use it:** Security teams, remediation planners, development leads

**Important:** This report does **not** run by default. You must explicitly request it:

```bash
fs-report run --recipe "Remediation Package" --project "MyProject"
```

**What it shows:**

| Section | Details |
|---------|---------|
| **Summary** | Component count, severity breakdown, suppressed/unresolvable counts |
| **Remediation actions** | Per-component: upgrade target (validated), workaround URLs, code mitigation options |
| **Fix-version validation** | OSV check ensures proposed fix versions aren't themselves vulnerable; walks alternatives when needed |
| **Suppressed findings** | Findings excluded by VEX status or triage |
| **Unresolvable findings** | Findings with no known fix or workaround |

**Structured remediation options:**

Each action includes typed options:
- **upgrade** — Target version with validation status
- **workaround** — NVD-sourced workaround URLs and descriptions
- **code_mitigation** — Code-level mitigation guidance (AI-enriched when `--ai` is enabled)

**AI enrichment (optional):**

```bash
# With AI workaround and breaking-change analysis
fs-report run --recipe "Remediation Package" --project "MyProject" --ai

# Deep analysis using high-capability model (more detailed guidance)
fs-report run --recipe "Remediation Package" --project "MyProject" --ai --ai-analysis

# With deployment context from a file
fs-report run --recipe "Remediation Package" --project "MyProject" --ai \
  --context-file deployment.yaml
```

When `--ai` is enabled, each action is enriched with LLM-generated workaround guidance and breaking-change risk assessment. Add `--ai-analysis` to use the high-capability model for deeper analysis. `--ai` is the master switch: simply omit it to disable all AI enrichment, even when a recipe enables AI by default.

Add `--product-type` and `--network-exposure` (or `--context-file`) to get product-specific workaround recommendations tailored to your deployment environment. See the [Deployment Context](#deployment-context-product-aware-ai-guidance) section under Triage Prioritization for full details.

**Formats:** HTML, CSV, XLSX, JSON, Markdown

**Example commands:**

```bash
# Single project
fs-report run --recipe "Remediation Package" --project "MyProject"

# Scope to a folder
fs-report run --recipe "Remediation Package" --folder "Product Line A"

# With AI enrichment
fs-report run --recipe "Remediation Package" --project "MyProject" --ai

# With deployment context (container on internal network)
fs-report run --recipe "Remediation Package" --project "MyProject" --ai \
  --product-type container --network-exposure internal_only

# Export as Markdown (agent-optimised)
fs-report run --recipe "Remediation Package" --project "MyProject" --format md
```

---

## Output Formats

Most reports generate output in multiple formats:

| Format | Best for | Location |
|--------|----------|----------|
| **HTML** | Interactive viewing, sharing, presentations | `output/{Report Name}/{Report Name}.html` |
| **CSV** | Data analysis, spreadsheet import, scripting | `output/{Report Name}/{Report Name}.csv` |
| **XLSX** | Excel users, formatted reports, filtering | `output/{Report Name}/{Report Name}.xlsx` |
| **Markdown** | LLM/agent consumption, token-efficient structured output | `output/{Report Name}/{Report Name}.md` |

**Version Comparison** (full version and component changelog) produces additional detail in CSV and XLSX: alongside the summary file/sheet, it writes **Findings Detail**, **Findings Churn** (fixed/new per version pair), **Component Churn**, and **Status Changes** (VEX status changes per version pair) as separate CSV files or as additional sheets in the same XLSX workbook. See [Version Comparison](#version-comparison) for the full export table.

---

## Filtering Options

| Option | Description | Applies to | Example |
|--------|-------------|------------|---------|
| `--period` | Relative time period | Operational reports (used to scope Assessment reports to active projects) | `--period 30d` |
| `--start` / `--end` | Specific date range | Same as `--period` | `--start 2026-01-01 --end 2026-01-31` |
| `--detected-after` | Date floor for findings/components | Assessment reports only | `--detected-after 2026-01-01` |
| `--min-severity` | Severity floor (`critical`/`high`/`medium`/`low`), applied server-side. Any floor excludes `none`/`info` | Reachability VEX Coverage only | `--min-severity high` |
| `--project` | Filter by project name or ID | All reports | `--project "MyProject"` |
| `--version` | Filter by version ID | All reports | `--version "1234567890"` |
| `--recipe` | Run specific report only | N/A | `--recipe "Scan Analysis"` |
| `--finding-types` | Finding types to include | Findings reports | `--finding-types cve,credentials` |
| `--cve` | CVE(s) to analyse (required for CVE Impact), comma-separated | CVE Impact | `--cve CVE-2024-1234` |
| `--component` | Component name to analyse (required for Component Impact, Component Remediation Package) | Component Impact, Component Remediation Package | `--component "openssl"` |
| `--component-version` | Version range for component filtering | Component Impact, Component Remediation Package | `--component-version ">=3.0,<3.0.7"` |
| `--baseline-version` | Baseline version ID | Version Comparison | `--baseline-version 12345` |
| `--current-version` | Current version ID | Version Comparison | `--current-version 67890` |
| `--ai-model-high` | Override the "high" (summary) LLM model | AI-enabled reports | `--ai-model-high claude-sonnet-5-5` |
| `--ai-model-low` | Override the "low" (fast) LLM model | AI-enabled reports | `--ai-model-low claude-sonnet-5-5` |
| `--ai-effort-high` | Thinking effort for summaries (`low`, `medium`, `high`, `xhigh`, `max`, `off`); Anthropic only, default `medium` | AI-enabled reports | `--ai-effort-high high` |
| `--ai-effort-low` | Thinking effort for per-component guidance (same values); Anthropic only, default `low` | AI-enabled reports | `--ai-effort-low medium` |
| `--product-type` | Product type for AI persona selection | AI-enabled reports | `--product-type firmware` |
| `--network-exposure` | Network exposure level | AI-enabled reports | `--network-exposure air_gapped` |
| `--context-file` | Deployment context YAML file | AI-enabled reports | `--context-file deployment.yaml` |

**How `--period` interacts with report categories:**

- **Operational reports** (Executive Summary, Scan Analysis, User Activity): `--period` directly filters the data to events within the time window.
- **Assessment reports** (CVA, Findings by Project, Component List, Triage): `--period` identifies which projects were active (scanned) during the window, then fetches the **current (latest) version** of those projects. The findings/components shown are not date-filtered.

**`--detected-after` (Assessment reports only):**

Use `--detected-after YYYY-MM-DD` to add a date floor to Assessment reports. For example, to see only findings detected since Q1:

```bash
fs-report run --recipe "Findings by Project" --detected-after 2026-01-01
```

**Period shortcuts:**
- `7d` — last 7 days
- `2w` — last 2 weeks
- `1m` — last month
- `90d` — last 90 days
- `1q` — last quarter

**Finding types (default: `cve`):**

| Value | Description |
|-------|-------------|
| `cve` | CVE/vulnerability findings (default) |
| `sast` | Binary SAST / non-CVE findings (requests both legacy SAST_ANALYSIS and BINARY_SCA so either API naming works) |
| `binary_sca` | Binary SCA findings only (API category BINARY_SCA) |
| `source_sca` | Source SCA findings only (API category SOURCE_SCA) |
| `thirdparty` | Third-party findings |
| `credentials` | Exposed credentials |
| `config_issues` | Configuration issues |
| `crypto_material` | Cryptographic material |
| `all` | All finding types |

**Examples:**
```bash
# Default: CVE findings only (recommended for most reports)
fs-report run --period 30d

# Include credentials along with CVEs
fs-report run --period 30d --finding-types cve,credentials

# Only credentials findings
fs-report run --period 30d --finding-types credentials

# All findings (includes SAST/FILE components)
fs-report run --period 30d --finding-types all
```

**Why default to CVE only?**
- SAST findings are associated with FILE-type components (placeholders for static analysis results)
- FILE components have no license or supplier information
- CVE findings are the most actionable for remediation priorities

---

## Using Reports Together

### Strategic Workflow

1. **Start with Executive Summary** → Understand overall portfolio health
2. **Run Triage Prioritization** → Identify what to fix first using context-aware scoring
3. **Dive into Component Vulnerability Analysis** → Identify organization-wide priorities
4. **Use Findings by Project** → Plan specific remediation within projects
5. **Run Version Comparison** → Validate that remediation work produced results
6. **Monitor with Scan Analysis** → Ensure scanning infrastructure supports the work
7. **Track Security Progress** → Measure posture improvement and catch external CVE changes
8. **Track with Component List** → Maintain software inventory for compliance
9. **Review User Activity** → Ensure platform adoption and engagement
10. **Review Platform Usage** → Check the footprint itself: what is stale, never scanned, empty, or misfiled — the object-level counterpart to User Activity's person-level view

### Incident Response Workflow (zero-day / breaking component)

1. **Component Impact** → Find every project in the portfolio containing the affected component
2. **Component Remediation Package** → Generate upgrade paths and AI-guided mitigations
3. **False Positive Analysis** → Suppress noise so the team can focus on confirmed findings

### Compliance Workflow

1. **Component List** → Full software inventory with declared/concluded licenses and policy status
2. **License Report** → Risk-first summary grouping licenses by Permissive / Copyleft / Unknown
3. **CRA Compliance** → Morning-queue of findings carrying a CISA/VulnCheck KEV or exploit-maturity signal (🔥 SLA-Breach + 🆕/🔁/⏰/📋), flagged for CRA triage (not a determination of active exploitation), with CRA Article 14 24-hour notification clocks — designed for daily automation

### By Audience

| Audience | Primary Reports |
|----------|-----------------|
| **Executives** | Executive Summary, Executive Dashboard |
| **Security Leadership** | Executive Summary, Security Progress, Component Vulnerability Analysis, Triage Prioritization |
| **Development Teams** | Findings by Project, Version Comparison, Triage Prioritization |
| **Release Managers** | Version Comparison |
| **Vulnerability Management** | Triage Prioritization (with `--ai`), False Positive Analysis |
| **Incident Response** | Component Impact, Component Remediation Package, CRA Compliance |
| **DevSecOps / Operations** | Scan Analysis, Scan Quality |
| **Compliance / Legal** | Component List, License Report, CRA Compliance |
| **Platform Administrators** | Platform Usage, User Activity, Scan Analysis, Scan Quality |

---

## Recommended Cadence

### Operational Reports (period-bound)

| Report | Frequency | Purpose |
|--------|-----------|---------|
| **Executive Summary** | Monthly (leadership), Weekly (security) | Track trends and overall progress |
| **Security Progress** | Monthly (programme reviews), On-demand | Measure posture delta and catch external CVE changes |
| **Scan Analysis** | Daily (operations), Weekly (reviews) | Monitor scanning infrastructure |
| **User Activity** | Weekly (adoption), Monthly (stakeholder reviews) | Engagement tracking |

### Assessment Reports (current state)

| Report | Frequency | Purpose |
|--------|-----------|---------|
| **Triage Prioritization** | Weekly (active remediation), On-demand | Prioritize what to fix next |
| **False Positive Analysis** | Monthly (triage hygiene), On-demand | Suppress noise and focus on confirmed findings |
| **Component Vulnerability Analysis** | Quarterly (strategic), Monthly (active remediation) | Prioritize risky components |
| **Findings by Project** | Weekly (dev teams), Daily (during sprints) | Plan project-level remediation |
| **Component List** | Monthly (audits), On-demand (SBOM requests) | Compliance, license review, and inventory tracking |
| **License Report** | Quarterly (legal reviews), On-demand | License risk summary for legal and compliance |
| **CRA Compliance** | **Daily** (automated morning queue), On-demand (incident) | EU CRA Article 14 morning-queue: KEV/exploit-maturity-signalled findings flagged for CRA triage (not a verdict of active exploitation) with 24-hour notification clocks |
| **Scan Quality** | Quarterly (platform health), On-demand | Identify coverage gaps and unpack quality issues |
| **Platform Usage** | Monthly (adoption reviews), Quarterly (renewal prep), On-demand | Org-wide inventory, scan freshness, and metadata hygiene — with no per-user metric |
| **Component Impact** | On-demand (zero-day / supply-chain incident) | Blast radius for a specific component |
| **Component Remediation Package** | On-demand (zero-day / supply-chain incident) | Rapid remediation guidance for a compromised component |
| **Version Comparison** | On-demand (after remediation or releases) | Validate specific version improvements |

---

## Getting Help

For questions or issues:
- Review the `README.md` for installation and CLI reference
- Run `fs-report config init` to set your domain and API token, and `fs-report config show` to inspect the resolved configuration
- Contact your Finite State representative for support
