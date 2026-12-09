# 03 - Findings Triage Workflows

This section covers triaging, prioritizing, and managing findings efficiently through automated workflows and manual processes.

## Available Scripts

- **[autotriage](./autotriage/)** - Automates finding triage based on configurable rules including risk scoring, categorization, priority assignment, duplicate detection, and false positive marking
- **[remove-duplicate-project-dependencies](./remove-duplicate-project-dependencies/)** - Removes older versions of the same child project from a parent version's project dependencies, keeping the newest (or the one you choose)
- **[ubuntu-patched-cves](./ubuntu-patched-cves/)** - Marks CVE findings on Ubuntu packages as NOT_AFFECTED when Ubuntu has already backported the fix into the installed package version, using Canonical's Security API
- **[cip-kernel-patched-cves](./cip-kernel-patched-cves/)** - Resolves Linux kernel CVE findings that the CIP project has already backported into your CIP kernel release, using CIP's public kernel-sec tracker

