# Changelog

Entries describe completed changes. Proposed work is in ROADMAP.md.

## 0.3.0-alpha.1 — experimental source preview

### Added
- English UI, reports, rule descriptions and primary model contract.
- Independent source-only candidate with synthetic fixture generators, contributor
  documentation, Apache-2.0 license, local CLI and GitHub workflow definitions.
- Analysis-profile fingerprint for duplicate detection and report provenance.
- Strict JSON and normalized evidence validation at the worker boundary.
- Explicit network-namespace isolation profile and clearly labeled fixture-only
  seccomp compatibility mode.

### Changed
- Local catalogue validation now checks list/record types and input size.
- A matching hash under a different configured analysis profile creates a new
  run. Previously generated reports remain available.
- Word XML parsing uses defusedxml with DTD/entity/external processing forbidden.
- Model request deadline and validation errors are isolated from verdict policy.
- Normal JSON exports omit raw tool output unless explicitly requested.
- PE structural verdict rules require an identified PE.

### Release notes
This source preview is derived from the existing tested ATW core. The
project-facing identity is J_Alen4ik MI; the technical ATW module, CLI
and configuration names are retained. Strict namespace acceptance,
independent analyzer testing and real-world detection assessment remain
outstanding. This alpha is suitable only for benign lab fixtures.
