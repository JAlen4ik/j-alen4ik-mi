# Release scope and gates

## 0.3.0-alpha.1 — experimental source preview

The initial source preview has a deliberately small scope: a local
single-user demonstration using harmless source-generated fixtures. It is
not a supported environment for real malware, production files or remote
access. The strict worker profile remains fail-closed, with no automatic
downgrade.

Before publishing the source, the maintainer verifies ownership and
licensing, reviews the exact clean tree and notices, checks for secrets and
private data, reviews known limitations and regression results, and
authorizes distribution. Preserve genuine commit history and dates. Do not
copy private repository history or generated samples into the public tree.

Only advertise checks actually performed. Hosted CI, independent installation
and optional analyzer acceptance must be recorded separately. A failing
or unavailable strict profile must stay visible, not become a passing
result via a fallback or suppressed job.

## Before expanding beyond the fixture-only preview

- Independently verify strict network namespaces and the worker boundary on
  the intended OS; review resource limits, parser risk, storage and deletion.
- Use an authorized dedicated disposable analysis VM. Do not use WSL or a
  personal workstation as a substitute for a reviewed malware lab.
- Validate optional analyzer versions and their licenses; audit all relevant
  system packages and dependencies.
- Evaluate verdicts and model semantic hypotheses on an independent corpus,
  with approved data handling.
- Resolve security findings, define supported configurations and establish
  private vulnerability reporting and a sustainable maintenance routine.
- Implement the additional authorization, retention and isolation controls
  needed before production or multi-user use.

## Release artifacts

Use SemVer, Python PEP 440, a clean source snapshot, SHA-256 manifest,
release notes, dependency inventory and a truthful validation summary.
The first release is an alpha, not a stable version. Do not distribute
third-party executable bundles without a separate review. The manual
release-preview workflow prepares a manifest and does not auto-publish.
