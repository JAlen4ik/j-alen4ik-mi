# Roadmap

The first target is a small, useful experimental source preview. We will
prioritize real user feedback and reproducibility over a large feature list.

## Current: 0.3.0-alpha.1

- Static file analysis with typed evidence and conservative local verdicts.
- Safe source-built demonstration fixtures, English UI and reports.
- Optional local LLM interface and documented, bounded hypothesis contract.
- Contributor guide, security policy, dependency lock and CI definitions.

## Next: P0 — safe and reproducible use

- Strict network-namespace validation on clean Ubuntu, with WSL limitations
  documented. Never weaken the host just to make a test pass.
- Independently reproduce installation and regression tests.
- Review worker/output bounds, retention, catalogue trust and security issues.
- Establish private reporting and record actual CI/maintenance outcomes.

## P1 — improve analyst value

- Better supported PowerShell/Office/PDF and PE/ELF evidence; expand role
  interpretation without inventing behavior.
- Exact tool-version and license manifests for optional Ghidra/capa/FLOSS/DiE.
- Reproducible evaluation and blind semantic review of model hypotheses.
- Stable report/evidence contracts, contextual IOC/ATT&CK mappings,
  and interoperable exports.

## P2 — later

- Approved reference/provenance and signature verification.
- Additional analyzers with documented contract and test corpus.
- Import authorized sandbox reports; no live execution in the core.
- Optional remote/multi-user or model-provider deployment only after a
  separate authorization, privacy, isolation and resource design review.

Community feedback, reproducible issues and small tested PRs guide release
cadence. Do not manufacture adoption, metrics or commit history.
