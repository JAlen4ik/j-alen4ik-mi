# Project contributor guidance

This is a local static-analysis workbench. Review README.md, SECURITY.md and
docs/ANALYZERS.md before changing the engine.

- Preserve the separation of source observations, conditional capability,
  model hypothesis, verdict policy and incident events. Model output cannot
  change verdict policy or command execution.
- Do not execute submitted samples, follow sample-supplied URLs, download real
  malware or add remote control/action capabilities. Add tests with inert,
  source-built fixtures and clearly distinguish a test control from malware.
- Keep worker paths and arguments allowlisted. Respect strict isolation and all
  resource/output limits. Never weaken host protections to make CI pass.
- Do not add confidential files, case reports, credentials, sample binaries,
  real catalogues, proprietary integrations or unreviewed dependencies.
- Add regressions for failures, unavailable tools, malformed/partial input and
  near-miss controls. Check exact evidence references. Use the local source
  review gate, unit tests, YARA tests and UI contracts.
- Update coverage, license inventory, documentation and changelog with real
  changes. Report test failures and untested conditions accurately.
- Never publish, push, create a release, add a license grant or submit a
  program application without explicit maintainer authorization.
