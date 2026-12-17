# Contributing

This is an experimental project. A useful first contribution is a minimal parser regression,
documentation correction, evidence-shape improvement or an inert fixture that
establishes a specific expected result.

## Development workflow

- Start with an issue describing the format, expected result, environment and
  a reproducible case. Use a synthetic input, a public reference with an
  appropriate license or a description that contains no file contents.
- Read [architecture](docs/ARCHITECTURE.md) and
  [adding analyzers](docs/ANALYZERS.md). Keep analyzer code inside the worker.
- Build the synthetic corpus. Run all Python, real YARA and JS checks using the
  documented Linux lab. Do not weaken isolation to make a test pass.
- Keep the patch small. Include tests of negative and incomplete cases. Explain
  changes to evidence, schema, rule coverage and verdict implications.
- Include exact tool versions and clear limits in your pull request. A passing
  fixture is not proof of real-world detection accuracy.
- Use real, readable commits. Disclose substantial AI-generated changes, check
  provenance, review the implementation and take responsibility for correctness.

Reduce reproductions to inert bytes. Do not upload customer files, live malware,
sensitive strings, private reports, dumps, credentials or model prompts with
incident data to issues, pull requests or workflow artifacts. Contact the
maintainers through private vulnerability reporting for sensitive examples.

Contributions should be offered under Apache-2.0 with accurate attribution and a Developer Certificate of Origin
sign-off (git commit -s). Confirm that you have the rights to contribute. No
account or cloned repository is automatically authorized for publication.

## Compatibility rules

Stable evidence kinds and reason IDs are the integration contract. Text labels
are presentation. Review schema changes, privacy boundaries and the cache
profile whenever tools, rules, policy or prompts change. Model output must
remain advisory. Attachments and unknown code must never execute as an
analysis side effect.
