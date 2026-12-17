# v0.3.0-alpha.1 — experimental source preview

J_Alen4ik MI provides evidence-linked local static file triage, built on the
existing ATW engine. The first alpha is focused on reproducible benign
fixtures and a readable analyst workflow.

Highlights:
- Identification, SHA-256, bounded static evidence, 26 scoped YARA rules.
- Optional local LLM hypotheses with citation validation.
- Evidence-linked HTML, JSON, Markdown and PDF reports.
- Source-only distribution, Apache-2.0 license, docs and CI definitions.

Known limitations:
- Fixture-only lab scope. Not approved for live malware, production files
  or remote exposure. The default isolation fails closed.
- Strict target-OS isolation and optional-tool installations require
  independent acceptance; no real-world malware detection accuracy claim.
- No automated response, remote authentication, or full dynamic sandbox.
- Local model semantic evaluation and hosted CI status are separate
  outstanding milestones.

See docs/VALIDATION.md for actual checks and SECURITY.md for responsible
reporting. Use the included source generators for examples.
