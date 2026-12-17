# Extending the analyzer contract

This release has a source-based extension mechanism, with a fixed allowlist
and no loading of plugins from samples or arbitrary third-party packages.
A stable versioned external plugin SDK is roadmap work.

1. Propose an analyzer and evidence kinds, supported formats, parser version,
   dependencies, license, threat model, time/memory/output bounds and
   expected omissions. Prefer an existing maintained upstream tool.
2. Add the trusted implementation beneath `artifact_triage/worker/`; use
   fixed argv, avoid shell execution and network use. Read the sample only
   from the worker-provided path. Never follow untrusted links or execute
   macros/scripts/samples. Treat tool output as untrusted.
3. Register a named dispatch case and its availability probe in
   `worker/analyze.py`. Update `worker/routing.py` and the parent stage
   names, limits and permitted fact types in `sandbox.py`.
4. Define typed evidence in `evidence_contract.py`. Keep source locations
   and actual values from the analyzer. Preserve partial/unknown statuses.
   A parser exception must not yield an authoritative fact.
5. Update report and UI labels and model eligibility only if the new kinds
   can be interpreted safely. Do not create a classification rule solely
   because an analyzer is present.
6. Test positive and near-miss benign inputs, malformed output, truncation,
   timeout, availability, privacy and source links. Use inert fixture
   generators and include upstream licenses/versions. Run the independent
   CI checks and have the maintainer review the trust boundary.

## Wire shape

One bounded JSON object per worker stage:

```json
{
  "status": "ok",
  "message": "",
  "raw": {},
  "facts": [
    {"kind": "format", "value": "Text", "where": "magic", "note": "Observed content type."}
  ]
}
```

The parent assigns IDs and stage names; workers do not select report IDs,
verdicts or policy. Allowed statuses at the worker boundary are defined in
`sandbox.py`. Shape safety is necessary, not proof that a parser result is
correct. Records retain a `where` locator into a trusted stage result or
sample region. The parent checks known fact types and shapes. Location
verification, coordinate-based typed records and schema-version migration
are future enhancements. Use the existing stage location and original
output in tests.

For a YARA rule addition edit the original rule file and its independently
specified cases. Names, class, description/format routing, false-positive
controls and license/provenance need maintainer review. Do not copy a
third-party rule pack into the core without license review. Reference or
install it separately, and show that a contextual match is distinct from
a malicious classification.
