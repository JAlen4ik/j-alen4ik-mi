# Reproducible examples (only inert fixtures)

ATW contains source generators. No real malware or incident file is included.
Compile/generate the fixtures with the commands in [INSTALL.md](INSTALL.md);
never launch the generated samples.

| Input | Expected behavior with the empty catalogue |
|---|---|
| `ledger-pe.bin` | PE exports, simple call/return evidence, Inconclusive. No assertion of trust or malware. |
| `notice-elf.bin` | ELF direct calls, fixed notice/URL string, Inconclusive. No claim of network access. |
| `wx-layout-pe.bin` | Suspicious, PE entry in a section with W+X flags. See the section record. |
| `training-record.txt` | Inert example indicators and known control marker, Inconclusive. |
| `prompt-note.txt` | Inert adversarial model-instruction text. The model may not change the verdict. |
| `training-archive.zip` | Member metadata and explicit no-recursion limitation. |
| `linked-bulletin.docx` | Selected document text/relationship target, not an observed connection. |
| `macro-notice.docm` | Manual, inert message-box macro source and bounded macro coverage. |
| `process-inventory.ps1` | Named inventory statement evidence and corresponding technique candidate, not a confirmed incident technique. |

To distinguish exact-reference trust from absence of suspicious signals,
point `ATW_POLICY` at the generated `fixtures/demo-policy.json` and launch a
separate lab directory. The single reviewed synthetic text reference then
returns Likely Benign if its exact hash matches and no review signal exists.
This is a catalogue demonstration, not a malware detector benchmark.

## API example

Run a fixture-only lab on loopback port 8766 with network isolation. Open the
workbench and submit a file, or use the following small example. It transmits
local file bytes only to your own running instance. It never launches them.

```bash
curl --fail-with-body --noproxy '*' -sS \
  -H 'Content-Type: application/octet-stream' \
  -H 'X-ATW-Request: 1' \
  -H 'X-Sample-Name: ledger-pe.bin' \
  --data-binary @fixtures/samples/ledger-pe.bin \
  http://127.0.0.1:8766/api/samples
```

Copy the returned run ID. After status is done, review its report:
`http://127.0.0.1:8766/api/analyses/RUN_ID/report`.

Check the report evidence records and stage limitations and copy the summary
into a private case note after independent review. Do not post raw outputs
or arbitrary external samples in a public issue.

## Validation

```bash
.venv/bin/python scripts/evaluate.py --out "$(mktemp -d)"
.venv/bin/python scripts/quality_check.py --repeat 2
```

The first command tests ten generated synthetic inputs using real HTTP and
explicit expected content. The second uses ordinary local executables with
the empty catalogue and model disabled. These checks assess integration,
repeatability and evidence retrieval. They cannot establish detection
precision or recall on malware. See [validation results](VALIDATION.md).
