# Supported evidence and interpretation

Static information is collected within bounded stage limits. It does not
establish that an operation occurred on any host.

| Format or method | Evidence in scope | Meaning and important omissions |
|---|---|---|
| Any bounded file | Hashes, magic, size, entropy, selected strings | Exact byte identity and content clues. Entropy is not maliciousness. |
| PE | PE headers, architecture, entry, sections/permissions, selected imports and exports, resource/version hints, embedded signature container | No complete Authenticode integrity, revocation or publisher trust verification. Dynamic imports, encrypted content and complete call graphs may be missing. |
| ELF | ELF headers, symbols, selected sections, libraries and imports using file/readelf/objdump | No full whole-program data flow or runtime behavior. |
| Reverse engineering | Selected objdump functions and direct calls; optional Ghidra decompiler (at most six functions selected) | Pseudocode may be incomplete or inaccurate, and is bounded. |
| YARA | 26 contextual, review and synthetic-control rules (11 context, 14 review, 1 control). Typed format routing and source fragments for supported formats. | Rule hits are static review signals. No claim of comprehensive family coverage. No automatic malicious verdict solely from these hits. |
| capa | Optional reported static capabilities and ATT&CK metadata | Requires separate installed rules/tool; capability is not confirmed execution. Rules may have their own licenses. |
| FLOSS | Optional selected strings, static extraction profile | No arbitrary unpacking or runtime decoder execution. |
| Detect It Easy | Optional type/packer/compiler clues | Identification hints, no proof of packing or maliciousness. |
| PowerShell | Bounded selected source statements; some named cmdlets, literals and control-flow context | Limited parser, not a complete AST/interpreter. Comments and untrusted text are data. Alias resolution, dynamically generated or obfuscated code can be missed. |
| Word DOCX/DOCM | Selected main document text, relationship targets, bounded VBA project/source modules and supported statements | No execution of macros; no full OLE/Office suite coverage, legacy .doc, Excel, PowerPoint, VBA p-code, complete embedded object recursion or stomp detection. |
| PDF | Selected page text and link targets from bounded Poppler calls | First eight pages, at most 16 extracted link targets. No OCR, full PDF JavaScript/object behavior or arbitrary embedded payload extraction. |
| General ZIP/archive | Member names, size and selected structural metadata | No member extraction or recursive analysis; a ZIP member name is a declaration, not an executed artifact. |
| RTF/other text | Strings and applicable marker rules | No full semantic parse or claim of format-complete coverage. |
| MITRE ATT&CK | Source-based and capability-derived candidate technique IDs; traceable evidence | Not observed tactics, techniques or an attribution. Mapping is incomplete and manual review is needed. |

Word is identified by its package structure/content types, not solely the file
extension. Limited content or tool absence often produces a partial result.
Supported samples never execute. No network or public reputation lookup is
performed by sample analyzers.

## Verdict policy

| Verdict | Exact current policy basis |
|---|---|
| Malicious | SHA-256 matches a local record classified known_bad, without a conflicting known_good entry. The catalogue supplies the classification. |
| Suspicious | Selected structural/source review conditions with no higher-priority applicable catalogue decision: PE entry in a writable/executable section, PE paired imports, suspicious ZIP double-extension member, or a literal Shell statement within a recognized Word open procedure. |
| Likely Benign | Exact match to an operator-reviewed known_good hash with no conflicting catalogue or selected review signal. Independent verification remains necessary. |
| Inconclusive | No sufficient classification evidence, conflicting records, or an approved reference accompanied by a review signal. |

An empty catalogue is the default. It intentionally does not invent
reputation. YARA keyword hits, unsigned files, packing/entropy, a listed
domain and AI statements are insufficient on their own for a malicious
verdict. A matching reference only identifies exact bytes. The operator must
establish its source, classification, scope and date separately.

`config/policy.json` ships empty. A real catalogue is private; `ATW_POLICY`
selects it at startup. Valid records have the keys below. Use approved source
provenance. Hash entries have a lowercase SHA-256 and class; indicator matches
provide context only. Never accept a reference supplied by the unknown file.

```json
{"hashes": [], "indicators": []}
```

## Evidence vocabulary

- **Observed:** a validated parser result, such as a literal string/import,
  source statement, section flag, direct call or pseudocode excerpt.
- **Candidate capability / role:** a bounded interpretation with evidence
  and limitations. The role can be unknown.
- **Hypothesis:** optional model interpretation. Its citations and value shape
  are checked. The analyst must decide whether the cited evidence supports
  the meaning.
- **Observed incident behavior:** independent EDR/SIEM/mail/network events.
  ATW does not collect or assert such events.
- **Disposition:** analyst decision based on incident context. A verdict in
  this tool cannot authorize restoring a file or changing an endpoint.

For every detection or capability extension require a true positive control,
near-miss benign controls, unsupported/partial input tests, evidence-source
checking, and documentation of the inference boundary.
