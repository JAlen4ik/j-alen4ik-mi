# Validation disclosure

Development run date: 14 December 2026. The previous ATW core snapshot was 0.3.0-dev.1.
Numbers below reflect observed local outcomes on that snapshot, not hosted CI or
independent malware-detection benchmarking. The machine-readable aggregate is
in `security/validation.json`.

## Alpha packaging recheck (17 December 2026)

The renamed 0.3.0-alpha.1 preview passed all 82 automated tests, the offline
UI contract, the actual desktop/mobile browser smoke test and a local Python
wheel build. The strict network-namespace doctor still exited with the
NETLINK_ROUTE permission error in this environment. All successful worker
tests used the explicitly selected compatibility mode in a controlled
fixture lab. See `security/alpha-verification.json`. The 49-file ordinary
corpus below belongs to the earlier base and was not rerun for this rename.

## Tested

- 82 unit/integration tests passed in a newly created CPython 3.12 environment
  installed from the 21-package hash-locked wheel set; one added XML test was
  strengthened to require successful parsing and definite DTD rejection.
- 105 independent synthetic YARA control checks (26 positive, 54 one-token
  omission, 25 different-profile) passed. The ruleset has 26 scoped rules.
- Actual local HTTP synthetic fixture evaluation: 10/10 generated cases
  completed, including the exact reviewed reference and W+X entry controls.
  In the designated indicator control 10 expected matches, zero extra and zero
  missing were observed. The constant PE return and direct ELF calls matched
  the source fixtures.
- Ordinary-file integration: 49 distinct local tool/package/document files
  (23 ELF, 14 PE, 3 PowerShell, 3 ZIP, 2 PDF, 2 Word DOCX, 2 text), 78 completed
  real HTTP submissions, with 29 files each repeated once. No stage was
  reported as error. All verdicts were Inconclusive under an empty catalogue,
  with AI off. Five distinct files matched YARA context/review rules and 13 had
  at least one possible-role interpretation; all had identity or content.
  There is no claim that those interpretations were independently validated.
- The ordinary-file runs took a median 0.76 s (range 0.26–2.01 s) in the
  development lab. Optional heavy tools and LLM were absent, file sizes were
  bounded, and there was one active analysis. These are not capacity numbers.
- Offline Node UI contract check and actual Chromium desktop/mobile smoke
  test passed. Covered submission, case summary, evidence/source links,
  report downloads, clipboard, history, settings and model/ATT&CK views.
  Browser requests were same-origin. Screenshot uses a synthetic specimen.
- pip-audit 2.10.1 queried the exact 21-package locked Python application/test
  set. No known advisories returned. This is limited to the queried database
  and versions; OS tools, optional dependencies, build tools, undisclosed
  vulnerabilities and the application code itself are outside that result.
- Bandit 1.9.4 reported zero HIGH, ten MEDIUM (nine B108 paths inside the
  isolated worker and one B608 false match on the model prompt string), six
  LOW findings (subprocess/XML imports, bounded argument-vector execution
  and XML escaping). These alerts were manually read in context. No assertion
  that the application is vulnerability-free.

Worker tools actually present: file 5.46, GNU binutils 2.44, YARA 4.5.4,
Poppler 25.03.0, pefile and defusedxml. Code-level/mocked adapter tests are part
of the test suite. They are distinct from functional tests with real optional
tool binaries.

## Critical isolation limit

The restricted development host could not create the default network
namespace (bubblewrap NETLINK_ROUTE socket permission error). The default
isolation doctor exited nonzero. There was no automatic fallback.

The successful local fixture and ordinary-file runs were conducted under the
explicit compatibility seccomp profile on the isolated development host.
The worker probe confirmed blocked socket creation, a read-only input, zero
effective capabilities, and no WSL host mount. These checks are necessary,
limited probes. Strict network isolation has not been accepted in Ubuntu/WSL
or hosted CI. Compatibility mode is designated for development fixture tests.

## Not measured

- No real malicious samples were submitted or executed. No detection
  precision, recall, family coverage, or true-negative claim can be made.
- No new real model inference on the English source candidate. Stub/model
  contract tests do not establish semantic correctness or eliminate
  hallucination. The prior local model integration is not a retest here.
- No actual current Ghidra, capa, FLOSS or Detect It Easy run in this candidate
  evaluation. Installation and optional analyzer acceptance are outstanding.
- GitHub Actions job definitions exist; no successful hosted run has been
  observed. Build/release/signing and clean target-OS installation require
  independent verification.
- No production load test, penetration test, formal isolation proof, or
  independently collected user adoption/analyst-time study.

Do not turn untested conditions into a passing statistic.
