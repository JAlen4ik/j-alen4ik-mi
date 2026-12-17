# J_Alen4ik MI

**Evidence-linked static file triage for SOC & DFIR.**

**License:** [Apache-2.0](LICENSE)
**Version:** 0.3.0-alpha.1 · experimental source preview

J_Alen4ik MI (Malware Intelligence) is a local analyst workbench developed
around the Artifact Triage Workbench (ATW) engine. It brings file structure,
static signatures, selected reverse-engineering output and optional local
LLM hypotheses into a single evidence-linked report.

> **Alpha scope:** controlled demonstrations with benign, source-generated
> fixtures only. This is not a production malware sandbox, antivirus or
> automated response system. Strict isolation is fail-closed; target-OS
> acceptance and real-world detection accuracy are not yet established.

![Workbench: synthetic PE example in the labeled lab profile](docs/images/summary.png)

## What it does

- Computes SHA-256 and identifies file formats, structures and artifacts.
- Extracts selected PE/ELF imports, exports and instructions; inspects
  supported document, archive and script metadata.
- Uses 26 scoped YARA rules and a separate deterministic verdict policy.
- Links findings to actual evidence, makes uncertainty visible and suggests
  relevant checks in an analyst's authorized EDR/SIEM context.
- Generates JSON, Markdown and PDF reports. Runs without a paid API.
- Offers optional local, OpenAI-compatible LLM hypotheses with citation
  validation. The LLM cannot assign the verdict or run the sample.

Optional Ghidra, capa, FLOSS and Detect It Easy adapters are present; their
current installed-tool compatibility remains to be independently validated.
There is no automatic malware execution, external sample submission or
cloud API requirement.

## Quick start

Use a disposable, non-root Ubuntu 24.04 x86-64 lab with Python 3.12 and
trusted, patched packages. WSL2 and the strict worker profile need
verification in the actual target environment. Do not expose the service
to a network or use it with live malware or confidential files.

```bash
sudo apt update
sudo apt install -y python3-venv python3-pefile python3-defusedxml bubblewrap libseccomp2 file binutils gcc yara poppler-utils openssl fonts-dejavu-core
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-linux-py312.lock
.venv/bin/python -m artifact_triage doctor
```

The doctor must pass before using the strict profile. If the platform
cannot create a network namespace, do not weaken host protections; see
[installation and security limits](docs/INSTALL.md). The explicitly labeled
compatibility profile is for harmless test fixtures only.

```bash
.venv/bin/python scripts/build_fixtures.py
.venv/bin/python scripts/build_document_fixtures.py
.venv/bin/python scripts/laptop_check.py --require identify structure strings disasm yara
export ATW_LLM_MODEL=""
export ATW_POLICY="$PWD/config/policy.json"
.venv/bin/python -m artifact_triage serve --port 8766
```

Open http://127.0.0.1:8766 and submit `fixtures/samples/wx-layout-pe.bin`.
This inert structural test fixture has a writable/executable section flag.
Inspect the reason, evidence location, and recommended independent checks.
Do not launch the fixture. Start with the empty catalogue, then see the
[reproducible examples](docs/EXAMPLES.md) for an exact-reference example.

The internal package remains `artifact_triage` and the CLI/configuration
identifiers retain their ATW names for compatibility.

## Quality and scope

The alpha recheck passed 82 automated tests, the offline UI contract and
desktop/mobile browser smoke tests in the fixture lab. The prior base engine
also passed a 105-case synthetic YARA matrix and 78 technical runs across
49 ordinary files. Those prior runs were Inconclusive under an empty
catalogue and with AI disabled. These are software integration checks,
not malware detection accuracy. Full strict isolation, installed optional
tools, model semantics and independent user feedback remain open work.

See [the measured results and untested conditions](docs/VALIDATION.md).
Workflow definitions are included; do not interpret them as evidence that
hosted CI has already passed.

## Documentation and contributions

- [Architecture](docs/ARCHITECTURE.md) · [Coverage](docs/COVERAGE.md)
- [Installation](docs/INSTALL.md) · [Examples](docs/EXAMPLES.md)
- [Models](docs/MODELS.md) · [Adding analyzers](docs/ANALYZERS.md)
- [Privacy](docs/PRIVACY.md) · [Security](SECURITY.md)
- [Contributing](CONTRIBUTING.md) · [Roadmap](ROADMAP.md)
- [Changelog](CHANGELOG.md) · [Release scope](docs/RELEASE.md)

Please report reproducible bugs, suggest useful analyzer improvements, or
contribute benign fixtures. Never upload real malware, customer files,
private reports or credentials to public issues or CI.

## License

Original project code: [Apache-2.0](LICENSE). See [NOTICE](NOTICE) and
[third-party notices](THIRD_PARTY_NOTICES.md). No third-party analyzer
binaries, model weights, live malware or incident datasets are included.
