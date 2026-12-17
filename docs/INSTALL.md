# Installation and local acceptance

## Supported and tested environments

The proposed first target is x86-64 Ubuntu 24.04, Python 3.12 in a venv and
a patched system toolchain. WSL2 is a second target requiring its own strict
isolation validation. The development QA run used Linux x86-64 with Python
3.12 for the API and a system worker Python, in a constrained namespace
environment. This does not establish functional support on a fresh Ubuntu
24.04 host. Do not weaken operating-system security to make the checks pass.

Minimum recommendation for a small static-only lab: four logical CPUs, 8 GiB
RAM and 10 GiB free space. For Ghidra, larger samples or a local LLM use a
separate resource budget and preferably 16–32 GiB. A GPU is optional. The
application has a 12 MiB sample limit and one active run. The recommendations
are planning values, not measured capacity guarantees.

## Install

Use a dedicated Ubuntu VM or isolated WSL lab for the synthetic fixtures, under
a non-root account. Get installation packages from trusted sources. Review the
OS package updates and tool licenses before use.

```bash
sudo apt update
sudo apt install python3-venv python3-pefile python3-defusedxml bubblewrap libseccomp2 file binutils gcc yara poppler-utils openssl fonts-dejavu-core
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-linux-py312.lock
.venv/bin/python -m artifact_triage doctor
```

The application interpreter and the worker interpreter are separate. By
default the worker uses `/usr/bin/python3` and system-installed modules, so
install worker packages in the system environment. The lock is reviewed for
CPython 3.12/Linux x86-64. It includes host test dependencies. Other platforms
must resolve, audit and review their own lock. Do not copy arbitrary site
packages into the worker.

If the doctor cannot create the default network namespace, report the actual
error and use a suitable dedicated VM. Do not disable AppArmor, seccomp or
other host protections globally. No sample analysis will proceed when the
isolation probe fails. A deliberately selected
`ATW_ISOLATION_PROFILE=seccomp` is available for contributors testing
**inert synthetic fixtures only** in constrained environments. It still uses
the worker sandbox and socket restrictions but lacks a separate network
namespace. The UI explicitly identifies the weaker profile. It must never
be used to approve a production analysis.

```bash
.venv/bin/python scripts/build_fixtures.py
.venv/bin/python scripts/build_document_fixtures.py
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python scripts/check_rules.py
node tests/ui_contract.mjs
.venv/bin/python scripts/laptop_check.py --require identify structure strings disasm yara
```

GNU binutils must support the target PE linker emulation used by the safe
fixture builder (i386pep). Run the generator on a supported host; do not execute
its output. Node 22 is a proposed CI version. Browser tests are optional and
require a Playwright installation and its matching Chromium:

```bash
.venv/bin/python -m pip install 'playwright==1.62.0'
.venv/bin/python -m playwright install chromium
```

That optional developer dependency is outside the reviewed host lock. Audit its
resolved dependencies before enabling it. With a running lab using synthetic
data, execute `.venv/bin/python tests/browser_smoke.py --port 8766`.

## Optional tools

Install optional adapters separately from approved distributions, verifying
release checksums and license notices. Use administrator-managed paths beneath
`/opt/atw-tools`. Do not install arbitrary binaries from a submitted file.
The worker can locate `capa`, `floss` and `diec` in
`/opt/atw-tools/bin` or system PATH; the optional isolated Python path is
`/opt/atw-tools/venv/bin/python`. Ghidra's expected launcher is
`/opt/atw-tools/ghidra/support/analyzeHeadless`. Use the Java version
required by the chosen upstream Ghidra release and system package metadata.
Tool/rules releases and their compatibility are not automatically selected by
ATW. See [upstream components](../THIRD_PARTY_NOTICES.md).

Each optional installation must pass the doctor and the relevant
`scripts/laptop_check.py --require ...` on the local fixtures before you
advertise that adapter. The initial release does not bundle these tools,
rulesets, Java, or model weights.

## Launch and data isolation

```bash
export ATW_DATA="$HOME/.local/share/atw-public-preview"
export ATW_LLM_MODEL=""
export ATW_POLICY="$PWD/config/policy.json"
.venv/bin/python -m artifact_triage serve --port 8766
```

Use http://127.0.0.1:8766 only. Ctrl+C stops the local web process. State is
separate from other versions. Keep the state on the VM or Linux filesystem,
mode 0700. Do not expose the service via a tunnel, proxy or network bind. A
WSL installation shares integration surfaces with its host; it is convenient
for known fixtures and development, not a substitute for an isolated malware
analysis VM.

Before retiring a lab, stop the service, export only approved records, follow
the organization's disposal policy for the dedicated state and VM, and ensure
backups/logs are included in that policy. There is no supported automated
per-case deletion API in this candidate.
