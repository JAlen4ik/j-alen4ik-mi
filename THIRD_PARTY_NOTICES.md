# Third-party software and license inventory

This inventory records the upstream license families and integration boundaries
reviewed for the source candidate. It does not relicense any third-party code.
Verify the license and notices of the exact version actually installed or
distributed. Separate use of a tool as a subprocess does not by itself resolve
all redistribution or derivative-work questions. No external tool binaries,
Python wheels, rule packs, fonts or model weights are bundled.

## Direct and optional components

| Component | Role | Upstream license / constraints |
|---|---|---|
| Python | Host and worker runtime | PSF-2.0; system runtime installed separately |
| [bubblewrap](https://github.com/containers/bubblewrap) | Worker namespaces | LGPL-2.1-or-later; retain applicable notices/source obligations if distributing |
| [libseccomp](https://github.com/seccomp/libseccomp) | Syscall filtering | LGPL-2.1-only release notices; review exact build |
| file/libmagic | Content identification | BSD-style; check OS package copyright |
| [GNU binutils](https://www.gnu.org/software/binutils/) | readelf/objdump, fixture compilation | GPL-3.0-or-later and component-specific notices |
| [YARA](https://github.com/VirusTotal/yara) | Local rule engine | BSD-3-Clause; rules have separate authorship and licenses |
| [pefile](https://github.com/erocarrera/pefile) | PE enrichment | MIT |
| [defusedxml](https://github.com/tiran/defusedxml) | XML parser hardening | PSF-style license; exact installed package notice governs |
| [Poppler](https://poppler.freedesktop.org/) | PDF inspection | GPL family, with component-specific licenses. Do not redistribute without review. |
| [OpenSSL](https://openssl-library.org/) | Signature container inspection | Apache-2.0 for current 3.x; check OS version |
| [DejaVu fonts](https://dejavu-fonts.github.io/) | PDF rendering | Font-specific licenses/notices; system-installed, not bundled |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | Optional static decompilation | Apache-2.0 plus bundled-component notices; separate user installation |
| [capa](https://github.com/mandiant/capa) / [capa-rules](https://github.com/mandiant/capa-rules) | Optional static capabilities | Apache-2.0, review both exact engine and rules releases |
| [FLOSS](https://github.com/mandiant/flare-floss) | Optional extracted strings | Apache-2.0 for project source; build dependencies have separate terms |
| [Detect It Easy](https://github.com/horsicq/Detect-It-Easy) | Optional format hints | MIT project license; review signatures and bundled components separately |
| [MITRE ATT&CK](https://attack.mitre.org/resources/legal-and-branding/) | Technique reference IDs | Observe ATT&CK copyright, terms and proper attribution. No claim of MITRE endorsement, no copied STIX dataset. |
| LM Studio or [llama.cpp](https://github.com/ggml-org/llama.cpp) | Optional local inference server | LM Studio has its own distribution terms; llama.cpp is MIT. Weights/fine-tunes have separate licensing. |

GNU compiler/assembler tools are also used locally to generate harmless test
fixtures. The fixture generator source is reviewed with the project; generated
native binaries are excluded from the source candidate.

The Python 3.12/Linux x86-64 lock resolves direct and transitive host/test
packages. This includes MIT, BSD, PSF, MPL-2.0 (certifi) and other declared
package licenses. See the exact metadata and wheel SHA-256 inventory in
`security/dependencies.json`. A separate pip-audit report is recorded in
`security/pip-audit.json`; it does not cover optional tools and OS packages.
The package licenses as reported by wheel metadata are clues, not a substitute
for reading actual LICENSE/NOTICE files, especially before redistributing a
wheel bundle, container, installer or modified dependency.

## Release policy

The license for the original project code is Apache-2.0 (see LICENSE and
NOTICE). This does not relicense external tools, dependencies or data.
Do not remove required third-party notices or use logos/trademarks without
permission. Keep this inventory with the source and review component
licenses for any future binary distribution.
