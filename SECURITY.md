# Security policy

## Supported releases

No production-supported release exists yet. The 0.3.0 alpha line is an experimental, fixture-only workbench.
Security fixes target the current alpha source line. Security support for older
versions will be stated in release notes.

## Report privately

Use the repository Security tab and Report a vulnerability when GitHub
private vulnerability reporting is enabled. If this channel is unavailable,
ask the maintainer how to report privately without including details publicly. Do not open a public issue with a working
exploit, a real malicious file, a private sample or credentials.

Use a minimal synthetic reproducer where possible. Include affected version,
OS, tool versions, impact, expected behavior and safe reproduction steps.
Only test your own authorized systems. Coordinate any sensitive transfer
separately. The proposed maintainer target is acknowledgement within five
working days on a best-effort basis. Fix and disclosure timing will depend on
severity and available resources. No bounty or guaranteed SLA is promised.

## Threat model and important limits

- Untrusted files and decoded content are inputs. They must not execute or
  determine commands, executable paths, policy, filesystem destinations or AI
  tool permissions.
- Workers should have a separate network namespace, a seccomp filter, limited
  mounts and resource limits. The default profile fails closed when this
  isolation cannot be created.
- The explicit seccomp-only profile exists to exercise benign fixtures in
  constrained development environments. It is not a hardened malware lab.
- This initial source preview is limited to benign synthetic fixtures. Do
  not submit live malware, confidential data or unknown quarantine files.
  A Linux namespace shares a kernel. Parser vulnerabilities, kernel bugs,
  malicious tool installation, same-user local processes and resource
  exhaustion remain risks. Future approved analysis of potentially harmful
  samples requires independent strict isolation review and a dedicated
  disposable VM. Patch all installed parsers.
- The loopback API is a single-user tool. There is no authentication,
  authorization, encryption at rest, tenant isolation or complete retention
  policy. Do not reverse-proxy it or publish its port.
- Evidence, raw tool output and model packets can contain sensitive text.
  Exports are private artifacts. No cloud provider is configured by default.
- A local intelligence match depends on the accuracy and authority of the
  catalogue. Neither the file nor the model can authorize release from
  quarantine or an incident response action.

See [privacy](docs/PRIVACY.md), [architecture](docs/ARCHITECTURE.md) and
[release requirements](docs/RELEASE.md).
