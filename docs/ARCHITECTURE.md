# Architecture and trust boundaries

J_Alen4ik MI uses the existing Artifact Triage Workbench (ATW) engine.
The Python module, CLI, environment variables and worker IDs retain their
ATW names for compatibility.

## Scope

Local, single-user static analysis. A file is untrusted data throughout the
pipeline. No filename, embedded instruction or model response may choose a
shell command, change policy, open an external link or launch a program from
the sample. ATW is not a dynamic sandbox or an EDR agent.

```mermaid
flowchart TD
  A[Analyst supplies an authorized file] --> B[Loopback HTTP intake]
  B --> C[SHA-256 object and SQLite queue]
  C --> D[Single trusted scheduler]
  D --> E[One isolated worker per applicable stage]
  E --> F[Validated structured evidence]
  F --> G[Deterministic verdict and static capabilities]
  F --> H[Optional bounded local LLM request]
  H --> I[Validate offered citations and retain hypotheses]
  G --> J[Report and evidence links]
  I --> J
  J --> K[Analyst corroborates with incident telemetry]
```

## Responsibilities

| Component | Source | Responsibilities |
|---|---|---|
| API and local UI | `app.py`, `web/` | Receive bytes, enforce intake limits, poll runs, expose evidence and exports |
| State | `storage.py` | SHA-256-addressed blobs, SQLite WAL, one instance lock, run and stage status, bounded activity log |
| Orchestration | `service.py`, `worker/routing.py` | Startup probe, validate blob identity, schedule applicable stages, preserve missing and partial statuses |
| Worker boundary | `sandbox.py`, `jsonsafe.py`, `evidence_contract.py` | Apply Linux namespaces/seccomp/limits, check JSON and evidence shape, reject unexpected facts |
| Parsers | `worker/` | Inspect bytes, headers, text, document parts; invoke fixed trusted tool paths |
| Evidence and policy | `report.py`, `behavior.py`, `purpose.py` | Create evidence IDs, apply catalogue and structural rules, infer static capabilities, describe limitations |
| Optional LLM | `ai.py` | Select bounded evidence, propose citations, validate outputs and retain explicitly reviewable hypotheses |
| Output | `report.py`, `pdfout.py` | JSON, Markdown, PDF, analyst summary, stage source output |

## Lifecycle

1. The API validates the declared size and streams at most 12 MiB into a
   temporary file, computing the hashes from the submitted bytes. File names
   are presentation metadata. Originals are stored under SHA-256.
2. The scheduler checks size, file type and SHA-256 again. It invokes one
   applicable analyzer at a time. The same bytes and analysis profile can
   reuse a completed run. A retry creates a separate run unless equivalent
   work is already queued or running.
3. The worker sees a read-only sample at `/input/sample`, a read-only code
   directory, system libraries and trusted optional tools. It receives
   fixed arguments. User/PID/IPC/UTS and default network namespaces, a seccomp
   denylist and resource bounds constrain the process tree. Further user
   namespaces and capabilities are disabled. The temporary filesystem is
   bounded (96 MiB, 384 MiB for Ghidra). Worker stdout is capped at 3 MiB.
   Each stage has its own deadline and memory/file/process limits.
4. Separate stage statuses are preserved: done, partial, skipped, unavailable
   and error. Identification failure prevents classification. The parent
   rejects invalid fields, mismatched types and facts returned with failed
   stages. Later stages are not assumed successful just because the run ends.
5. Evidence has a report-local ID such as E-0003, stage, kind, value, source
   location and note. Verdict, role hypotheses, candidate indicators and
   ATT&CK descriptions cite these IDs. IDs have meaning within a specific
   run only. A citation proves that a record was selected, not that a claim
   follows semantically.
6. The optional local model sees selected records and offered citations.
   There is no model tool interface. Its output is bounded and validated
   against the allowed cites and types. It cannot upgrade a verdict.
7. An analyst verifies the inference and checks delivery, execution,
   process and network events using authorized systems. No automatic
   response is issued.

The profile fingerprint covers application version, catalogue SHA-256, model
identifier/endpoint, model contract digest, startup-detected versions and
availability, rules digest and isolation profile. Restart ATW when changing
these inputs. The fingerprint does not attest every optional executable or
model weight. Preserve these identities separately in a reproducible lab.

## Storage and API

Default data directory: `~/.local/share/artifact_triage`, owned by the current
user with no group/other access. There is one instance lock per directory, 64
objects, 160 runs, two concurrent upload slots and one active analysis.
Stage outputs and reports may occupy significantly more storage than the raw
object quota. SQLite is not an immutable forensic ledger.

API paths (see `/api/openapi.json` on the loopback instance):

- GET `/api/settings`, `/api/analyses`, `/api/audit`
- POST `/api/samples`: raw bytes, content type application/octet-stream,
  X-ATW-Request: 1, X-Sample-Name: name
- GET `/api/analyses/{id}`, poll status for done/failed
- POST `/api/analyses/{id}/retry`, same write header
- GET `/api/analyses/{id}/report?format=json|md|pdf`
- GET `/api/analyses/{id}/raw/{stage}`

Default JSON excludes the separate raw analyzer outputs. Explicit
`include_raw=true` adds them. Both exports may contain sensitive evidence.
Report input/output schemas are evolving. See [analyzer contract](ANALYZERS.md)
and [privacy](PRIVACY.md).

## Threat model and expansion

A namespace shares the host kernel. The worker trusts installed executable
dependencies and the OS. Resource limits and a syscall denylist are
defense-in-depth. Same-user attacks, global resource exhaustion and parser or
kernel vulnerabilities are not eliminated. The loopback API has no accounts
or RBAC. Use an independent VM dedicated to analysis of potentially harmful
samples, with no sensitive host integrations, no shared folders or credentials.
The compatibility profile is only for approved synthetic fixtures.

For future multi-user use, move analysis workers behind an authenticated
control plane, implement cgroup and disk quotas, a durable queue, per-case
authorization and isolation, signed provenance, retention and audit
mechanisms. Do not add a remote listen option to the current application.
