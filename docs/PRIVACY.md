# Privacy and handling of artifacts

The default instance is local-only. No telemetry, public reputation lookup or
automatic external submission is implemented. An optional model explicitly
configured by the operator receives selected evidence; the model process may
have its own logging or network behavior. Review that environment separately.

Never import real workplace/company/customer data into a public repository,
issue, PR, screenshot, benchmark artifact or hosted CI. Authorized samples
stay within the approved analysis environment. Use safe synthetic examples,
reserved example domains and test-address ranges. No malicious binaries,
credentials, private policy records or historic case database may go into
a release archive.

The local state contains original bytes, filenames, hashes, stage outputs,
reports and an activity log. Avoid shared folders and unauthorized backups.
Even a standard JSON or Markdown export can contain sensitive indicators,
text snippets and code. Raw JSON is opt-in, not de-identified. Do not share
exports automatically and do not mistake a hash for anonymous data.

Use a dedicated non-root VM for untrusted samples, verify worker isolation
first, and follow an approved evidence retention/destruction policy. The
current application has no encryption at rest, per-case authorization or
automatic retention/deletion. Limit OS access accordingly. Stop the instance
before snapshotting its SQLite state. Do not reuse a reviewed demo catalogue
as a trust decision for a different environment.
