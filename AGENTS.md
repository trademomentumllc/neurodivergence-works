# Agent Guidance

## Security invariants

- Treat caller-supplied identity strings as claims, not privileges.
- Require explicit compartment membership for every Layer 6 read, update, delete, grant, and revoke operation.
- Do not add implicit superuser identities or bypass flags to authorization paths.
- Record denied authorization attempts without logging PHI or credentials.
- Use only synthetic records in tests.

## Change discipline

- Keep fixes minimal and preserve existing public APIs unless a security requirement demands otherwise.
- Run `pytest tests/unit -v`, Go tests with `-race`, and Rust tests for relevant changes.
- Review dependency and workflow changes against live advisory data.
- Do not commit, push, mutate alerts, or otherwise change remote repository state without explicit approval.

## Current local state

The 2026-11-30 security review produced an uncommitted local Layer 6 authorization fix and regression tests. These files are not hosted remediation until separately reviewed and applied remotely.
