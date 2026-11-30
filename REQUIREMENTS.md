# Requirements

## Layer 6 authorization

1. Every compartment operation must authorize the identity performing the operation.
2. Read, update, and delete must require the supplied `user_id` to belong to the compartment access list.
3. Grant and revoke must require `granting_user` or `revoking_user` to belong to the compartment access list before changing membership.
4. The identity string `system` must have no implicit privilege. It is authorized only when explicitly present in the access list.
5. A denied operation must leave compartment data and membership unchanged, raise `PermissionError`, and append a non-PHI failure audit entry.
6. Authorized owners must retain the ability to read, update, grant, and revoke access.

## Verification

- Regression tests must cover unauthorized read, update, delete, grant, and revoke attempts.
- Tests must prove that the `system` name alone does not bypass membership checks.
- Tests must prove authorized access management still works.
- Test data must be synthetic and contain no production PHI.

## Remaining delivery requirement

The local correction must be reviewed and deliberately committed and pushed in a separate authorized operation before it can protect the hosted default branch.
