# Design

## Layer 6 access-control model

A `PHICompartment` owns an explicit `access_list`. `PHIManager` resolves the compartment and then compares the caller-supplied operation identity with that list. The same membership rule protects data access and access-list administration.

```text
caller identity + compartment ID
              |
              v
       compartment lookup
              |
              v
      explicit membership check
        |               |
      absent          present
        |               |
 audit denial +    perform operation
 PermissionError   + audit outcome
```

## Security decisions

- No identity string is treated as a built-in administrator.
- Authorization precedes retrieval, modification, deletion, and membership mutation.
- Failed grant and revoke checks occur before changing the access list.
- Failure audit metadata contains operation identifiers only, never record contents or key material.
- Existing method signatures and default identities remain intact for compatibility; defaults no longer confer privilege.

## Regression design

Each unauthorized operation uses a fresh synthetic compartment owned only by `owner`. This prevents one denied or accepted operation from affecting another assertion. A separate authorized-flow test covers grant, use, update, and revocation.
