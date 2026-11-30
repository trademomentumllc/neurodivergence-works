# TODO

## Security delivery

- [ ] Obtain scoped review and explicit approval before committing or pushing the local Layer 6 authorization correction.
- [ ] After an authorized hosted change, rerun the regression suite and live GitHub alert inventory.

## Verified non-blocking follow-up

- [ ] Evaluate the open low-severity `github.com/cloudflare/circl` advisory separately; the reviewed project uses ML-DSA-87 rather than the affected secp384r1 `CombinedMult` function.
- [ ] Consider Dependabot cooldown settings and immutable GitHub Action SHAs as supply-chain hardening; these were scanner observations, not confirmed vulnerabilities in this review.
- [ ] Add a maintained Python lock/constraints workflow so dependency audits describe a reproducible deployed set rather than only the latest resolver-selected versions.
- [ ] Plan migration from informational/unmaintained Rust `pqcrypto-*` dependencies to maintained FIPS 203 implementations.
