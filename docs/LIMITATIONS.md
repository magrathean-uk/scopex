# Known limitations

- Operator trust for identity. With the default policy, the binding between an organisation and its signer keys is attested by the Scopex operator and published in the log (`identity_basis: operator-attested`). It is auditable, not operator-proof. Operator-independent proof today is the DNS record `_scopex.<domain>` checked by the verifier (`--dns-check`, `--require-independent-identity`).
- Asserted targets. An organisation can list assets outside its verified domains (IP ranges, cloud accounts, other domains). These verify as `valid-with-warnings` with `target_basis_asserted`, never plain `valid`; nobody has proved ownership.
- Two-signer policy lives in server state, not in the log, and offline verification counts keys rather than people.
- The passkey signing page is served by the operator. A malicious operator could show one grant and obtain a signature over another. The Ed25519 CLI path does not have this weakness.
- The DNS check at key enrolment uses one resolver and no DNSSEC.
- `scopexd /v1/verify` returns the verdict without the `in_scope` decision and takes no `activity`; `scopex-mcp` does both.
- `scopex-mcp` without `--server-url` leaves the tester proof optional and cannot check revocation live.
- URL path exclusions are normalised conservatively but do not cover every server-specific alias (for example NTFS stream and short-name forms).
- Whole-script confusable hostnames are not flagged; matching is exact after IDNA normalisation.
- The default log origin `scopex` is not unique per deployment; set your own.
- Not yet built: eIDAS seal as an identity method, a Postgres store. Not yet tested: live Google Workspace and Microsoft Entra tenants, hardware security keys.
