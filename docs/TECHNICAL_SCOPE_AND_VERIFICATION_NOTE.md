# SPIRAL CODES — Technical Scope & Verification Note

Prepared: 2026-12-20  
Review status: documentation-only companion to the associated pull request  
Reference: https://spiralwealth.com.br/

> SPIRAL CODES (SPIRAL WEALTH) — Technical Scope & Verification Note: Deterministic execution governance and independent outcome verification (R1-R8 reconciliation, canonical SHA-256 and Ed25519 receipt verification via zero-dependency CLI). Scope boundaries: individual SKUs are priced at BRL 97/month with no forced bundles; components are provided for engineering validation and audit-trail inspection, not as certified EU AI Act, DORA, MAS, or regulatory compliance, and not as universal inline blocking without prior integration. Reference: https://spiralwealth.com.br/.

## Cryptographic distinction — required wording

The zero-dependency `spiral-receipt-verifier` CLI performs two distinct checks:

1. **Canonical SHA-256 integrity:** canonicalize the receipt payload and recompute its digest; compare it with the receipt's claimed hash. A hash match is integrity consistency only.
2. **Optional Ed25519 signature verification:** when the operator supplies `--public-key`, verify the signature over the defined receipt signing material using that externally pinned public key. A key embedded only in the receipt is not a trust anchor.

Native verifier states:
- `PENDING`: the canonical SHA-256 check passes, but no signature is present. This is not a signed proof.
- `SIGNED_VERIFIED`: the hash and Ed25519 signature validate against the operator-pinned key.
- `INVALID`: hash, event binding, key identifier, or signature validation fails.

The CLI itself does not fetch keys or receipts. Any API download is a separate operator action. The CLI does not establish that the underlying facts are true, that an external effect occurred, or that the evidence is complete.

R1-R8 reconciliation is implemented in the separate Spiral Truth engine. Do not imply that the standalone receipt-verifier CLI itself implements R1-R8.

## Scope boundaries

- Engineering validation and audit-trail inspection only; no certification, legal opinion, or representation of compliance with EU AI Act, DORA, MAS, APRA, FINMA, BaFin, or any other regime.
- No claim of universal agent coverage or universal inline blocking. Runtime controls require prior integration, configured policy, authenticated authority, and deployment-specific validation.
- Integrity and signing-key possession do not prove truth, completeness, authorization, policy correctness, or independent observation.
- Test fixtures and simulated records are never to be represented as LIVE production evidence.
- Individual SKUs remain BRL 97/month with no forced bundles. This note does not change storefronts, prices, checkout, or payment links.

This change is documentation only. It does not perform a merge, deploy, database migration, external dispatch, publication, or modification of the Matrix, frozen legacy repository, frontend, or HTML/CSS.

## Repository-specific scope: `spiral-receipt-verifier`

Inspected implementation: `verify.js`, `README.md`, `test.js`, and the illustrative receipt fixture.

- Node.js built-ins only; no third-party dependency and no network call by the CLI.
- Canonical SHA-256 recomputation is mandatory.
- Ed25519 verification is optional and requires `--public-key` with a raw public key or a locally saved dossier containing the key and, where supplied, key ID.
- The signature binds the receipt hash, receipt ID, and issue timestamp under the declared domain.
- The example fixture remains illustrative and `PENDING`; it is not a production receipt.
- A successful Ed25519 check authenticates the signed material against the pinned key; it does not establish the business truth of the material.
