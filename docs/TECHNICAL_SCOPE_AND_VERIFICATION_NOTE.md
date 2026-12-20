# SPIRAL CODES — Technical Scope & Verification Note

**Prepared:** 2026-12-20  
**Status:** controlled technical documentation deposit; review required  
**Canonical reference:** https://spiralwealth.com.br/

## Core technical statement

> SPIRAL CODES (SPIRAL WEALTH) — Technical Scope & Verification Note: Deterministic execution governance and independent outcome verification (R1-R8 reconciliation, canonical SHA-256 and Ed25519 receipt verification via zero-dependency CLI). Scope boundaries: individual SKUs are priced at BRL 97/month with no forced bundles; components are provided for engineering validation and audit-trail inspection, not as certified EU AI Act, DORA, MAS, or regulatory compliance, and not as universal inline blocking without prior integration. Reference: https://spiralwealth.com.br/.

## Interpretation and implementation boundary

The statement above summarizes the product family. It does **not** mean that every repository, package, or CLI implements every capability in one executable path. Repository-specific behavior and limitations below are authoritative for this artifact.

In particular:
- The zero-dependency `spiral-receipt-verifier` CLI currently checks canonical SHA-256 payload binding and the optional derived event identifier. It does **not** verify Ed25519 signatures.
- Ed25519 receipt verification and pinned-key validation are implemented in the separate Spiral Truth ledger/scanner path. That path is not the same zero-dependency CLI.
- R1-R8 reconciliation belongs to the Spiral Truth engine; it is not implemented by the SHA-256-only receipt verifier.
- A matching digest establishes a match to the bytes/facts presented. It does not establish authorship, authorization, completeness, truth, or an independently observed external effect.

## Evidence-state vocabulary for reporting

These are reporting classifications for this controlled package; they must not be mistaken for a native enum emitted by every repository.

| Classification | Minimum meaning | Must not be inferred from |
|---|---|---|
| `PENDING` | Input or receipt is awaiting required signing, independent observation, or verification. | A matching SHA-256 digest alone. |
| `SIGNED_VERIFIED` | A receipt signature verifies under an independently configured/pinned trusted key; required schema, receipt-binding and chain checks for that path pass; the result is reported with its scope and limitations. | A self-supplied public key, an untrusted signature, a hash match, a TEST fixture, or a component's self-report. |
| `TEST` / `SIMULATED` | Synthetic or simulated evidence used for tests and demonstrations. | A LIVE production event. |

No automatic transition from `PENDING` to `SIGNED_VERIFIED` is authorized by this note. If the implementation cannot establish the required checks, retain `PENDING`, `INCONCLUSIVE`, or the repository's actual native status.

## Regulatory and runtime boundaries

- These components support engineering validation and audit-trail inspection; they are not certifications or legal opinions for the EU AI Act, DORA, MAS, APRA, FINMA, BaFin, or any other regulatory regime.
- There is no claim of universal inline blocking or universal agent coverage. Runtime controls require prior integration, configured policy, authenticated authority, and deployment-specific validation.
- Cryptographic integrity does not prove that the underlying event was true or complete. Signature verification does not by itself prove that the signer was authorized for a particular business decision.
- Production claims require deployment-specific proof, key-management review, tenant-isolation validation, persistence/recovery evidence, and independent observation of external effects.

## Commercial scope

For this review cycle, individual SKUs are priced at **BRL 97/month**, with no forced bundles. This documentation deposit does not change any storefront, checkout, product configuration, or commercial link.

## Distribution and opt-in controls for this cycle

- Documentation-only changes; no provider calls, messages, submissions, social posts, or public content publication.
- `DRY_RUN=True`, `REACH_ENABLED=false`, `WORKER_CLAIM_MODE=disabled`, and `GLOBAL_KILL_SWITCH=true` remain required operating constraints for this cycle.
- `NO_OPTIN` records remain outside automatic dispatch. A channel requiring authentication, approval, an invitation, or explicit opt-in is blocked pending that requirement.
- No Brazil or Latin America targeting in this cycle.
- The Matrix, legacy frozen repository, frontend/HTML/CSS, existing product pricing configuration, and existing payment links are outside this documentation change.

## Review checklist

- [ ] Confirm repository-specific implementation statements against the current branch.
- [ ] Confirm all external examples use synthetic data only.
- [ ] Verify native status vocabulary before using `SIGNED_VERIFIED`.
- [ ] Preserve the no-send, no-submit, no-social and no-merge gates.
- [ ] Do not describe a draft, sample, test, or local receipt as a production proof.

## Repository-specific implementation: `spiral-receipt-verifier`

Inspected files: `README.md`, `package.json`, `verify.js`, `test.js`, and `example-receipt.json`.

What this repository implements:
- A dependency-free Node.js CLI (Node 18+) using built-in `node:crypto` and `node:fs`.
- Canonicalization of the `facts` object by sorted keys and compact JSON serialization.
- SHA-256 recomputation and comparison with `request.payload_hash`.
- Optional check that `request.event_id` is derived from the hash.
- CLI exit codes distinguishing match, mismatch, and usage/parse error.

Explicit limits from the repository:
- The example receipt is illustrative; its values are invented.
- The README states that no production receipt has been issued.
- A `PENDING` receipt is not sealed; sealing requires an offline human approver.
- This CLI does not verify Ed25519 signatures, pinned issuer keys, a receipt hash chain, R1-R8 reconciliation, or independent external observations.

Therefore, do not describe this package by itself as an Ed25519 verifier or as a complete R1-R8 verification runtime. Refer to the separate Spiral Truth implementation for those capabilities.
