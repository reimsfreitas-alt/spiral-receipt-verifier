# Spiral Receipt Verifier

**An offline, fail-closed verifier for Spiral cryptographic receipts.** It independently inspects canonical payload integrity and supported signature envelopes against public keys pinned in the verifier. The browser verifier is self-contained: its verification code and trust pins are embedded in the page, and the page does not make network requests.

> **Current repository state — 29 December 2026.** The default branch contains the institutional offline verifier and a signed SPU demonstration receipt. The browser presentation refresh is available in [PR #10](https://github.com/reimsfreitas-alt/spiral-receipt-verifier/pull/10); it is not yet merged into `main`.

## What is implemented

- **Offline browser verification:** open `receipt-verifier.html` (or its byte-identical `verify.html` alias) locally. The page has no external scripts, stylesheets, or network dependencies.
- **Canonical payload integrity:** recompute SHA-256 over canonical receipt content and compare it with the receipt's digest claim.
- **Hybrid signature inspection in the browser:** the institutional verifier independently checks Ed25519 and ML-DSA-65 signatures for the included SPU demonstration artifact.
- **Pinned-key trust model:** product/key identifiers are checked against public keys embedded in the verifier. Unknown keys are not silently accepted.
- **Tamper demonstration:** the UI flips one bit in the signed header's `body_sha256` digest claim; the payload body itself is not altered. Hash and signature checks are expected to fail independently.
- **Attestation export:** the browser interface can download a JSON verification attestation for the local inspection.

The standalone Node.js utility in `verify.js` remains a **narrower SHA-256 / event-id verifier** for the legacy `facts` / `request.payload_hash` receipt shape and the supported `spiral-proof` purchase seal. Do not infer that the Node CLI implements the browser page's full ML-DSA-65 hybrid verification path.

## Current demonstration and evidence boundary

The file `receipts/spu-production-demonstration.json` is a receipt returned by the SPU production signing endpoint. Its signed body is explicitly marked as a **demonstration** and is verified against the two pinned SPU public keys. It is not a customer transaction, payment, measurement, SPU issuance, commercial delivery, or customer record.

The banking/treasury scenario shown in the browser is **synthetic, illustrative, non-executed, unsigned context and not ledger-anchored**. Its chain placeholders are not evidence of an actual settlement or anchored ledger event. The synthetic `example-receipt.json` remains a hash-only `PENDING` fixture.

A successful hash or signature check establishes only that the inspected bytes match the relevant digest and/or a signature from a pinned key. It does **not** establish that the source facts are true, that a transaction occurred, that an external ledger anchor exists, or that a regulator or auditor has approved the artifact.

## Public-key coverage currently documented

| Product | Ed25519 | ML-DSA-65 |
|---|---|---|
| Truth | Pinned | Pinned |
| SPU Protocol | Pinned | Pinned |
| Compress | Pinned | Not pinned |
| Exergy Cut | Pinned | Not pinned |

“Pinned” means the public key is embedded in the verifier and available to its local verification path. It is not a certification, external trust-list validation, or proof that the key remains operationally authorized. A product without a pinned ML-DSA-65 key must not be described as having a verified hybrid signature.

The post-quantum algorithm referenced here is ML-DSA-65 under **NIST FIPS 204**. Do not characterize the overall system as invulnerable or as having completed an independent security audit. The implementation is intended to be resistant to known quantum attacks, according to NIST FIPS 203/204/205, with audit pending.

## Run the Node.js verifier

Node.js 18 or later is required; the CLI has no package-install step.

```sh
node verify.js example-receipt.json
node verify.js --canonical example-receipt.json
cat example-receipt.json | node verify.js -
node --test
```

Exit codes for the legacy hash verifier: `0` = matching hash and applicable event-id checks; `1` = mismatch; `2` = usage, input, or parse error.

For the browser workflow, download or clone the repository and open `receipt-verifier.html` directly in a modern browser. Load the canonical demonstration, inspect each cryptographic result, run the signed-header tamper simulation, and optionally export the local attestation. Verification is intended to remain local.

## Repository layout

- `receipt-verifier.html`, `verify.html` — standalone offline browser verifier and alias.
- `verify.js` — dependency-free Node.js hash/event-id and supported Spiral Proof seal verifier.
- `trusted-keys.json` — documented public-key pins.
- `receipts/spu-production-demonstration.json` — signed SPU demonstration artifact.
- `example-receipt.json` — synthetic hash-only `PENDING` example.
- `test/`, `test.js` — Node.js regression tests.

## Status and limitations

- The latest merged implementation release is [PR #9](https://github.com/reimsfreitas-alt/spiral-receipt-verifier/pull/9).
- The English-language institutional presentation refresh is [PR #10](https://github.com/reimsfreitas-alt/spiral-receipt-verifier/pull/10), open as of 29 December 2026. The PR states local validation was blocked by zero free space on the SentinelX host; it must not be represented as CI-validated or merged on that basis.
- The browser's no-network claim applies to the self-contained verifier page. It does not mean every separate repository workflow, build, hosting provider, or user environment is air-gapped.
- This project is not a certification, independent audit opinion, legal opinion, or guarantee of business-data truth.

## Companion project

[Spiral Fail-Closed](https://github.com/reimsfreitas-alt/spiral-failclosed) — a separate fail-closed gate for agent tool calls.

## License

MIT. See [LICENSE](LICENSE).
