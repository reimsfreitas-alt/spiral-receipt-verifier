# spiral-receipt-verifier

Dependency-free Node.js CLI for canonical SHA-256 receipt integrity and Ed25519 signature verification. Uses only Node built-ins (`node:crypto`, `node:fs`); no network calls and no third-party dependencies.

## States

- `PENDING`: canonical SHA-256 (and optional `event_id`) match, but no Ed25519 signature is present. This is integrity-only, not a signed proof.
- `SIGNED_VERIFIED`: canonical SHA-256 and Ed25519 signature both verify against an operator-pinned public key.
- `INVALID`: hash, event id, key id, or signature verification failed.

The public key is a trust anchor: the verifier never trusts a key embedded only in the receipt. Supply the raw 32-byte Ed25519 public key as hex, or a JSON file containing the official dossier's `public_key_hex` and `key_id`.

## Terminal examples

Illustrative fixture (expected `PENDING`; not production evidence):

```sh
node verify.js example-receipt.json
```

Production workflow (first obtain the public dossier through the official API, then save its JSON response locally as `dossier.json`; save the actual receipt response as `receipt.json`):

```sh
curl -fsS https://spiral-truth.vercel.app/api/truth/v1/dossier -o dossier.json
node verify.js --public-key dossier.json receipt.json
```

The command performs no network access itself. The API download is a separate operator action. A native `/api/truth/v1/receipts` response is accepted as returned: it contains the canonical payload under `receipt`, plus top-level `hash`, `receipt_id`, `issued_at`, and Ed25519 `signature`. The legacy `facts` + `request.payload_hash` envelope is also supported. Both signature paths use the `spiral.truth.receipt.v1.signature` domain and the same signed material (`domain`, hash, receipt id, issue timestamp).

You can also pin a raw public key directly:

```sh
node verify.js --public-key <64-hex-character-ed25519-public-key> receipt.json
```

## Canonicalization

JSON object keys are sorted recursively and whitespace is omitted before SHA-256. Array order is preserved. The verifier checks `request.event_id` when present.

## Tests

```sh
npm test
```

Tests generate an ephemeral Ed25519 keypair in memory. No private key is committed.

## Production boundary

`example-receipt.json` is illustrative and intentionally remains `PENDING`. The fixture does not represent a production transaction, a real customer, or an issued production receipt. A valid signature proves integrity and signing-key possession for the signed material; it does not prove the underlying business facts are true. This tool is not a certification, audit opinion, or legal advice.

## License

MIT. See `LICENSE`.
