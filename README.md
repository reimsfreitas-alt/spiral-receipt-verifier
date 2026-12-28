# spiral-receipt-verifier

A tiny, dependency-free verifier for the receipt format described in
[What a fail-closed evidence pipeline for AI agents looks like](https://spiral-assurance.vercel.app/en/architecture?ref=show-hn).

It recomputes SHA-256 over the canonical form of a receipt's `facts` (keys sorted, no whitespace) and compares it with `request.payload_hash`. If `request.event_id` is present, it also checks that it is `eng_` plus the first 32 hex characters of that hash.

## Try to break it

![The check catching a changed receipt](docs/caught.png)

```
node tamper.js
```

Or download `receipt-verifier.html` (the `verify.html` alias is retained), open it in a browser and load the canonical banking/treasury demonstration. The page embeds its verification code and pinned public keys; the browser makes no network calls. The banking/treasury context and chain fields are synthetic and are not represented as a real transaction or anchored ledger proof.

The companion piece, a fail-closed gate for agent tool calls: [spiral-failclosed](https://github.com/reimsfreitas-alt/spiral-failclosed).

## Honest status

- `example-receipt.json` remains a **synthetic hash-only example**.
- receipts/spu-production-demonstration.json is a receipt returned by the SPU production signing endpoint and verified with the two pinned production public keys. Its signed body is explicitly DEMONSTRATION; it is not a transaction, payment, measurement, SPU issuance or customer record.
- No real commercial SPU/Truth operation is asserted by this receipt. The Truth business-intake chain remains separate from this demonstration.
- A matching hash only shows that the hash fits the facts. A `PENDING` receipt is not a sealed proof: sealing is done offline by a human approver.
- This is not a certification, an audit opinion or legal advice.

## Use

Node 18+ is enough. No install step.

```
node verify.js example-receipt.json
node verify.js --canonical example-receipt.json     # prints the canonical facts string
cat example-receipt.json | node verify.js -
```

Exit codes: `0` hash matches, `1` mismatch, `2` usage or parse error.

## Check it by hand, without this tool

```
node verify.js --canonical example-receipt.json | sha256sum
```

Compare the output with `request.payload_hash` (without the `sha256:` prefix). Any SHA-256 tool works on the canonical string.

## Tests

```
node --test
```

## License

MIT. See `LICENSE`.

## Signed Spiral receipts

`verify.html` also accepts `spiral.signed-receipt.v1` receipts: paste the whole response or the `signed_receipt` object. It recomputes the body hash and checks the Ed25519 signature against the keys pinned in the page (listed in `trusted-keys.json`). A key that is not pinned is reported as unknown, never as valid. The signature shows which key sealed the receipt and that nothing changed since; it does not show that the input data was true, and Ed25519 alone is not post-quantum. Current live pins: Truth and SPU Protocol have both public keys pinned; Compress and Exergy Cut have Ed25519 pinned and ML-DSA-65 not pinned. A key that is not pinned is never silently trusted. The included SPU receipt is checked entirely in this browser; the verifier page itself sends no network request.
