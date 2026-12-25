# spiral-receipt-verifier

A tiny, dependency-free verifier for the receipt format described in
[What a fail-closed evidence pipeline for AI agents looks like](https://spiral-assurance.vercel.app/en/architecture?ref=show-hn).

It recomputes SHA-256 over the canonical form of a receipt's `facts` (keys sorted, no whitespace) and compares it with `request.payload_hash`. If `request.event_id` is present, it also checks that it is `eng_` plus the first 32 hex characters of that hash.

## Try to break it

![The check catching a changed receipt](docs/caught.png)

```
node tamper.js
```

Or download `verify.html`, open it in a browser and press a button or change one character. It runs offline.

The companion piece, a fail-closed gate for agent tool calls: [spiral-failclosed](https://github.com/reimsfreitas-alt/spiral-failclosed).

## Honest status

- `example-receipt.json` is **illustrative**. All values are invented.
- **No production receipt has been issued yet.** The pipeline is running, but no real purchase has passed through it.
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

`verify.html` also accepts `spiral.signed-receipt.v1` receipts: paste the whole response or the `signed_receipt` object. It recomputes the body hash and checks the Ed25519 signature against the keys pinned in the page (listed in `trusted-keys.json`). A key that is not pinned is reported as unknown, never as valid. The signature shows which key sealed the receipt and that nothing changed since; it does not show that the input data was true, and Ed25519 alone is not post-quantum. Receipts that also carry an ML-DSA-65 signature (Truth, SPU, and Compress or Energy once enabled) have both checked. Until the post-quantum public key of a product is pinned here, such a receipt is reported as unknown unless you supply the key yourself, and the result then says so.
