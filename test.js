"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const crypto = require("node:crypto");
const { verify, canonical, signingBytes, sha256hex } = require("./verify");
const example = JSON.parse(fs.readFileSync(path.join(__dirname, "example-receipt.json"), "utf8"));
const clone = (o) => JSON.parse(JSON.stringify(o));
const keypair = crypto.generateKeyPairSync("ed25519");
const publicDer = keypair.publicKey.export({ format: "der", type: "spki" });
const publicHex = publicDer.subarray(publicDer.length - 32).toString("hex");
const signedReceipt = () => {
  const r = clone(example);
  r.receipt_id = "rcpt_test_ed25519";
  r.issued_at = "2026-12-20T00:00:00.000Z";
  r.signature = { alg: "ed25519", key_id: "test-key-1", value: "" };
  r.signature.value = crypto.sign(null, signingBytes(r), keypair.privateKey).toString("base64url");
  return r;
};

test("illustrative fixture is PENDING: canonical hash and event_id match", () => {
  const r = verify(example);
  assert.equal(r.ok, true);
  assert.equal(r.status, "PENDING");
  assert.equal(r.checks.length, 2);
  assert.equal(example.request.payload_hash, "sha256:2371acdc9c803e9c2a292d828c774d6a08941914a0fcd55cb920fbece63c4c3d");
});

test("valid SHA-256 + Ed25519 receipt is SIGNED_VERIFIED", () => {
  const r = verify(signedReceipt(), { key: crypto.createPublicKey({key:Buffer.concat([Buffer.from("302a300506032b6570032100","hex"),Buffer.from(publicHex,"hex")]),format:"der",type:"spki"}), keyId:"test-key-1" });
  assert.equal(r.ok, true);
  assert.equal(r.status, "SIGNED_VERIFIED");
});

test("native SPIRAL TRUTH API envelope verifies with the dossier-pinned Ed25519 key", () => {
  const receiptId = "rcpt_production_shape_test";
  const issuedAt = "2026-12-20T00:00:00.000Z";
  const payload = { receipt_id: receiptId, status: "VERIFIED", issued_at: issuedAt, verdict: { authorized_vs_claimed: "MATCH" } };
  const hash = "sha256:" + sha256hex(canonical(payload));
  const envelope = { receipt_id: receiptId, issued_at: issuedAt, hash, receipt: payload, signature: { alg: "ed25519", key_id: "test-key-1", value: "" } };
  envelope.signature.value = crypto.sign(null, signingBytes(envelope), keypair.privateKey).toString("base64url");
  const pinned = { key: crypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(publicHex, "hex")]), format: "der", type: "spki" }), keyId: "test-key-1" };
  assert.equal(verify(envelope, pinned).status, "SIGNED_VERIFIED");
  const tampered = clone(envelope); tampered.receipt.verdict.authorized_vs_claimed = "MISMATCH";
  assert.equal(verify(tampered, pinned).error, "HASH_MISMATCH");
});

test("one-byte payload tampering fails SHA-256 before signature verification", () => {
  const r = signedReceipt(); r.facts.market = "T";
  const out = verify(r, { key: keypair.publicKey, keyId: "test-key-1" });
  assert.equal(out.ok, false);
  assert.equal(out.error, "HASH_MISMATCH");
});

test("tampered signature and wrong public key fail Ed25519", () => {
  const r = signedReceipt();
  const wrong = crypto.generateKeyPairSync("ed25519").publicKey;
  assert.equal(verify(r, { key: wrong, keyId: "test-key-1" }).error, "SIGNATURE_INVALID");
  const altered = clone(r);
  const b = Buffer.from(altered.signature.value, "base64url"); b[0] ^= 1; altered.signature.value = b.toString("base64url");
  assert.equal(verify(altered, { key: keypair.publicKey, keyId: "test-key-1" }).error, "SIGNATURE_INVALID");
});

test("JSON key ordering is invariant for canonical SHA-256", () => {
  const shuffled = clone(example);
  shuffled.facts = Object.fromEntries(Object.entries(shuffled.facts).reverse());
  assert.equal(canonical(shuffled.facts), canonical(example.facts));
  assert.equal(verify(shuffled).ok, true);
});

test("malformed receipts are refused", () => {
  assert.equal(verify(null).ok, false);
  assert.equal(verify({}).error, "INVALID_RECEIPT");
  assert.equal(verify({ facts: {}, request: {} }).error, "INVALID_RECEIPT");
});

test("CLI accepts an explicit pinned key and distinguishes PENDING", () => {
  const run = (...a) => spawnSync(process.execPath, [path.join(__dirname, "verify.js"), ...a], { encoding: "utf8" });
  const pending = run(path.join(__dirname, "example-receipt.json"));
  assert.equal(pending.status, 0);
  assert.match(pending.stdout, /PENDING/);
  assert.equal(run().status, 2);
});
