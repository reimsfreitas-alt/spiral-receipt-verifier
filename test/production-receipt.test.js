"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const html = fs.readFileSync(path.join(__dirname, "..", "verify.html"), "utf8");
const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
const receipt = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "receipts", "spu-production-demonstration.json"), "utf8"));
const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "trusted-keys.json"), "utf8"));

function page() {
  const element = () => ({ textContent: "", value: "", className: "", appendChild() {}, addEventListener() {} });
  const ctx = vm.createContext({
    crypto: globalThis.crypto, TextEncoder, TextDecoder, atob,
    Uint8Array, Int32Array, Uint32Array, DataView,
    document: { getElementById: element, createElement: element, createTextNode: element }
  });
  vm.runInContext(scripts[0], ctx);
  vm.runInContext(scripts[1] + "\nglobalThis.api = { checkSigned, inspectHybridReceipt, keys: TRUSTED };", ctx);
  return ctx.api;
}

test("production SPU demonstration receipt verifies offline with both pinned signatures", async () => {
  assert.equal(receipt.schema, "spiral.signed-receipt.v1");
  assert.equal(receipt.product, "spu");
  assert.equal(receipt.body.type, "DEMONSTRATION");
  assert.equal(receipt.body.demo, true);
  assert.match(receipt.body.notice, /Not a transaction, payment, measurement, SPU issuance or customer record/);
  const api = page();
  const result = await api.checkSigned(receipt);
  assert.equal(result.ok, true, result.why);
  assert.equal(result.title, "Signed and intact.");
  assert.match(result.why, /Both signatures checked: Ed25519 and ML-DSA-65/);
  assert.match(result.why, /pinned Spiral spu key/i);
  const pinned = api.keys.find((key) => key.product === "spu");
  assert.equal(pinned.key_id, receipt.key_id);
  assert.equal(pinned.pq_key_id, receipt.pq_key_id);
});

test("production demonstration rejects signature stripping, signature tampering and body tampering", async () => {
  const api = page();
  const { pq_signature, ...stripped } = receipt;
  assert.equal((await api.checkSigned(stripped)).ok, false);
  const badEd = { ...receipt, signature: (receipt.signature[0] === "A" ? "B" : "A") + receipt.signature.slice(1) };
  assert.equal((await api.checkSigned(badEd)).ok, false);
  const badPq = { ...receipt, pq_signature: (pq_signature[0] === "A" ? "B" : "A") + pq_signature.slice(1) };
  assert.equal((await api.checkSigned(badPq)).ok, false);
  const badBody = { ...receipt, body: { ...receipt.body, type: "REAL" } };
  assert.equal((await api.checkSigned(badBody)).ok, false);
});

test("pins are explicit and do not overstate unconfigured PQC products", () => {
  const products = manifest.products;
  assert.ok(products.truth.key_id.startsWith("ed25519:"));
  assert.ok(products.truth.pq_key_id.startsWith("ml-dsa-65:"));
  assert.ok(products.spu.pq_key_id.startsWith("ml-dsa-65:"));
  assert.equal(products.compress.pq_key_id, undefined);
  assert.equal(products.energy.pq_key_id, undefined);
  assert.match(html, /<tr><th>Truth<\/th><td>pinned<\/td><td>pinned<\/td><\/tr>/);
  assert.match(html, /<tr><th>SPU Protocol<\/th><td>pinned<\/td><td>pinned<\/td><\/tr>/);
  assert.match(html, /<tr><th>Compress<\/th><td>pinned<\/td><td>not pinned<\/td><\/tr>/);
  assert.match(html, /<tr><th>Exergy Cut<\/th><td>pinned<\/td><td>not pinned<\/td><\/tr>/);
  assert.match(html, /ML-DSA-65 · NIST FIPS 204/);
  assert.doesNotMatch(html, /NIST-certified|certified by NIST/i);
});


test("one-bit digest tamper independently invalidates SHA-256, Ed25519 and ML-DSA-65", async () => {
  const api = page();
  const intact = await api.inspectHybridReceipt(receipt);
  assert.equal(intact.hash.valid, true);
  assert.equal(intact.ed25519.valid, true);
  assert.equal(intact.mldsa65.valid, true);

  const tampered = JSON.parse(JSON.stringify(receipt));
  const position = tampered.body_sha256.search(/[13579bdf]/);
  assert.notEqual(position, -1);
  const original = tampered.body_sha256;
  tampered.body_sha256 = original.slice(0, position)
    + String.fromCharCode(original.charCodeAt(position) ^ 1)
    + original.slice(position + 1);

  const result = await api.inspectHybridReceipt(tampered);
  assert.equal(result.hash.valid, false);
  assert.equal(result.ed25519.valid, false);
  assert.equal(result.mldsa65.valid, false);
});

test("banking/treasury context is visibly untrusted and excluded from signed verification", () => {
  assert.ok(html.includes("SYNTHETIC ILLUSTRATIVE PAYLOAD (NON-EXECUTED / UNANCHORED DEMO)"));
  assert.ok(html.includes("scenario_context_authenticated: false"));
  assert.ok(html.includes("The SPU signatures authenticate only the SPU demonstration receipt, never this banking/treasury illustration."));
});
