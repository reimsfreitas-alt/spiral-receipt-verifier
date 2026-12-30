"use strict";
const test = require("node:test");
const assert = require("node:assert");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const vm = require("node:vm");
const { webcrypto } = require("node:crypto");
const { verify } = require("./verify");

const example = JSON.parse(fs.readFileSync(path.join(__dirname, "example-receipt.json"), "utf8"));
const clone = (o) => JSON.parse(JSON.stringify(o));

test("illustrative example: hash and event_id match", () => {
  const r = verify(example);
  assert.equal(r.ok, true);
  assert.equal(r.status, "PENDING");
  assert.equal(r.checks.length, 2);
  assert.equal(example.request.payload_hash, "sha256:2371acdc9c803e9c2a292d828c774d6a08941914a0fcd55cb920fbece63c4c3d");
});

test("changing any fact breaks the hash", () => {
  const t = clone(example); t.facts.market = "DE";
  assert.equal(verify(t).ok, false);
});

test("changing the claimed hash is detected, and key order or hash prefix do not matter", () => {
  const t = clone(example); t.request.payload_hash = "sha256:" + "0".repeat(64);
  assert.equal(verify(t).ok, false);
  const shuffled = clone(example); shuffled.facts = Object.fromEntries(Object.entries(shuffled.facts).reverse());
  assert.equal(verify(shuffled).ok, true);
  const bare = clone(example); bare.request.payload_hash = bare.request.payload_hash.replace("sha256:", "").toUpperCase();
  assert.equal(verify(bare).checks[0].ok, true);
});

test("malformed receipts are refused", () => {
  assert.equal(verify(null).ok, false);
  assert.equal(verify({}).error, "INVALID_RECEIPT");
  assert.equal(verify({ facts: {}, request: {} }).error, "INVALID_RECEIPT");
});

test("CLI exit codes: 0 match, 1 mismatch, 2 usage", () => {
  const run = (...a) => spawnSync(process.execPath, [path.join(__dirname, "verify.js"), ...a], { encoding: "utf8" });
  assert.equal(run(path.join(__dirname, "example-receipt.json")).status, 0);
  const tmp = path.join(require("node:os").tmpdir(), "bad-receipt-" + process.pid + ".json");
  const t = clone(example); t.facts.ledger_seq = 2; fs.writeFileSync(tmp, JSON.stringify(t));
  assert.equal(run(tmp).status, 1); fs.unlinkSync(tmp);
  assert.equal(run().status, 2);
  const canon = run("--canonical", path.join(__dirname, "example-receipt.json")).stdout;
  assert.ok(canon.startsWith('{"entity_hash"') && !/\s/.test(canon.replace(/"[^"]*"/g, "")));
});


const verifierHtml = fs.readFileSync(path.join(__dirname, "receipt-verifier.html"), "utf8");

test("institutional verifier exposes the offline audit controls and inspection panels", () => {
  assert.ok(verifierHtml.includes("Load Canonical Banking/Treasury Execution Sample"));
  assert.ok(verifierHtml.includes("Simulate 1-Bit Signed-Header Tamper"));
  assert.ok(verifierHtml.includes("Download Verification Attestation (.json)"));
  assert.ok(verifierHtml.includes("Canonical JCS Payload"));
  assert.ok(verifierHtml.includes("Local Offline Verification — No Outbound Network Calls During Verification"));
  assert.doesNotMatch(verifierHtml, /Zero Data Leakage/i);
  assert.ok(verifierHtml.includes("NIST FIPS 204"));
});

test("institutional verifier remains self-contained and blocks external resources", () => {
  assert.match(verifierHtml, /Content-Security-Policy[^>]*default-src 'none'/i);
  assert.doesNotMatch(verifierHtml, /<script\b[^>]*\bsrc\s*=/i);
  assert.doesNotMatch(verifierHtml, /<link\b[^>]*\bhref\s*=/i);
});

test("one-bit tamper reports independent hash and hybrid signature failures", () => {
  assert.ok(verifierHtml.includes("charCodeAt(index) ^ 1"));
  assert.ok(verifierHtml.includes("HASH MISMATCH"));
  assert.ok(verifierHtml.includes("ED25519 INVALID"));
  assert.ok(verifierHtml.includes("ML-DSA-65 INVALID"));
});

test("banking/treasury chain context is clearly marked synthetic and unanchored", () => {
  assert.ok(verifierHtml.includes("DEMONSTRATION_ONLY_NOT_EXECUTED"));
  assert.ok(verifierHtml.includes("SYNTHETIC_GENESIS_PLACEHOLDER_NOT_LEDGER_ANCHORED"));
  assert.ok(verifierHtml.includes("not part of the SPU signed body and not ledger-anchored"));
});


function loadBrowserHybridVerifier() {
  const scripts = [...verifierHtml.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/gi)].map((match) => match[1]);
  assert.equal(scripts.length, 2, "the standalone verifier must retain its embedded crypto library and application script");
  const appScript = scripts[1];
  const domBootstrap = appScript.indexOf('const $ = (id) => document.getElementById(id);');
  assert.notEqual(domBootstrap, -1, "expected the browser DOM bootstrap boundary");
  const sandbox = {
    crypto: webcrypto,
    TextEncoder,
    Uint8Array,
    ArrayBuffer,
    atob,
    console,
  };
  vm.runInNewContext(scripts[0], sandbox, { timeout: 15000, filename: "receipt-verifier-crypto.js" });
  vm.runInNewContext(
    appScript.slice(0, domBootstrap) + "\nglobalThis.__receiptVerifierTest = { canonical, checkSigned, inspectHybridReceipt };\n",
    sandbox,
    { timeout: 15000, filename: "receipt-verifier-app.js" },
  );
  return sandbox.__receiptVerifierTest;
}

test("browser verifier validates the pinned production hybrid receipt and rejects a one-byte signed-header tamper", async () => {
  const receipt = JSON.parse(fs.readFileSync(path.join(__dirname, "receipts", "spu-production-demonstration.json"), "utf8"));
  const verifier = loadBrowserHybridVerifier();

  // The receipt's digest is recomputed from canonical JCS body bytes before signatures are trusted.
  const canonicalReceiptBody = verifier.canonical(receipt.body);
  assert.equal(canonicalReceiptBody.startsWith("{"), true);
  assert.equal(canonicalReceiptBody, verifier.canonical(Object.fromEntries(Object.entries(receipt.body).reverse())));
  assert.equal(verifier.canonical({ z: 1, a: { b: 2, a: 3 } }), '{"a":{"a":3,"b":2},"z":1}');

  const accepted = await verifier.checkSigned(receipt);
  assert.equal(accepted.ok, true, accepted.why);
  assert.match(accepted.why, /Both signatures checked: Ed25519 and ML-DSA-65/);

  const independent = await verifier.inspectHybridReceipt(receipt);
  assert.equal(independent.hash.valid, true);
  assert.equal(independent.ed25519.valid, true);
  assert.equal(independent.mldsa65.valid, true);
  assert.equal(independent.key_source, "PINNED");

  // Change exactly one ASCII byte in the signed header's digest claim.
  const tampered = clone(receipt);
  tampered.body_sha256 = (tampered.body_sha256[0] === "0" ? "1" : "0") + tampered.body_sha256.slice(1);
  const rejected = await verifier.checkSigned(tampered);
  assert.equal(rejected.ok, false, "a modified signed header must never be accepted");
  const tamperedInspection = await verifier.inspectHybridReceipt(tampered);
  assert.equal(tamperedInspection.hash.valid, false);
  assert.equal(tamperedInspection.ed25519.valid, false);
  assert.equal(tamperedInspection.mldsa65.valid, false);
});
