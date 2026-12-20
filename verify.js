#!/usr/bin/env node
"use strict";
// Dependency-free verifier for canonical Spiral receipts. No network access.
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const RECEIPT_DOMAIN = "spiral.truth.receipt.v1.signature";
const canonical = (v) => v === null || typeof v !== "object" ? JSON.stringify(v)
  : Array.isArray(v) ? "[" + v.map(canonical).join(",") + "]"
    : "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
const sha256hex = (s) => crypto.createHash("sha256").update(s, "utf8").digest("hex");
const strip = (h) => String(h || "").trim().toLowerCase().replace(/^sha256:/, "");
const rawEd25519PublicKey = (hex) => {
  const raw = Buffer.from(String(hex || "").replace(/^0x/i, ""), "hex");
  if (raw.length !== 32) throw new Error("public key must be 32-byte Ed25519 hex");
  // RFC 8410 SubjectPublicKeyInfo prefix for Ed25519.
  return crypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]), format: "der", type: "spki" });
};
const signingBytes = (receipt) => Buffer.from([
  RECEIPT_DOMAIN,
  receipt.hash || receipt.request.payload_hash,
  receipt.receipt_id,
  receipt.issued_at
].join("\n"), "utf8");

function loadPinnedKey(value) {
  if (!value) return null;
  let text = String(value);
  if (fs.existsSync(text)) text = fs.readFileSync(path.resolve(text), "utf8").trim();
  if (text.startsWith("{")) {
    const dossier = JSON.parse(text);
    if (dossier.public_key_hex) return { key: rawEd25519PublicKey(dossier.public_key_hex), keyId: dossier.key_id || dossier.signature?.key_id || null };
    if (dossier.signature?.public_key_hex) return { key: rawEd25519PublicKey(dossier.signature.public_key_hex), keyId: dossier.signature.key_id || null };
  }
  return { key: rawEd25519PublicKey(text), keyId: null };
}

function verify(receipt, pinnedKey = null) {
  const bad = (reason, checks = []) => ({ ok: false, status: "INVALID", error: "INVALID_RECEIPT", reason, checks });
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) return bad("receipt is not an object");
  const productionEnvelope = receipt.receipt && typeof receipt.receipt === "object" && !Array.isArray(receipt.receipt) && typeof receipt.hash === "string";
  const payload = productionEnvelope ? receipt.receipt : receipt.facts;
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return bad("canonical receipt payload is missing");
  if (!productionEnvelope && (!receipt.request || typeof receipt.request !== "object" || !receipt.request.payload_hash)) return bad("request.payload_hash is missing");
  const canon = canonical(payload);
  const computed = sha256hex(canon);
  const claimed = strip(productionEnvelope ? receipt.hash : receipt.request.payload_hash);
  const checks = [{ name: "payload_hash matches canonical facts", ok: computed === claimed, claimed: "sha256:" + claimed, computed: "sha256:" + computed }];
  if (!productionEnvelope && receipt.request.event_id !== undefined) {
    const want = "eng_" + computed.slice(0, 32);
    checks.push({ name: "event_id derives from the hash", ok: receipt.request.event_id === want, claimed: receipt.request.event_id, computed: want });
  }
  if (!checks.every((c) => c.ok)) return { ok: false, status: "INVALID", error: "HASH_MISMATCH", checks, canonical: canon };
  const signature = receipt.signature || receipt.seal?.signature || null;
  if (!signature) return { ok: true, status: "PENDING", checks, canonical: canon, note: "Hash is valid; no Ed25519 signature is present." };
  if (!pinnedKey) return { ok: false, status: "INVALID", error: "PUBLIC_KEY_REQUIRED", checks, canonical: canon };
  if (signature.alg !== "ed25519" || typeof signature.value !== "string" || typeof signature.key_id !== "string") {
    return { ok: false, status: "INVALID", error: "SIGNATURE_INVALID", checks, canonical: canon };
  }
  if (pinnedKey.keyId && signature.key_id !== pinnedKey.keyId) {
    return { ok: false, status: "INVALID", error: "KEY_ID_MISMATCH", checks, canonical: canon };
  }
  if (typeof receipt.receipt_id !== "string" || typeof receipt.issued_at !== "string") {
    return { ok: false, status: "INVALID", error: "SIGNED_FIELDS_MISSING", checks, canonical: canon };
  }
  let signatureOk = false;
  try {
    signatureOk = crypto.verify(null, signingBytes(receipt), pinnedKey.key, Buffer.from(signature.value, "base64url"));
  } catch { signatureOk = false; }
  checks.push({ name: "Ed25519 signature verifies against pinned public key", ok: signatureOk, key_id: signature.key_id });
  return signatureOk
    ? { ok: true, status: "SIGNED_VERIFIED", checks, canonical: canon }
    : { ok: false, status: "INVALID", error: "SIGNATURE_INVALID", checks, canonical: canon };
}

function main(argv) {
  const args = argv.slice(2);
  const onlyCanon = args.includes("--canonical");
  const keyIndex = args.indexOf("--public-key");
  let keyArg = null;
  if (keyIndex >= 0) { keyArg = args[keyIndex + 1]; if (!keyArg) { console.error("--public-key requires a key hex or dossier JSON file"); return 2; } }
  const file = args.filter((a, i) => a !== "--canonical" && !(keyIndex >= 0 && (i === keyIndex || i === keyIndex + 1)))[0];
  if (!file) { console.error("usage: node verify.js [--public-key <raw-ed25519-hex|dossier.json>] <receipt.json|->"); return 2; }
  let receipt;
  try { receipt = JSON.parse(fs.readFileSync(file === "-" ? 0 : file, "utf8")); }
  catch (e) { console.error("cannot read or parse JSON: " + e.message); return 2; }
  let pinnedKey = null;
  try { pinnedKey = loadPinnedKey(keyArg); }
  catch (e) { console.error("invalid public key: " + e.message); return 2; }
  const out = verify(receipt, pinnedKey);
  if (onlyCanon) { process.stdout.write(out.canonical || ""); return out.error ? 1 : 0; }
  for (const c of out.checks || []) console.log((c.ok ? "OK       " : "MISMATCH ") + c.name);
  if (out.error) { console.error("RESULT: " + out.error); return out.error === "HASH_MISMATCH" || out.error === "SIGNATURE_INVALID" || out.error === "KEY_ID_MISMATCH" ? 1 : 2; }
  console.log("RESULT: " + out.status);
  if (out.status === "PENDING") console.log("Hash valid; this receipt has no Ed25519 seal and is not signed proof.");
  return 0;
}
if (require.main === module) process.exitCode = main(process.argv);
module.exports = { verify, canonical, sha256hex, rawEd25519PublicKey, signingBytes, RECEIPT_DOMAIN };
