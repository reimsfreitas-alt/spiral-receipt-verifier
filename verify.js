#!/usr/bin/env node
"use strict";
// Standalone receipt verifier. No dependencies, no network.
// Recomputes SHA-256 over the canonical form of `facts` (keys sorted, no whitespace) and compares it with
// `request.payload_hash`. If `request.event_id` is present it also checks that it is "eng_" + the first 32 hex
// characters of that hash. This proves the hash matches the facts; it does NOT prove the receipt is sealed.
//
// Usage:
//   node verify.js receipt.json          verify a receipt file
//   cat receipt.json | node verify.js -  verify from stdin
//   node verify.js --canonical receipt.json   print the canonical facts string only
// Exit codes: 0 = hash matches, 1 = mismatch, 2 = usage or parse error.
const crypto = require("node:crypto");
const fs = require("node:fs");

const canonical = (v) => v === null || typeof v !== "object" ? JSON.stringify(v)
  : Array.isArray(v) ? "[" + v.map(canonical).join(",") + "]"
    : "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
const sha256hex = (s) => crypto.createHash("sha256").update(s, "utf8").digest("hex");
const strip = (h) => String(h || "").trim().toLowerCase().replace(/^sha256:/, "");

function verify(receipt) {
  const bad = (reason) => ({ ok: false, error: "INVALID_RECEIPT", reason });
  if (!receipt || typeof receipt !== "object") return bad("receipt is not an object");
  if (!receipt.facts || typeof receipt.facts !== "object" || Array.isArray(receipt.facts)) return bad("facts is missing");
  if (!receipt.request || typeof receipt.request !== "object" || !receipt.request.payload_hash) return bad("request.payload_hash is missing");
  const canon = canonical(receipt.facts);
  const computed = sha256hex(canon);
  const claimed = strip(receipt.request.payload_hash);
  const checks = [{ name: "payload_hash matches canonical facts", ok: computed === claimed, claimed: "sha256:" + claimed, computed: "sha256:" + computed }];
  if (receipt.request.event_id !== undefined) {
    const want = "eng_" + computed.slice(0, 32);
    checks.push({ name: "event_id derives from the hash", ok: receipt.request.event_id === want, claimed: receipt.request.event_id, computed: want });
  }
  return { ok: checks.every((c) => c.ok), status: receipt.status || null, seal_version: receipt.seal_version || null, checks, canonical: canon };
}

// Recibo de compra da Spiral (selo spiral-proof v1/v2). Chave pública lida de /spiral-proof/key em 25/12/2026.
const PROOF_KEYS = [{ key_id: "k_3327ca70410db3c7", public_key_b64: "SiWG3/wjal36MEp1rqWIAb5MKFK7P+EVu1AD5WNlYn4=" }];
const proofSealInput = (p) => {
  const v2 = Number(p.seal_version) === 2;
  const a = [v2 ? "spiral-proof/v2" : "spiral-proof/v1", Number(p.seq), p.event_id, p.product, p.kind, p.actor_hash, p.payload_hash, new Date(p.occurred_at).toISOString(), new Date(p.sealed_at).toISOString(), p.prev_hash];
  if (v2) a.push(p.proof_id, p.label, p.summary ?? null, p.key_id);
  return JSON.stringify(a);
};
// Recibo de compra: hash do selo e assinatura Ed25519 com chave fixada.
function verifyPurchase(receipt, keys = PROOF_KEYS) {
  const p = receipt.proof || {};
  const computed = sha256hex(proofSealInput(p));
  const known = keys.find((k) => k.key_id === p.key_id);
  let signed = false;
  if (known) {
    const key = crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(known.public_key_b64, "base64").toString("base64url") }, format: "jwk" });
    signed = crypto.verify(null, Buffer.from(String(p.hash)), key, Buffer.from(String(p.signature).replace(/^ed25519:/, ""), "base64"));
  }
  const checks = [{ name: "hash matches the sealed fields", ok: computed === strip(p.hash), claimed: String(p.hash), computed: "sha256:" + computed },
    { name: "signature by a pinned Spiral key", ok: signed, claimed: String(p.key_id), computed: known ? known.key_id : "no pinned key" }];
  return { ok: checks.every((c) => c.ok), checks };
}

function main(argv) {
  const args = argv.slice(2);
  const onlyCanon = args.includes("--canonical");
  const file = args.filter((a) => a !== "--canonical")[0];
  if (!file) { console.error("usage: node verify.js [--canonical] <receipt.json | ->"); return 2; }
  let receipt;
  try { receipt = JSON.parse(fs.readFileSync(file === "-" ? 0 : file, "utf8")); } catch (e) { console.error("cannot read or parse JSON: " + e.message); return 2; }
  if (receipt && receipt.schema === "spiral.proof.receipt.v1") {
    let got;
    try { got = verifyPurchase(receipt); } catch (e) { console.error("INVALID_RECEIPT: " + e.message); return 2; }
    for (const c of got.checks) console.log((c.ok ? "OK       " : "MISMATCH ") + c.name);
    console.log(got.ok ? "\nRESULT: signed and intact." : "\nRESULT: MISMATCH.");
    return got.ok ? 0 : 1;
  }
  const out = verify(receipt);
  if (out.error) { console.error(out.error + ": " + out.reason); return 2; }
  if (onlyCanon) { process.stdout.write(out.canonical); return 0; }
  for (const c of out.checks) console.log((c.ok ? "OK       " : "MISMATCH ") + c.name + "\n  claimed:  " + c.claimed + "\n  computed: " + c.computed);
  console.log(out.ok ? "\nRESULT: hash matches the facts." : "\nRESULT: MISMATCH.");
  if (out.status === "PENDING") console.log("Note: status is PENDING (not sealed). A matching hash does not make this a sealed proof.");
  return out.ok ? 0 : 1;
}

if (require.main === module) process.exitCode = main(process.argv);
module.exports = { verify, verifyPurchase, canonical, sha256hex };
