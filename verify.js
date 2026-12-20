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

function main(argv) {
  const args = argv.slice(2);
  const onlyCanon = args.includes("--canonical");
  const file = args.filter((a) => a !== "--canonical")[0];
  if (!file) { console.error("usage: node verify.js [--canonical] <receipt.json | ->"); return 2; }
  let receipt;
  try { receipt = JSON.parse(fs.readFileSync(file === "-" ? 0 : file, "utf8")); } catch (e) { console.error("cannot read or parse JSON: " + e.message); return 2; }
  const out = verify(receipt);
  if (out.error) { console.error(out.error + ": " + out.reason); return 2; }
  if (onlyCanon) { process.stdout.write(out.canonical); return 0; }
  for (const c of out.checks) console.log((c.ok ? "OK       " : "MISMATCH ") + c.name + "\n  claimed:  " + c.claimed + "\n  computed: " + c.computed);
  console.log(out.ok ? "\nRESULT: hash matches the facts." : "\nRESULT: MISMATCH.");
  if (out.status === "PENDING") console.log("Note: status is PENDING (not sealed). A matching hash does not make this a sealed proof.");
  return out.ok ? 0 : 1;
}

if (require.main === module) process.exitCode = main(process.argv);
module.exports = { verify, canonical, sha256hex };
