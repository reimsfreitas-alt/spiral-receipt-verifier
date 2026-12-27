"use strict";
// A página confere provas geradas pelo código real do Spiral Ledger (chaves descartáveis).
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const html = fs.readFileSync(path.join(__dirname, "..", "verify.html"), "utf8");
const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
const f = JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures", "ledger.json"), "utf8"));
function page(keys) {
  const element = () => ({ textContent: "", value: "", className: "", appendChild() {}, addEventListener() {} });
  const ctx = vm.createContext({ crypto: globalThis.crypto, TextEncoder, TextDecoder, atob, Uint8Array, Int32Array, Uint32Array, DataView, document: { getElementById: element, createElement: element, createTextNode: element } });
  vm.runInContext(scripts[0], ctx);
  const app = scripts[1].replace(/const TRUSTED = \[[\s\S]*?\];(?=\s*let SUPPLIED = \[\];)/, "const TRUSTED = " + JSON.stringify(keys) + ";");
  if (!app.includes("const TRUSTED = " + JSON.stringify(keys))) throw new Error("could not inject fixture pins");
  vm.runInContext(app + "\nglobalThis.api = { checkProof, checkTrail, supply: (k) => { SUPPLIED = k; } };", ctx);
  return ctx.api;
}
const copy = () => JSON.parse(JSON.stringify(f.trail));

test("Ledger: trilha válida confere; adulterações e pendências são pegas", async () => {
  const api = page(f.keys);
  assert.equal((await api.checkTrail(copy())).title, "Trail holds.");
  const supplied = await (async () => { const empty = page([]); empty.supply(f.keys); return empty.checkTrail(copy()); })();
  assert.equal(supplied.title, "Trail holds with your keys.");
  assert.match(supplied.why, /supplied by you/);
  assert.equal((await api.checkProof(f.pending)).title, "Not anchored.");
  for (const change of [
    (t) => { t.proofs[1].entry.released = false; },
    (t) => { t.proofs[1].path = ["0".repeat(64)]; },
    (t) => { t.proofs[0].position = 1; },
    (t) => { t.proofs[0].batch.body.merkle_root = "0".repeat(64); },
    (t) => { t.proofs[0].receipt.body.status = "BLOCKED"; },
    (t) => { t.execution_id = "exec-other"; },
  ]) {
    const t = copy();
    change(t);
    assert.equal((await api.checkTrail(t)).ok, false);
  }
  assert.equal((await page([]).checkTrail(copy())).title, "Unknown key.");
});

test("atestado da testemunha: confere com a chave dela; adulterado é pego; ausente é dito", async () => {
  const crypto = require("node:crypto");
  const pair = crypto.generateKeyPairSync("ed25519");
  const canon = (v) => v === null || typeof v !== "object" ? JSON.stringify(v) : Array.isArray(v) ? "[" + v.map(canon).join(",") + "]" : "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
  const witness = { product: "witness", key_id: "w", public_key_hex: pair.publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex") };
  const attest = (p) => {
    const s = { batch_sha256: crypto.createHash("sha256").update(canon(p.batch)).digest("hex"), object: "batch/" + String(p.batch.body.index).padStart(12, "0"), object_sha256: "0".repeat(64), schema: "spiral.witness.attestation.v1", stored_at: "2026-12-25T00:00:00.000Z" };
    return { ...s, signature: crypto.sign(null, Buffer.from(canon(s)), pair.privateKey).toString("base64") };
  };
  const api = page(f.keys.concat(witness));
  const trail = copy();
  assert.match((await api.checkTrail(trail)).why, /not proven offline/);
  for (const p of trail.proofs) p.attestation = attest(p);
  assert.match((await api.checkTrail(trail)).why, /attests it stored every batch/);
  trail.proofs[0].attestation.stored_at = "2020-01-01T00:00:00.000Z";
  assert.equal((await api.checkTrail(trail)).ok, false);
});
