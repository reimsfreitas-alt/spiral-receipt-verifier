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
  vm.runInContext(scripts[1].replace("const TRUSTED = [];", "const TRUSTED = " + JSON.stringify(keys) + ";") + "\nglobalThis.api = { checkProof, checkTrail, supply: (k) => { SUPPLIED = k; } };", ctx);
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
