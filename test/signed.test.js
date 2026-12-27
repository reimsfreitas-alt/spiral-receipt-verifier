"use strict";
// Roda o JavaScript da própria página (verify.html) contra recibos gerados pelo código real do SPU e do Truth.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const html = fs.readFileSync(path.join(__dirname, "..", "verify.html"), "utf8");
const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
const fixture = (n) => JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures", n + ".json"), "utf8"));

function page(keys) {
  const element = () => ({ textContent: "", value: "", className: "", appendChild() {}, addEventListener() {} });
  const ctx = vm.createContext({ crypto: globalThis.crypto, TextEncoder, TextDecoder, atob, Uint8Array, Int32Array, Uint32Array, DataView, document: { getElementById: element, createElement: element, createTextNode: element } });
  vm.runInContext(scripts[0], ctx);
  const app = scripts[1].replace(/const TRUSTED = \[[\s\S]*?\];(?=\s*let SUPPLIED = \[\];)/, "const TRUSTED = " + JSON.stringify(keys) + ";");
  if (!app.includes("const TRUSTED = " + JSON.stringify(keys))) throw new Error("could not inject fixture pins");
  vm.runInContext(app + "\nglobalThis.api = { checkSigned, checkTruth, checkProof, checkTrail };", ctx);
  return ctx.api;
}
const flip = (s) => (s[0] === "A" ? "B" : "A") + s.slice(1);

test("SPU: válido com duas assinaturas e só com Ed25519; adulterações são pegas", async () => {
  const f = fixture("spu"), api = page([f.key]);
  assert.match((await api.checkSigned(f.hybrid)).why, /Ed25519 and ML-DSA-65/);
  assert.equal((await api.checkSigned(f.plain)).ok, true);
  const { pq_signature, ...stripped } = f.hybrid;
  for (const bad of [stripped, { ...f.hybrid, pq_signature: flip(pq_signature) }, { ...f.hybrid, signature: flip(f.hybrid.signature) }, { ...f.hybrid, body: { a: 2 } }]) {
    assert.equal((await api.checkSigned(bad)).ok, false);
  }
  assert.equal((await page([]).checkSigned(f.hybrid)).title, "Unknown key.");
});
test("Truth: válido com duas assinaturas e só com Ed25519; adulterações são pegas", async () => {
  const f = fixture("truth"), api = page([f.key]);
  assert.match((await api.checkTruth(f.hybrid)).why, /Ed25519 and ML-DSA-65/);
  assert.equal((await api.checkTruth(f.plain)).ok, true);
  const { signature_pq, ...stripped } = f.hybrid;
  const badEd = { ...f.hybrid, signature_ed25519: { ...f.hybrid.signature_ed25519, value: flip(f.hybrid.signature_ed25519.value) } };
  for (const bad of [stripped, badEd, { ...f.hybrid, signature_pq: { ...signature_pq, value: flip(signature_pq.value) } }, { ...f.hybrid, status: "SUPPORTED" }]) {
    assert.equal((await api.checkTruth(bad)).ok, false);
  }
  assert.equal((await page([]).checkTruth(f.hybrid)).title, "Unknown key.");
});
for (const product of ["compress", "energy"]) {
  test(product + ": híbrido do código do produto confere; adulteração e chave não fixada são pegas", async () => {
    const f = fixture(product), api = page([f.key]);
    assert.match((await api.checkSigned(f.hybrid)).why, /pinned Spiral .* Ed25519 and ML-DSA-65/);
    assert.equal((await api.checkSigned(f.plain)).ok, true);
    const { pq_signature, ...stripped } = f.hybrid;
    for (const bad of [stripped, { ...f.hybrid, pq_signature: flip(pq_signature) }, { ...f.hybrid, body: { a: 2 } }]) assert.equal((await api.checkSigned(bad)).ok, false);
    // Hoje a página fixa só a parte Ed25519: o híbrido fica "desconhecido" até a chave pós-quântica ser fixada.
    const { pq_key_id, pq_public_key_hex, ...edOnly } = f.key;
    assert.equal((await page([edOnly]).checkSigned(f.hybrid)).title, "Unknown key.");
  });
}
