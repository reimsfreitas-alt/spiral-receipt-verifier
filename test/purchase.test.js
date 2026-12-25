"use strict";
// Recibo de compra gerado pelo serviço de prova num teste (chave descartável, dados inventados).
const test = require("node:test");
const assert = require("node:assert/strict");
const { verifyPurchase } = require("../verify.js");
const sample = require("./fixtures/purchase.json");
const keys = [{ key_id: sample.proof.key_id, public_key_b64: sample.test_public_key_b64 }];

test("recibo de compra íntegro é aceito", () => assert.equal(verifyPurchase(sample, keys).ok, true));
test("qualquer campo alterado é pego", () => {
  for (const [k, v] of [["product", "vision"], ["label", "TEST"], ["sealed_at", "2027-01-01T00:00:00.000Z"], ["proof_id", "prf_" + "0".repeat(24)]]) {
    assert.equal(verifyPurchase({ proof: { ...sample.proof, [k]: v } }, keys).ok, false, k);
  }
});
test("chave que não é a fixada não vale", () => assert.equal(verifyPurchase(sample).ok, false));
