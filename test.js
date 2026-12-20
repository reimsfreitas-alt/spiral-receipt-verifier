"use strict";
const test = require("node:test");
const assert = require("node:assert");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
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
