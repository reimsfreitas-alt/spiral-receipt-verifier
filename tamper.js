#!/usr/bin/env node
"use strict";
// Try to cheat the example receipt. Each attempt changes one thing and runs the verifier.
const fs = require("node:fs");
const path = require("node:path");
const { verify } = require("./verify");

const original = JSON.parse(fs.readFileSync(path.join(__dirname, "example-receipt.json"), "utf8"));
const attempts = [
  ["untouched receipt", () => {}],
  ["change the market, SG to DE", (r) => { r.facts.market = "DE"; }],
  ["claim a later ledger position", (r) => { r.facts.ledger_seq = 2; }],
  ["add a fact nobody recorded", (r) => { r.facts.approved_by = "nobody"; }],
  ["remove a fact", (r) => { delete r.facts.to_state; }],
  ["rewrite the event id", (r) => { r.request.event_id = "eng_" + "0".repeat(32); }],
];
for (const [label, change] of attempts) {
  const receipt = JSON.parse(JSON.stringify(original));
  change(receipt);
  console.log((verify(receipt).ok ? "MATCH     " : "MISMATCH  ") + label);
}
console.log("\nWhat this does NOT stop: whoever changes the facts can also recompute the hash.");
console.log("Proving who sealed a receipt, and when, needs a signature or an outside anchor.");
