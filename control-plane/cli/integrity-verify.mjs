#!/usr/bin/env node
/**
 * Integrity Platform 2.0 — Standalone Zero-Dependency Offline Witness Verifier CLI
 *
 * Allows any external auditor, SOC2 assessor, or customer security team to
 * cryptographically verify Ed25519 Witness receipts and SHA-256 hash chains
 * completely offline using ONLY the public `/.well-known/jwks.json` document.
 *
 * Usage:
 *   node control-plane/cli/integrity-verify.mjs --receipt receipt.json --jwks jwks.json [--prev-receipt prev.json]
 *   node control-plane/cli/integrity-verify.mjs --chain chain.json --jwks jwks.json
 */

import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { verifyWitnessReceiptOffline } from "../src/crypto.mjs";

/**
 * Verify a full ordered array of Witness receipts for a host offline.
 * @param {Array<object>} receipts
 * @param {{ keys: Array<object> }} jwks
 */
export async function verifyWitnessChainOffline(receipts, jwks) {
  if (!Array.isArray(receipts) || receipts.length === 0) {
    return { valid: false, checked: 0, errors: ["Chain must be a non-empty JSON array of receipts"] };
  }
  const errors = [];
  for (let i = 0; i < receipts.length; i++) {
    const prev = i === 0 ? null : receipts[i - 1];
    const res = await verifyWitnessReceiptOffline(receipts[i], jwks, prev);
    if (!res.valid) {
      for (const e of res.errors) {
        errors.push(`receipt[${i}] (seq=${receipts[i]?.seq}): ${e}`);
      }
    }
  }
  return {
    valid: errors.length === 0,
    checked: receipts.length,
    first_seq: receipts[0]?.seq ?? null,
    last_seq: receipts[receipts.length - 1]?.seq ?? null,
    errors,
  };
}

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--receipt") args.receipt = argv[++i];
    else if (a === "--prev-receipt") args.prevReceipt = argv[++i];
    else if (a === "--chain") args.chain = argv[++i];
    else if (a === "--jwks") args.jwks = argv[++i];
    else if (a === "--help" || a === "-h") args.help = true;
  }
  return args;
}

function printUsage() {
  console.error(
    [
      "Integrity Platform 2.0 — Offline Ed25519 Witness Verifier",
      "",
      "Usage:",
      "  integrity-verify --receipt <receipt.json> --jwks <jwks.json> [--prev-receipt <prev.json>]",
      "  integrity-verify --chain <chain.json> --jwks <jwks.json>",
    ].join("\n"),
  );
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.jwks || (!args.receipt && !args.chain)) {
    printUsage();
    process.exit(args.help ? 0 : 2);
  }

  const jwks = JSON.parse(readFileSync(args.jwks, "utf8"));

  if (args.chain) {
    const raw = readFileSync(args.chain, "utf8").trim();
    const chain = raw.startsWith("[")
      ? JSON.parse(raw)
      : raw
          .split(/\r?\n/)
          .filter(Boolean)
          .map((line) => JSON.parse(line));
    const result = await verifyWitnessChainOffline(chain, jwks);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  }

  const receipt = JSON.parse(readFileSync(args.receipt, "utf8"));
  const prevReceipt = args.prevReceipt ? JSON.parse(readFileSync(args.prevReceipt, "utf8")) : null;
  const result = await verifyWitnessReceiptOffline(receipt, jwks, prevReceipt);
  console.log(JSON.stringify(result, null, 2));
  process.exit(result.valid ? 0 : 1);
}

const isMain =
  Boolean(process.argv[1]) &&
  path.resolve(fileURLToPath(import.meta.url)).toLowerCase() === path.resolve(process.argv[1]).toLowerCase();

if (isMain) {
  main().catch((err) => {
    console.error(JSON.stringify({ valid: false, errors: [err.message] }));
    process.exit(1);
  });
}
