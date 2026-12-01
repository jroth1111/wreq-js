#!/usr/bin/env node
// Turns captured Chrome request header-name lists into CHROME_HEAD_ORDERS entries.
//
// Input: a JSON file holding an array of arrays of lowercase header names in wire order (pseudo-headers
// removed), one per captured fetch() request. Capture them from a real Chrome against an HTTP/2 echo
// that logs names as received; Chrome's order for a given name set is deterministic.
//
// Output: the head region (everything before `accept`), which is what browser-request.ts keys on.
// Usage: node scripts/learn-header-order.mjs captures.json
import { readFileSync } from "node:fs";

const file = process.argv[2];
if (!file) {
  console.error("usage: learn-header-order.mjs captures.json");
  process.exit(2);
}

const captures = JSON.parse(readFileSync(file, "utf8"));
const seen = new Map();
for (const names of captures) {
  const acceptAt = names.indexOf("accept");
  if (acceptAt === -1) throw new Error(`capture has no accept header: ${names.join(", ")}`);
  const head = names.slice(0, acceptAt).filter((name) => name !== "content-length");
  const key = [...head].sort().join("\n");
  const previous = seen.get(key);
  if (previous && previous.join() !== head.join()) {
    throw new Error(`conflicting orders for the same name set:\n  ${previous.join(", ")}\n  ${head.join(", ")}`);
  }
  seen.set(key, head);
}
for (const head of seen.values()) console.log(`  [${head.map((name) => JSON.stringify(name)).join(", ")}],`);
