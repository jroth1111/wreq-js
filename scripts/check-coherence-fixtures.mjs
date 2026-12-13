import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const reference = read("../src/test/coherence-v1.json");
for (const sibling of ["superscraper", "steakknife"]) {
  assert.deepEqual(read(`../../${sibling}/tests/coherence-v1.json`), reference, sibling);
}
