import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { chrome158MacosEmulation } from "../../chrome-profiles.js";

describe("chrome158MacosEmulation drift pins", () => {
  it("pins the modern Chrome HTTP/2 transport values", () => {
    const h2 = chrome158MacosEmulation().http2Options;
    assert.equal(h2?.headerTableSize, 65536);
    assert.equal(h2?.enablePush, false);
    assert.equal(h2?.initialWindowSize, 6291456);
    assert.equal(h2?.initialConnectionWindowSize, 15728640);
    assert.equal(h2?.maxHeaderListSize, 262144);
    assert.deepEqual(h2?.headersPseudoOrder, ["Method", "Authority", "Scheme", "Path"]);
  });

  it("pins the target Chrome signature algorithm extension including ML-DSA", () => {
    assert.deepEqual(
      chrome158MacosEmulation().tlsOptions?.verifyAlgorithmPrefs,
      [0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601],
    );
  });
});
