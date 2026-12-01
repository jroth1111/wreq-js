import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { FingerprintParseError, parseAkamaiH2, parseJa3 } from "../../fingerprint-strings.js";

const CHROME_JA3 =
  "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53," +
  "0-5-10-11-13-16-18-23-27-35-43-45-51-17613-65037-65281,29-23-24,0";
const EXTRAS = {
  sigalgs: "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256",
  certCompression: ["brotli" as const],
  permute: true,
};

describe("parseJa3", () => {
  it("distinguishes adapter defaults from values carried by the fingerprint", () => {
    const { notes } = parseJa3(CHROME_JA3, EXTRAS);
    for (const prefix of ["TLS 1.2–1.3 bounds", "native TLS 1.3 cipher ordering", "ALPN defaults", "ALPS defaults"]) {
      assert.ok(
        notes.some((note) => note.startsWith(prefix)),
        prefix,
      );
    }
    const explicit = parseJa3(CHROME_JA3, { ...EXTRAS, alpn: ["HTTP1"] });
    assert.deepEqual(explicit.tlsOptions.alpnProtocols, ["HTTP1"]);
    assert.ok(!explicit.notes.some((note) => note.startsWith("ALPN defaults")));
  });
  it("maps a Chrome-shaped JA3 onto TLS options", () => {
    const { tlsOptions } = parseJa3(CHROME_JA3, EXTRAS);
    assert.equal(tlsOptions.cipherList?.split(":")[0], "TLS_AES_128_GCM_SHA256");
    assert.equal(tlsOptions.curvesList, "X25519:P-256:P-384");
    assert.equal(tlsOptions.alpsUseNewCodepoint, true);
    assert.equal(tlsOptions.enableEchGrease, true);
    assert.equal(tlsOptions.permuteExtensions, true);
    assert.equal(tlsOptions.extensionPermutation, undefined);
    assert.deepEqual(tlsOptions.alpnProtocols, ["HTTP2", "HTTP1"]);
  });

  it("fixes the extension order when the caller does not ask for permutation", () => {
    const { tlsOptions, notes } = parseJa3(CHROME_JA3, { ...EXTRAS, permute: false });
    assert.equal(tlsOptions.extensionPermutation?.[0], 0);
    assert.ok(notes.some((note) => note.includes("fixed")));
  });

  const fails = (ja3: string, code: string, extras = EXTRAS) =>
    assert.throws(
      () => parseJa3(ja3, extras),
      (error) => error instanceof FingerprintParseError && error.code === code,
      code,
    );

  it("fails closed instead of guessing", () => {
    fails(CHROME_JA3.replace("-65281", "-51764"), "needs-native-support");
    fails(CHROME_JA3.replace("-65281", "-9999"), "unknown-extension");
    fails(CHROME_JA3.replace("4865-", "1234-"), "unknown-cipher");
    fails(CHROME_JA3.replace("29-23-24", "29-999"), "unknown-curve");
    fails(CHROME_JA3.replace("771,", "770,"), "unsupported-version");
    fails(CHROME_JA3.replace(/,0$/, ",0-1"), "unsupported-point-format");
    fails(CHROME_JA3, "missing-extra", { permute: true } as typeof EXTRAS);
    fails(CHROME_JA3, "missing-extra", {
      sigalgs: EXTRAS.sigalgs,
      certCompression: EXTRAS.certCompression,
    } as unknown as typeof EXTRAS);
    fails(CHROME_JA3.replace("-51-", "-"), "needs-native-support");
    fails("771,4865", "malformed");
  });

  it("strips GREASE values and infers GREASE use", () => {
    const withGrease = CHROME_JA3.replace("771,", "771,2570-").replace(",0-5-", ",2570-0-5-");
    assert.equal(parseJa3(withGrease, EXTRAS).tlsOptions.greaseEnabled, true);
    assert.equal(parseJa3(CHROME_JA3, EXTRAS).tlsOptions.greaseEnabled, false);
  });

  it("rejects malformed versions, missing lists and identifiers that are not GREASE", () => {
    fails(CHROME_JA3.replace("771,", "0x303,"), "malformed");
    fails(CHROME_JA3.replace(/^[^,]+,[^,]+,/, "771,2570,"), "malformed");
    fails(CHROME_JA3.replace(",29-23-24,", ",,"), "malformed");
    fails(CHROME_JA3.replace("4865-", "2586-"), "unknown-cipher");
    fails(CHROME_JA3.replace("-65281", "-2586"), "unknown-extension");
    fails(CHROME_JA3.replace("-65281", "-68106"), "malformed");
  });
});

describe("parseAkamaiH2", () => {
  it("accepts the comma-delimited SETTINGS example in the repository docs", () => {
    const comma = "1:65536,2:0,4:6291456,6:262144,9:1|15663105|0|m,a,s,p";
    const semicolon = comma.replace(/^[^|]+/, (settings) => settings.replaceAll(",", ";"));
    assert.deepEqual(parseAkamaiH2(comma), parseAkamaiH2(semicolon));
  });
  it("parses the Chrome settings string", () => {
    const { http2Options } = parseAkamaiH2("1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p");
    assert.deepEqual(http2Options.settingsOrder, [
      "HeaderTableSize",
      "EnablePush",
      "InitialWindowSize",
      "MaxHeaderListSize",
    ]);
    assert.equal(http2Options.enablePush, false);
    assert.equal(http2Options.initialWindowSize, 6291456);
    assert.equal(http2Options.initialConnectionWindowSize, 15728640);
    assert.deepEqual(http2Options.headersPseudoOrder, ["Method", "Authority", "Scheme", "Path"]);
    assert.equal(http2Options.priorities, undefined);
  });

  it("converts displayed priority weights to wire weights", () => {
    const { http2Options } = parseAkamaiH2("1:65536|12517377|3:0:0:201,5:0:0:101|m,p,a,s");
    assert.equal(http2Options.priorities?.[0]?.dependency.weight, 200);
    assert.equal(http2Options.priorities?.[1]?.streamId, 5);
    assert.equal(http2Options.initialStreamId, 7);
  });

  it("rejects malformed input", () => {
    for (const bad of ["1:2|3|0", "7:1|0|0|m", "1:65536|0|0|x", "1:65536|0|1:0:0:300|m"]) {
      assert.throws(() => parseAkamaiH2(bad), FingerprintParseError, bad);
    }
  });

  it("validates HTTP/2 numeric bounds before passing options to native code", () => {
    const { http2Options } = parseAkamaiH2("4:2147483647;5:16384|2147418112|1:1:0:256|m,a,s,p");
    assert.equal(http2Options.initialConnectionWindowSize, 2147483647);
    assert.deepEqual(http2Options.priorities?.[0]?.dependency, {
      dependencyId: 0,
      weight: 255,
      exclusive: true,
    });
    for (const bad of [
      "4:2147483648|0|0|m,a,s,p",
      "5:16383|0|0|m,a,s,p",
      "5:16777216|0|0|m,a,s,p",
      "2:2|0|0|m,a,s,p",
      "1:4294967296|0|0|m,a,s,p",
      "1:1|2147418113|0|m,a,s,p",
      "1:1|0|1:2:0:1|m,a,s,p",
      "1:1:2|0|0|m,a,s,p",
      "1:1,1:2|0|0|m,a,s,p",
      "1:1|0|1:0:1:1|m,a,s,p",
      "1:1|0|1:0:0:1,1:0:0:2|m,a,s,p",
      "1:1|0|2147483647:0:0:1|m,a,s,p",
      "1:1|0|0|m,a,s,m",
      "1:1|0|0|m,a,,s,p",
      "1:1|0|0|",
    ]) {
      assert.throws(
        () => parseAkamaiH2(bad),
        (error) => error instanceof FingerprintParseError && error.code === "malformed",
        bad,
      );
    }
  });
});
