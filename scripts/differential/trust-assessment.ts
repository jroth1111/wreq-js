#!/usr/bin/env node
/** Produce a machine-readable root-store/trust-anchor assessment from current implementation facts. */
import { mkdir, writeFile } from "node:fs/promises";
import { chrome158MacosEmulation } from "../../src/wreq-js.js";

async function main(): Promise<void> {
  const emulation = chrome158MacosEmulation();
  const report = {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    chromeVersion: 158,
    findings: [
      {
        surface: "ClientHello trust-anchors/certificate authority metadata",
        status: "covered-by-fixed-ClientHello-equality",
        details:
          "The differential harness compares the complete fixed extension payload set, including certificate-authority/trust-anchor related extensions, after masking only randomized values.",
      },
      {
        surface: "wreq-js runtime root store",
        status: "uses-webpki-root-certs-unless-overridden",
        details:
          "Sessions expose trustStore selection and default to bundled/webpki roots rather than Chrome's platform-dependent root-store/keychain behavior. This is not byte-for-byte equivalent for enterprise roots, platform trust settings, or dynamically distrusted anchors.",
      },
      {
        surface: "certificate selection influenced by trust anchors",
        status: "not-positive-control-covered",
        details:
          "The local probe has one certificate chain and both differential actors disable certificate validation. A multi-chain SNICallback server plus non-intercepted Chrome configuration is required to prove server certificate selection end-to-end.",
      },
    ],
    emulationProfilePresent: emulation !== undefined,
    recommendation:
      "Treat public-root interoperability as high confidence, but enterprise/custom-root equivalence as unresolved unless the intended deployment pins the same trustStore explicitly.",
  };
  const out = process.argv[2] ?? "artifacts/differential/trust-assessment.json";
  await mkdir(out.split("/").slice(0, -1).join("/") || ".", { recursive: true });
  await writeFile(out, `${JSON.stringify(report, null, 2)}\n`);
  console.log(`wrote ${out}`);
}
void main();
