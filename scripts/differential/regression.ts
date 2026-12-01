import { readFile, writeFile, mkdir } from "node:fs/promises";
import { canonicalJson } from "./tls.js";
import { diffValues, slimConnection, type CaptureBundle } from "./compare.js";
import { runWreqScenario } from "./drivers.js";
import { ProbeServer } from "./probe-server.js";
import { makeScenarioTarget, SCENARIOS, type ScenarioId } from "./scenarios.js";
import { setTimeout as delay } from "node:timers/promises";

const FIXTURE = "scripts/differential/fixtures/wreq-chrome158-baseline.json";
const PORT = 45873;
const SCENARIO_SET: ScenarioId[] = [
  "h2-navigation",
  "h2-query-encoding",
  "h2-fetch-post",
  "h2-form-post-navigation",
  "h2-cache-validation",
  "h1-navigation",
  "h1-fetch-same-origin",
  "h1-cache-validation",
  "websocket",
  "websocket-context-takeover",
  "websocket-large-fragmentation",
  "websocket-protocol-error",
  "websocket-reset",
  "h2-subresources",
  "tls-resumption",
  "tls-hrr-navigation",
  "tls-cert-compression-navigation",
  "tls12-navigation",
];

function probeOptionsFor(scenario: ScenarioId): Parameters<typeof ProbeServer.start>[0] {
  if (scenario === "tls-hrr-navigation") {
    return { alpnProtocols: ["http/1.1"], forceHelloRetryRequest: true, port: PORT, label: scenario };
  }
  const mode = SCENARIOS[scenario].protocolMode;
  if (mode === "h2") return { alpnProtocols: ["h2", "http/1.1"], port: PORT, label: scenario };
  if (mode === "tls12")
    return { alpnProtocols: ["h2", "http/1.1"], maxVersion: "TLSv1.2", port: PORT, label: scenario };
  return { alpnProtocols: ["http/1.1"], port: PORT, label: scenario };
}

async function captureWreq(scenario: ScenarioId, sampleIndex = 0): Promise<CaptureBundle> {
  const probe = await ProbeServer.start(probeOptionsFor(scenario));
  try {
    const target = makeScenarioTarget({
      scenario,
      sampleIndex,
      host: "wreq.localhost",
      altHost: "alt.localhost",
      port: probe.port,
    });
    const result = await runWreqScenario(target);
    await delay(120);
    return {
      actor: "wreq",
      scenario,
      sampleIndex,
      result,
      connections: probe.analyzeConnections().map(slimConnection),
      requests: probe.requests,
      websockets: probe.websockets,
    };
  } finally {
    await probe.close();
  }
}

function websocketUpgradeProof(bundle: CaptureBundle): unknown[] {
  return bundle.websockets.map((entry) =>
    entry.upgradeHeaders.map(([name, value]) => [
      name,
      name.toLowerCase() === "sec-websocket-key" ? "<random>" : value,
    ]),
  );
}

function websocketFrameProof(bundle: CaptureBundle): unknown[] {
  return bundle.connections.flatMap((connection) =>
    (connection.websocketFrames ?? []).map((frame) => ({
      fin: frame.fin,
      rsv1: frame.rsv1,
      rsv2: frame.rsv2,
      rsv3: frame.rsv3,
      opcode: frame.opcode,
      masked: frame.masked,
      wirePayloadLength: frame.wirePayloadLength,
      payloadHex: frame.payloadHex,
    })),
  );
}

function scenarioProof(bundle: CaptureBundle): unknown {
  const first = bundle.connections[0];
  return {
    actorOk: bundle.result.ok,
    tlsFixedSha256: bundle.connections.map((connection) => connection.tls.fixedSha256 ?? null),
    tlsAlpn: bundle.connections.map((connection) => connection.alpn ?? null),
    tlsVersions: bundle.connections.map((connection) => connection.tlsVersion ?? null),
    tlsRecordTypes: bundle.connections.map((connection) => {
      const records = connection.tls.records.filter((record) => record.direction === "c2s");
      const firstApplicationData = records.findIndex((record) => record.contentType === 23);
      return records
        .slice(0, firstApplicationData === -1 ? records.length : firstApplicationData)
        .map((record) => [record.contentType, record.legacyVersion]);
    }),
    h2Frames: bundle.connections.map((connection) => {
      const frames = (connection.h2Frames ?? [])
        .filter((frame) => frame.typeName !== "GOAWAY")
        .map((frame) => ({
          typeName: frame.typeName,
          flags: frame.flags,
          streamId: frame.streamId,
          length: frame.length,
          payloadHex: frame.payloadHex,
          ...(frame.priority ? { priority: frame.priority } : {}),
        }));
      // The async transport may flush initial connection-level SETTINGS and
      // WINDOW_UPDATE in either order. Keep their exact payloads but canonicalize
      // them ahead of stream frames so this wreq-only fixture does not flap; the
      // real-Chrome matrix remains responsible for strict wire-order comparison.
      const initialControl = frames
        .filter(
          (frame) => frame.streamId === 0 && (frame.typeName === "SETTINGS" || frame.typeName === "WINDOW_UPDATE"),
        )
        .sort((a, b) => `${a.typeName}:${a.payloadHex}`.localeCompare(`${b.typeName}:${b.payloadHex}`));
      const rest = frames.filter(
        (frame) => !(frame.streamId === 0 && (frame.typeName === "SETTINGS" || frame.typeName === "WINDOW_UPDATE")),
      );
      return [...initialControl, ...rest];
    }),
    h2InitialProof:
      first?.h2InitialProof && typeof first.h2InitialProof === "object"
        ? Object.fromEntries(
            Object.entries(first.h2InitialProof).filter(([key]) => key !== "preHeadersSettingsAckCount"),
          )
        : first?.h2InitialProof,
    requests: bundle.requests
      .filter((request) => request.target.split("?")[0] !== "/favicon.ico")
      .map((request) => ({
        protocol: request.protocol,
        method: request.method,
        target: request.target,
        headers: request.headers,
        bodyLength: request.bodyLength,
        bodySha256: request.bodySha256,
      })),
    websocketUpgradeHeaders: websocketUpgradeProof(bundle),
    websocketFrames: websocketFrameProof(bundle),
  };
}

async function captureFixture() {
  const scenarios: Record<string, unknown> = {};
  for (const scenario of SCENARIO_SET) scenarios[scenario] = scenarioProof(await captureWreq(scenario));
  const tlsSamples = [] as CaptureBundle[];
  for (let sample = 0; sample < 8; sample += 1) tlsSamples.push(await captureWreq("h2-navigation", sample));
  return {
    schemaVersion: 1,
    description:
      "wreq-js Chrome 158 regression baseline. This is a drift detector, not a claim that every surface already equals real Chrome; scripts/differential/run.ts performs the real-Chrome differential comparison.",
    scenarios,
    tlsDistribution: {
      fixedSha256: tlsSamples[0]?.connections[0]?.tls.fixedSha256,
      allFixedEqual: tlsSamples.every(
        (sample) => sample.connections[0]?.tls.fixedSha256 === tlsSamples[0]?.connections[0]?.tls.fixedSha256,
      ),
      extensionOrderUnique: new Set(
        tlsSamples.map((sample) => canonicalJson(sample.connections[0]?.tls.variable?.extensionOrder)),
      ).size,
      greasePositions: tlsSamples.map((sample) => ({
        cipher: sample.connections[0]?.tls.variable?.grease.cipherSuites.map((entry) => entry.position),
        extensions: sample.connections[0]?.tls.variable?.grease.extensions.map((entry) => entry.position),
      })),
      keyShareShapes: [
        ...new Set(
          tlsSamples.map((sample) =>
            canonicalJson(
              sample.connections[0]?.tls.variable?.keyShares.map((entry) => [entry.groupToken, entry.keyLength]),
            ),
          ),
        ),
      ],
    },
  };
}

async function main(): Promise<void> {
  const update = process.argv.includes("--update");
  const fixture = await captureFixture();
  if (update) {
    await mkdir("scripts/differential/fixtures", { recursive: true });
    await writeFile(FIXTURE, `${JSON.stringify(fixture, null, 2)}\n`);
    console.log(`updated ${FIXTURE}`);
    return;
  }
  const expected = JSON.parse(await readFile(FIXTURE, "utf8"));
  const differences = diffValues(expected, fixture, "$", [], 100);
  if (differences.length > 0) {
    console.error(`differential regression fixture mismatch (${differences.length} differences)`);
    for (const difference of differences.slice(0, 30)) {
      console.error(
        `${difference.path}: expected=${JSON.stringify(difference.chrome)?.slice(0, 300)} actual=${JSON.stringify(difference.wreq)?.slice(0, 300)}`,
      );
    }
    process.exitCode = 1;
    return;
  }
  console.log("differential regression fixture matches");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
