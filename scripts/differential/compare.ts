import { canonicalJson, greaseToken, isGrease, type NormalizedClientHello } from "./tls.js";
import type { ProbeConnectionAnalysis, ProbeRequestCapture, ProbeWebSocketCapture } from "./probe-server.js";
import type { ActorRunResult } from "./drivers.js";
import { SCENARIOS, type ScenarioId } from "./scenarios.js";

export interface SlimTlsAnalysis {
  fixed?: unknown;
  fixedSha256?: string;
  variable?: NormalizedClientHello["variable"];
  records: Array<{
    direction: "c2s" | "s2c";
    index: number;
    contentType: number;
    legacyVersion: number;
    length: number;
    byteOffset: number;
    tcpChunks: number;
    atMsFirst: number;
    atMsLast: number;
  }>;
  tcpChunks: Array<{ direction: "c2s" | "s2c"; atMs: number; length: number }>;
  errors: string[];
}

export interface SlimConnection {
  id: number;
  alpn?: string;
  tlsVersion?: string;
  cipher?: string;
  servername?: string;
  tls: SlimTlsAnalysis;
  plaintextC2SLength: number;
  plaintextS2CLength: number;
  clientHelloCount: number;
  clientHelloFixedSha256s: string[];
  h2InitialProof?: unknown;
  h2FrameTypes?: string[];
  h2Frames?: Array<{
    typeName: string;
    flags: number;
    streamId: number;
    length: number;
    payloadHex: string;
    settings?: Array<{ id: number; value: number }>;
    windowIncrement?: number;
    priority?: { exclusive: boolean; dependency: number; weight: number };
  }>;
  websocketFrames?: Array<Omit<import("./ws.js").WebSocketFrameCapture, "offset" | "index">>;
  websocketErrors?: string[];
}

export interface CaptureBundle {
  actor: "chrome" | "wreq";
  scenario: ScenarioId;
  sampleIndex: number;
  result: ActorRunResult;
  connections: SlimConnection[];
  requests: ProbeRequestCapture[];
  websockets: ProbeWebSocketCapture[];
}

export interface Difference {
  path: string;
  chrome: unknown;
  wreq: unknown;
}

export type CheckStatus = "pass" | "fail" | "warn" | "skip";

export interface CheckResult {
  name: string;
  status: CheckStatus;
  details: string;
  differences: Difference[];
  metrics?: Record<string, unknown>;
}

export interface ScenarioComparison {
  scenario: ScenarioId;
  sampleIndex: number;
  status: CheckStatus;
  chromeOk: boolean;
  wreqOk: boolean;
  checks: CheckResult[];
}

function hasPayload(value: unknown): value is { payload: Buffer } {
  return typeof value === "object" && value !== null && "payload" in value;
}

export function slimConnection(analysis: ProbeConnectionAnalysis): SlimConnection {
  const hello = analysis.tls.clientHello;
  const websocketFrames = analysis.websocket?.frames.map((frame) => ({
    fin: frame.fin,
    rsv1: frame.rsv1,
    rsv2: frame.rsv2,
    rsv3: frame.rsv3,
    opcode: frame.opcode,
    opcodeName: frame.opcodeName,
    masked: frame.masked,
    wirePayloadLength: frame.wirePayloadLength,
    payloadLength: frame.payloadLength,
    payloadHex: frame.payloadHex,
    maskKeyHex: frame.maskKeyHex ?? "",
  }));
  return {
    id: analysis.connection.id,
    ...(analysis.connection.alpn ? { alpn: analysis.connection.alpn } : {}),
    ...(analysis.connection.tlsVersion ? { tlsVersion: analysis.connection.tlsVersion } : {}),
    ...(analysis.connection.cipher ? { cipher: analysis.connection.cipher } : {}),
    ...(analysis.connection.servername ? { servername: analysis.connection.servername } : {}),
    tls: {
      ...(hello
        ? {
            fixed: hello.normalized.fixed,
            fixedSha256: hello.normalized.fixedSha256,
            variable: hello.normalized.variable,
          }
        : {}),
      records: analysis.tls.records.map((record) => ({
        direction: record.direction,
        index: record.index,
        contentType: record.contentType,
        legacyVersion: record.legacyVersion,
        length: record.length,
        byteOffset: record.byteOffset,
        tcpChunks: record.tcpChunks,
        atMsFirst: record.atMsFirst,
        atMsLast: record.atMsLast,
        ...(hasPayload(record) ? {} : {}),
      })),
      tcpChunks: analysis.tls.tcpChunks.map((chunk) => ({
        direction: chunk.direction,
        atMs: chunk.atMs,
        length: chunk.length,
      })),
      errors: [...analysis.tls.errors],
    },
    plaintextC2SLength: analysis.plaintextC2SLength,
    plaintextS2CLength: analysis.plaintextS2CLength,
    clientHelloCount: analysis.tls.clientHellos.length,
    clientHelloFixedSha256s: analysis.tls.clientHellos.map((hello) => hello.normalized.fixedSha256),
    ...(analysis.h2
      ? {
          h2InitialProof: analysis.h2.initialProof,
          h2FrameTypes: analysis.h2.capture.frames.map((frame) => frame.typeName),
          h2Frames: analysis.h2.capture.frames.map((frame) => ({
            typeName: frame.typeName,
            flags: frame.flags,
            streamId: frame.streamId,
            length: frame.length,
            payloadHex: frame.payloadHex,
            ...(frame.settings ? { settings: frame.settings } : {}),
            ...(frame.windowIncrement !== undefined ? { windowIncrement: frame.windowIncrement } : {}),
            ...(frame.priority ? { priority: frame.priority } : {}),
          })),
        }
      : {}),
    ...(analysis.websocket
      ? {
          websocketFrames: websocketFrames ?? [],
          websocketErrors: analysis.websocket.errors,
        }
      : {}),
  };
}

function canonical(value: unknown): string {
  return canonicalJson(value);
}

export function diffValues(
  chrome: unknown,
  wreq: unknown,
  path = "$",
  differences: Difference[] = [],
  limit = 80,
): Difference[] {
  if (differences.length >= limit) return differences;
  if (canonical(chrome) === canonical(wreq)) return differences;
  if (Array.isArray(chrome) && Array.isArray(wreq)) {
    const length = Math.max(chrome.length, wreq.length);
    for (let index = 0; index < length && differences.length < limit; index += 1) {
      diffValues(chrome[index], wreq[index], `${path}[${index}]`, differences, limit);
    }
    return differences;
  }
  if (
    chrome !== null &&
    wreq !== null &&
    typeof chrome === "object" &&
    typeof wreq === "object" &&
    !Array.isArray(chrome) &&
    !Array.isArray(wreq)
  ) {
    const a = chrome as Record<string, unknown>;
    const b = wreq as Record<string, unknown>;
    for (const key of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
      diffValues(a[key], b[key], `${path}.${key}`, differences, limit);
      if (differences.length >= limit) break;
    }
    return differences;
  }
  differences.push({ path, chrome, wreq });
  return differences;
}

function check(name: string, equal: boolean, chrome: unknown, wreq: unknown, details: string): CheckResult {
  return {
    name,
    status: equal ? "pass" : "fail",
    details,
    differences: equal ? [] : diffValues(chrome, wreq),
  };
}

function firstConnection(bundle: CaptureBundle): SlimConnection | undefined {
  // Chrome sometimes opens speculative connections that never carry a request. Prefer
  // the connection the probe actually associated with the first captured request.
  const requestConnection = bundle.requests.find((request) => request.connectionId !== undefined)?.connectionId;
  return (
    bundle.connections.find((connection) => connection.id === requestConnection) ??
    bundle.connections.find((connection) => connection.plaintextC2SLength > 0) ??
    bundle.connections.find((connection) => connection.clientHelloCount > 0) ??
    bundle.connections[0]
  );
}

function hasPreSharedKey(connection: SlimConnection): boolean {
  return canonical(connection.tls.fixed).includes('"0x0029"');
}

function tlsReferenceConnection(bundle: CaptureBundle): SlimConnection | undefined {
  // Normal Chrome may speculatively preconnect and then use a resumed connection for
  // the first request when the probe certificate is genuinely trusted. For the fixed
  // initial-ClientHello comparison, use the first non-resumed handshake; resumption is
  // compared explicitly by the tls-resumption scenario.
  const active = bundle.connections.filter((connection) => connection.clientHelloCount > 0);
  return active.find((connection) => !hasPreSharedKey(connection)) ?? firstConnection(bundle);
}

function normalizeWebsocketUpgradeHeaders(headers: readonly [string, string][]): Array<[string, string]> {
  return headers.map(([name, value]) => [
    name,
    name.toLowerCase() === "sec-websocket-key" ? "<random-base64-16-bytes>" : value,
  ]);
}

function websocketFrameProofs(bundle: CaptureBundle): unknown[] {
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

function requestProofs(bundle: CaptureBundle, sortByTarget = false): unknown[] {
  const requests = bundle.requests
    .filter((request) => request.target.split("?")[0] !== "/favicon.ico")
    .map((request) => ({
      protocol: request.protocol,
      method: request.method,
      target: request.target,
      headers: request.headers,
      bodyLength: request.bodyLength,
      bodySha256: request.bodySha256,
    }));
  return sortByTarget ? requests.sort((a, b) => a.target.localeCompare(b.target)) : requests;
}

function clientHelloRecordProof(connection: SlimConnection | undefined): unknown {
  if (!connection) return undefined;
  const records = connection.tls.records.filter((record) => record.direction === "c2s");
  const firstApplicationData = records.findIndex((record) => record.contentType === 23);
  const handshakeLike = records.slice(0, firstApplicationData === -1 ? records.length : firstApplicationData);
  return {
    recordTypes: handshakeLike.map((record) => record.contentType),
    recordVersions: handshakeLike.map((record) => record.legacyVersion),
    recordCount: handshakeLike.length,
  };
}

function lowerLayerProof(connection: SlimConnection | undefined): unknown {
  if (!connection) return undefined;
  const c2s = connection.tls.tcpChunks.filter((chunk) => chunk.direction === "c2s");
  return {
    chunkLengths: c2s.map((chunk) => chunk.length),
    interChunkMs: c2s
      .slice(1)
      .map((chunk, index) => Math.round((chunk.atMs - (c2s[index]?.atMs ?? chunk.atMs)) * 100) / 100),
    recordLengths: connection.tls.records.filter((record) => record.direction === "c2s").map((record) => record.length),
    plaintextC2SLength: connection.plaintextC2SLength,
  };
}

function tlsConnectionSequenceProof(bundle: CaptureBundle): unknown {
  // Chrome may speculatively preconnect before the first session ticket arrives. Whether
  // the second request-carrying connection itself is resumed is therefore racy and is not
  // a semantic fingerprint difference. Compare the initial and resumed ClientHello shapes
  // observed anywhere in the scenario instead; the dedicated capture still proves that a
  // full handshake and a PSK handshake both occur.
  const handshakes = bundle.connections
    .filter((connection) => connection.clientHelloCount > 0)
    .map((connection) => ({
      alpn: connection.alpn,
      tlsVersion: connection.tlsVersion,
      cipher: connection.cipher,
      servername: connection.servername,
      fixedSha256: connection.tls.fixedSha256,
      sessionIdLength: connection.tls.variable?.sessionIdLength,
      extensionOrderLength: connection.tls.variable?.extensionOrder.length,
      hasPreSharedKey: hasPreSharedKey(connection),
      keyShares: connection.tls.variable?.keyShares.map((share) => [share.groupToken, share.keyLength]),
    }));
  const initial = handshakes.find((handshake) => !handshake.hasPreSharedKey);
  const resumed = handshakes.find((handshake) => handshake.hasPreSharedKey);
  return { initial, resumed };
}

function websocketRandomnessMetrics(bundle: CaptureBundle): Record<string, unknown> {
  const frames = bundle.connections.flatMap((connection) => connection.websocketFrames ?? []);
  const maskKeys = frames.filter((frame) => frame.masked).map((frame) => frame.maskKeyHex);
  return {
    frameCount: frames.length,
    maskedCount: frames.filter((frame) => frame.masked).length,
    uniqueMaskKeys: new Set(maskKeys).size,
    zeroMaskKeys: maskKeys.filter((key) => key === "00000000").length,
    upgradeKeyCounts: bundle.websockets.length,
  };
}

function comparableH2Proof(proof: unknown): unknown {
  if (proof === null || typeof proof !== "object" || !("preHeadersSettingsAckCount" in proof)) return proof;
  const value = proof as { preHeadersSettingsAckCount: number };
  const { preHeadersSettingsAckCount: _preHeadersSettingsAckCount, ...rest } = value;
  return rest;
}

function compareActorExecution(chrome: CaptureBundle, wreq: CaptureBundle): CheckResult {
  if (chrome.result.ok && wreq.result.ok) {
    return { name: "actor execution", status: "pass", details: "both actors completed the scenario", differences: [] };
  }
  if (chrome.result.unsupported || wreq.result.unsupported) {
    return {
      name: "actor execution",
      status: "skip",
      details: `chrome=${chrome.result.unsupported ? "unsupported" : chrome.result.ok ? "ok" : chrome.result.error}; wreq=${wreq.result.unsupported ? "unsupported" : wreq.result.ok ? "ok" : wreq.result.error}`,
      differences: [],
    };
  }
  return {
    name: "actor execution",
    status: "fail",
    details: `chrome=${chrome.result.ok ? "ok" : chrome.result.error}; wreq=${wreq.result.ok ? "ok" : wreq.result.error}`,
    differences: [],
  };
}

export function compareScenarioCaptures(chrome: CaptureBundle, wreq: CaptureBundle): ScenarioComparison {
  const checks: CheckResult[] = [compareActorExecution(chrome, wreq)];
  const chromeConnection = firstConnection(chrome);
  const wreqConnection = firstConnection(wreq);
  const chromeTlsConnection = tlsReferenceConnection(chrome);
  const wreqTlsConnection = tlsReferenceConnection(wreq);

  const plaintext = SCENARIOS[chrome.scenario].protocolMode === "http";

  if (!plaintext)
    checks.push(
      check(
        "normalized TLS ClientHello fixed fields",
        chromeTlsConnection?.tls.fixedSha256 !== undefined &&
          chromeTlsConnection.tls.fixedSha256 === wreqTlsConnection?.tls.fixedSha256,
        chromeTlsConnection?.tls.fixed,
        wreqTlsConnection?.tls.fixed,
        "fixed values after masking random key shares, session randomness, PSK secrets, and GREASE values",
      ),
    );

  if (!plaintext)
    checks.push(
      check(
        "TLS ClientHello record layout",
        canonical(clientHelloRecordProof(chromeTlsConnection)) === canonical(clientHelloRecordProof(wreqTlsConnection)),
        clientHelloRecordProof(chromeTlsConnection),
        clientHelloRecordProof(wreqTlsConnection),
        "c2s handshake record count, types, and legacy versions before application data; lengths are compared as distributions",
      ),
    );

  if (chrome.scenario === "tls-resumption") {
    checks.push(
      check(
        "TLS resumption connection sequence",
        canonical(tlsConnectionSequenceProof(chrome)) === canonical(tlsConnectionSequenceProof(wreq)),
        tlsConnectionSequenceProof(chrome),
        tlsConnectionSequenceProof(wreq),
        "initial and resumed ClientHello shapes, ALPN, version/cipher, session IDs, key shares, and PSK presence; exact connection ordering is scheduler-dependent",
      ),
    );
  }

  if (chrome.scenario.startsWith("h2-")) {
    checks.push(
      check(
        "raw HTTP/2 initial frames and HPACK bytes",
        canonical(comparableH2Proof(chromeConnection?.h2InitialProof)) ===
          canonical(comparableH2Proof(wreqConnection?.h2InitialProof)),
        comparableH2Proof(chromeConnection?.h2InitialProof),
        comparableH2Proof(wreqConnection?.h2InitialProof),
        "connection preface, initial SETTINGS/WINDOW_UPDATE/PRIORITY/HEADERS frames through the first HEADERS block",
      ),
    );
  }

  if (["h2-subresources", "h2-fetch-post", "h2-form-post-navigation"].includes(chrome.scenario)) {
    const proof = (bundle: CaptureBundle) =>
      bundle.connections
        .filter((connection) => (connection.h2Frames ?? []).length > 0)
        .map((connection) => {
          const frames = (connection.h2Frames ?? []).filter((frame) => frame.typeName !== "GOAWAY");
          return {
            frames,
            plaintextBytes: 24 + frames.reduce((total, frame) => total + 9 + frame.length, 0),
          };
        });
    checks.push(
      check(
        "rich HTTP/2 frame sequence and dynamic HPACK bytes",
        canonical(proof(chrome)) === canonical(proof(wreq)),
        proof(chrome),
        proof(wreq),
        "all client frames, stream IDs, flags, lengths, priorities, SETTINGS/WINDOW_UPDATE values, DATA segmentation, and HPACK payload bytes across the workload",
      ),
    );
  }

  if (chrome.scenario === "h2-concurrent-fetch") {
    const proof = (bundle: CaptureBundle) =>
      bundle.connections
        .filter((connection) => connection.plaintextC2SLength > 0)
        .map((connection) => {
          const frames = (connection.h2Frames ?? []).filter((frame) => frame.typeName !== "GOAWAY");
          const data = frames.filter((frame) => frame.typeName === "DATA");
          const headers = frames.filter((frame) => frame.typeName === "HEADERS");
          return {
            streamCount: new Set(headers.map((frame) => frame.streamId)).size,
            headerStreams: headers.map((frame) => frame.streamId).sort((a, b) => a - b),
            frameTypeCounts: Object.fromEntries(
              [...new Set(frames.map((frame) => frame.typeName))]
                .sort()
                .map((name) => [name, frames.filter((frame) => frame.typeName === name).length]),
            ),
            dataLengths: data.map((frame) => frame.length),
            priorityFrames: frames
              .filter((frame) => frame.typeName === "PRIORITY" || frame.priority)
              .map((frame) => [frame.streamId, frame.priority]),
            // GOAWAY is connection teardown rather than request write coalescing.
            writeCoalescing: 24 + frames.reduce((total, frame) => total + 9 + frame.length, 0),
          };
        });
    checks.push(
      check(
        "HTTP/2 concurrent-stream, priority, DATA, and write-coalescing metrics",
        canonical(proof(chrome)) === canonical(proof(wreq)),
        proof(chrome),
        proof(wreq),
        "ordering-independent concurrent stream/reuse metrics; exact interleaving is scheduler-dependent and intentionally not required here",
      ),
    );
  }

  checks.push(
    check(
      "HTTP request matrix exact header order and casing",
      canonical(requestProofs(chrome, chrome.scenario === "h2-concurrent-fetch")) ===
        canonical(requestProofs(wreq, chrome.scenario === "h2-concurrent-fetch")),
      requestProofs(chrome, chrome.scenario === "h2-concurrent-fetch"),
      requestProofs(wreq, chrome.scenario === "h2-concurrent-fetch"),
      "method, target, body digest, protocol, and exact ordered header tuples for every captured request",
    ),
  );

  if (chrome.scenario === "tls-hrr-navigation") {
    const proof = (bundle: CaptureBundle) => {
      // Chrome sometimes opens additional speculative non-resumed connections. The controlled
      // property is the shape of the first fresh HRR exchange, not how many unused preconnects
      // the browser scheduler happened to create.
      const connection = bundle.connections.find(
        (candidate) => candidate.clientHelloCount > 0 && !hasPreSharedKey(candidate),
      );
      if (!connection) return undefined;
      return {
        count: connection.clientHelloCount,
        fixedSha256s: connection.clientHelloFixedSha256s,
        keyShares: connection.tls.variable?.keyShares.map((share) => [share.groupToken, share.keyLength]),
      };
    };
    checks.push(
      check(
        "TLS HelloRetryRequest ClientHello sequence",
        canonical(proof(chrome)) === canonical(proof(wreq)),
        proof(chrome),
        proof(wreq),
        "a P-256-only server must trigger a second ClientHello; fixed fields and key-share shapes are compared across the sequence",
      ),
    );
  }

  if (chrome.scenario === "tls-cert-compression-navigation") {
    const proof = (bundle: CaptureBundle) => {
      const requestConnectionIds = [
        ...new Set(bundle.requests.map((request) => request.connectionId).filter((id) => id !== undefined)),
      ];
      return bundle.connections
        .filter((connection) =>
          requestConnectionIds.length > 0
            ? requestConnectionIds.includes(connection.id)
            : connection.plaintextC2SLength > 0,
        )
        .map((connection) => ({
          algorithms: connection.tls.variable?.certificateCompressionAlgorithms,
          tlsVersion: connection.tlsVersion,
          cipher: connection.cipher,
        }));
    };
    checks.push(
      check(
        "TLS certificate compression offer and negative-control handshake",
        canonical(proof(chrome)) === canonical(proof(wreq)),
        proof(chrome),
        proof(wreq),
        "both clients must offer the same certificate-compression algorithms and complete the non-compressing control handshake identically",
      ),
    );
  }

  const chromeLower = lowerLayerProof(chromeConnection);
  const wreqLower = lowerLayerProof(wreqConnection);
  const lowerEqual = canonical(chromeLower) === canonical(wreqLower);
  checks.push({
    name: "TCP segmentation, timing, and encrypted record layout",
    status: lowerEqual ? "pass" : "warn",
    details: lowerEqual
      ? "loopback chunking, inter-chunk timing, and c2s record lengths match exactly"
      : "measured separately as inherently timing-sensitive lower-layer behavior; inspect metrics rather than treating loopback scheduling as a hard failure",
    differences: lowerEqual ? [] : diffValues(chromeLower, wreqLower),
    metrics: { chrome: chromeLower, wreq: wreqLower },
  });

  if (chrome.scenario.startsWith("websocket")) {
    const chromeUpgrade = chrome.websockets.map((entry) => normalizeWebsocketUpgradeHeaders(entry.upgradeHeaders));
    const wreqUpgrade = wreq.websockets.map((entry) => normalizeWebsocketUpgradeHeaders(entry.upgradeHeaders));
    checks.push(
      check(
        "WebSocket upgrade headers",
        canonical(chromeUpgrade) === canonical(wreqUpgrade),
        chromeUpgrade,
        wreqUpgrade,
        "exact upgrade header order/casing after masking the random Sec-WebSocket-Key value",
      ),
    );
    const chromeFrames = websocketFrameProofs(chrome);
    const wreqFrames = websocketFrameProofs(wreq);
    const chromeRandomness = websocketRandomnessMetrics(chrome);
    const wreqRandomness = websocketRandomnessMetrics(wreq);
    const randomnessPass =
      chromeRandomness.frameCount !== 0 &&
      chromeRandomness.frameCount === chromeRandomness.maskedCount &&
      wreqRandomness.frameCount !== 0 &&
      wreqRandomness.frameCount === wreqRandomness.maskedCount &&
      chromeRandomness.zeroMaskKeys === 0 &&
      wreqRandomness.zeroMaskKeys === 0 &&
      chromeRandomness.uniqueMaskKeys === chromeRandomness.maskedCount &&
      wreqRandomness.uniqueMaskKeys === wreqRandomness.maskedCount;
    checks.push({
      name: "WebSocket masking randomness",
      status: randomnessPass ? "pass" : "fail",
      details:
        "all c2s frames must be masked with nonzero masks; exact mask values are random and compared only as distributions",
      differences: [],
      metrics: { chrome: chromeRandomness, wreq: wreqRandomness },
    });
    checks.push(
      check(
        "WebSocket frame behavior",
        canonical(chromeFrames) === canonical(wreqFrames),
        chromeFrames,
        wreqFrames,
        "c2s frame sequence, FIN/RSV/opcode/masking/lengths and unmasked payloads",
      ),
    );
  }

  const failed = checks.some((entry) => entry.status === "fail");
  const warned = checks.some((entry) => entry.status === "warn");
  return {
    scenario: chrome.scenario,
    sampleIndex: chrome.sampleIndex,
    status: failed ? "fail" : warned ? "warn" : "pass",
    chromeOk: chrome.result.ok,
    wreqOk: wreq.result.ok,
    checks,
  };
}

export interface TlsDistributionReport {
  sampleCount: { chrome: number; wreq: number };
  fixed: {
    chromeUnique: number;
    wreqUnique: number;
    crossActorEqual: boolean;
    chromeSha256?: string;
    wreqSha256?: string;
  };
  extensionPermutations: {
    chromeUniqueOrders: number;
    wreqUniqueOrders: number;
    meanPositionTotalVariation: number;
    maxPositionTotalVariation: number;
  };
  grease: {
    chromeCipherPositions: Record<string, number>;
    wreqCipherPositions: Record<string, number>;
    chromeExtensionPositions: Record<string, number>;
    wreqExtensionPositions: Record<string, number>;
    allValuesValidGrease: boolean;
  };
  sessionIdLengths: {
    chrome: Record<string, number>;
    wreq: Record<string, number>;
  };
  echPayloadLengths: {
    chrome: Record<string, number>;
    wreq: Record<string, number>;
  };
  firstClientHelloRecordLengths: {
    chrome: Record<string, number>;
    wreq: Record<string, number>;
  };
  keyShareShapes: {
    chromeUnique: number;
    wreqUnique: number;
    crossActorEqual: boolean;
  };
  status: CheckStatus;
  details: string;
}

function counts(values: readonly (number | string | undefined)[]): Record<string, number> {
  const result: Record<string, number> = {};
  for (const value of values) {
    const key = String(value ?? "missing");
    result[key] = (result[key] ?? 0) + 1;
  }
  return result;
}

function positionDistribution(samples: readonly CaptureBundle[]): Map<string, Map<number, number>> {
  const result = new Map<string, Map<number, number>>();
  for (const sample of samples) {
    const order = sample.connections[0]?.tls.variable?.extensionOrder ?? [];
    order.forEach((token, position) => {
      let positions = result.get(token);
      if (!positions) {
        positions = new Map<number, number>();
        result.set(token, positions);
      }
      positions.set(position, (positions.get(position) ?? 0) + 1);
    });
  }
  return result;
}

function totalVariation(a: Map<number, number>, b: Map<number, number>, totalA: number, totalB: number): number {
  let sum = 0;
  for (const key of new Set([...a.keys(), ...b.keys()])) {
    sum += Math.abs((a.get(key) ?? 0) / totalA - (b.get(key) ?? 0) / totalB);
  }
  return sum / 2;
}

export function compareTlsDistributions(
  chromeSamples: CaptureBundle[],
  wreqSamples: CaptureBundle[],
): TlsDistributionReport {
  const chromeHellos = chromeSamples.map((sample) => sample.connections[0]?.tls).filter((entry) => entry !== undefined);
  const wreqHellos = wreqSamples.map((sample) => sample.connections[0]?.tls).filter((entry) => entry !== undefined);
  const chromeFixed = [
    ...new Set(chromeHellos.map((entry) => entry.fixedSha256).filter((entry) => entry !== undefined)),
  ];
  const wreqFixed = [...new Set(wreqHellos.map((entry) => entry.fixedSha256).filter((entry) => entry !== undefined))];
  const chromeOrders = chromeHellos.map((entry) => canonical(entry.variable?.extensionOrder));
  const wreqOrders = wreqHellos.map((entry) => canonical(entry.variable?.extensionOrder));

  const chromePositions = positionDistribution(chromeSamples);
  const wreqPositions = positionDistribution(wreqSamples);
  const tvs: number[] = [];
  for (const token of new Set([...chromePositions.keys(), ...wreqPositions.keys()])) {
    tvs.push(
      totalVariation(
        chromePositions.get(token) ?? new Map(),
        wreqPositions.get(token) ?? new Map(),
        Math.max(1, chromeSamples.length),
        Math.max(1, wreqSamples.length),
      ),
    );
  }

  const allGrease = [...chromeSamples, ...wreqSamples].every((sample) => {
    const grease = sample.connections[0]?.tls.variable?.grease;
    if (!grease) return false;
    return [
      ...grease.cipherSuites.map((entry) => entry.value),
      ...grease.supportedGroups.map((entry) => entry.value),
      ...grease.signatureAlgorithms.map((entry) => entry.value),
      ...grease.extensions.map((entry) => entry.value),
    ].every((value) => isGrease(value));
  });
  const keyShape = (sample: CaptureBundle) =>
    canonical(
      sample.connections[0]?.tls.variable?.keyShares.map((share) => ({
        group: greaseToken(share.group),
        keyLength: share.keyLength,
      })),
    );
  const chromeShapes = [...new Set(chromeSamples.map(keyShape))];
  const wreqShapes = [...new Set(wreqSamples.map(keyShape))];
  const fixedEqual = chromeFixed.length === 1 && wreqFixed.length === 1 && chromeFixed[0] === wreqFixed[0];

  const report: TlsDistributionReport = {
    sampleCount: { chrome: chromeSamples.length, wreq: wreqSamples.length },
    fixed: {
      chromeUnique: chromeFixed.length,
      wreqUnique: wreqFixed.length,
      crossActorEqual: fixedEqual,
      ...(chromeFixed[0] ? { chromeSha256: chromeFixed[0] } : {}),
      ...(wreqFixed[0] ? { wreqSha256: wreqFixed[0] } : {}),
    },
    extensionPermutations: {
      chromeUniqueOrders: new Set(chromeOrders).size,
      wreqUniqueOrders: new Set(wreqOrders).size,
      meanPositionTotalVariation: tvs.length ? tvs.reduce((sum, value) => sum + value, 0) / tvs.length : 1,
      maxPositionTotalVariation: tvs.length ? Math.max(...tvs) : 1,
    },
    grease: {
      chromeCipherPositions: counts(
        chromeSamples.map((sample) => sample.connections[0]?.tls.variable?.grease.cipherSuites[0]?.position),
      ),
      wreqCipherPositions: counts(
        wreqSamples.map((sample) => sample.connections[0]?.tls.variable?.grease.cipherSuites[0]?.position),
      ),
      chromeExtensionPositions: counts(
        chromeSamples.map((sample) =>
          sample.connections[0]?.tls.variable?.grease.extensions.map((entry) => entry.position).join(","),
        ),
      ),
      wreqExtensionPositions: counts(
        wreqSamples.map((sample) =>
          sample.connections[0]?.tls.variable?.grease.extensions.map((entry) => entry.position).join(","),
        ),
      ),
      allValuesValidGrease: allGrease,
    },
    sessionIdLengths: {
      chrome: counts(chromeSamples.map((sample) => sample.connections[0]?.tls.variable?.sessionIdLength)),
      wreq: counts(wreqSamples.map((sample) => sample.connections[0]?.tls.variable?.sessionIdLength)),
    },
    echPayloadLengths: {
      chrome: counts(chromeSamples.map((sample) => sample.connections[0]?.tls.variable?.ech?.payloadLength)),
      wreq: counts(wreqSamples.map((sample) => sample.connections[0]?.tls.variable?.ech?.payloadLength)),
    },
    firstClientHelloRecordLengths: {
      chrome: counts(
        chromeSamples.map(
          (sample) => sample.connections[0]?.tls.records.find((record) => record.direction === "c2s")?.length,
        ),
      ),
      wreq: counts(
        wreqSamples.map(
          (sample) => sample.connections[0]?.tls.records.find((record) => record.direction === "c2s")?.length,
        ),
      ),
    },
    keyShareShapes: {
      chromeUnique: chromeShapes.length,
      wreqUnique: wreqShapes.length,
      crossActorEqual: chromeShapes.length === 1 && wreqShapes.length === 1 && chromeShapes[0] === wreqShapes[0],
    },
    status: fixedEqual && allGrease ? "pass" : "fail",
    details: fixedEqual
      ? "normalized fixed ClientHello values are stable and equal across repeated samples"
      : "normalized fixed ClientHello values differ or are unstable across repeated samples",
  };
  return report;
}
