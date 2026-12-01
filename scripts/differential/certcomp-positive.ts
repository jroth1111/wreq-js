import { spawn, type ChildProcess } from "node:child_process";
import { createServer, Socket, type Server } from "node:net";
import { writeFile } from "node:fs/promises";
import { analyzeTlsChunks, parseTlsRecords, type CaptureChunk } from "./tls.js";
import { makeScenarioTarget } from "./scenarios.js";
import { runChromeScenario, runWreqScenario } from "./drivers.js";

interface ProxyCapture {
  chunks: CaptureChunk[];
  connectionCount: number;
}

const delay = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

async function startBackend(): Promise<{ child: ChildProcess; port: number; output: () => string }> {
  const root = new URL("../../", import.meta.url).pathname;
  const binary = `${root}rust/target/debug/examples/cert_compression_server`;
  const child = spawn(binary, [`${root}src/test/helpers/certs`], {
    cwd: root,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let output = "";
  child.stderr?.on("data", (chunk) => (output += chunk));
  child.stdout?.on("data", (chunk) => (output += chunk));
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    const match = /listening (\d+)/.exec(output);
    if (match) return { child, port: Number(match[1]), output: () => output };
    await delay(25);
  }
  child.kill();
  throw new Error(`certificate compression server did not start: ${output}`);
}

async function startTapProxy(backendPort: number): Promise<{ server: Server; port: number; captures: ProxyCapture[] }> {
  const captures: ProxyCapture[] = [];
  const server = createServer((client) => {
    const started = process.hrtime.bigint();
    const capture: ProxyCapture = { chunks: [], connectionCount: captures.length + 1 };
    captures.push(capture);
    const backend = new Socket();
    const push = (direction: "c2s" | "s2c", bytes: Buffer) => {
      capture.chunks.push({
        direction,
        atMs: Number(process.hrtime.bigint() - started) / 1e6,
        bytes: Buffer.from(bytes),
      });
    };
    client.on("data", (bytes) => {
      push("c2s", Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes));
      if (!backend.destroyed) backend.write(bytes);
    });
    backend.connect(backendPort, "127.0.0.1");
    backend.on("data", (bytes) => {
      push("s2c", Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes));
      if (!client.destroyed) client.write(bytes);
    });
    const closeBoth = () => {
      client.destroy();
      backend.destroy();
    };
    client.on("error", closeBoth);
    backend.on("error", closeBoth);
    client.on("close", () => backend.destroy());
    backend.on("close", () => client.destroy());
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("tap proxy has no port");
  return { server, port: address.port, captures };
}

function proof(chunks: CaptureChunk[]) {
  const tls = analyzeTlsChunks(chunks);
  const c2s = parseTlsRecords(chunks, "c2s").records;
  const s2c = parseTlsRecords(chunks, "s2c").records;
  const firstClientApplication = c2s.find((record) => record.contentType === 23 && record.byteOffset > 5);
  const serverHandshake = s2c.filter(
    (record) => !firstClientApplication || record.atMsFirst <= firstClientApplication.atMsFirst + 1,
  );
  return {
    fixedSha256: tls.clientHello?.normalized.fixedSha256,
    algorithms: tls.clientHello?.normalized.variable.certificateCompressionAlgorithms,
    clientRecords: c2s.slice(0, 4).map((record) => [record.contentType, record.length]),
    serverHandshakeRecords: serverHandshake.slice(0, 3).map((record) => [record.contentType, record.length]),
    errors: tls.errors,
  };
}

const backend = await startBackend();
try {
  const results: Record<string, { proof: ReturnType<typeof proof>; chunks: number }> = {};
  for (const actor of ["chrome", "wreq"] as const) {
    const proxy = await startTapProxy(backend.port);
    const target = makeScenarioTarget({
      scenario: "tls-cert-compression-navigation",
      sampleIndex: 0,
      host: "wreq.localhost",
      altHost: "alt.localhost",
      port: proxy.port,
    });
    if (actor === "chrome") await runChromeScenario(target);
    else await runWreqScenario(target);
    await delay(500);
    proxy.server.close();
    const firstCapture = proxy.captures[0];
    if (!firstCapture) throw new Error(`no TLS capture for ${actor}`);
    // Chrome may open a speculative resumed connection alongside the first full handshake.
    // Certificate compression only occurs in the full handshake, so select the capture with
    // the largest TLS 1.3 server-handshake records rather than merely the most TCP chunks.
    const capture = proxy.captures.reduce((best, candidate) => {
      const score = (entry: typeof firstCapture) =>
        proof(entry.chunks).serverHandshakeRecords.reduce((total, record) => total + Number(record[1] ?? 0), 0);
      return score(candidate) > score(best) ? candidate : best;
    }, firstCapture);
    results[actor] = { proof: proof(capture.chunks), chunks: capture.chunks.length };
  }
  const compressionEvents = (backend.output().match(/certificate-compressed brotli/g) ?? []).length;
  const chromeResult = results.chrome;
  const wreqResult = results.wreq;
  if (!chromeResult || !wreqResult) throw new Error("missing actor capture");
  const sameClientHello = chromeResult.proof.fixedSha256 === wreqResult.proof.fixedSha256;
  const sameServerRecords =
    JSON.stringify(chromeResult.proof.serverHandshakeRecords) ===
    JSON.stringify(wreqResult.proof.serverHandshakeRecords);
  const offersBrotli = Boolean(chromeResult.proof.algorithms?.includes(2) && wreqResult.proof.algorithms?.includes(2));
  const pass = Boolean(sameClientHello && sameServerRecords && offersBrotli && compressionEvents >= 2);
  const report = {
    pass,
    compressionEvents,
    sameClientHello,
    sameServerRecords,
    offersBrotli,
    results,
    serverOutput: backend.output(),
  };
  await writeFile("artifacts/differential/certcomp-positive.json", `${JSON.stringify(report, null, 2)}\n`);
  console.log(
    `compression events=${compressionEvents} clientHello=${sameClientHello} serverRecords=${sameServerRecords} brotli=${offersBrotli}`,
  );
  console.log(pass ? "PASS certificate compression positive control" : "FAIL certificate compression positive control");
  if (!pass) process.exitCode = 1;
} finally {
  backend.child.kill();
}
