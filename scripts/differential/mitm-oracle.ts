import { spawn, type ChildProcess } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createConnection } from "node:net";
import { setTimeout as delay } from "node:timers/promises";
import { diffValues } from "./compare.js";
import { runChromeScenario, runWreqScenario } from "./drivers.js";
import { ProbeServer } from "./probe-server.js";
import { makeScenarioTarget, type ScenarioId } from "./scenarios.js";

interface OracleEvent {
  type: string;
  [key: string]: unknown;
}

async function waitForPort(port: number, child: ChildProcess, stderr: () => string): Promise<void> {
  for (let index = 0; index < 100; index += 1) {
    if (child.exitCode !== null) throw new Error(`mitmdump exited ${child.exitCode}: ${stderr()}`);
    const open = await new Promise<boolean>((resolve) => {
      const socket = createConnection({ host: "127.0.0.1", port });
      socket.once("connect", () => {
        socket.end();
        resolve(true);
      });
      socket.once("error", () => resolve(false));
    });
    if (open) return;
    await delay(100);
  }
  throw new Error(`mitmdump did not listen on ${port}: ${stderr()}`);
}

async function readEvents(path: string): Promise<OracleEvent[]> {
  try {
    return (await readFile(path, "utf8"))
      .split("\n")
      .filter(Boolean)
      .map((line) => JSON.parse(line) as OracleEvent);
  } catch {
    return [];
  }
}

function semanticProof(events: OracleEvent[]): unknown {
  return {
    clientHellos: events
      .filter((event) => event.type === "client_hello" && Array.isArray(event.alpn) && event.alpn.length > 0)
      .map((event) => ({
        sni: event.sni,
        alpn: event.alpn,
        cipherSuites: (event.cipherSuites as number[] | undefined)?.filter((value) => (value & 0x0f0f) !== 0x0a0a),
        extensionIds: (event.extensions as Array<{ id?: number }> | undefined)
          ?.map((entry) => entry.id)
          .filter((id) => id !== undefined && (id & 0x0f0f) !== 0x0a0a)
          .sort((a, b) => (a ?? 0) - (b ?? 0)),
        rawLength: undefined,
      })),
    requests: events
      .filter((event) => event.type === "request")
      .map((event) => ({
        method: event.method,
        scheme: event.scheme,
        host: event.host,
        port: event.port,
        path: event.path,
        httpVersion: event.httpVersion,
        headers: (event.headers as Array<[string, string]>).map(([name, value]) => [
          name,
          name.toLowerCase() === "sec-websocket-key" ? "<random>" : value,
        ]),
        contentLength: event.contentLength,
      })),
    websocketMessages: events
      .filter((event) => event.type === "websocket_message" && event.fromClient === true)
      .map((event) => ({ opcode: event.opcode, payloadHex: event.payloadHex })),
  };
}

async function captureActor(
  actor: "chrome" | "wreq",
  scenario: ScenarioId,
  proxyPort: number,
  eventsPath: string,
  before: number,
): Promise<{ events: OracleEvent[]; ok: boolean; error?: string }> {
  const target = makeScenarioTarget({
    scenario,
    sampleIndex: 0,
    host: "wreq.localhost",
    altHost: "alt.localhost",
    port: proxyPort,
  });
  const result = actor === "chrome" ? await runChromeScenario(target) : await runWreqScenario(target);
  await delay(500);
  const events = (await readEvents(eventsPath)).slice(before);
  return { events, ok: result.ok, ...(result.error ? { error: result.error } : {}) };
}

async function main(): Promise<void> {
  const scenario = (process.argv[2] ?? "h2-navigation") as ScenarioId;
  const proxyPort = Number(process.env.WREQ_MITM_PORT ?? 45973);
  const dir = await mkdtemp(join(tmpdir(), "wreq-mitm-"));
  const eventsPath = join(dir, "events.jsonl");
  const probe = await ProbeServer.start({ alpnProtocols: ["h2", "http/1.1"], label: `mitm-${scenario}` });
  let stderr = "";
  const child = spawn(
    "mitmdump",
    [
      "--quiet",
      "--mode",
      `reverse:https://wreq.localhost:${probe.port}@${proxyPort}`,
      "--set",
      "ssl_insecure=true",
      "--set",
      `confdir=${join(dir, "conf")}`,
      "-s",
      "scripts/differential/mitmproxy_addon.py",
    ],
    { env: { ...process.env, WREQ_MITM_EVENTS: eventsPath }, stdio: ["ignore", "ignore", "pipe"] },
  );
  child.stderr.on("data", (chunk) => {
    stderr += chunk;
  });
  try {
    await waitForPort(proxyPort, child, () => stderr);
    const beforeChrome = (await readEvents(eventsPath)).length;
    const chrome = await captureActor("chrome", scenario, proxyPort, eventsPath, beforeChrome);
    const beforeWreq = (await readEvents(eventsPath)).length;
    const wreq = await captureActor("wreq", scenario, proxyPort, eventsPath, beforeWreq);
    const chromeProof = semanticProof(chrome.events);
    const wreqProof = semanticProof(wreq.events);
    const differences = diffValues(chromeProof, wreqProof, "$", [], 100);
    const report = {
      scenario,
      chromeOk: chrome.ok,
      wreqOk: wreq.ok,
      equal: differences.length === 0,
      differences,
      chrome: chromeProof,
      wreq: wreqProof,
    };
    console.log(JSON.stringify(report, null, 2));
    if (!chrome.ok || !wreq.ok || differences.length > 0) process.exitCode = 1;
  } finally {
    child.kill("SIGTERM");
    await probe.close();
    await rm(dir, { recursive: true, force: true });
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
