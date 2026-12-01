#!/usr/bin/env node
/**
 * Optional loopback packet-capture comparison for real Chrome versus wreq.
 *
 * The raw TCP tap used by the main differential harness already proves write ordering,
 * segmentation as seen in user space, and pacing. This script adds the kernel-visible
 * TCP layer when macOS BPF access is available: SYN options (MSS/window scale/SACK/
 * timestamps), packet segmentation, inter-packet pacing, and write-coalescing bursts.
 * If /dev/bpf* is not readable, it writes an explicit skip artifact instead of treating
 * user-space tap data as kernel proof.
 */
import { spawn, type ChildProcess } from "node:child_process";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { runChromeScenario, runWreqScenario, type ActorRunResult } from "./drivers.js";
import { ProbeServer } from "./probe-server.js";
import { makeScenarioTarget } from "./scenarios.js";

interface TcpPacket {
  timestampSeconds: number;
  srcPort: number;
  dstPort: number;
  direction: "c2s" | "s2c";
  flags: string;
  payloadLength: number;
  window?: number;
  optionsRaw: string;
  mss?: number;
  windowScale?: number;
  sackPermitted?: boolean;
  timestamps?: boolean;
}

export interface TcpSynProof {
  mss?: number;
  windowScale?: number;
  sackPermitted?: boolean;
  timestamps?: boolean;
  window?: number;
  optionsRaw: string;
  optionsShape: string;
}

interface TcpCaptureProof {
  packetCount: number;
  clientDataPacketCount: number;
  serverDataPacketCount: number;
  syn?: TcpSynProof;
  clientDataLengths: number[];
  clientDataLengthHistogram: Record<string, number>;
  clientInterarrivalMs: number[];
  pacingHistogram: Record<string, number>;
  medianInterarrivalMs?: number;
  coalescedBurstCount: number;
  maxCoalescedBurstBytes: number;
  parseErrors: string[];
}

interface ActorCapture {
  actor: "chrome" | "wreq";
  actorResult: Pick<ActorRunResult, "ok" | "unsupported" | "error" | "durationMs">;
  tcpdumpOutput: string;
  tcpdumpStderr: string;
  proof: TcpCaptureProof;
}

function endpointPort(endpoint: string): number | undefined {
  const match = /\.(\d+)$/.exec(endpoint.replace(/:$/, ""));
  return match ? Number(match[1]) : undefined;
}

function numericOption(text: string, name: string): number | undefined {
  const match = new RegExp(`(?:^|,)${name} (\\d+)`).exec(text);
  return match ? Number(match[1]) : undefined;
}

function tcpOptionsShape(optionsRaw: string): string {
  return optionsRaw.replace(/TS val \d+ ecr \d+/, "TS val <variable> ecr <variable>");
}

export function parseTcpdumpOutput(text: string, serverPort: number): TcpCaptureProof {
  const packets: TcpPacket[] = [];
  const parseErrors: string[] = [];
  for (const line of text.split("\n")) {
    if (line.trim() === "") continue;
    const match = /^\s*(\d+\.\d+)\s+IP6?\s+(?:\(.*?\)\s+)?(\S+)\s+>\s+(\S+):\s+Flags\s+\[([^\]]+)\](.*)$/.exec(line);
    if (!match) {
      if (!line.includes("tcpdump:") && !line.includes("packets captured") && !line.includes("packets received")) {
        parseErrors.push(line.slice(0, 240));
      }
      continue;
    }
    const timestamp = match[1] ?? "";
    const source = match[2] ?? "";
    const destination = match[3] ?? "";
    const flags = match[4] ?? "";
    const rest = match[5] ?? "";
    const srcPort = endpointPort(source);
    const dstPort = endpointPort(destination);
    if (srcPort === undefined || dstPort === undefined) {
      parseErrors.push(`endpoint parse: ${line.slice(0, 180)}`);
      continue;
    }
    const direction = dstPort === serverPort ? "c2s" : srcPort === serverPort ? "s2c" : undefined;
    if (!direction) continue;
    const optionsRaw = /options \[([^\]]*)\]/.exec(rest)?.[1] ?? "";
    const lengthMatch = /, length (\d+)/.exec(rest);
    const windowMatch = /win (\d+)/.exec(rest);
    const mss = numericOption(optionsRaw, "mss");
    const windowScale = numericOption(optionsRaw, "wscale");
    packets.push({
      timestampSeconds: Number(timestamp),
      srcPort,
      dstPort,
      direction,
      flags,
      payloadLength: lengthMatch ? Number(lengthMatch[1]) : 0,
      ...(windowMatch ? { window: Number(windowMatch[1]) } : {}),
      optionsRaw,
      ...(mss !== undefined ? { mss } : {}),
      ...(windowScale !== undefined ? { windowScale } : {}),
      sackPermitted: optionsRaw.includes("sackOK"),
      timestamps: optionsRaw.includes("TS val"),
    });
  }

  const synPacket = packets.find(
    (packet) => packet.direction === "c2s" && packet.flags.includes("S") && !packet.flags.includes("."),
  );
  const syn: TcpSynProof | undefined = synPacket
    ? {
        ...(synPacket.mss !== undefined ? { mss: synPacket.mss } : {}),
        ...(synPacket.windowScale !== undefined ? { windowScale: synPacket.windowScale } : {}),
        ...(synPacket.sackPermitted !== undefined ? { sackPermitted: synPacket.sackPermitted } : {}),
        ...(synPacket.timestamps !== undefined ? { timestamps: synPacket.timestamps } : {}),
        ...(synPacket.window !== undefined ? { window: synPacket.window } : {}),
        optionsRaw: synPacket.optionsRaw,
        optionsShape: tcpOptionsShape(synPacket.optionsRaw),
      }
    : undefined;

  const primaryClientPort = synPacket?.srcPort;
  const primaryPackets =
    primaryClientPort === undefined
      ? packets
      : packets.filter((packet) => packet.srcPort === primaryClientPort || packet.dstPort === primaryClientPort);
  const clientData = primaryPackets.filter((packet) => packet.direction === "c2s" && packet.payloadLength > 0);
  const serverData = primaryPackets.filter((packet) => packet.direction === "s2c" && packet.payloadLength > 0);
  const clientDataLengths = clientData.map((packet) => packet.payloadLength);
  const histogram = (values: number[]): Record<string, number> => {
    const result: Record<string, number> = {};
    for (const value of values) result[String(value)] = (result[String(value)] ?? 0) + 1;
    return result;
  };
  const clientInterarrivalMs = clientData
    .slice(1)
    .map((packet, index) =>
      Math.max(0, (packet.timestampSeconds - (clientData[index]?.timestampSeconds ?? packet.timestampSeconds)) * 1000),
    );
  const pacingHistogram = (values: number[]): Record<string, number> => {
    const bucket = (value: number) =>
      value < 0.1 ? "<0.1ms" : value < 0.5 ? "0.1-0.5ms" : value < 1 ? "0.5-1ms" : value < 5 ? "1-5ms" : ">=5ms";
    const result: Record<string, number> = {};
    for (const value of values) result[bucket(value)] = (result[bucket(value)] ?? 0) + 1;
    return result;
  };
  const sortedInterarrival = [...clientInterarrivalMs].sort((left, right) => left - right);
  const medianInterarrivalMs =
    sortedInterarrival.length > 0 ? sortedInterarrival[Math.floor(sortedInterarrival.length / 2)] : undefined;
  let coalescedBurstCount = 0;
  let maxCoalescedBurstBytes = 0;
  let activeBurstBytes = 0;
  for (const [index, packet] of clientData.entries()) {
    const previous = index > 0 ? clientData[index - 1] : undefined;
    const coalesced = previous !== undefined && (packet.timestampSeconds - previous.timestampSeconds) * 1000 < 0.1;
    if (coalesced) {
      activeBurstBytes += packet.payloadLength;
      coalescedBurstCount += 1;
      maxCoalescedBurstBytes = Math.max(maxCoalescedBurstBytes, activeBurstBytes);
    } else {
      activeBurstBytes = packet.payloadLength;
    }
  }

  return {
    packetCount: packets.length,
    clientDataPacketCount: clientData.length,
    serverDataPacketCount: serverData.length,
    ...(syn ? { syn } : {}),
    clientDataLengths,
    clientDataLengthHistogram: histogram(clientDataLengths),
    clientInterarrivalMs,
    pacingHistogram: pacingHistogram(clientInterarrivalMs),
    ...(medianInterarrivalMs !== undefined ? { medianInterarrivalMs } : {}),
    coalescedBurstCount,
    maxCoalescedBurstBytes,
    parseErrors,
  };
}

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value !== null && typeof value === "object") {
    return `{${Object.keys(value as Record<string, unknown>)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

export function compareProofs(chrome: TcpCaptureProof, wreq: TcpCaptureProof): Record<string, unknown> {
  const synKeys: Array<keyof TcpSynProof> = [
    "mss",
    "windowScale",
    "sackPermitted",
    "timestamps",
    "window",
    "optionsShape",
  ];
  const synDifferences = synKeys
    .filter((key) => canonical(chrome.syn?.[key]) !== canonical(wreq.syn?.[key]))
    .map((key) => ({ key, chrome: chrome.syn?.[key], wreq: wreq.syn?.[key] }));
  return {
    synExactMatch: synDifferences.length === 0,
    synDifferences,
    clientSegmentationExactMatch: canonical(chrome.clientDataLengths) === canonical(wreq.clientDataLengths),
    chromeClientDataLengths: chrome.clientDataLengths,
    wreqClientDataLengths: wreq.clientDataLengths,
    segmentationHistogramMatch:
      canonical(chrome.clientDataLengthHistogram) === canonical(wreq.clientDataLengthHistogram),
    pacingHistogramMatch: canonical(chrome.pacingHistogram) === canonical(wreq.pacingHistogram),
    chromePacingHistogram: chrome.pacingHistogram,
    wreqPacingHistogram: wreq.pacingHistogram,
    writeCoalescingMatch:
      chrome.coalescedBurstCount === wreq.coalescedBurstCount &&
      chrome.maxCoalescedBurstBytes === wreq.maxCoalescedBurstBytes,
    chromeWriteCoalescing: {
      burstCount: chrome.coalescedBurstCount,
      maxBurstBytes: chrome.maxCoalescedBurstBytes,
    },
    wreqWriteCoalescing: {
      burstCount: wreq.coalescedBurstCount,
      maxBurstBytes: wreq.maxCoalescedBurstBytes,
    },
  };
}

interface TcpdumpProcess {
  child: ChildProcess;
  stdout: () => string;
  stderr: () => string;
  exited: () => boolean;
}

function startTcpdump(port: number): TcpdumpProcess {
  const child = spawn("/usr/sbin/tcpdump", ["-i", "lo0", "-nn", "-tt", "-vv", "-l", `tcp port ${port}`], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  let exited = false;
  child.stdout.on("data", (chunk) => (stdout += chunk));
  child.stderr.on("data", (chunk) => (stderr += chunk));
  child.on("error", (error) => {
    stderr += `spawn: ${error.message}\n`;
    exited = true;
  });
  child.once("close", () => {
    exited = true;
  });
  return { child, stdout: () => stdout, stderr: () => stderr, exited: () => exited };
}

async function stopTcpdump(process: TcpdumpProcess): Promise<void> {
  if (process.exited()) return;
  process.child.kill("SIGINT");
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      process.child.kill("SIGKILL");
      resolve();
    }, 2000);
    process.child.once("close", () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

async function captureActor(
  actor: "chrome" | "wreq",
): Promise<ActorCapture | { actor: "chrome" | "wreq"; captureError: string }> {
  const probe = await ProbeServer.start({ alpnProtocols: ["h2", "http/1.1"], label: `packet-${actor}` });
  try {
    const target = makeScenarioTarget({
      scenario: "h2-navigation",
      sampleIndex: 0,
      host: "wreq.localhost",
      altHost: "alt.localhost",
      port: probe.port,
    });
    const tcpdump = startTcpdump(probe.port);
    // tcpdump exits immediately when BPF permission is missing. Give it a short startup
    // window so the artifact can distinguish that environmental failure from a real capture.
    await delay(400);
    if (tcpdump.exited() || tcpdump.stderr().includes("permission") || tcpdump.stderr().includes("Permission denied")) {
      return { actor, captureError: tcpdump.stderr().trim() || "tcpdump exited before capture startup" };
    }
    const result = actor === "chrome" ? await runChromeScenario(target) : await runWreqScenario(target);
    await delay(500);
    await stopTcpdump(tcpdump);
    return {
      actor,
      actorResult: {
        ok: result.ok,
        ...(result.unsupported !== undefined ? { unsupported: result.unsupported } : {}),
        ...(result.error !== undefined ? { error: result.error } : {}),
        durationMs: result.durationMs,
      },
      tcpdumpOutput: tcpdump.stdout(),
      tcpdumpStderr: tcpdump.stderr(),
      proof: parseTcpdumpOutput(tcpdump.stdout(), probe.port),
    };
  } catch (error) {
    return { actor, captureError: error instanceof Error ? error.message : String(error) };
  } finally {
    await probe.close();
  }
}

interface PrivilegedHelper {
  dir: string;
  child: ChildProcess;
  stdout: () => string;
  stderr: () => string;
  exited: () => boolean;
}

function privilegedHelperScript(): string {
  return `#!/bin/sh
dir="$1"
for name in chrome wreq; do
  start="$dir/start-$name"
  stop="$dir/stop-$name"
  ready="$dir/ready-$name"
  donefile="$dir/done-$name"
  out="$dir/$name.tcpdump.txt"
  err="$dir/$name.tcpdump.err"
  count=0
  while [ ! -f "$start" ]; do
    count=$((count + 1))
    if [ -f "$dir/abort" ] || [ "$count" -gt 1200 ]; then
      echo "timed out waiting for $name start trigger" >&2
      exit 3
    fi
    sleep 0.1
  done
  port=$(cat "$start")
  rm -f "$out" "$err" "$ready" "$donefile" "$stop"
  /usr/sbin/tcpdump -i lo0 -nn -tt -vv -l "tcp port $port" >"$out" 2>"$err" &
  pid=$!
  echo "$pid" >"$dir/pid-$name"
  sleep 0.5
  touch "$ready"
  count=0
  while [ ! -f "$stop" ]; do
    count=$((count + 1))
    if [ -f "$dir/abort" ] || [ "$count" -gt 200 ]; then
      break
    fi
    sleep 0.1
  done
  kill -TERM "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  touch "$donefile"
done
`;
}

function startPrivilegedHelper(): PrivilegedHelper {
  const dir = mkdtempSync(join(tmpdir(), "wreq-packet-capture-"));
  const helperPath = join(dir, "capture-helper.sh");
  writeFileSync(helperPath, privilegedHelperScript(), { mode: 0o755 });
  const command = `/bin/sh ${helperPath} ${dir}`;
  const child = spawn("osascript", ["-e", `do shell script ${JSON.stringify(command)} with administrator privileges`], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  let exited = false;
  child.stdout.on("data", (chunk) => (stdout += chunk));
  child.stderr.on("data", (chunk) => (stderr += chunk));
  child.on("error", (error) => {
    stderr += `spawn: ${error.message}\n`;
    exited = true;
  });
  child.once("close", () => {
    exited = true;
  });
  return { dir, child, stdout: () => stdout, stderr: () => stderr, exited: () => exited };
}

async function waitForCaptureFile(file: string, helper: PrivilegedHelper, timeoutMs: number): Promise<void> {
  const started = Date.now();
  while (!existsSync(file)) {
    if (helper.exited()) {
      throw new Error(helper.stderr().trim() || helper.stdout().trim() || "privileged capture helper exited");
    }
    if (Date.now() - started > timeoutMs) throw new Error(`timed out waiting for ${file}`);
    await delay(100);
  }
}

function actorCaptureFromFiles(
  actor: "chrome" | "wreq",
  dir: string,
  result: ActorRunResult,
  port: number,
): ActorCapture {
  const output = readFileSync(join(dir, `${actor}.tcpdump.txt`), "utf8");
  const stderr = readFileSync(join(dir, `${actor}.tcpdump.err`), "utf8");
  return {
    actor,
    actorResult: {
      ok: result.ok,
      ...(result.unsupported !== undefined ? { unsupported: result.unsupported } : {}),
      ...(result.error !== undefined ? { error: result.error } : {}),
      durationMs: result.durationMs,
    },
    tcpdumpOutput: output,
    tcpdumpStderr: stderr,
    proof: parseTcpdumpOutput(output, port),
  };
}

async function captureActorPrivileged(
  actor: "chrome" | "wreq",
  helper: PrivilegedHelper,
): Promise<ActorCapture | { actor: "chrome" | "wreq"; captureError: string }> {
  const probe = await ProbeServer.start({ alpnProtocols: ["h2", "http/1.1"], label: `packet-privileged-${actor}` });
  try {
    const target = makeScenarioTarget({
      scenario: "h2-navigation",
      sampleIndex: 0,
      host: "wreq.localhost",
      altHost: "alt.localhost",
      port: probe.port,
    });
    writeFileSync(join(helper.dir, `start-${actor}`), String(probe.port));
    await waitForCaptureFile(join(helper.dir, `ready-${actor}`), helper, 90_000);
    await delay(150);
    const result = actor === "chrome" ? await runChromeScenario(target) : await runWreqScenario(target);
    writeFileSync(join(helper.dir, `stop-${actor}`), "stop");
    await waitForCaptureFile(join(helper.dir, `done-${actor}`), helper, 10_000);
    return actorCaptureFromFiles(actor, helper.dir, result, probe.port);
  } catch (error) {
    return { actor, captureError: error instanceof Error ? error.message : String(error) };
  } finally {
    try {
      writeFileSync(join(helper.dir, `stop-${actor}`), "stop");
    } catch {}
    await probe.close();
  }
}

async function finishPrivilegedHelper(helper: PrivilegedHelper): Promise<void> {
  if (helper.exited()) return;
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      try {
        writeFileSync(join(helper.dir, "abort"), "abort");
      } catch {}
      helper.child.kill("SIGKILL");
      resolve();
    }, 3000);
    helper.child.once("close", () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

async function capturePairPrivileged(): Promise<{
  chrome: ActorCapture | { actor: "chrome" | "wreq"; captureError: string };
  wreq: ActorCapture | { actor: "chrome" | "wreq"; captureError: string };
  helperError?: string;
}> {
  const helper = startPrivilegedHelper();
  try {
    const chrome = await captureActorPrivileged("chrome", helper);
    const wreq = await captureActorPrivileged("wreq", helper);
    await finishPrivilegedHelper(helper);
    const helperError = helper.stderr().trim() || undefined;
    return { chrome, wreq, ...(helperError ? { helperError } : {}) };
  } catch (error) {
    try {
      writeFileSync(join(helper.dir, "abort"), "abort");
    } catch {}
    await finishPrivilegedHelper(helper);
    const message = error instanceof Error ? error.message : String(error);
    return {
      chrome: { actor: "chrome", captureError: message },
      wreq: { actor: "wreq", captureError: message },
    };
  }
}

function selfTest(): void {
  const sample = `1700000000.000001 IP 127.0.0.1.50123 > 127.0.0.1.443: Flags [S], seq 1, win 65535, options [mss 16344,nop,wscale 6,nop,nop,TS val 1 ecr 0,sackOK,eol], length 0
1700000000.000101 IP 127.0.0.1.50123 > 127.0.0.1.443: Flags [P.], seq 1:101, ack 1, win 65535, length 100
1700000000.000151 IP 127.0.0.1.50123 > 127.0.0.1.443: Flags [P.], seq 101:201, ack 1, win 65535, length 100
1700000000.000201 IP 127.0.0.1.443 > 127.0.0.1.50123: Flags [P.], seq 1:51, ack 201, win 65535, length 50
`;
  const proof = parseTcpdumpOutput(sample, 443);
  assert.equal(proof.packetCount, 4);
  assert.equal(proof.syn?.mss, 16344);
  assert.equal(proof.syn?.windowScale, 6);
  assert.equal(proof.syn?.sackPermitted, true);
  assert.equal(proof.syn?.timestamps, true);
  assert.deepEqual(proof.clientDataLengths, [100, 100]);
  assert.equal(proof.coalescedBurstCount, 1);
  assert.equal(proof.maxCoalescedBurstBytes, 200);
  assert.equal(proof.parseErrors.length, 0);
  console.log("packet-capture parser self-test passed");
}

async function main(): Promise<void> {
  if (process.argv.includes("--self-test")) {
    selfTest();
    return;
  }
  const outIndex = process.argv.indexOf("--out");
  const out =
    outIndex >= 0
      ? (process.argv[outIndex + 1] ?? "artifacts/differential/packet-capture.json")
      : "artifacts/differential/packet-capture.json";
  // First use the OS authorization prompt. It is narrowly scoped to a helper that runs
  // tcpdump on the two ephemeral loopback scenario ports and does not alter BPF or system
  // permissions. If the user declines, the resulting error is recorded as the skip reason.
  const privileged = await capturePairPrivileged();
  let chrome = privileged.chrome;
  let wreq = privileged.wreq;
  // If the administrator prompt was declined but BPF is nevertheless readable (for example
  // because ChmodBPF is installed), fall back to the direct unprivileged path.
  if (!("proof" in chrome)) {
    const fallback = await captureActor("chrome");
    if ("proof" in fallback) chrome = fallback;
  }
  if (!("proof" in wreq)) {
    const fallback = await captureActor("wreq");
    if ("proof" in fallback) wreq = fallback;
  }
  const captures = [chrome, wreq].filter((entry): entry is ActorCapture => "proof" in entry);
  const captureErrors = [chrome, wreq]
    .filter((entry): entry is { actor: "chrome" | "wreq"; captureError: string } => "captureError" in entry)
    .map((entry) => ({ actor: entry.actor, error: entry.captureError }));
  const report: Record<string, unknown> = {
    schemaVersion: 2,
    generatedAt: new Date().toISOString(),
    interface: "lo0",
    scenario: "h2-navigation",
    comparison:
      "client SYN MSS/window-scale/SACK/timestamps/raw option order, client segmentation, pacing histograms, and write-coalescing bursts",
  };
  const chromeCapture = captures.find((capture) => capture.actor === "chrome");
  const wreqCapture = captures.find((capture) => capture.actor === "wreq");
  if (chromeCapture && wreqCapture) {
    report.status = "captured";
    report.chrome = chromeCapture.proof;
    report.wreq = wreqCapture.proof;
    report.comparisonResult = compareProofs(chromeCapture.proof, wreqCapture.proof);
    report.actorExecution = captures.map((capture) => ({ actor: capture.actor, ...capture.actorResult }));
  } else {
    report.status = "skip";
    report.captureErrors = captureErrors;
    if (privileged.helperError) report.helperError = privileged.helperError;
    report.requiredAction = "grant this user permission to open /dev/bpf* or run tcpdump with appropriate privileges";
  }
  await mkdir(out.split("/").slice(0, -1).join("/") || ".", { recursive: true });
  await writeFile(out, `${JSON.stringify(report, null, 2)}\n`);
  console.log(JSON.stringify({ status: report.status, out, captureErrors }, null, 2));
  if (report.status !== "captured") process.exitCode = 2;
}
main().catch((error) => {
  console.error(error instanceof Error ? (error.stack ?? error.message) : error);
  process.exitCode = 1;
});
