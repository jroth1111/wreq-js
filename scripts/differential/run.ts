import { mkdir, writeFile } from "node:fs/promises";
import { spawn } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import {
  compareScenarioCaptures,
  compareTlsDistributions,
  slimConnection,
  type CaptureBundle,
  type CheckResult,
  type ScenarioComparison,
  type TlsDistributionReport,
} from "./compare.js";
import { runChromeScenario, runWreqScenario, type ActorRunResult } from "./drivers.js";
import { ProbeServer } from "./probe-server.js";
import { DEFAULT_MATRIX, makeScenarioTarget, SCENARIOS, type ScenarioId } from "./scenarios.js";

interface CliOptions {
  samples: number;
  matrixSamples: number;
  scenarios: ScenarioId[];
  host: string;
  altHost: string;
  out: string;
  oracle: boolean;
  skipDifferential: boolean;
}

interface HarnessReport {
  schemaVersion: 1;
  generatedAt: string;
  host: string;
  altHost: string;
  summary: {
    pass: number;
    fail: number;
    warn: number;
    skip: number;
    ok: boolean;
  };
  tlsDistribution?: TlsDistributionReport;
  scenarios: ScenarioComparison[];
  oracle?: CheckResult;
  captures?: {
    tlsDistribution?: {
      chrome: CaptureBundle[];
      wreq: CaptureBundle[];
    };
  };
}

function parseScenarioList(value: string): ScenarioId[] {
  const names = value
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);
  for (const name of names) {
    if (!(name in SCENARIOS)) throw new Error(`unknown scenario ${name}`);
  }
  return names as ScenarioId[];
}

function parseArgs(argv: string[]): CliOptions {
  const options: CliOptions = {
    samples: 20,
    matrixSamples: 1,
    scenarios: DEFAULT_MATRIX,
    host: process.env.DIFF_HOST ?? "wreq.localhost",
    altHost: process.env.DIFF_ALT_HOST ?? "alt.localhost",
    out: "artifacts/differential/report.json",
    oracle: false,
    skipDifferential: false,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    const next = () => {
      index += 1;
      const value = argv[index];
      if (value === undefined) throw new Error(`${arg} requires a value`);
      return value;
    };
    if (arg === "--samples") options.samples = Number(next());
    else if (arg === "--matrix-samples") options.matrixSamples = Number(next());
    else if (arg === "--scenario") options.scenarios = parseScenarioList(next());
    else if (arg === "--host") options.host = next();
    else if (arg === "--alt-host") options.altHost = next();
    else if (arg === "--out") options.out = next();
    else if (arg === "--oracle") options.oracle = true;
    else if (arg === "--skip-differential") options.skipDifferential = true;
    else throw new Error(`unknown argument ${arg}`);
  }
  if (!Number.isInteger(options.samples) || options.samples < 1)
    throw new Error("--samples must be a positive integer");
  if (!Number.isInteger(options.matrixSamples) || options.matrixSamples < 1) {
    throw new Error("--matrix-samples must be a positive integer");
  }
  return options;
}

function probeOptionsFor(scenario: ScenarioId): Parameters<typeof ProbeServer.start>[0] {
  if (scenario === "tls-hrr-navigation") {
    return { alpnProtocols: ["http/1.1"], forceHelloRetryRequest: true, label: scenario };
  }
  const mode = SCENARIOS[scenario].protocolMode;
  if (mode === "http") return { plaintext: true, label: scenario };
  if (mode === "h2") return { alpnProtocols: ["h2", "http/1.1"], label: scenario };
  if (mode === "tls12") return { alpnProtocols: ["h2", "http/1.1"], maxVersion: "TLSv1.2", label: scenario };
  return { alpnProtocols: ["http/1.1"], label: scenario };
}

async function captureActor(
  probe: ProbeServer,
  actor: "chrome" | "wreq",
  scenario: ScenarioId,
  sampleIndex: number,
  host: string,
  altHost: string,
): Promise<CaptureBundle> {
  probe.reset();
  const target = makeScenarioTarget({ scenario, sampleIndex, host, altHost, port: probe.port });
  const result: ActorRunResult = actor === "chrome" ? await runChromeScenario(target) : await runWreqScenario(target);
  await delay(120);
  const connections = probe.analyzeConnections().map(slimConnection);
  return {
    actor,
    scenario,
    sampleIndex,
    result,
    connections,
    requests: probe.requests.map((request) => ({
      ...request,
      headers: request.headers.map((entry) => [...entry] as [string, string]),
    })),
    websockets: probe.websockets.map((entry) => ({
      ...entry,
      upgradeHeaders: entry.upgradeHeaders.map((header) => [...header] as [string, string]),
      messages: [...entry.messages],
    })),
  };
}

async function capturePair(
  probe: ProbeServer,
  scenario: ScenarioId,
  sampleIndex: number,
  host: string,
  altHost: string,
): Promise<{ chrome: CaptureBundle; wreq: CaptureBundle; comparison: ScenarioComparison }> {
  const chrome = await captureActor(probe, "chrome", scenario, sampleIndex, host, altHost);
  const wreq = await captureActor(probe, "wreq", scenario, sampleIndex, host, altHost);
  return { chrome, wreq, comparison: compareScenarioCaptures(chrome, wreq) };
}

async function runOracle(): Promise<CheckResult> {
  return await new Promise((resolve) => {
    const child = spawn(process.execPath, ["--import", "tsx", "scripts/verify-fp.ts"], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.once("close", (code) => {
      const output = `${stdout}${stderr}`.trim();
      resolve({
        name: "independent fingerprint oracle",
        status: code === 0 ? "pass" : "fail",
        details: output.slice(-4000) || `verify-fp exited ${code}`,
        differences: [],
      });
    });
  });
}

async function main(): Promise<void> {
  const options = parseArgs(process.argv.slice(2));
  const comparisons: ScenarioComparison[] = [];
  const tlsSamples = { chrome: [] as CaptureBundle[], wreq: [] as CaptureBundle[] };

  if (!options.skipDifferential) {
    const tlsProbe = await ProbeServer.start(probeOptionsFor("h2-navigation"));
    try {
      for (let sample = 0; sample < options.samples; sample += 1) {
        const pair = await capturePair(tlsProbe, "h2-navigation", sample, options.host, options.altHost);
        tlsSamples.chrome.push(pair.chrome);
        tlsSamples.wreq.push(pair.wreq);
        if (sample === 0) comparisons.push(pair.comparison);
      }
    } finally {
      await tlsProbe.close();
    }

    for (const scenario of options.scenarios) {
      if (scenario === "h2-navigation") continue;
      const probe = await ProbeServer.start(probeOptionsFor(scenario));
      try {
        for (let sample = 0; sample < options.matrixSamples; sample += 1) {
          comparisons.push((await capturePair(probe, scenario, sample, options.host, options.altHost)).comparison);
        }
      } finally {
        await probe.close();
      }
    }
  }

  const tlsDistribution = options.skipDifferential
    ? undefined
    : compareTlsDistributions(tlsSamples.chrome, tlsSamples.wreq);
  const oracle: CheckResult = options.oracle
    ? await runOracle()
    : {
        name: "independent fingerprint oracle",
        status: "skip",
        details:
          "pass --oracle or run npm run test:differential to execute scripts/verify-fp.ts against the external oracle",
        differences: [],
      };
  const allChecks = [...comparisons.flatMap((entry) => entry.checks), oracle];
  const pass =
    allChecks.filter((entry) => entry.status === "pass").length + (tlsDistribution?.status === "pass" ? 1 : 0);
  const fail =
    allChecks.filter((entry) => entry.status === "fail").length + (tlsDistribution?.status === "fail" ? 1 : 0);
  const warn =
    allChecks.filter((entry) => entry.status === "warn").length + (tlsDistribution?.status === "warn" ? 1 : 0);
  const skip = allChecks.filter((entry) => entry.status === "skip").length;
  const report: HarnessReport = {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    host: options.host,
    altHost: options.altHost,
    summary: { pass, fail, warn, skip, ok: fail === 0 },
    ...(tlsDistribution ? { tlsDistribution } : {}),
    scenarios: comparisons,
    oracle,
    captures: {
      tlsDistribution: tlsSamples,
    },
  };

  await mkdir(options.out.split("/").slice(0, -1).join("/") || ".", { recursive: true });
  await writeFile(options.out, `${JSON.stringify(report, null, 2)}\n`);
  console.log(`wrote ${options.out}`);
  console.log(`summary pass=${pass} fail=${fail} warn=${warn} skip=${skip}`);
  for (const comparison of comparisons) {
    const failing = comparison.checks.filter((entry) => entry.status !== "pass");
    console.log(
      `${comparison.status.toUpperCase()} ${comparison.scenario}#${comparison.sampleIndex}${failing.length ? ` — ${failing.map((entry) => entry.name).join("; ")}` : ""}`,
    );
  }
  if (tlsDistribution) {
    console.log(
      `${tlsDistribution.status.toUpperCase()} tls distribution — fixed=${tlsDistribution.fixed.crossActorEqual} orders chrome/wreq=${tlsDistribution.extensionPermutations.chromeUniqueOrders}/${tlsDistribution.extensionPermutations.wreqUniqueOrders} ech=${JSON.stringify(tlsDistribution.echPayloadLengths)}`,
    );
  }
  process.exitCode = fail === 0 ? 0 : 1;
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
