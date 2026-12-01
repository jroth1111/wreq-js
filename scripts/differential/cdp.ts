import { spawn, type ChildProcess } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

type CdpEvent = {
  method: string;
  params?: unknown;
};

export class CdpClient {
  private readonly ws: WebSocket;
  private nextId = 1;
  private readonly pending = new Map<number, { resolve: (value: never) => void; reject: (error: Error) => void }>();
  private readonly listeners = new Map<string, Set<(params: unknown) => void>>();
  private readonly opened: Promise<void>;

  constructor(url: string) {
    this.ws = new WebSocket(url);
    this.opened = new Promise((resolve, reject) => {
      this.ws.addEventListener("open", () => resolve(), { once: true });
      this.ws.addEventListener("error", () => reject(new Error(`CDP WebSocket failed for ${url}`)), { once: true });
    });
    this.ws.addEventListener("message", (event) => {
      const message = JSON.parse(String(event.data));
      if (message.id !== undefined) {
        const entry = this.pending.get(message.id);
        if (!entry) return;
        this.pending.delete(message.id);
        if (message.error) entry.reject(new Error(`${message.error.message}: ${message.error.data ?? ""}`));
        else entry.resolve(message.result as never);
        return;
      }
      const eventMessage = message as CdpEvent;
      for (const listener of this.listeners.get(eventMessage.method) ?? []) listener(eventMessage.params);
    });
  }

  async ready(): Promise<void> {
    await this.opened;
  }

  send<T = unknown>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    const id = this.nextId++;
    const promise = new Promise<T>((resolve, reject) => {
      this.pending.set(id, { resolve: resolve as (value: never) => void, reject });
    });
    this.ws.send(JSON.stringify({ id, method, params }));
    return promise;
  }

  once(method: string, timeoutMs = 15000): Promise<unknown> {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.listeners.get(method)?.delete(listener);
        reject(new Error(`timed out waiting for ${method}`));
      }, timeoutMs);
      const listener = (params: unknown) => {
        clearTimeout(timer);
        this.listeners.get(method)?.delete(listener);
        resolve(params);
      };
      const listeners = this.listeners.get(method) ?? new Set<(params: unknown) => void>();
      listeners.add(listener);
      this.listeners.set(method, listeners);
    });
  }

  close(): void {
    this.ws.close();
  }
}

export interface ChromeLaunchOptions {
  chromePath?: string;
  headless?: boolean;
  disableHttp2?: boolean;
  acceptLanguage?: string;
  extraArgs?: string[];
}

export class ChromeInstance {
  constructor(
    readonly child: ChildProcess,
    readonly cdp: CdpClient,
    readonly profile: string,
    readonly devtoolsUrl: string,
  ) {}

  async evaluate<T>(expression: string, awaitPromise = false): Promise<T> {
    const result = await this.cdp.send<{
      result?: { value?: T };
      exceptionDetails?: unknown;
    }>("Runtime.evaluate", {
      expression,
      awaitPromise,
      returnByValue: true,
      userGesture: true,
    });
    if (result.exceptionDetails) {
      throw new Error(`evaluation failed: ${JSON.stringify(result.exceptionDetails).slice(0, 1000)}`);
    }
    return result.result?.value as T;
  }

  async navigate(url: string, timeoutMs = 15000): Promise<void> {
    const loaded = this.cdp.once("Page.loadEventFired", timeoutMs);
    void loaded.catch(() => undefined);
    await this.cdp.send("Page.navigate", { url });
    await loaded;
  }

  async userAgent(): Promise<string> {
    return await this.evaluate<string>("navigator.userAgent");
  }

  async close(): Promise<void> {
    this.cdp.close();
    if (!this.child.killed) this.child.kill("SIGTERM");
    const exited = await Promise.race([
      new Promise<boolean>((resolve) => this.child.once("exit", () => resolve(true))),
      new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 1500)),
    ]);
    if (!exited && !this.child.killed) this.child.kill("SIGKILL");
    await rm(this.profile, { recursive: true, force: true });
  }
}

function localProbeSpkiSha256(): string {
  const certificate = new X509Certificate(readFileSync("src/test/helpers/certs/self-signed.crt"));
  return createHash("sha256")
    .update(certificate.publicKey.export({ format: "der", type: "spki" }))
    .digest("base64");
}

export async function launchChrome(options: ChromeLaunchOptions = {}): Promise<ChromeInstance> {
  const chrome =
    options.chromePath ?? process.env.CHROME_PATH ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
  const profile = await mkdtemp(join(tmpdir(), "wreq-diff-chrome-"));
  const args = [
    ...(options.headless === false ? [] : ["--headless"]),
    "--no-first-run",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--disable-extensions",
    "--ignore-certificate-errors",
    `--ignore-certificate-errors-spki-list=${localProbeSpkiSha256()}`,
    "--no-proxy-server",
    `--accept-lang=${options.acceptLanguage ?? "en-US"}`,
    "--remote-debugging-port=0",
    `--user-data-dir=${profile}`,
  ];
  if (options.disableHttp2) args.push("--disable-http2", "--disable-quic");
  else args.push("--disable-quic");
  if (options.extraArgs) args.push(...options.extraArgs);
  args.push("about:blank");

  const child = spawn(chrome, args, { stdio: ["ignore", "ignore", "pipe"] });
  let stderr = "";
  const devtoolsUrl = await new Promise<string>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Chrome did not expose DevTools. stderr:\n${stderr}`)), 10000);
    child.stderr?.setEncoding("utf8");
    child.stderr?.on("data", (chunk) => {
      stderr += chunk;
      const devtools = /DevTools listening on (ws:\/\/\S+)/.exec(stderr)?.[1];
      if (devtools !== undefined) {
        clearTimeout(timer);
        resolve(devtools);
      }
    });
    child.once("exit", (code) => reject(new Error(`Chrome exited ${code}. stderr:\n${stderr}`)));
  }).catch(async (error) => {
    child.kill("SIGKILL");
    await rm(profile, { recursive: true, force: true });
    throw error;
  });

  try {
    const port = new URL(devtoolsUrl).port;
    let pageWs: string | undefined;
    for (let index = 0; index < 50; index += 1) {
      const targets = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()) as Array<{
        type: string;
        url: string;
        webSocketDebuggerUrl?: string;
      }>;
      pageWs = targets.find((target) => target.type === "page")?.webSocketDebuggerUrl;
      if (pageWs) break;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    if (!pageWs) throw new Error("Chrome did not expose a page target");
    const cdp = new CdpClient(pageWs);
    await cdp.ready();
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Network.enable");
    return new ChromeInstance(child, cdp, profile, devtoolsUrl);
  } catch (error) {
    child.kill("SIGKILL");
    await rm(profile, { recursive: true, force: true });
    throw error;
  }
}
