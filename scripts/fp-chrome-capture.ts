#!/usr/bin/env bun
/**
 * Capture fp.impersonate.pro fingerprints from the installed Chrome over CDP.
 * This is a verification utility, not part of the runtime library.
 */

import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn, type ChildProcess } from "node:child_process";

type ChromeMode = "default" | "http1" | "http3";

interface CdpEvent {
  method: string;
  params?: unknown;
}

class CdpClient {
  private ws: WebSocket;
  private nextId = 1;
  private pending = new Map<number, { resolve: (value: any) => void; reject: (error: Error) => void }>();
  private listeners = new Map<string, Set<(params: unknown) => void>>();
  private opened: Promise<void>;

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
        else entry.resolve(message.result);
        return;
      }
      const eventMessage = message as CdpEvent;
      for (const listener of this.listeners.get(eventMessage.method) ?? []) listener(eventMessage.params);
    });
  }

  async ready(): Promise<void> {
    await this.opened;
  }

  send<T = any>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    const id = this.nextId++;
    const promise = new Promise<T>((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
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
      const listeners = this.listeners.get(method) ?? new Set();
      listeners.add(listener);
      this.listeners.set(method, listeners);
    });
  }

  close(): void {
    this.ws.close();
  }
}

interface ChromeInstance {
  child: ChildProcess;
  cdp: CdpClient;
  profile: string;
  close: () => Promise<void>;
}

async function launchChrome(mode: ChromeMode): Promise<ChromeInstance> {
  const chrome = process.env.CHROME_PATH ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
  const profile = await mkdtemp(join(tmpdir(), "wreq-fp-chrome-"));
  const args = [
    "--headless",
    "--no-first-run",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--remote-debugging-port=0",
    `--user-data-dir=${profile}`,
  ];
  if (mode === "http1") args.push("--disable-http2", "--disable-quic");
  if (mode === "http3") args.push("--origin-to-force-quic-on=fp.impersonate.pro:443");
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
  });

  try {
    const port = new URL(devtoolsUrl).port;
    let pageWs: string | undefined;
    for (let i = 0; i < 50; i++) {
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
    return {
      child,
      cdp,
      profile,
      close: async () => {
        cdp.close();
        child.kill("SIGKILL");
        await rm(profile, { recursive: true, force: true });
      },
    };
  } catch (error) {
    child.kill("SIGKILL");
    await rm(profile, { recursive: true, force: true });
    throw error;
  }
}

function htmlDecode(text: string): string {
  return text
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

async function evaluate<T>(cdp: CdpClient, expression: string, awaitPromise = false): Promise<T> {
  const result = await cdp.send("Runtime.evaluate", {
    expression,
    awaitPromise,
    returnByValue: true,
    userGesture: true,
  });
  if (result.exceptionDetails) {
    throw new Error(`evaluation failed: ${JSON.stringify(result.exceptionDetails).slice(0, 1000)}`);
  }
  return result.result.value as T;
}

async function navigate(cdp: CdpClient, url: string): Promise<void> {
  const loaded = cdp.once("Page.loadEventFired");
  await cdp.send("Page.navigate", { url });
  await loaded;
}

export async function captureNavigation(path: string, mode: ChromeMode): Promise<any> {
  const chrome = await launchChrome(mode);
  try {
    await navigate(chrome.cdp, `https://fp.impersonate.pro${path}`);
    const text = await evaluate<string>(
      chrome.cdp,
      "document.body?.innerText ?? document.documentElement?.innerText ?? ''",
    );
    return JSON.parse(htmlDecode(text));
  } finally {
    await chrome.close();
  }
}

export async function captureFetch(path: string, mode: ChromeMode): Promise<any> {
  const chrome = await launchChrome(mode);
  try {
    await navigate(chrome.cdp, "https://fp.impersonate.pro/");
    const text = await evaluate<string>(
      chrome.cdp,
      `fetch(${JSON.stringify(path)}, { headers: { accept: 'application/json' } }).then((r) => r.text())`,
      true,
    );
    return JSON.parse(text);
  } finally {
    await chrome.close();
  }
}

export async function captureWebSocket(): Promise<any> {
  const chrome = await launchChrome("default");
  try {
    await navigate(chrome.cdp, "https://fp.impersonate.pro/websocket");
    return await evaluate<any>(
      chrome.cdp,
      `new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('timed out waiting for websocket fingerprint')), 12000);
        const ws = new WebSocket('wss://fp.impersonate.pro/api/websocket');
        ws.onmessage = (event) => {
          clearTimeout(timer);
          try { resolve(JSON.parse(event.data)); } catch (error) { reject(error); }
          ws.close();
        };
        ws.onerror = () => { clearTimeout(timer); reject(new Error('websocket failed')); };
      })`,
      true,
    );
  } finally {
    await chrome.close();
  }
}

async function main(): Promise<void> {
  const what = process.argv[2] ?? "h2-navigation";
  let out: any;
  if (what === "h1-navigation") out = await captureNavigation("/api/http1", "http1");
  else if (what === "h2-navigation") out = await captureNavigation("/api/http2", "default");
  else if (what === "h3-navigation") out = await captureNavigation("/api/http3", "http3");
  else if (what === "h2-fetch") out = await captureFetch("/api/http2", "default");
  else if (what === "h1-fetch") out = await captureFetch("/api/http1", "http1");
  else if (what === "websocket") out = await captureWebSocket();
  else if (what === "cloudflare") out = await captureNavigation("/api/cloudflare/protected", "default");
  else throw new Error(`unknown capture ${what}`);
  console.log(JSON.stringify(out, null, 2));
}

if (import.meta.main) {
  main().catch((error) => {
    console.error(error);
    process.exitCode = 1;
  });
}
