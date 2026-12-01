import { setTimeout as delay } from "node:timers/promises";
import {
  browserFetch,
  chrome158MacosEmulation,
  chrome158MacosProfileHeaders,
  createSession,
  type BrowserFetchResult,
  type Session,
} from "../../src/wreq-js.js";
import { launchChrome, type ChromeInstance } from "./cdp.js";
import { SCENARIOS, targetOrigin, targetUrl, targetWsUrl, type ScenarioId, type ScenarioTarget } from "./scenarios.js";

export interface ActorRunResult {
  actor: "chrome" | "wreq";
  scenario: ScenarioId;
  sampleIndex: number;
  ok: boolean;
  unsupported?: boolean;
  error?: string;
  userAgent?: string;
  startedAt: string;
  endedAt: string;
  durationMs: number;
}

// Inspired by bogdanfinn/tls-client#304: browsers leave printable ASCII bytes such as
// [], {}, |, ^, ` and \ raw in queries while encoding controls, space, quotes, angle
// brackets, and non-ASCII bytes. Keeping this exact target shape observable lets the
// differential harness catch RFC-3986-over-encoding instead of assuming it is equivalent.
const QUERY_ENCODING_RESOURCE =
  "/matrix/fetch?ids[]=1&filter[list_id]=3&odd={}|^`\\&single='&space=hello world&unicode=✓&lt=<&gt=>";

function errorMessage(error: unknown): string {
  return error instanceof Error ? `${error.name}: ${error.message}` : String(error);
}

function pageUrl(target: ScenarioTarget, path = "/matrix/page", alt = false): string {
  return targetUrl(target, path, alt);
}

async function consume(result: BrowserFetchResult): Promise<void> {
  await result.response.arrayBuffer();
}

export async function runChromeScenario(target: ScenarioTarget): Promise<ActorRunResult> {
  const started = new Date();
  const start = performance.now();
  const definition = SCENARIOS[target.scenario];
  const profileHeaders = chrome158MacosProfileHeaders();
  const userAgent = new Map(profileHeaders.map(([name, value]) => [name.toLowerCase(), value])).get("user-agent");
  let chrome: ChromeInstance | undefined;
  try {
    chrome = await launchChrome({
      disableHttp2: definition.protocolMode !== "h2",
      ...(userAgent ? { extraArgs: [`--user-agent=${userAgent}`] } : {}),
    });
    const scenario = target.scenario;

    if (
      scenario === "h2-navigation" ||
      scenario === "h1-navigation" ||
      scenario === "tls12-navigation" ||
      scenario === "tls-hrr-navigation" ||
      scenario === "tls-cert-compression-navigation"
    ) {
      await chrome.navigate(pageUrl(target, "/matrix/nav"));
    } else if (scenario === "h2-fetch-same-origin" || scenario === "h1-fetch-same-origin") {
      await chrome.navigate(pageUrl(target));
      await chrome.evaluate(
        `fetch(${JSON.stringify(pageUrl(target, "/matrix/fetch"))}, { headers: { accept: 'application/json' } }).then(async (response) => {
          if (!response.ok) throw new Error('fetch status ' + response.status);
          await response.arrayBuffer();
        })`,
        true,
      );
    } else if (scenario === "h2-query-encoding") {
      await chrome.navigate(pageUrl(target));
      await chrome.evaluate(
        `fetch(${JSON.stringify(pageUrl(target, QUERY_ENCODING_RESOURCE))}, { headers: { accept: 'application/json' } }).then(async (response) => {
          if (!response.ok) throw new Error('fetch status ' + response.status);
          await response.arrayBuffer();
        })`,
        true,
      );
    } else if (scenario === "h2-fetch-post") {
      await chrome.navigate(pageUrl(target));
      await chrome.evaluate(
        `fetch(${JSON.stringify(pageUrl(target, "/matrix/fetch"))}, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ alpha: 'one' })
        }).then(async (response) => {
          if (!response.ok) throw new Error('fetch status ' + response.status);
          await response.arrayBuffer();
        })`,
        true,
      );
    } else if (scenario === "h2-preflight-post") {
      await chrome.navigate(pageUrl(target));
      await chrome.evaluate(
        `fetch(${JSON.stringify(pageUrl(target, "/matrix/fetch", true))}, {
          method: 'POST',
          credentials: 'include',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ alpha: 'one' })
        }).then(async (response) => {
          if (!response.ok) throw new Error('fetch status ' + response.status);
          await response.arrayBuffer();
        })`,
        true,
      );
    } else if (scenario === "h2-fetch-cross-origin") {
      await chrome.navigate(pageUrl(target));
      await chrome.evaluate(
        `fetch(${JSON.stringify(pageUrl(target, "/matrix/fetch", true))}, {
          credentials: 'include',
          headers: { accept: 'application/json' }
        }).then(async (response) => {
          if (!response.ok) throw new Error('fetch status ' + response.status);
          await response.arrayBuffer();
        })`,
        true,
      );
    } else if (scenario === "h2-form-post-navigation") {
      await chrome.navigate(pageUrl(target, "/matrix/form-page"));
      const loaded = chrome.cdp.once("Page.loadEventFired", 15000);
      void loaded.catch(() => undefined);
      await chrome.evaluate(`document.getElementById('submit')?.click(); undefined`);
      await loaded;
    } else if (scenario === "h2-redirect-navigation") {
      await chrome.navigate(pageUrl(target, "/matrix/redirect-chain?step=0&status=302"));
    } else if (scenario === "h2-credentialed-cookie-fetch") {
      await chrome.navigate(pageUrl(target, "/matrix/set-cookie"));
      await chrome.evaluate(
        `fetch(${JSON.stringify(pageUrl(target, "/matrix/cookie-echo"))}, {
          credentials: 'include',
          headers: { accept: 'application/json' }
        }).then(async (response) => {
          if (!response.ok) throw new Error('fetch status ' + response.status);
          await response.arrayBuffer();
        })`,
        true,
      );
    } else if (scenario === "h2-cache-validation" || scenario === "h1-cache-validation") {
      await chrome.navigate(pageUrl(target));
      await chrome.evaluate(
        `(async () => {
          for (let index = 0; index < 2; index++) {
            const response = await fetch(${JSON.stringify(pageUrl(target, "/matrix/cache"))}, { cache: 'default' });
            if (response.status !== 200 && response.status !== 304) throw new Error('cache status ' + response.status);
            await response.arrayBuffer();
          }
        })()`,
        true,
      );
    } else if (scenario === "h2-cross-origin-redirect-navigation") {
      await chrome.navigate(pageUrl(target, "/matrix/redirect-chain?step=0&status=302&cross=1"));
    } else if (scenario === "h2-concurrent-fetch") {
      await chrome.navigate(pageUrl(target));
      await chrome.evaluate(
        `(async () => {
          await Promise.all(['alpha','beta','gamma'].map(async (name) => {
            const response = await fetch(${JSON.stringify(pageUrl(target, "/matrix/fetch"))} + '&stream=' + name, {
              headers: { accept: 'application/json', 'x-stream-name': name }
            });
            if (!response.ok) throw new Error('fetch status ' + response.status);
            await response.arrayBuffer();
          }));
        })()`,
        true,
      );
    } else if (scenario === "h1-retry-after-reset") {
      await chrome.navigate(pageUrl(target, "/matrix/retry"));
    } else if (scenario === "h2-subresources") {
      await chrome.navigate(pageUrl(target, "/matrix/subresources"));
    } else if (scenario === "websocket") {
      await chrome.navigate(pageUrl(target));
      await chrome.evaluate(
        `new Promise((resolve, reject) => {
          const timer = setTimeout(() => reject(new Error('websocket scenario timed out')), 8000);
          const ws = new WebSocket(${JSON.stringify(targetWsUrl(target))});
          ws.onopen = () => {
            ws.send('hello');
            ws.send(new Uint8Array([1, 2, 3, 250]).buffer);
            ws.send('fragmentation-probe-'.repeat(5000));
            setTimeout(() => ws.close(1000, 'done'), 350);
          };
          ws.onclose = (event) => {
            clearTimeout(timer);
            resolve({ code: event.code, reason: event.reason, wasClean: event.wasClean });
          };
          ws.onerror = () => {
            clearTimeout(timer);
            reject(new Error('websocket failed'));
          };
        })`,
        true,
      );
    } else if (
      scenario === "websocket-context-takeover" ||
      scenario === "websocket-large-fragmentation" ||
      scenario === "websocket-protocol-error" ||
      scenario === "websocket-reset"
    ) {
      await chrome.navigate(pageUrl(target));
      const mode =
        scenario === "websocket-context-takeover"
          ? "takeover"
          : scenario === "websocket-large-fragmentation"
            ? "large"
            : scenario === "websocket-protocol-error"
              ? "protocol-error"
              : "reset";
      const script =
        scenario === "websocket-context-takeover"
          ? `ws.send('context-takeover-probe-0123456789abcdef-'.repeat(24)); for (let i = 0; i < 5; i++) ws.send('context-takeover-probe-0123456789abcdef-'.repeat(24));`
          : scenario === "websocket-large-fragmentation"
            ? `const bytes = new Uint8Array(262144); for (let i = 0; i < bytes.length; i++) bytes[i] = (i * 31 + (i >>> 8) * 17 + 13) & 255; ws.send(bytes.buffer);`
            : `ws.send('protocol-error-probe');`;
      const wsUrl = targetWsUrl(target, `/matrix/ws?mode=${mode}`);
      await chrome.evaluate(
        `new Promise((resolve, reject) => {
          const timer = setTimeout(() => reject(new Error('websocket matrix scenario timed out')), 10000);
          const ws = new WebSocket(${JSON.stringify(wsUrl)});
          ws.onopen = () => {
            ${script}
            setTimeout(() => { if (ws.readyState === WebSocket.OPEN) ws.close(1000, 'done'); }, 500);
          };
          ws.onclose = (event) => { clearTimeout(timer); resolve({ code: event.code, reason: event.reason, wasClean: event.wasClean }); };
          ws.onerror = () => { if (mode !== 'protocol-error' && mode !== 'reset') { clearTimeout(timer); reject(new Error('websocket failed')); } };
        })`,
        true,
      );
    } else if (scenario === "tls-resumption") {
      await chrome.navigate(pageUrl(target, "/matrix/close?phase=one"));
      await delay(150);
      await chrome.navigate(pageUrl(target, "/matrix/close?phase=two"));
    } else {
      throw new Error(`unknown scenario ${scenario}`);
    }

    await delay(120);
    const ended = new Date();
    return {
      actor: "chrome",
      scenario: target.scenario,
      sampleIndex: target.sampleIndex,
      ok: true,
      userAgent: await chrome.userAgent(),
      startedAt: started.toISOString(),
      endedAt: ended.toISOString(),
      durationMs: performance.now() - start,
    };
  } catch (error) {
    const ended = new Date();
    return {
      actor: "chrome",
      scenario: target.scenario,
      sampleIndex: target.sampleIndex,
      ok: false,
      error: errorMessage(error),
      startedAt: started.toISOString(),
      endedAt: ended.toISOString(),
      durationMs: performance.now() - start,
    };
  } finally {
    if (chrome) await chrome.close().catch(() => undefined);
  }
}

interface WreqContext {
  session: Session;
  profileHeaders: ReturnType<typeof chrome158MacosProfileHeaders>;
  httpVersion?: "1.1";
}

async function wreqBrowserFetch(
  context: WreqContext,
  url: string,
  options: Omit<Parameters<typeof browserFetch>[2], "profileHeaders">,
): Promise<BrowserFetchResult> {
  return await browserFetch(context.session, url, {
    ...options,
    ...(context.httpVersion ? { httpVersion: context.httpVersion } : {}),
    profileHeaders: context.profileHeaders,
    timeout: 10000,
  });
}

export async function runWreqScenario(target: ScenarioTarget): Promise<ActorRunResult> {
  const started = new Date();
  const start = performance.now();
  const definition = SCENARIOS[target.scenario];
  if (!definition.wreqImplemented) {
    const ended = new Date();
    return {
      actor: "wreq",
      scenario: target.scenario,
      sampleIndex: target.sampleIndex,
      ok: false,
      unsupported: true,
      error: "wreq driver does not implement automatic browser subresource composition",
      startedAt: started.toISOString(),
      endedAt: ended.toISOString(),
      durationMs: performance.now() - start,
    };
  }

  const emulation = chrome158MacosEmulation();
  const profileHeaders = chrome158MacosProfileHeaders();
  let session: Session | undefined;
  try {
    session = await createSession({ emulation, insecure: true, timeout: 10000 });
    const context: WreqContext = {
      session,
      profileHeaders,
      ...(definition.protocolMode !== "h2" ? { httpVersion: "1.1" as const } : {}),
    };
    const scenario = target.scenario;

    if (
      scenario === "h2-navigation" ||
      scenario === "h1-navigation" ||
      scenario === "tls12-navigation" ||
      scenario === "tls-hrr-navigation" ||
      scenario === "tls-cert-compression-navigation"
    ) {
      await consume(await wreqBrowserFetch(context, pageUrl(target, "/matrix/nav"), { kind: "navigate" }));
    } else if (scenario === "h2-fetch-same-origin" || scenario === "h1-fetch-same-origin") {
      const initiator = pageUrl(target);
      await consume(await wreqBrowserFetch(context, initiator, { kind: "navigate" }));
      await consume(
        await wreqBrowserFetch(context, pageUrl(target, "/matrix/fetch"), {
          kind: "fetch",
          initiator,
          headers: { accept: "application/json" },
        }),
      );
    } else if (scenario === "h2-query-encoding") {
      const initiator = pageUrl(target);
      await consume(await wreqBrowserFetch(context, initiator, { kind: "navigate" }));
      await consume(
        await wreqBrowserFetch(context, pageUrl(target, QUERY_ENCODING_RESOURCE), {
          kind: "fetch",
          initiator,
          headers: { accept: "application/json" },
        }),
      );
    } else if (scenario === "h2-fetch-post") {
      const initiator = pageUrl(target);
      await consume(await wreqBrowserFetch(context, initiator, { kind: "navigate" }));
      await consume(
        await wreqBrowserFetch(context, pageUrl(target, "/matrix/fetch"), {
          kind: "fetch",
          method: "POST",
          initiator,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ alpha: "one" }),
        }),
      );
    } else if (scenario === "h2-preflight-post") {
      const initiator = pageUrl(target);
      await consume(await wreqBrowserFetch(context, initiator, { kind: "navigate" }));
      await consume(
        await wreqBrowserFetch(context, pageUrl(target, "/matrix/fetch", true), {
          kind: "fetch",
          method: "POST",
          initiator,
          credentials: "include",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ alpha: "one" }),
        }),
      );
    } else if (scenario === "h2-fetch-cross-origin") {
      const initiator = pageUrl(target);
      await consume(await wreqBrowserFetch(context, initiator, { kind: "navigate" }));
      await consume(
        await wreqBrowserFetch(context, pageUrl(target, "/matrix/fetch", true), {
          kind: "fetch",
          initiator,
          credentials: "include",
          headers: { accept: "application/json" },
        }),
      );
    } else if (scenario === "h2-form-post-navigation") {
      const initiator = pageUrl(target, "/matrix/form-page");
      await consume(await wreqBrowserFetch(context, initiator, { kind: "navigate" }));
      await consume(
        await wreqBrowserFetch(context, pageUrl(target, "/matrix/form-submit"), {
          kind: "navigate",
          method: "POST",
          initiator,
          userActivated: true,
          body: new URLSearchParams({ alpha: "one", beta: "two" }),
        }),
      );
    } else if (scenario === "h2-redirect-navigation") {
      await consume(
        await wreqBrowserFetch(context, pageUrl(target, "/matrix/redirect-chain?step=0&status=302"), {
          kind: "navigate",
        }),
      );
    } else if (scenario === "h2-credentialed-cookie-fetch") {
      const initiator = pageUrl(target, "/matrix/set-cookie");
      await consume(await wreqBrowserFetch(context, initiator, { kind: "navigate" }));
      await consume(
        await wreqBrowserFetch(context, pageUrl(target, "/matrix/cookie-echo"), {
          kind: "fetch",
          initiator,
          credentials: "include",
          headers: { accept: "application/json" },
        }),
      );
    } else if (scenario === "h2-cache-validation" || scenario === "h1-cache-validation") {
      const initiator = pageUrl(target);
      await consume(await wreqBrowserFetch(context, initiator, { kind: "navigate" }));
      for (let index = 0; index < 2; index++) {
        await consume(
          await wreqBrowserFetch(context, pageUrl(target, "/matrix/cache"), {
            kind: "fetch",
            initiator,
          }),
        );
      }
    } else if (scenario === "h2-cross-origin-redirect-navigation") {
      await consume(
        await wreqBrowserFetch(context, pageUrl(target, "/matrix/redirect-chain?step=0&status=302&cross=1"), {
          kind: "navigate",
        }),
      );
    } else if (scenario === "h2-concurrent-fetch") {
      const initiator = pageUrl(target);
      await consume(await wreqBrowserFetch(context, initiator, { kind: "navigate" }));
      await Promise.all(
        ["alpha", "beta", "gamma"].map(async (name) => {
          await consume(
            await wreqBrowserFetch(context, `${pageUrl(target, "/matrix/fetch")}&stream=${name}`, {
              kind: "fetch",
              initiator,
              headers: { accept: "application/json", "x-stream-name": name },
            }),
          );
        }),
      );
    } else if (scenario === "h1-retry-after-reset") {
      await consume(await wreqBrowserFetch(context, pageUrl(target, "/matrix/retry"), { kind: "navigate" }));
    } else if (scenario === "h2-subresources") {
      const initiator = pageUrl(target, "/matrix/subresources");
      await consume(await wreqBrowserFetch(context, initiator, { kind: "navigate" }));
      const resources = [
        ["style", "/matrix/style.css"],
        ["script", "/matrix/script.js"],
        ["image", "/matrix/image.png"],
      ] as const;
      const pending: Promise<BrowserFetchResult>[] = [];
      for (const [kind, path] of resources) {
        pending.push(wreqBrowserFetch(context, pageUrl(target, path), { kind, initiator }));
        await delay(1);
      }
      // Chrome starts parser-discovered subresources while earlier resource streams are
      // still active. Start them in deterministic order, then consume them concurrently.
      for (const result of pending) await consume(await result);
    } else if (scenario === "websocket") {
      const initiator = pageUrl(target);
      await consume(await wreqBrowserFetch(context, initiator, { kind: "navigate" }));
      const profile = new Map(profileHeaders.map(([name, value]) => [name.toLowerCase(), value]));
      const ws = await session.websocket(targetWsUrl(target), {
        disableDefaultHeaders: true,
        headers: [
          ["pragma", "no-cache"],
          ["cache-control", "no-cache"],
          ["user-agent", profile.get("user-agent") ?? ""],
          ["origin", targetOrigin(target)],
          ["accept-encoding", profile.get("accept-encoding") ?? ""],
          ["accept-language", profile.get("accept-language") ?? ""],
        ],
      });
      const closed = new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("wreq websocket close timed out")), 8000);
        ws.addEventListener("close", () => {
          clearTimeout(timer);
          resolve();
        });
        ws.addEventListener("error", () => {
          clearTimeout(timer);
          reject(new Error("wreq websocket failed"));
        });
      });
      ws.send("hello");
      ws.send(Buffer.from([1, 2, 3, 250]));
      ws.send("fragmentation-probe-".repeat(5000));
      await delay(350);
      ws.close(1000, "done");
      await closed;
    } else if (
      scenario === "websocket-context-takeover" ||
      scenario === "websocket-large-fragmentation" ||
      scenario === "websocket-protocol-error" ||
      scenario === "websocket-reset"
    ) {
      const initiator = pageUrl(target);
      await consume(await wreqBrowserFetch(context, initiator, { kind: "navigate" }));
      const profile = new Map(profileHeaders.map(([name, value]) => [name.toLowerCase(), value]));
      const mode =
        scenario === "websocket-context-takeover"
          ? "takeover"
          : scenario === "websocket-large-fragmentation"
            ? "large"
            : scenario === "websocket-protocol-error"
              ? "protocol-error"
              : "reset";
      const ws = await session.websocket(targetWsUrl(target, `/matrix/ws?mode=${mode}`), {
        disableDefaultHeaders: true,
        headers: [
          ["pragma", "no-cache"],
          ["cache-control", "no-cache"],
          ["user-agent", profile.get("user-agent") ?? ""],
          ["origin", targetOrigin(target)],
          ["accept-encoding", profile.get("accept-encoding") ?? ""],
          ["accept-language", profile.get("accept-language") ?? ""],
        ],
      });
      const closed = new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("wreq websocket matrix close timed out")), 10000);
        ws.addEventListener("close", () => {
          clearTimeout(timer);
          resolve();
        });
        ws.addEventListener("error", () => {
          if (mode === "protocol-error" || mode === "reset") resolve();
          else {
            clearTimeout(timer);
            reject(new Error("wreq websocket matrix failed"));
          }
        });
      });
      if (scenario === "websocket-context-takeover") {
        const repeated = "context-takeover-probe-0123456789abcdef-".repeat(24);
        for (let index = 0; index < 6; index++) ws.send(repeated);
      } else if (scenario === "websocket-large-fragmentation") {
        const bytes = Buffer.alloc(262144);
        for (let index = 0; index < bytes.length; index++) bytes[index] = (index * 31 + (index >>> 8) * 17 + 13) & 255;
        ws.send(bytes);
      } else {
        ws.send("protocol-error-probe");
      }
      await delay(500);
      if (mode !== "protocol-error" && mode !== "reset") ws.close(1000, "done");
      await closed;
    } else if (scenario === "tls-resumption") {
      await consume(await wreqBrowserFetch(context, pageUrl(target, "/matrix/close?phase=one"), { kind: "navigate" }));
      await delay(150);
      await consume(await wreqBrowserFetch(context, pageUrl(target, "/matrix/close?phase=two"), { kind: "navigate" }));
    } else {
      throw new Error(`unknown scenario ${scenario}`);
    }

    await delay(120);
    const ended = new Date();
    return {
      actor: "wreq",
      scenario: target.scenario,
      sampleIndex: target.sampleIndex,
      ok: true,
      startedAt: started.toISOString(),
      endedAt: ended.toISOString(),
      durationMs: performance.now() - start,
    };
  } catch (error) {
    const ended = new Date();
    return {
      actor: "wreq",
      scenario: target.scenario,
      sampleIndex: target.sampleIndex,
      ok: false,
      error: errorMessage(error),
      startedAt: started.toISOString(),
      endedAt: ended.toISOString(),
      durationMs: performance.now() - start,
    };
  } finally {
    if (session) await session.close().catch(() => undefined);
  }
}
