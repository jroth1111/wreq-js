#!/usr/bin/env bun
import assert from "node:assert/strict";
import {
  browserFetch,
  createSession,
  fetch as wreqFetch,
  chrome158MacosEmulation,
  chrome158MacosProfileHeaders,
  websocket,
} from "../src/wreq-js.js";

const origin = "https://fp.impersonate.pro";
const emulation = chrome158MacosEmulation();
const profileHeaders = chrome158MacosProfileHeaders();
const profile = new Map(profileHeaders.map(([k, v]) => [k.toLowerCase(), v]));

const expectedH2Order = [
  ":method",
  ":authority",
  ":scheme",
  ":path",
  "sec-ch-ua",
  "sec-ch-ua-mobile",
  "sec-ch-ua-platform",
  "upgrade-insecure-requests",
  "user-agent",
  "accept",
  "sec-fetch-site",
  "sec-fetch-mode",
  "sec-fetch-user",
  "sec-fetch-dest",
  "accept-encoding",
  "accept-language",
  "priority",
];

const expectedFetchOrder = [
  ":method",
  ":authority",
  ":scheme",
  ":path",
  "sec-ch-ua-platform",
  "user-agent",
  "accept",
  "sec-ch-ua",
  "sec-ch-ua-mobile",
  "sec-fetch-site",
  "sec-fetch-mode",
  "sec-fetch-dest",
  "referer",
  "accept-encoding",
  "accept-language",
  "priority",
];

const expectedH1FetchOrder = expectedFetchOrder
  .filter((name) => !name.startsWith(":") && name !== "priority")
  .map((name) => name);
expectedH1FetchOrder.unshift("host", "connection");

function headerOrder(payload: any): string[] {
  return (
    payload.http2?.header_order ?? payload.http3?.header_order ?? payload.http1?.headers?.map((h: any) => h.name) ?? []
  );
}

async function json(response: any): Promise<any> {
  return response.json();
}

const results: string[] = [];
function pass(name: string): void {
  results.push(`PASS ${name}`);
}
function fail(name: string, error: unknown): void {
  results.push(`FAIL ${name}: ${error instanceof Error ? error.message : String(error)}`);
}

async function check(name: string, fn: () => Promise<void>): Promise<void> {
  try {
    await fn();
    pass(name);
  } catch (error) {
    fail(name, error);
  }
}

await check("http2 navigation fingerprint", async () => {
  const payload = await json(await wreqFetch(`${origin}/api/http2`, { emulation, timeout: 20000 }));
  assert.equal(payload.protocol, "http2");
  assert.equal(payload.http2.akamai_text, "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p");
  assert.deepEqual(headerOrder(payload), expectedH2Order);
  assert.match(payload.tls.ja3n.text, /^771,4865-4866-4867-/);
});

const session = await createSession({ emulation });
try {
  await check("http2 browser fetch fingerprint", async () => {
    const result = await browserFetch(session, `${origin}/api/http2`, {
      kind: "fetch",
      initiator: `${origin}/`,
      headers: { accept: "application/json" },
      profileHeaders,
      timeout: 20000,
    });
    const payload = JSON.parse(new TextDecoder().decode(await result.response.arrayBuffer()));
    assert.equal(payload.protocol, "http2");
    assert.deepEqual(headerOrder(payload), expectedFetchOrder);
  });

  await check("http1 browser fetch fingerprint", async () => {
    const result = await browserFetch(session, `${origin}/api/http1`, {
      kind: "fetch",
      initiator: `${origin}/`,
      headers: { accept: "application/json" },
      profileHeaders,
      httpVersion: "1.1",
      timeout: 20000,
    });
    const payload = JSON.parse(new TextDecoder().decode(await result.response.arrayBuffer()));
    assert.equal(payload.protocol, "http/1.1");
    assert.deepEqual(headerOrder(payload), expectedH1FetchOrder);
  });
} finally {
  await session.close();
}

await check("cloudflare protected origin marker", async () => {
  const payload = await json(await wreqFetch(`${origin}/api/cloudflare/protected`, { emulation, timeout: 20000 }));
  assert.equal(payload.ok, true);
  assert.equal(payload.marker, "origin-ok-cloudflare-protected");
});

await check("websocket browser-shaped upgrade fingerprint", async () => {
  const httpOrigin = origin;
  const ws = await websocket(`${origin.replace(/^https/, "wss")}/api/websocket`, {
    emulation,
    disableDefaultHeaders: true,
    headers: [
      ["pragma", "no-cache"],
      ["cache-control", "no-cache"],
      ["user-agent", profile.get("user-agent")!],
      ["origin", httpOrigin],
      ["accept-encoding", profile.get("accept-encoding")!],
      ["accept-language", profile.get("accept-language")!],
    ],
    timeout: 20000,
  } as any);
  const message = await new Promise<string>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timed out")), 10000);
    ws.onmessage = (event) => {
      clearTimeout(timer);
      resolve(String(event.data));
    };
    ws.onerror = (event) => {
      clearTimeout(timer);
      reject(new Error(String(event)));
    };
  });
  try {
    ws.close();
  } catch {
    // The oracle may close immediately after sending its fingerprint payload.
  }
  const payload = JSON.parse(message);
  assert.equal(payload.protocol, "websocket");
  assert.deepEqual(payload.websocket.header_order, [
    "host",
    "connection",
    "pragma",
    "cache-control",
    "user-agent",
    "upgrade",
    "origin",
    "sec-websocket-version",
    "accept-encoding",
    "accept-language",
    "sec-websocket-key",
    "sec-websocket-extensions",
  ]);
});

results.push("SKIP http3: wreq-js has no QUIC/HTTP3 transport");
console.log(results.join("\n"));
if (results.some((line) => line.startsWith("FAIL"))) process.exit(1);
