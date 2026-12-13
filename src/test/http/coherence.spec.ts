import assert from "node:assert/strict";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { it } from "node:test";
import { composeBrowserRequest, composeRedirectHop, redirectRequestState } from "../../browser-request.js";
import { Session, browserFetch, createSession, fetch as rawFetch, getEmulationHeaders } from "../../wreq-js.js";

const cases = JSON.parse(readFileSync(new URL("../coherence-v1.json", import.meta.url), "utf8"));
const profileHeaders = getEmulationHeaders("chrome_149", "macos").toTuples();
const options = { browser: "chrome_149", os: "macos" } as const;
for (const c of cases.redirects) {
  it(`redirect authority: ${c.to}`, () => {
    const context = { profileHeaders, authorHeaders: [["authorization", "fixture"]] as [string, string][] };
    const first = composeBrowserRequest({ ...context, kind: "fetch", url: cases.from, initiator: cases.from });
    const next = redirectRequestState(first.state, 302, c.to);
    assert.equal(next.action, "follow");
    if (next.action === "follow")
      assert.equal(
        composeRedirectHop(next.state, context).headers.some(([name]) => name === "authorization"),
        c.keepAuthorization,
      );
  });
}
for (const status of cases.writeRefusals) {
  it(`refuses write replay ${status}`, () => {
    const request = composeBrowserRequest({
      profileHeaders,
      kind: "fetch",
      method: "POST",
      url: cases.from,
      initiator: cases.from,
      bodyLength: 3,
    });
    assert.throws(() => redirectRequestState(request.state, status, "/next"), { code: "write-redirect-refused" });
  });
}

it("explicit session ownership survives rejected duplicates and ends on disposal", async () => {
  const config = { ...options, sessionId: "ownership-fixture" };
  const first = await createSession(config);
  try {
    first.setCookie("fixture", "A", cases.from);
    assert.throws(() => Reflect.construct(Session, [first.id, first.getDefaults()]), /createSession/);
    assert.equal(Reflect.set(first, "id", "another-owner"), false);
    await assert.rejects(createSession(config), /already active/);
    assert.equal(first.getCookies(cases.from).fixture, "A");
  } finally {
    await first.close();
  }
  const second = await createSession(config);
  try {
    await first.close();
    assert.deepEqual(second.getCookies(cases.from), cases.lifecycle.freshOwnerCookies);
  } finally {
    await second.close();
  }
});

it("only replays eligible complete reads and never suppresses writes", async () => {
  const calls: string[] = [];
  const server = createServer((req, res) => {
    calls.push(req.method ?? "");
    req.resume();
    res.setHeader("etag", '"test"');
    res.setHeader("cache-control", "max-age=60");
    const c = cases.cacheExclusions[Number(req.url?.slice(1))];
    if (c && calls.length === 1) {
      res.statusCode = c.status;
      if (c.header) res.setHeader(c.header, c.value);
    }
    if (req.url === "/scoped") return res.end(req.headers.cookie);
    res.end(req.headers.cookie ? "cookie" : req.method);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const initiator = `http://127.0.0.1:${address.port}`;
  const session = await createSession(options);
  try {
    const read = async (path: string, method = "GET", credentials: "include" | "omit" = "omit") => {
      const r = await browserFetch(session, `${initiator}/${path}`, {
        method,
        profileHeaders,
        initiator,
        credentials,
        timeout: 3000,
        ...(method === "POST" ? { body: "data" } : {}),
      });
      return [r.source, Buffer.from(await r.response.arrayBuffer()).toString()];
    };
    for (const [i, c] of cases.cacheExclusions.entries()) {
      calls.length = 0;
      await read(String(i), c.method);
      assert.deepEqual(await read(String(i)), ["network", "GET"]);
      assert.deepEqual(calls, [c.method, "GET"]);
    }
    for (const [index, sequence] of cases.sequences.entries()) {
      calls.length = 0;
      for (const method of sequence.methods) await read(`sequence-${index}`, method);
      assert.equal(calls.length, sequence.dispatches);
    }
    calls.length = 0;
    await read("write");
    assert.deepEqual(await read("write"), ["cache", "GET"]);
    await assert.rejects(
      browserFetch(session, `${initiator}/write`, {
        profileHeaders,
        initiator,
        credentials: "omit",
        signal: AbortSignal.abort(),
      }),
      { name: "AbortError" },
    );
    assert.deepEqual(await read("write", "POST"), ["network", "POST"]);
    assert.deepEqual(await read("write"), ["network", "GET"]);
    assert.deepEqual(calls, ["GET", "POST", "GET"]);
    await (await session.fetch(`${initiator}/write`, { method: "POST", body: "direct" })).text();
    assert.deepEqual(await read("write"), ["network", "GET"]);
    await (
      await rawFetch(`${initiator}/write`, {
        sessionId: session.id,
        cookieMode: "session",
        method: "POST",
        body: "by-id",
      })
    ).text();
    assert.deepEqual(await read("write"), ["network", "GET"]);
    session.setCookie("example", "1", `${initiator}/`);
    assert.deepEqual(await read("cookie", "GET", "include"), ["network", "cookie"]);
    assert.deepEqual(await read("cookie"), ["network", "GET"]);
    await session.clearCookies();
    session.setCookie("sid", "local", initiator);
    session.setCookie("sid", "unrelated", "http://other.test/");
    assert.deepEqual(await read("scoped", "GET", "include"), ["network", "sid=local"]);
    assert.deepEqual(await read("scoped"), ["network", ""]);
  } finally {
    await session.close();
    server.close();
    server.closeAllConnections();
  }
});

it("cancelling in flight cannot contaminate a new owner", async () => {
  const server = createServer((_req, res) => {
    res.setHeader("set-cookie", "late=old");
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const addr = server.address();
  assert.ok(addr && typeof addr !== "string");
  const url = `http://127.0.0.1:${addr.port}/`;
  const config = { ...options, sessionId: "cancel-owner" };
  const first = await createSession(config);
  try {
    const controller = new AbortController();
    const started = once(server, "request", { signal: AbortSignal.timeout(3000) });
    const pending = browserFetch(first, url, {
      initiator: url,
      profileHeaders,
      signal: controller.signal,
      timeout: 4000,
    });
    if (cases.lifecycle.cancelAfterStart) await started;
    controller.abort();
    await assert.rejects(pending);
    await first.close();
    const second = await createSession(config);
    try {
      assert.deepEqual(second.getCookies(url), cases.lifecycle.freshOwnerCookies);
    } finally {
      await second.close();
    }
  } finally {
    await first.close();
    server.close();
    server.closeAllConnections();
  }
});

it("spends one deadline across hops", async () => {
  const seen: number[] = [];
  let elapsed = 0;
  const { budgetMs, firstHopMs, remainingMs } = cases.deadline;
  await browserFetch(
    {
      async fetch(url, init) {
        seen.push(init.timeout);
        elapsed += firstHopMs;
        return {
          url,
          status: seen.length === 1 ? 302 : 200,
          rawHeaders: [["location", "/next"]],
          arrayBuffer: async () => new ArrayBuffer(0),
        };
      },
    },
    cases.from,
    { initiator: cases.from, profileHeaders, timeout: budgetMs },
    () => elapsed,
  );
  assert.deepEqual(seen, [budgetMs, remainingMs]);
});
