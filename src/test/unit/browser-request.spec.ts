import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  BrowserRequestError,
  composeBrowserRequest,
  composeRedirectHop,
  defaultSiteResolver,
  redirectRequestState,
} from "../../browser-request.js";
import { browserFetch, type BrowserSession, type BrowserTransportResponse } from "../../browser-session.js";
import { RequestError } from "../../types.js";

const UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36";

function profile(overrides: Record<string, string> = {}): [string, string][] {
  const base: Record<string, string> = {
    "sec-ch-ua": '"Google Chrome";v="149", "Chromium";v="149", "Not)A;Brand";v="24"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"macOS"',
    "upgrade-insecure-requests": "1",
    "user-agent": UA,
    accept:
      "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
    "sec-fetch-site": "none",
    "sec-fetch-mode": "navigate",
    "sec-fetch-user": "?1",
    "sec-fetch-dest": "document",
    "accept-encoding": "gzip, deflate, br, zstd",
    "accept-language": "en-US,en;q=0.9",
    priority: "u=0, i",
    ...overrides,
  };
  return Object.entries(base);
}

const names = (headers: [string, string][]) => headers.map(([name]) => name);
const value = (headers: [string, string][], name: string) => headers.find(([n]) => n === name)?.[1];

describe("composeBrowserRequest: fetch", () => {
  it("sends fetch headers, not navigation headers, for a same-origin GET", () => {
    const composed = composeBrowserRequest({
      kind: "fetch",
      url: "https://app.a.test/api",
      initiator: "https://app.a.test/page",
      profileHeaders: profile(),
    });
    assert.deepEqual(names(composed.headers), [
      "sec-ch-ua-platform",
      "user-agent",
      "sec-ch-ua",
      "sec-ch-ua-mobile",
      "accept",
      "sec-fetch-site",
      "sec-fetch-mode",
      "sec-fetch-dest",
      "referer",
      "accept-encoding",
      "accept-language",
      "priority",
    ]);
    assert.equal(value(composed.headers, "sec-fetch-mode"), "cors");
    assert.equal(value(composed.headers, "priority"), "u=1, i");
    assert.equal(value(composed.headers, "accept"), "*/*");
    assert.equal(
      composed.headers.some(([n]) => n === "upgrade-insecure-requests"),
      false,
    );
    assert.equal(
      composed.headers.some(([n]) => n === "sec-fetch-user"),
      false,
    );
    assert.equal(composed.disableDefaultHeaders, true);
  });

  it("uses Chrome's destination-specific style, script, and image headers", () => {
    const cases = [
      ["style", "text/css,*/*;q=0.1", "style", "u=0"],
      ["script", "*/*", "script", "u=1"],
      ["image", "image/jxl,image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8", "image", "u=2, i"],
    ] as const;
    for (const [kind, accept, dest, priority] of cases) {
      const composed = composeBrowserRequest({
        kind,
        url: "https://app.a.test/resource",
        initiator: "https://app.a.test/page",
        profileHeaders: profile(),
      });
      assert.deepEqual(names(composed.headers), [
        "sec-ch-ua-platform",
        "user-agent",
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "accept",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-dest",
        "referer",
        "accept-encoding",
        "accept-language",
        "priority",
      ]);
      assert.equal(value(composed.headers, "accept"), accept);
      assert.equal(value(composed.headers, "sec-fetch-mode"), "no-cors");
      assert.equal(value(composed.headers, "sec-fetch-dest"), dest);
      assert.equal(value(composed.headers, "priority"), priority);
    }
  });

  it("uses Chrome's HTTP/1.1 order and omits Priority when pinned to HTTP/1.1", () => {
    const composed = composeBrowserRequest({
      kind: "fetch",
      url: "https://app.a.test/api",
      initiator: "https://app.a.test/page",
      authorHeaders: [["Accept", "application/json"]],
      profileHeaders: profile(),
      httpVersion: "1.1",
    });
    assert.deepEqual(names(composed.headers), [
      "Host",
      "Connection",
      "sec-ch-ua-platform",
      "User-Agent",
      "accept",
      "sec-ch-ua",
      "sec-ch-ua-mobile",
      "Sec-Fetch-Site",
      "Sec-Fetch-Mode",
      "Sec-Fetch-Dest",
      "Referer",
      "Accept-Encoding",
      "Accept-Language",
    ]);
    assert.equal(value(composed.headers, "Host"), "app.a.test");
    assert.equal(value(composed.headers, "Connection"), "keep-alive");
  });

  it("uses Chrome's captured order when script sets Accept", () => {
    const composed = composeBrowserRequest({
      kind: "fetch",
      url: "https://app.a.test/api",
      initiator: "https://app.a.test/page",
      authorHeaders: [["Accept", "application/json"]],
      profileHeaders: profile(),
    });
    assert.deepEqual(names(composed.headers).slice(0, 5), [
      "sec-ch-ua-platform",
      "user-agent",
      "accept",
      "sec-ch-ua",
      "sec-ch-ua-mobile",
    ]);
    assert.equal(value(composed.headers, "accept"), "application/json");
  });

  it("adds content-length, content-type slot and origin to a same-origin POST", () => {
    const composed = composeBrowserRequest({
      kind: "fetch",
      method: "POST",
      url: "https://app.a.test/api",
      initiator: "https://app.a.test/page",
      authorHeaders: [["Content-Type", "application/json"]],
      bodyLength: 2,
      profileHeaders: profile(),
    });
    assert.deepEqual(names(composed.headers).slice(0, 6), [
      "content-length",
      "sec-ch-ua-platform",
      "user-agent",
      "sec-ch-ua",
      "content-type",
      "sec-ch-ua-mobile",
    ]);
    assert.equal(value(composed.headers, "content-length"), "2");
    assert.equal(value(composed.headers, "origin"), "https://app.a.test");
    assert.equal(composed.preflight, undefined);
  });

  it("sends content-length 0 for a POST without a body", () => {
    const composed = composeBrowserRequest({
      kind: "fetch",
      method: "POST",
      url: "https://app.a.test/api",
      initiator: "https://app.a.test/",
      profileHeaders: profile(),
    });
    assert.equal(value(composed.headers, "content-length"), "0");
    assert.equal(
      composed.headers.some(([n]) => n === "content-type"),
      false,
    );
  });

  it("plans a preflight for a cross-origin JSON POST and keeps cookies off it", () => {
    const composed = composeBrowserRequest({
      kind: "fetch",
      method: "POST",
      url: "https://api.b.test/x",
      initiator: "https://app.a.test/page",
      authorHeaders: [["content-type", "application/json"]],
      bodyLength: 2,
      cookies: [{ name: "s", value: "1", sameSite: "none" }],
      credentials: "include",
      profileHeaders: profile(),
    });
    const preflight = composed.preflight;
    assert.ok(preflight);
    assert.equal(preflight.method, "OPTIONS");
    assert.deepEqual(names(preflight.headers), [
      "accept",
      "access-control-request-method",
      "access-control-request-headers",
      "origin",
      "user-agent",
      "sec-fetch-mode",
      "sec-fetch-site",
      "sec-fetch-dest",
      "referer",
      "accept-encoding",
      "accept-language",
      "priority",
    ]);
    assert.equal(value(preflight.headers, "access-control-request-headers"), "content-type");
    assert.equal(
      preflight.headers.some(([n]) => n === "cookie"),
      false,
    );
  });

  it("sends only SameSite=None cookies on a credentialed cross-site fetch, plus storage access", () => {
    const composed = composeBrowserRequest({
      kind: "fetch",
      url: "https://api.b.test/x",
      initiator: "https://app.a.test/page",
      cookies: [
        { name: "lax", value: "1" },
        { name: "none", value: "2", sameSite: "none" },
      ],
      credentials: "include",
      profileHeaders: profile(),
    });
    assert.equal(composed.secFetchSite, "cross-site");
    assert.equal(value(composed.headers, "cookie"), "none=2");
    assert.equal(value(composed.headers, "sec-fetch-storage-access"), "active");
    assert.equal(value(composed.headers, "referer"), "https://app.a.test/");
    const order = names(composed.headers);
    assert.ok(order.indexOf("sec-fetch-dest") < order.indexOf("sec-fetch-storage-access"));
  });
});

describe("composeBrowserRequest: navigation", () => {
  it("matches the profile's own navigation headers for a typed URL", () => {
    const composed = composeBrowserRequest({ kind: "navigate", url: "https://a.test/", profileHeaders: profile() });
    assert.deepEqual(
      composed.headers.map(([n, v]) => [n, v]),
      profile().map(([n, v]) => [n, v]),
    );
  });

  it("gives a form POST origin, referer, content-length and max-age=0", () => {
    const composed = composeBrowserRequest({
      kind: "navigate",
      method: "POST",
      url: "https://a.test/login",
      initiator: "https://a.test/form",
      contentType: "application/x-www-form-urlencoded",
      bodyLength: 7,
      profileHeaders: profile(),
    });
    assert.equal(names(composed.headers)[0], "content-length");
    assert.equal(value(composed.headers, "cache-control"), "max-age=0");
    assert.equal(value(composed.headers, "origin"), "https://a.test");
    assert.equal(value(composed.headers, "referer"), "https://a.test/form");
  });

  it("rejects script headers on a navigation", () => {
    assert.throws(
      () =>
        composeBrowserRequest({
          kind: "navigate",
          url: "https://a.test/",
          authorHeaders: [["x-alpha", "1"]],
          profileHeaders: profile(),
        }),
      (error) => error instanceof BrowserRequestError && error.code === "navigation-author-headers",
    );
  });
});

describe("fail-closed behavior", () => {
  const base = {
    kind: "fetch" as const,
    url: "https://app.a.test/api",
    initiator: "https://app.a.test/",
  };

  it("refuses a header set whose Chrome order was never captured", () => {
    assert.throws(
      () => composeBrowserRequest({ ...base, authorHeaders: [["x-never-seen", "1"]], profileHeaders: profile() }),
      (error) => error instanceof BrowserRequestError && error.code === "unlearned-header-order",
    );
  });

  it("orders a learned author set independent of insertion order", () => {
    const a = composeBrowserRequest({
      ...base,
      authorHeaders: [
        ["x-zeta", "1"],
        ["x-alpha", "2"],
        ["authorization", "t"],
      ],
      profileHeaders: profile(),
    });
    const b = composeBrowserRequest({
      ...base,
      authorHeaders: [
        ["authorization", "t"],
        ["x-alpha", "2"],
        ["x-zeta", "1"],
      ],
      profileHeaders: profile(),
    });
    assert.deepEqual(names(a.headers), names(b.headers));
    assert.deepEqual(names(a.headers).slice(0, 7), [
      "x-zeta",
      "x-alpha",
      "sec-ch-ua-platform",
      "authorization",
      "user-agent",
      "sec-ch-ua",
      "sec-ch-ua-mobile",
    ]);
  });

  it("rejects browser-controlled author headers", () => {
    for (const name of ["Cookie", "Origin", "sec-fetch-mode", "user-agent", "Proxy-Authorization"]) {
      assert.throws(
        () => composeBrowserRequest({ ...base, authorHeaders: [[name, "x"]], profileHeaders: profile() }),
        (error) => error instanceof BrowserRequestError && error.code === "forbidden-author-header",
        name,
      );
    }
  });

  it("rejects a profile whose UA and client hints disagree", () => {
    assert.throws(
      () => composeBrowserRequest({ ...base, profileHeaders: profile({ "sec-ch-ua-platform": '"Windows"' }) }),
      (error) => error instanceof BrowserRequestError && error.code === "identity-mismatch",
    );
    assert.throws(
      () =>
        composeBrowserRequest({
          ...base,
          profileHeaders: profile({ "user-agent": UA.replace("Chrome/149", "HeadlessChrome/149") }),
        }),
      (error) => error instanceof BrowserRequestError,
    );
  });

  it("rejects TRACE and a fetch with no initiator", () => {
    assert.throws(() => composeBrowserRequest({ ...base, method: "TRACE", profileHeaders: profile() }));
    assert.throws(() => composeBrowserRequest({ kind: "fetch", url: base.url, profileHeaders: profile() }));
  });
});

describe("redirects", () => {
  const post = () =>
    composeBrowserRequest({
      kind: "fetch",
      method: "POST",
      url: "https://app.a.test/api",
      initiator: "https://app.a.test/",
      authorHeaders: [["content-type", "application/json"]],
      bodyLength: 2,
      profileHeaders: profile(),
    });

  it("refuses a 307 that would resend a write unless opted in", () => {
    const first = post();
    assert.throws(
      () => redirectRequestState(first.state, 307, "/other"),
      (error) =>
        error instanceof BrowserRequestError && error.code === "write-redirect-refused" && error.mayHaveBeenApplied,
    );
    const followed = redirectRequestState(first.state, 307, "/other", { writeRedirect: "follow" });
    assert.equal(followed.action, "follow");
    if (followed.action === "follow") {
      const hop = composeRedirectHop(followed.state, {
        profileHeaders: profile(),
        authorHeaders: [["content-type", "application/json"]],
      });
      assert.equal(hop.method, "POST");
      assert.equal(value(hop.headers, "content-length"), "2");
    }
  });

  it("turns a 303 into a GET without body headers or origin", () => {
    const decision = redirectRequestState(post().state, 303, "/done");
    assert.equal(decision.action, "follow");
    if (decision.action === "follow") {
      const hop = composeRedirectHop(decision.state, {
        profileHeaders: profile(),
        authorHeaders: [["content-type", "application/json"]],
      });
      assert.equal(hop.method, "GET");
      for (const dropped of ["content-length", "content-type", "origin"]) {
        assert.equal(
          hop.headers.some(([n]) => n === dropped),
          false,
          dropped,
        );
      }
    }
  });

  it("uses the last recognized redirect referrer policy without restoring a stripped referrer", () => {
    const request = composeBrowserRequest({
      kind: "fetch",
      url: "https://app.a.test/api",
      initiator: "https://app.a.test/private?query=1",
      profileHeaders: profile(),
    });
    const first = redirectRequestState(request.state, 302, "/next", {
      referrerPolicy: "unsafe-url, no-referrer, unknown",
    });
    assert.equal(first.action, "follow");
    if (first.action !== "follow") return;
    assert.equal(first.state.referrer, undefined);
    const second = redirectRequestState(first.state, 302, "/last", { referrerPolicy: "unsafe-url" });
    assert.equal(second.action, "follow");
    if (second.action === "follow") assert.equal(second.state.referrer, undefined);
  });

  it("rewrites OPTIONS on 303 while retaining GET and HEAD", () => {
    for (const [method, expected] of [
      ["OPTIONS", "GET"],
      ["GET", "GET"],
      ["HEAD", "HEAD"],
    ] as const) {
      const request = composeBrowserRequest({
        kind: "fetch",
        url: "https://app.a.test/api",
        initiator: "https://app.a.test/",
        method,
        profileHeaders: profile(),
      });
      assert.equal(value(request.headers, "origin"), method === "OPTIONS" ? "https://app.a.test" : undefined);
      const decision = redirectRequestState(request.state, 303, "/done");
      assert.equal(decision.action, "follow");
      if (decision.action === "follow") assert.equal(decision.state.method, expected);
    }
  });

  it("blocks write replay across origins even with explicit opt-in", () => {
    for (const status of [307, 308]) {
      assert.throws(
        () => redirectRequestState(post().state, status, "https://other.test/receive", { writeRedirect: "follow" }),
        (error) =>
          error instanceof BrowserRequestError && error.code === "write-redirect-refused" && error.mayHaveBeenApplied,
      );
    }
  });

  it("drops authorization when a redirect leaves the origin", () => {
    const first = composeBrowserRequest({
      kind: "fetch",
      url: "https://app.a.test/api",
      initiator: "https://app.a.test/",
      authorHeaders: [["authorization", "t"]],
      profileHeaders: profile(),
    });
    const decision = redirectRequestState(first.state, 302, "https://cdn.a.test/file");
    assert.equal(decision.action, "follow");
    if (decision.action === "follow") {
      const hop = composeRedirectHop(decision.state, {
        profileHeaders: profile(),
        authorHeaders: [["authorization", "t"]],
      });
      assert.equal(
        hop.headers.some(([n]) => n === "authorization"),
        false,
      );
      assert.equal(value(hop.headers, "origin"), "https://app.a.test");
      assert.equal(hop.secFetchSite, "same-site");
    }
  });

  it("stops after the redirect limit", () => {
    let state = composeBrowserRequest({
      kind: "fetch",
      url: "https://app.a.test/a",
      initiator: "https://app.a.test/",
      profileHeaders: profile(),
    }).state;
    for (let hop = 1; hop <= 2; hop += 1) {
      const decision = redirectRequestState(state, 302, "/next", { maxRedirects: 2 });
      if (decision.action !== "follow") assert.fail(`redirect ${hop} should be allowed`);
      assert.equal(decision.state.hop, hop);
      state = decision.state;
    }
    assert.throws(
      () => redirectRequestState(state, 302, "/next", { maxRedirects: 2 }),
      (error) => error instanceof BrowserRequestError && error.code === "too-many-redirects",
    );
  });
});

describe("defaultSiteResolver", () => {
  it("handles plain, country-code and IP hosts", () => {
    assert.equal(defaultSiteResolver("a.b.example.com"), "example.com");
    assert.equal(defaultSiteResolver("shop.example.co.uk"), "example.co.uk");
    assert.equal(defaultSiteResolver("127.0.0.1"), "127.0.0.1");
    assert.equal(defaultSiteResolver("[::1]"), "[::1]");
    assert.equal(defaultSiteResolver("localhost"), "localhost");
  });

  it("keeps private suffix tenants separate and handles PSL exceptions", () => {
    assert.equal(defaultSiteResolver("a.project.github.io"), "project.github.io");
    assert.equal(defaultSiteResolver("other.github.io"), "other.github.io");
    assert.equal(defaultSiteResolver("www.city.kawasaki.jp"), "city.kawasaki.jp");
  });
});

describe("browserFetch write safety", () => {
  function stub(responder: (call: number, url: string) => BrowserTransportResponse | Error): {
    session: BrowserSession;
    calls: { method: string; url: string; cookiePolicy: string | undefined; headers: [string, string][] }[];
  } {
    const calls: { method: string; url: string; cookiePolicy: string | undefined; headers: [string, string][] }[] = [];
    const session: BrowserSession = {
      async fetch(url, init) {
        calls.push({ method: init.method, url, cookiePolicy: init.cookiePolicy, headers: init.headers });
        const result = responder(calls.length, url);
        if (result instanceof Error) throw result;
        return result;
      },
    };
    return { session, calls };
  }
  const response = (status: number, headers: [string, string][] = []): BrowserTransportResponse => ({
    status,
    url: "https://app.a.test/api",
    rawHeaders: headers,
    arrayBuffer: async () => new ArrayBuffer(0),
  });
  const options = {
    method: "POST",
    initiator: "https://app.a.test/",
    headers: [["content-type", "application/json"]] as [string, string][],
    body: "{}",
    profileHeaders: profile(),
  };

  it("reports a write that failed after sending as possibly applied, and does not retry", async () => {
    const { session, calls } = stub(() => new Error("connection reset by peer"));
    await assert.rejects(
      browserFetch(session, "https://app.a.test/api", options),
      (error) =>
        error instanceof BrowserRequestError && error.code === "write-outcome-unknown" && error.mayHaveBeenApplied,
    );
    assert.equal(calls.length, 1);
  });

  it("does not flag a write that never left the machine", async () => {
    const { session } = stub(() => new RequestError("connection refused", "before-send"));
    await assert.rejects(
      browserFetch(session, "https://app.a.test/api", options),
      (error) => error instanceof BrowserRequestError && error.code === "request-failed" && !error.mayHaveBeenApplied,
    );
  });

  it("does not treat a connect-related phrase in an ambiguous write error as proof", async () => {
    const { session } = stub(() => new Error("response body read failed: connection refused"));
    await assert.rejects(
      browserFetch(session, "https://app.a.test/api", options),
      (error) =>
        error instanceof BrowserRequestError && error.code === "write-outcome-unknown" && error.mayHaveBeenApplied,
    );
  });

  it("does not flag a failed read", async () => {
    const { session } = stub(() => new Error("connection reset by peer"));
    await assert.rejects(
      browserFetch(session, "https://app.a.test/api", { ...options, method: "GET", body: null }),
      (error) => error instanceof BrowserRequestError && !error.mayHaveBeenApplied,
    );
  });

  it("retries an idempotent transport failure once before any response", async () => {
    const { session, calls } = stub((call) => (call === 1 ? new Error("connection reset by peer") : response(200)));
    const result = await browserFetch(session, "https://app.a.test/api", { ...options, method: "GET", body: null });
    assert.equal(result.status, 200);
    assert.equal(calls.length, 2);
  });

  it("revalidates a cached ETag response and serves a 304 from the cache entry", async () => {
    const body = new TextEncoder().encode("cached-body").buffer;
    const cacheable = {
      ...response(200, [
        ["etag", '"fixture-etag"'],
        ["cache-control", "no-cache"],
      ]),
      arrayBuffer: async () => body.slice(0),
    };
    const { session, calls } = stub((call) => (call === 1 ? cacheable : response(304, [["etag", '"fixture-etag"']])));
    const init = { ...options, method: "GET", body: null };
    const first = await browserFetch(session, "https://app.a.test/api", init);
    assert.equal(first.status, 200);
    assert.equal(Buffer.from(await first.response.arrayBuffer()).toString(), "cached-body");

    const second = await browserFetch(session, "https://app.a.test/api", init);
    assert.equal(calls.length, 2);
    assert.deepEqual(
      calls[1]?.headers.find(([name]) => name.toLowerCase() === "if-none-match"),
      ["if-none-match", '"fixture-etag"'],
    );
    assert.equal(second.status, 200);
    assert.equal(Buffer.from(await second.response.arrayBuffer()).toString(), "cached-body");
    assert.equal(second.source, "revalidated");
  });

  it("serves a fresh cacheable response without another network request", async () => {
    const body = new TextEncoder().encode("fresh-body").buffer;
    const cacheable = {
      ...response(200, [
        ["etag", '"fixture-fresh"'],
        ["cache-control", "max-age=60"],
      ]),
      arrayBuffer: async () => body.slice(0),
    };
    const { session, calls } = stub(() => cacheable);
    const init = { ...options, method: "GET", body: null };
    const first = await browserFetch(session, "https://app.a.test/api", init);
    await first.response.arrayBuffer();
    const second = await browserFetch(session, "https://app.a.test/api", init);
    assert.equal(second.status, 200);
    assert.equal(Buffer.from(await second.response.arrayBuffer()).toString(), "fresh-body");
    assert.equal(calls.length, 1);
  });

  it("does not attach cached read validators to a write", async () => {
    const { session, calls } = stub(() =>
      response(200, [
        ["etag", '"v1"'],
        ["cache-control", "no-cache"],
      ]),
    );
    const url = "https://app.a.test/api";
    const first = await browserFetch(session, url, { ...options, method: "GET", body: null });
    await first.response.arrayBuffer();
    await browserFetch(session, url, options);
    assert.equal(calls[1]?.method, "POST");
    assert.equal(
      calls[1]?.headers.some(([name]) => name.toLowerCase().startsWith("if-")),
      false,
    );
  });

  it("propagates revalidated metadata and never joins a mismatched validator to a body", async () => {
    const url = "https://app.a.test/api";
    const init = { ...options, method: "GET", body: null };
    const { session, calls } = stub((call) =>
      call === 1
        ? response(200, [
            ["etag", '"v1"'],
            ["cache-control", "no-cache"],
          ])
        : response(304, [
            ["etag", call === 2 ? '"v1"' : '"v2"'],
            ["cache-control", "max-age=0"],
          ]),
    );
    const first = await browserFetch(session, url, init);
    await first.response.arrayBuffer();
    const next = await browserFetch(session, url, init);
    assert.equal(value(next.rawHeaders, "cache-control"), "max-age=0");
    const mismatch = await browserFetch(session, url, init);
    assert.equal(mismatch.status, 304);
    assert.equal(mismatch.source, "network");
    assert.equal(calls.length, 3);
  });

  it("refuses a write-resending 307 by default and follows it when told to", async () => {
    const redirect = response(307, [["location", "/moved"]]);
    const refused = stub(() => redirect);
    await assert.rejects(
      browserFetch(refused.session, "https://app.a.test/api", options),
      (error) => error instanceof BrowserRequestError && error.code === "write-redirect-refused",
    );
    assert.equal(refused.calls.length, 1);

    const followed = stub((call) => (call === 1 ? redirect : response(200)));
    const result = await browserFetch(followed.session, "https://app.a.test/api", {
      ...options,
      writeRedirect: "follow",
    });
    assert.equal(result.status, 200);
    assert.equal(result.redirects, 1);
    assert.deepEqual(
      followed.calls.map((c) => c.method),
      ["POST", "POST"],
    );
  });

  it("rejects ambiguous redirect destinations while preserving write uncertainty", async () => {
    const { session, calls } = stub(() =>
      response(303, [
        ["location", "/first"],
        ["Location", "/second"],
      ]),
    );
    await assert.rejects(browserFetch(session, "https://app.a.test/api", options), {
      code: "redirect-failed",
      mayHaveBeenApplied: true,
    });
    assert.deepEqual(
      calls.map((call) => call.method),
      ["POST"],
    );
  });

  it("follows a 303 as a GET", async () => {
    const { session, calls } = stub((call) => (call === 1 ? response(303, [["location", "/done"]]) : response(200)));
    const result = await browserFetch(session, "https://app.a.test/api", options);
    assert.equal(result.status, 200);
    assert.deepEqual(
      calls.map((c) => c.method),
      ["POST", "GET"],
    );
  });

  it("cancels discarded redirect bodies without consuming the terminal response", async () => {
    const cancelled: number[] = [];
    const withBody = (status: number, headers: [string, string][] = []): BrowserTransportResponse => ({
      ...response(status, headers),
      body: {
        async cancel() {
          cancelled.push(status);
        },
      },
    });
    const { session } = stub((call) => (call === 1 ? withBody(303, [["location", "/done"]]) : withBody(200)));
    assert.equal((await browserFetch(session, "https://app.a.test/api", options)).status, 200);
    const refused = stub(() => withBody(307, [["location", "/done"]]));
    await assert.rejects(
      browserFetch(refused.session, "https://app.a.test/api", options),
      (error) => error instanceof BrowserRequestError && error.code === "write-redirect-refused",
    );
    assert.deepEqual(cancelled, [303, 307]);
  });

  it("does not report the original write as unsent when a redirected read fails", async () => {
    const { session, calls } = stub((call) =>
      call === 1 ? response(303, [["location", "/done"]]) : new Error("dns error: lookup failed"),
    );
    await assert.rejects(
      browserFetch(session, "https://app.a.test/api", options),
      (error) =>
        error instanceof BrowserRequestError && error.code === "write-outcome-unknown" && error.mayHaveBeenApplied,
    );
    assert.deepEqual(
      calls.map((call) => call.method),
      ["POST", "GET"],
    );
  });

  it("omits jar cookies on the preflight and when composition decides none are sendable", async () => {
    const grants: [string, string][] = [
      ["access-control-allow-origin", "https://app.a.test"],
      ["access-control-allow-credentials", "true"],
      ["access-control-allow-headers", "content-type"],
    ];
    const { session, calls } = stub((call) => response(call === 1 ? 204 : 200, grants));
    await browserFetch(session, "https://api.other.test/items", { ...options, credentials: "include" });
    assert.deepEqual(
      calls.map((call) => [call.method, call.cookiePolicy]),
      [
        ["OPTIONS", "omit"],
        ["POST", "omit"],
      ],
    );
  });

  it("uses one inherited deadline across preflight and redirects without repeating a write", async () => {
    let now = 0;
    const seen: [string, number][] = [];
    const grants: [string, string][] = [
      ["access-control-allow-origin", "https://app.a.test"],
      ["access-control-allow-headers", "content-type"],
    ];
    const session: BrowserSession = {
      defaultRequestTimeout: 100,
      async fetch(_url, init) {
        seen.push([init.method, init.timeout]);
        if (init.method === "OPTIONS") {
          now += 30;
          return response(204, grants);
        }
        now += 70;
        return response(303, [...grants, ["location", "/done"]]);
      },
    };
    await assert.rejects(
      browserFetch(session, "https://api.other.test/items", options, () => now),
      {
        code: "deadline-exceeded",
        mayHaveBeenApplied: true,
      },
    );
    assert.deepEqual(seen, [
      ["OPTIONS", 100],
      ["POST", 70],
    ]);
  });

  it("checks the caller's destination policy before each hop without leaking write state", async () => {
    const { session, calls } = stub(() => response(303, [["location", "https://other.test/done"]]));
    const checked: [string, number][] = [];
    await assert.rejects(
      browserFetch(session, "https://app.a.test/api", {
        ...options,
        allowDestination(url, hop) {
          checked.push([url.origin, hop]);
          return url.origin === "https://app.a.test";
        },
      }),
      { code: "destination-refused", mayHaveBeenApplied: true },
    );
    assert.deepEqual(checked, [
      ["https://app.a.test", 0],
      ["https://other.test", 1],
    ]);
    assert.deepEqual(
      calls.map(({ method }) => method),
      ["POST"],
    );
  });

  it("preserves write uncertainty when a local dependency fails before the next hop", async () => {
    const { session, calls } = stub(() => response(303, [["location", "/done"]]));
    const failure = new Error("transport closed");
    const fetch = session.fetch;
    session.fetch = (url, init) => {
      if (url.endsWith("/done")) throw failure;
      return fetch(url, init);
    };
    await assert.rejects(
      browserFetch(session, "https://app.a.test/api", options),
      (error) =>
        error instanceof BrowserRequestError &&
        error.code === "write-outcome-unknown" &&
        error.mayHaveBeenApplied &&
        error.cause === failure,
    );
    assert.deepEqual(
      calls.map((call) => call.method),
      ["POST"],
    );
  });

  it("requires explicit Authorization permission even when a wildcard is otherwise allowed", async () => {
    for (const allowed of ["*", "authorization"]) {
      const { session, calls } = stub((call) =>
        call === 1
          ? response(204, [
              ["access-control-allow-origin", "*"],
              ["access-control-allow-headers", allowed],
            ])
          : response(200, [["access-control-allow-origin", "*"]]),
      );
      const result = browserFetch(session, "https://api.other.test/items", {
        initiator: "https://app.a.test/",
        credentials: "omit",
        headers: { authorization: "fixture" },
        profileHeaders: profile(),
      });
      if (allowed === "*") {
        await assert.rejects(result, { code: "preflight-failed", mayHaveBeenApplied: false });
        assert.deepEqual(
          calls.map(({ method }) => method),
          ["OPTIONS"],
        );
      } else {
        assert.equal((await result).status, 200);
        assert.deepEqual(
          calls.map(({ method }) => method),
          ["OPTIONS", "GET"],
        );
      }
    }
  });

  it("rejects missing or ambiguous credentialed preflight grants before the write", async () => {
    const origin: [string, string] = ["access-control-allow-origin", "https://app.a.test"];
    const grant: [string, string] = ["access-control-allow-credentials", "true"];
    const headers: [string, string] = ["access-control-allow-headers", "content-type"];
    const invalid: [string, string][][] = [
      [origin, headers],
      [origin, origin, grant, headers],
      [origin, grant, ["access-control-allow-credentials", "false"], headers],
    ];
    for (const pairs of invalid) {
      const { session, calls } = stub(() => response(204, pairs));
      await assert.rejects(
        browserFetch(session, "https://api.other.test/items", { ...options, credentials: "include" }),
        (error) =>
          error instanceof BrowserRequestError && error.code === "preflight-failed" && !error.mayHaveBeenApplied,
      );
      assert.deepEqual(
        calls.map((call) => call.method),
        ["OPTIONS"],
      );
    }
  });

  it("blocks a cross-origin response even after preflight granted the write", async () => {
    const { session, calls } = stub((call) =>
      call === 1
        ? response(204, [
            ["access-control-allow-origin", "*"],
            ["access-control-allow-headers", "content-type"],
          ])
        : response(200),
    );
    await assert.rejects(browserFetch(session, "https://api.other.test/items", options), {
      code: "cors-response-blocked",
      mayHaveBeenApplied: true,
    });
    assert.deepEqual(
      calls.map(({ method }) => method),
      ["OPTIONS", "POST"],
    );
  });

  it("does not follow a cross-origin redirect without its own CORS grant", async () => {
    const start = "https://api.other.test/items";
    const target = "https://app.a.test/final";
    const { session, calls } = stub(() => response(302, [["location", target]]));
    await assert.rejects(
      browserFetch(session, start, {
        initiator: "https://app.a.test/",
        profileHeaders: profile(),
      }),
      { code: "cors-response-blocked", mayHaveBeenApplied: false },
    );
    assert.deepEqual(
      calls.map(({ url }) => url),
      [start],
    );
  });

  it("blocks mixed-content fetches before dispatch, including redirected hops", async () => {
    const init = { initiator: "https://app.a.test/", profileHeaders: profile() };
    const insecure = "http://api.other.test/items";
    const initial = stub(() => response(200));
    await assert.rejects(browserFetch(initial.session, insecure, init), { code: "mixed-content-blocked" });
    assert.equal(initial.calls.length, 0);

    const redirect = stub(() => response(302, [["location", insecure]]));
    await assert.rejects(browserFetch(redirect.session, "https://app.a.test/start", init), {
      code: "mixed-content-blocked",
    });
    assert.equal(redirect.calls.length, 1);

    const local = stub(() => response(200, [["access-control-allow-origin", "*"]]));
    assert.equal((await browserFetch(local.session, "http://127.0.0.2/items", init)).status, 200);
  });

  it("rejects embedded URL credentials without dispatching or echoing them", async () => {
    const { session, calls } = stub(() => response(200));
    await assert.rejects(
      browserFetch(session, "https://fixture-user:fixture-secret@app.a.test/items", {
        initiator: "https://app.a.test/",
        profileHeaders: profile(),
      }),
      (error: unknown) =>
        error instanceof BrowserRequestError && error.code === "invalid-request" && !error.message.includes("fixture-"),
    );
    assert.equal(calls.length, 0);
  });

  it("does not dispatch or expose fetch URL fragments", async () => {
    const { session, calls } = stub((call) =>
      call === 1 ? response(302, [["location", "/done?value=%23#next"]]) : response(200),
    );
    const result = await browserFetch(session, "https://app.a.test/start#initial", {
      initiator: "https://app.a.test/",
      profileHeaders: profile(),
    });
    assert.deepEqual(
      calls.map(({ url }) => url),
      ["https://app.a.test/start", "https://app.a.test/done?value=%23"],
    );
    assert.equal(result.url, "https://app.a.test/done?value=%23");
    assert.equal(result.response.url, result.url);
  });

  it("ignores a malformed CORS exposure list instead of accepting its wildcard", async () => {
    const { session } = stub(() =>
      response(200, [
        ["access-control-allow-origin", "*"],
        ["access-control-expose-headers", "*, not a header"],
        ["content-type", "text/plain"],
        ["x-private", "hidden"],
      ]),
    );
    const result = await browserFetch(session, "https://api.other.test/items", {
      initiator: "https://app.a.test/",
      profileHeaders: profile(),
    });
    assert.deepEqual(result.rawHeaders, [["content-type", "text/plain"]]);
  });

  it("does not share a preflight grant across credential modes or past its expiry", async () => {
    const { session, calls } = stub(() =>
      response(204, [
        ["access-control-allow-origin", "*"],
        ["access-control-allow-headers", "content-type"],
        ["access-control-max-age", "2"],
      ]),
    );
    let now = 100;
    const url = "https://api.other.test/items";
    const omit = { ...options, credentials: "omit" as const };
    const clock = () => now;
    await browserFetch(session, url, omit, clock);
    now = 2099;
    await browserFetch(session, url, omit, clock);
    await assert.rejects(
      browserFetch(session, url, { ...omit, credentials: "include" }, clock),
      (error) => error instanceof BrowserRequestError && error.code === "preflight-failed",
    );
    now = 2100;
    await browserFetch(session, url, omit, clock);
    assert.deepEqual(
      calls.map((call) => call.method),
      ["OPTIONS", "POST", "POST", "OPTIONS", "OPTIONS", "POST"],
    );
  });
});
