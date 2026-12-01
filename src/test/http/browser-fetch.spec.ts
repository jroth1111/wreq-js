import assert from "node:assert/strict";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { constants, createSecureServer, type ServerHttp2Session, type ServerHttp2Stream } from "node:http2";
import { createServer as createHttpsServer } from "node:https";
import { it } from "node:test";
import { browserFetch, createSession, fetch, getEmulationHeaders, parseAkamaiH2 } from "../../wreq-js.js";

it("applies parsed HTTP/2 settings and pseudo-header order on the wire", { timeout: 5000 }, async () => {
  const server = createSecureServer({
    allowHTTP1: false,
    key: readFileSync(new URL("../helpers/certs/self-signed.key", import.meta.url)),
    cert: readFileSync(new URL("../helpers/certs/self-signed.crt", import.meta.url)),
  });
  const sessions = new Set<ServerHttp2Session>();
  const observed: { order?: string[]; settings?: ServerHttp2Session["remoteSettings"]; streamId?: number } = {};
  server.on("session", (session) => {
    sessions.add(session);
    session.once("close", () => sessions.delete(session));
  });
  server.on("stream", (incoming, _headers, _flags, rawHeaders) => {
    const stream = incoming as ServerHttp2Stream;
    if (stream.id !== undefined) observed.streamId = stream.id;
    observed.order = rawHeaders.filter((name, index) => index % 2 === 0 && name.startsWith(":"));
    const settings = stream.session?.remoteSettings;
    if (settings) observed.settings = settings;
    stream.respond({ ":status": 200 });
    stream.end("ok");
  });
  server.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const { http2Options } = parseAkamaiH2("1:512;2:0;4:123456;5:32768;6:2048|65535|3:1:0:42|m,p,a,s");
    const response = await fetch(`https://127.0.0.1:${address.port}/`, {
      browser: "chrome_149",
      insecure: true,
      emulation: { http2Options },
      timeout: 2000,
    });
    assert.equal(await response.text(), "ok");
    assert.equal(observed.streamId, 5);
    assert.deepEqual(observed.order, [":method", ":path", ":authority", ":scheme"]);
    assert.ok(observed.settings);
    const { headerTableSize, enablePush, initialWindowSize, maxFrameSize, maxHeaderListSize } = observed.settings;
    assert.deepEqual(
      [headerTableSize, enablePush, initialWindowSize, maxFrameSize, maxHeaderListSize],
      [512, false, 123456, 32768, 2048],
    );
  } finally {
    for (const session of sessions) session.destroy();
    server.close();
  }
});

it("rejects a request profile that disagrees with the configured session", async () => {
  const session = await createSession({ browser: "chrome_149", os: "macos" });
  try {
    const url = "http://127.0.0.1:1/";
    await assert.rejects(
      browserFetch(session, url, {
        initiator: url,
        profileHeaders: getEmulationHeaders("chrome_149", "windows").toTuples(),
      }),
      { code: "identity-mismatch" },
    );
  } finally {
    await session.close();
  }
});

it("marks a native connection refusal before sending a write", { timeout: 5000 }, async () => {
  const server = createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  await new Promise<void>((resolve) => server.close(() => resolve()));
  const url = `http://127.0.0.1:${address.port}/`;
  const session = await createSession({ browser: "chrome_149", os: "macos" });
  try {
    await assert.rejects(
      browserFetch(session, url, {
        initiator: url,
        method: "POST",
        body: "{}",
        headers: { "content-type": "application/json" },
        profileHeaders: getEmulationHeaders("chrome_149", "macos").toTuples(),
        timeout: 2000,
      }),
      { code: "request-failed", mayHaveBeenApplied: false },
    );
  } finally {
    await session.close();
  }
});

it("does not send a referrer after a redirect response strips it", { timeout: 5000 }, async () => {
  const seen: [string | undefined, string | undefined][] = [];
  const server = createServer((request, response) => {
    seen.push([request.url, request.headers.referer]);
    if (request.url === "/start") {
      response.writeHead(302, { location: "/middle", "referrer-policy": "no-referrer" });
    } else if (request.url === "/middle") {
      response.writeHead(302, { location: "/end", "referrer-policy": "unsafe-url" });
    }
    response.end();
  });
  server.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const origin = `http://127.0.0.1:${address.port}`;
    const session = await createSession({ browser: "chrome_149", os: "macos" });
    try {
      const initiator = `${origin}/private?fixture=1`;
      const result = await browserFetch(session, `${origin}/start`, {
        initiator,
        profileHeaders: getEmulationHeaders("chrome_149", "macos").toTuples(),
        timeout: 2000,
      });
      assert.equal(result.status, 200);
      await result.response.arrayBuffer();
      assert.deepEqual(seen, [
        ["/start", initiator],
        ["/middle", undefined],
        ["/end", undefined],
      ]);
    } finally {
      await session.close();
    }
  } finally {
    server.closeAllConnections();
    server.close();
  }
});

async function checkRefusedPost(send: (origin: string) => Promise<void>): Promise<void> {
  const server = createSecureServer({
    allowHTTP1: false,
    key: readFileSync(new URL("../helpers/certs/self-signed.key", import.meta.url)),
    cert: readFileSync(new URL("../helpers/certs/self-signed.crt", import.meta.url)),
  });
  const sessions = new Set<ServerHttp2Session>();
  const methods: string[] = [];
  server.on("session", (session) => {
    sessions.add(session);
    session.once("close", () => sessions.delete(session));
  });
  server.on("stream", (incoming, headers) => {
    const stream = incoming as ServerHttp2Stream;
    methods.push(String(headers[":method"]));
    if (methods.length === 1) {
      stream.once("error", () => {});
      stream.close(constants.NGHTTP2_REFUSED_STREAM);
    } else {
      stream.resume();
      stream.respond({ ":status": 200 });
      stream.end("unexpected retry");
    }
  });
  server.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    await send(`https://127.0.0.1:${address.port}`);
    assert.deepEqual(methods, ["POST"]);
  } finally {
    for (const session of sessions) session.destroy();
    server.close();
  }
}

it("does not replay a refused HTTP/2 POST in a session", { timeout: 5000 }, async () => {
  await checkRefusedPost(async (origin) => {
    const session = await createSession({ browser: "chrome_149", os: "macos", insecure: true });
    try {
      await assert.rejects(
        browserFetch(session, `${origin}/write`, {
          initiator: origin,
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "{}",
          profileHeaders: getEmulationHeaders("chrome_149", "macos").toTuples(),
          timeout: 2000,
        }),
        { code: "write-outcome-unknown", mayHaveBeenApplied: true },
      );
    } finally {
      await session.close();
    }
  });
});

it("does not replay a refused ephemeral HTTP/2 POST", { timeout: 5000 }, async () => {
  await checkRefusedPost(async (origin) => {
    await assert.rejects(
      fetch(`${origin}/write`, {
        browser: "chrome_149",
        os: "macos",
        insecure: true,
        method: "POST",
        body: "{}",
        cookieMode: "ephemeral",
        timeout: 2000,
      }),
      /REFUSED_STREAM|refused stream/i,
    );
  });
});

it("cancels an unfinished HTTP/2 redirect stream and reuses its connection", { timeout: 5000 }, async () => {
  const requestSessions: NonNullable<ServerHttp2Stream["session"]>[] = [];
  const server = createSecureServer({
    allowHTTP1: false,
    key: readFileSync(new URL("../helpers/certs/self-signed.key", import.meta.url)),
    cert: readFileSync(new URL("../helpers/certs/self-signed.crt", import.meta.url)),
  });
  const sessions = new Set<ServerHttp2Session>();
  const paths: string[] = [];
  let resolveReset!: (code: number) => void;
  const reset = new Promise<number>((resolve) => {
    resolveReset = resolve;
  });
  server.on("session", (session) => {
    sessions.add(session);
    session.once("close", () => sessions.delete(session));
  });
  server.on("stream", (incoming, headers) => {
    const stream = incoming as ServerHttp2Stream;
    assert.ok(stream.session);
    requestSessions.push(stream.session);
    const path = String(headers[":path"]);
    paths.push(path);
    if (path === "/redirect") {
      stream.once("close", () => resolveReset(stream.rstCode));
      stream.respond({ ":status": 302, location: "/final" });
      stream.write("unfinished");
    } else {
      stream.respond({ ":status": 200 });
      stream.end("final");
    }
  });
  server.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const origin = `https://127.0.0.1:${address.port}`;
    const session = await createSession({ browser: "chrome_149", os: "macos", insecure: true });
    try {
      const result = await browserFetch(session, `${origin}/redirect`, {
        initiator: origin,
        profileHeaders: getEmulationHeaders("chrome_149", "macos").toTuples(),
        timeout: 2000,
      });
      assert.equal(new TextDecoder().decode(await result.response.arrayBuffer()), "final");
      assert.deepEqual(paths, ["/redirect", "/final"]);
      assert.equal(requestSessions.length, 2);
      assert.equal(requestSessions[0], requestSessions[1]);
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        const code = await Promise.race([
          reset,
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error("redirect stream was not reset")), 1000);
          }),
        ]);
        assert.equal(code, constants.NGHTTP2_CANCEL);
      } finally {
        clearTimeout(timer);
      }
    } finally {
      await session.close();
    }
  } finally {
    for (const session of sessions) session.destroy();
    server.close();
  }
});

it("isolates cancellation of one HTTP/2 stream from another on the same connection", { timeout: 8000 }, async () => {
  const sessions = new Set<ServerHttp2Session>();
  const streams: { path: string; connection: NonNullable<ServerHttp2Stream["session"]> }[] = [];
  const server = createSecureServer({
    allowHTTP1: false,
    key: readFileSync(new URL("../helpers/certs/default-paths-leaf.key", import.meta.url)),
    cert: readFileSync(new URL("../helpers/certs/default-paths-leaf.crt", import.meta.url)),
  });
  let reset: number | undefined;
  let streamClosed!: () => void;
  const closed = new Promise<void>((resolve) => {
    streamClosed = resolve;
  });
  server.on("session", (connection) => {
    sessions.add(connection);
    connection.once("close", () => sessions.delete(connection));
  });
  server.on("stream", (incoming, headers) => {
    const stream = incoming as ServerHttp2Stream;
    assert.ok(stream.session);
    const path = String(headers[":path"]);
    streams.push({ path, connection: stream.session });
    stream.respond({ ":status": 200 });
    if (path === "/slow") {
      stream.on("error", () => {});
      stream.once("close", () => {
        reset = stream.rstCode;
        streamClosed();
      });
      // Larger than a stream window; let the client cancel without draining it.
      stream.write(Buffer.alloc(8 * 1024 * 1024, 120));
    } else {
      stream.end("fast");
    }
  });
  server.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const base = `https://127.0.0.1:${address.port}`;
    const session = await createSession({ timeout: 3000 });
    try {
      const slow = await session.fetch(`${base}/slow`, { httpVersion: "2" });
      assert.ok(slow.body);
      assert.equal(await (await session.fetch(`${base}/fast`, { httpVersion: "2" })).text(), "fast");
      assert.equal(reset, undefined);
      await slow.body.cancel();
      await closed;
      assert.equal(reset, constants.NGHTTP2_CANCEL);
      assert.equal(await (await session.fetch(`${base}/after`, { httpVersion: "2" })).text(), "fast");
      assert.deepEqual(
        streams.map(({ path }) => path),
        ["/slow", "/fast", "/after"],
      );
      assert.equal(new Set(streams.map(({ connection }) => connection)).size, 1);
    } finally {
      await session.close();
    }
  } finally {
    for (const connection of sessions) connection.destroy();
    server.close();
  }
});

it("reports an uncertain write and does not retry after the server receives the body", { timeout: 5000 }, async () => {
  const received: string[] = [];
  const server = createServer(async (request) => {
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(Buffer.from(chunk));
    received.push(`${request.method} ${Buffer.concat(chunks).toString()}`);
    request.socket.destroy();
  });
  server.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const origin = `http://127.0.0.1:${address.port}`;
    const session = await createSession({ browser: "chrome_149", os: "macos" });
    try {
      await assert.rejects(
        browserFetch(session, `${origin}/write`, {
          initiator: origin,
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "{}",
          profileHeaders: getEmulationHeaders("chrome_149", "macos").toTuples(),
          timeout: 2000,
        }),
        { code: "write-outcome-unknown", mayHaveBeenApplied: true },
      );
      assert.deepEqual(received, ["POST {}"]);
    } finally {
      await session.close();
    }
  } finally {
    server.closeAllConnections();
    server.close();
  }
});

it("enforces CORS grants and cookie restrictions across native requests", { timeout: 5000 }, async () => {
  const calls: [string | undefined, string | undefined, string | undefined][] = [];
  const source = createServer((_request, response) => response.end());
  let initiator = "";
  const target = createServer((request, response) => {
    calls.push([request.method, request.headers.cookie, request.headers.authorization]);
    request.resume();
    if (request.method === "OPTIONS") {
      response.writeHead(204, {
        "access-control-allow-origin": initiator,
        "access-control-allow-credentials": "true",
        "access-control-allow-headers": "content-type",
        "access-control-max-age": "0",
        "set-cookie": "preflight=must-not-store; Path=/",
      });
    } else if (request.url !== "/ungranted") {
      response.setHeader("access-control-allow-origin", initiator);
      response.setHeader("access-control-allow-credentials", "true");
      response.setHeader("access-control-expose-headers", "X-Visible, Set-Cookie, *");
      response.setHeader("x-visible", "visible");
      response.setHeader("x-hidden", "hidden");
      response.setHeader("set-cookie", "probe=local; Path=/not-write");
    }
    response.end();
  });
  try {
    const urls = await Promise.all(
      [source, target].map(async (server) => {
        server.listen(0, "127.0.0.1");
        await once(server, "listening");
        const address = server.address();
        assert.ok(address && typeof address !== "string");
        return `http://127.0.0.1:${address.port}`;
      }),
    );
    const [sourceUrl, targetUrl] = urls;
    assert.ok(sourceUrl && targetUrl);
    initiator = sourceUrl;
    const session = await createSession({
      browser: "chrome_149",
      os: "macos",
      defaultHeaders: { authorization: "Bearer local-fixture" },
    });
    try {
      const options = {
        initiator,
        method: "POST",
        credentials: "include" as const,
        headers: { "content-type": "application/json" },
        body: "{}",
        profileHeaders: getEmulationHeaders("chrome_149", "macos").toTuples(),
        timeout: 2000,
      };
      const result = await browserFetch(session, `${targetUrl}/write`, options);
      assert.equal(result.status, 200);
      assert.deepEqual(result.response.rawHeaders, result.rawHeaders);
      assert.ok(result.rawHeaders.some(([name, value]) => name === "x-visible" && value === "visible"));
      assert.ok(!result.rawHeaders.some(([name]) => name === "x-hidden" || name === "set-cookie"));
      const expected = [
        ["OPTIONS", undefined, undefined],
        ["POST", undefined, undefined],
      ];
      assert.deepEqual(calls, expected);
      calls.length = 0;
      await assert.rejects(browserFetch(session, `${targetUrl}/ungranted`, options), {
        code: "cors-response-blocked",
        mayHaveBeenApplied: true,
      });
      assert.deepEqual(calls, expected);
      assert.equal(
        session.getAllCookies().some(({ name }) => name === "preflight"),
        false,
      );
      calls.length = 0;
      session.setCookies(
        [
          { name: "fixture", value: "root", path: "/", sameSite: "lax" },
          { name: "fixture", value: "specific", path: "/write", sameSite: "strict" },
        ],
        targetUrl,
      );
      assert.equal(session.getAllCookies().filter(({ name }) => name === "fixture").length, 2);
      await browserFetch(session, `${targetUrl}/write`, options);
      assert.deepEqual(calls, [
        ["OPTIONS", undefined, undefined],
        ["POST", "fixture=specific; fixture=root", undefined],
      ]);
      await session.clearCookies();
      session.setCookies([{ name: "fixture", value: "saved" }], targetUrl);
      calls.length = 0;
      await browserFetch(session, `${targetUrl}/write`, { ...options, credentials: "omit" });
      assert.deepEqual(calls, expected);
      assert.deepEqual(
        session.getAllCookies().map(({ name }) => name),
        ["fixture"],
      );
    } finally {
      await session.close();
    }
  } finally {
    for (const server of [source, target]) {
      server.closeAllConnections();
      server.close();
    }
  }
});

it("uses the native SameSite policy for cross-site send and storage", { timeout: 5000 }, async () => {
  const initiator = "https://localhost";
  const received: (string | undefined)[] = [];
  const server = createHttpsServer(
    {
      key: readFileSync(new URL("../helpers/certs/default-paths-leaf.key", import.meta.url)),
      cert: readFileSync(new URL("../helpers/certs/default-paths-leaf.crt", import.meta.url)),
    },
    (request, response) => {
      received.push(request.headers.cookie);
      response.setHeader("access-control-allow-origin", initiator);
      response.setHeader("access-control-allow-credentials", "true");
      response.setHeader("set-cookie", [
        "newStrict=ignored; SameSite=Strict; Secure; Path=/",
        "newNone=allowed; SameSite=None; Secure; Path=/",
      ]);
      response.end("ok");
    },
  );
  server.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const url = `https://127.0.0.1:${address.port}/`;
    const session = await createSession({ browser: "chrome_149", os: "macos" });
    try {
      session.setCookies(
        [
          { name: "sid", value: "lax", sameSite: "lax", path: "/" },
          { name: "sid", value: "cross", sameSite: "none", secure: true, path: "/api" },
        ],
        url,
      );
      const result = await browserFetch(session, `${url}api`, {
        initiator,
        credentials: "include",
        profileHeaders: getEmulationHeaders("chrome_149", "macos").toTuples(),
        timeout: 2000,
      });
      assert.equal(new TextDecoder().decode(await result.response.arrayBuffer()), "ok");
      assert.deepEqual(received, ["sid=cross"]);
      const names = session.getAllCookies().map(({ name }) => name);
      assert.ok(names.includes("newNone"));
      assert.ok(!names.includes("newStrict"));
    } finally {
      await session.close();
    }
  } finally {
    server.closeAllConnections();
    server.close();
  }
});

it("cancels an unfinished redirect body before session shutdown", { timeout: 5000 }, async () => {
  const paths: string[] = [];
  let closeRedirect!: () => void;
  const redirectClosed = new Promise<void>((resolve) => {
    closeRedirect = resolve;
  });
  const server = createServer((request, response) => {
    paths.push(request.url ?? "");
    if (request.url === "/redirect") {
      response.once("close", closeRedirect);
      response.writeHead(302, { location: "/final" });
      response.write("unfinished");
    } else {
      response.end("final");
    }
  });
  server.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const origin = `http://127.0.0.1:${address.port}`;
    const session = await createSession({ browser: "chrome_149", os: "macos" });
    try {
      const result = await browserFetch(session, `${origin}/redirect`, {
        initiator: origin,
        profileHeaders: getEmulationHeaders("chrome_149", "macos").toTuples(),
        timeout: 2000,
      });
      assert.equal(new TextDecoder().decode(await result.response.arrayBuffer()), "final");
      assert.deepEqual(paths, ["/redirect", "/final"]);
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([
          redirectClosed,
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error("redirect body was not cancelled")), 1000);
          }),
        ]);
      } finally {
        clearTimeout(timer);
      }
    } finally {
      await session.close();
    }
  } finally {
    server.closeAllConnections();
    server.close();
  }
});
