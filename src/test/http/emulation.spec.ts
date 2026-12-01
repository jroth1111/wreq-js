import assert from "node:assert";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import { describe, test } from "node:test";
import { TLSSocket } from "node:tls";
import { RequestError, createSession, fetch as wreqFetch, parseJa3 } from "../../wreq-js.js";
import { headerIndex, httpUrl } from "../helpers/http.js";

describe("HTTP custom emulation", () => {
  test("negotiates a verified TLS 1.2 endpoint but respects an explicit TLS 1.3 minimum", {
    timeout: 5000,
  }, async () => {
    const protocols: (string | null)[] = [];
    let requests = 0;
    const server = createServer(
      {
        key: readFileSync(new URL("../helpers/certs/default-paths-leaf.key", import.meta.url)),
        cert: readFileSync(new URL("../helpers/certs/default-paths-leaf.crt", import.meta.url)),
        minVersion: "TLSv1.2",
        maxVersion: "TLSv1.2",
      },
      (_request, response) => {
        requests += 1;
        response.end("TLS 1.2");
      },
    );
    server.on("secureConnection", (socket) => protocols.push(socket.getProtocol()));
    server.listen(0, "127.0.0.1");
    try {
      await once(server, "listening");
      const address = server.address();
      assert.ok(address && typeof address !== "string");
      const url = `https://127.0.0.1:${address.port}/`;
      assert.equal(await (await wreqFetch(url, { browser: "chrome_149", timeout: 2000 })).text(), "TLS 1.2");
      await assert.rejects(
        wreqFetch(url, {
          browser: "chrome_149",
          emulation: { tlsOptions: { minTlsVersion: "1.3" } },
          timeout: 2000,
        }),
        RequestError,
      );
      assert.deepEqual(protocols, ["TLSv1.2"]);
      assert.equal(requests, 1);
    } finally {
      server.closeAllConnections();
      server.close();
    }
  });

  test("resumes TLS 1.3 across separate connections in one session", { timeout: 5000 }, async () => {
    const handshakes: boolean[] = [];
    const ticketKeys = randomBytes(48);
    const makeServer = () =>
      createServer(
        {
          key: readFileSync(new URL("../helpers/certs/default-paths-leaf.key", import.meta.url)),
          cert: readFileSync(new URL("../helpers/certs/default-paths-leaf.crt", import.meta.url)),
          minVersion: "TLSv1.3",
          ticketKeys,
        },
        (_request, response) => {
          response.setHeader("connection", "close");
          response.end("ok");
        },
      );
    const server = makeServer();
    const other = makeServer();
    const otherHandshakes: boolean[] = [];
    server.on("secureConnection", (socket) => handshakes.push(socket.isSessionReused()));
    other.on("secureConnection", (socket) => otherHandshakes.push(socket.isSessionReused()));
    try {
      const start = async (fixture: typeof server) => {
        fixture.listen(0, "127.0.0.1");
        await once(fixture, "listening");
        const address = fixture.address();
        assert(address && typeof address !== "string");
        return `https://127.0.0.1:${address.port}/`;
      };
      const [url, otherUrl] = await Promise.all([start(server), start(other)]);
      const options = { browser: "chrome_149", timeout: 2000 } as const;
      const session = await createSession(options);
      try {
        for (let i = 0; i < 2; i++) assert.strictEqual(await (await session.fetch(url)).text(), "ok");
        assert.deepStrictEqual(handshakes, [false, true]);
        assert.strictEqual(await (await session.fetch(otherUrl)).text(), "ok");
        assert.deepStrictEqual(otherHandshakes, [false]);
      } finally {
        await session.close();
      }
      const independent = await createSession(options);
      try {
        assert.strictEqual(await (await independent.fetch(url)).text(), "ok");
        assert.deepStrictEqual(handshakes, [false, true, false]);
      } finally {
        await independent.close();
      }
    } finally {
      server.closeAllConnections();
      server.close();
      other.closeAllConnections();
      other.close();
    }
  });

  test("uses parsed JA3 options in a native TLS 1.3 request", { timeout: 5000 }, async () => {
    let requests = 0;
    const server = createServer(
      {
        key: readFileSync(new URL("../helpers/certs/self-signed.key", import.meta.url)),
        cert: readFileSync(new URL("../helpers/certs/self-signed.crt", import.meta.url)),
        minVersion: "TLSv1.3",
      },
      (request, response) => {
        requests++;
        assert(request.socket instanceof TLSSocket);
        response.end(request.socket.getProtocol());
      },
    );
    server.listen(0, "127.0.0.1");
    try {
      await once(server, "listening");
      const address = server.address();
      assert(address && typeof address !== "string");
      const { tlsOptions } = parseJa3(
        "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53," +
          "0-5-10-11-13-16-18-23-27-35-43-45-51-17613-65037-65281,29-23-24,0",
        { sigalgs: "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256", certCompression: ["brotli"], permute: true },
      );
      const url = `https://127.0.0.1:${address.port}/`;
      const options = {
        emulation: { tlsOptions },
        timeout: 2000,
      };
      await assert.rejects(wreqFetch(url, options), /certificate[_ ]verify[_ ]failed/i);
      assert.strictEqual(requests, 0, "an untrusted server must not receive an HTTP request");
      const response = await wreqFetch(url, { ...options, insecure: true });
      assert.strictEqual(await response.text(), "TLSv1.3");
      assert.strictEqual(requests, 1);
    } finally {
      server.closeAllConnections();
      server.close();
    }
  });

  test("fetch with only emulation.headers and no browser/os sends standalone emulation headers", async () => {
    const response = await wreqFetch(httpUrl("/headers"), {
      emulation: {
        headers: {
          "User-Agent": "Standalone Agent/1.0",
          "X-Standalone": "alpha",
        },
      },
      timeout: 10_000,
    });

    assert.strictEqual(response.status, 200);
    const body = await response.json<{ headers: Record<string, string> }>();
    assert.strictEqual(body.headers["User-Agent"], "Standalone Agent/1.0");
    assert.strictEqual(body.headers["X-Standalone"], "alpha");
  });

  test("standalone custom mode suppresses emulation.headers when disableDefaultHeaders is true", async () => {
    const response = await wreqFetch(httpUrl("/headers"), {
      emulation: {
        headers: {
          "User-Agent": "Standalone Agent/1.0",
          "X-Standalone": "alpha",
        },
      },
      headers: {
        "X-Explicit": "beta",
      },
      disableDefaultHeaders: true,
      timeout: 10_000,
    });

    assert.strictEqual(response.status, 200);
    const body = await response.json<{ headers: Record<string, string> }>();
    assert.strictEqual(body.headers["X-Explicit"], "beta");
    assert.strictEqual(body.headers["X-Standalone"], undefined);
    assert.strictEqual(body.headers["User-Agent"], undefined);
  });

  test("standalone custom mode preserves origHeaders order and casing", async () => {
    const response = await wreqFetch(httpUrl("/headers"), {
      emulation: {
        headers: [
          ["x-lower", "one"],
          ["X-Mixed", "two"],
        ],
        origHeaders: ["X-Mixed", "x-lower"],
      },
      timeout: 10_000,
    });

    assert.strictEqual(response.status, 200);
    const body = await response.json<{ rawHeaders: string[] }>();

    const exactMixedIndex = body.rawHeaders.findIndex((value, index) => index % 2 === 0 && value === "X-Mixed");
    const exactLowerIndex = body.rawHeaders.findIndex((value, index) => index % 2 === 0 && value === "x-lower");

    assert.ok(exactMixedIndex !== -1, "X-Mixed should preserve casing");
    assert.ok(exactLowerIndex !== -1, "x-lower should preserve casing");
    assert.ok(exactMixedIndex < exactLowerIndex, "origHeaders should control header ordering");
  });

  test("existing browser API still supports preset browser mode unchanged", async () => {
    const response = await wreqFetch(httpUrl("/user-agent"), {
      browser: "chrome_142",
      timeout: 10_000,
    });

    assert.strictEqual(response.status, 200);
    const body = await response.json<{ "user-agent": string }>();
    assert.match(body["user-agent"], /Chrome\/142/i);
  });

  test("existing browser API still treats os without browser as default browser plus os", async () => {
    const response = await wreqFetch(httpUrl("/user-agent"), {
      os: "windows",
      timeout: 10_000,
    });

    assert.strictEqual(response.status, 200);
    const body = await response.json<{ "user-agent": string }>();
    assert.match(body["user-agent"], /Windows/i);
    assert.match(body["user-agent"], /Chrome/i);
  });

  test("existing browser API still treats browser plus emulation as preset plus overrides", async () => {
    const response = await wreqFetch(httpUrl("/headers"), {
      browser: "chrome_142",
      emulation: {
        headers: {
          "X-Overlay": "gamma",
        },
      },
      timeout: 10_000,
    });

    assert.strictEqual(response.status, 200);
    const body = await response.json<{ headers: Record<string, string> }>();
    assert.strictEqual(body.headers["X-Overlay"], "gamma");
    assert.ok(body.headers["User-Agent"], "preset user agent should still be present");
  });

  test("rejects empty standalone emulation", async () => {
    await assert.rejects(
      wreqFetch(httpUrl("/get"), { emulation: {} }),
      (error: unknown) =>
        error instanceof RequestError && /Standalone custom emulation requires at least one/.test(error.message),
    );
  });

  test("rejects invalid extensionPermutation entries", async () => {
    await assert.rejects(
      wreqFetch(httpUrl("/get"), {
        emulation: {
          tlsOptions: {
            extensionPermutation: [10, 70000],
          },
        },
      }),
      (error: unknown) =>
        error instanceof RequestError &&
        /emulation\.tlsOptions\.extensionPermutation must be between 0 and 65535/.test(error.message),
    );
  });

  test("rejects duplicate priority stream ids", async () => {
    await assert.rejects(
      wreqFetch(httpUrl("/get"), {
        emulation: {
          http2Options: {
            priorities: [
              { streamId: 3, dependency: { dependencyId: 0, weight: 1 } },
              { streamId: 3, dependency: { dependencyId: 1, weight: 2 } },
            ],
          },
        },
      }),
      (error: unknown) =>
        error instanceof RequestError && /Duplicate emulation\.http2Options\.priorities streamId/.test(error.message),
    );
  });

  test("rejects readBufExactSize and maxBufSize together", async () => {
    await assert.rejects(
      wreqFetch(httpUrl("/get"), {
        emulation: {
          http1Options: {
            readBufExactSize: 4096,
            maxBufSize: 8192,
          },
        },
      }),
      (error: unknown) =>
        error instanceof RequestError && /readBufExactSize and maxBufSize cannot both be set/.test(error.message),
    );
  });

  test("standalone origHeaders order is reflected in rawHeaders positions", async () => {
    const response = await wreqFetch(httpUrl("/headers"), {
      emulation: {
        headers: {
          "X-First": "one",
          "X-Second": "two",
        },
        origHeaders: ["X-Second", "X-First"],
      },
      timeout: 10_000,
    });

    const body = await response.json<{ rawHeaders: string[] }>();
    const firstIndex = headerIndex(body.rawHeaders, "X-First");
    const secondIndex = headerIndex(body.rawHeaders, "X-Second");

    assert.ok(firstIndex !== -1);
    assert.ok(secondIndex !== -1);
    assert.ok(secondIndex < firstIndex);
  });
});
