import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as createHttp2Server, type Http2Server, type ServerHttp2Stream } from "node:http2";
import { createConnection, createServer as createTcpServer, type Server as TcpServer, type Socket } from "node:net";
import { createServer as createTlsServer, type Server as TlsServer, type TLSSocket } from "node:tls";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { initialH2Proof, parseH2ClientBytes, type H2ClientCapture, type H2InitialProof } from "./h2.js";
import { analyzeTlsChunks, concatChunks, type CaptureChunk, type TlsAnalysis } from "./tls.js";
import {
  deflateWebSocketMessage,
  encodeWebSocketFrame,
  inflateWebSocketMessage,
  parseWebSocketFrames,
  WebSocketDeflateContext,
  splitFirstWebSocketUpgradeBytes,
  type WebSocketFrameCapture,
} from "./ws.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CERTS_DIR = resolve(__dirname, "../../src/test/helpers/certs");
const WS_MAGIC_STRING = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const PNG_1X1 = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
  "base64",
);

export interface ProbeServerOptions {
  alpnProtocols?: string[];
  minVersion?: "TLSv1.2" | "TLSv1.3";
  maxVersion?: "TLSv1.2" | "TLSv1.3";
  forceHelloRetryRequest?: boolean;
  /** Forward directly to the cleartext HTTP/1 backend instead of terminating TLS. */
  plaintext?: boolean;
  label?: string;
  port?: number;
}

export interface ProbeRequestCapture {
  id: number;
  connectionId?: number;
  atMs: number;
  protocol: "h2" | "http1";
  streamId?: number;
  method: string;
  target: string;
  path: string;
  authority?: string;
  headers: Array<[string, string]>;
  bodyLength: number;
  bodySha256: string;
}

export interface ProbeWebSocketMessageCapture {
  direction: "c2s" | "s2c";
  atMs: number;
  fin: boolean;
  rsv1: boolean;
  opcode: number;
  payloadLength: number;
  payloadSha256: string;
}

export interface ProbeWebSocketCapture {
  connectionId?: number;
  atMs: number;
  target: string;
  path: string;
  upgradeHeaders: Array<[string, string]>;
  offeredExtensions?: string;
  negotiatedExtensions?: string;
  messages: ProbeWebSocketMessageCapture[];
}

export interface ProbeConnectionCapture {
  id: number;
  atMs: number;
  remoteAddress?: string;
  alpn?: string;
  tlsVersion?: string;
  cipher?: string;
  servername?: string;
  encryptedChunks: CaptureChunk[];
  plaintextChunks: CaptureChunk[];
  errors: string[];
}

export interface ProbeConnectionAnalysis {
  connection: Omit<ProbeConnectionCapture, "encryptedChunks" | "plaintextChunks">;
  tls: TlsAnalysis;
  plaintextC2SLength: number;
  plaintextS2CLength: number;
  h2?: {
    capture: H2ClientCapture;
    initialProof: H2InitialProof;
  };
  websocket?: {
    upgradeHeadHex: string;
    frames: WebSocketFrameCapture[];
    trailingBytes: number;
    errors: string[];
  };
  http1HeadHex?: string;
}

interface MatrixResponse {
  status: number;
  headers: Array<[string, string]>;
  body: Buffer;
  closeConnection?: boolean;
  resetConnection?: boolean;
  delayMs?: number;
}

function sha256(buffer: Buffer): string {
  return createHash("sha256").update(buffer).digest("hex");
}

function headerPairs(rawHeaders: readonly string[]): Array<[string, string]> {
  const pairs: Array<[string, string]> = [];
  for (let index = 0; index + 1 < rawHeaders.length; index += 2) {
    pairs.push([rawHeaders[index] ?? "", rawHeaders[index + 1] ?? ""]);
  }
  return pairs;
}

function headerValue(headers: readonly [string, string][], name: string): string | undefined {
  const lower = name.toLowerCase();
  return headers.find(([key]) => key.toLowerCase() === lower)?.[1];
}

function jsonResponse(status: number, value: unknown, headers: Array<[string, string]> = []): MatrixResponse {
  const body = Buffer.from(JSON.stringify(value));
  return {
    status,
    headers: [["content-type", "application/json"], ...headers],
    body,
  };
}

function htmlResponse(body: string, headers: Array<[string, string]> = []): MatrixResponse {
  return {
    status: 200,
    headers: [["content-type", "text/html; charset=utf-8"], ...headers],
    body: Buffer.from(body),
  };
}

function textResponse(
  contentType: string,
  body: string | Buffer,
  headers: Array<[string, string]> = [],
): MatrixResponse {
  return {
    status: 200,
    headers: [["content-type", contentType], ...headers],
    body: typeof body === "string" ? Buffer.from(body) : body,
  };
}

function corsHeaders(headers: readonly [string, string][]): Array<[string, string]> {
  const origin = headerValue(headers, "origin");
  if (!origin) return [];
  const result: Array<[string, string]> = [
    ["access-control-allow-origin", origin],
    ["access-control-allow-credentials", "true"],
    ["vary", "origin"],
  ];
  const requestMethod = headerValue(headers, "access-control-request-method");
  if (requestMethod) result.push(["access-control-allow-methods", requestMethod]);
  const requestHeaders = headerValue(headers, "access-control-request-headers");
  if (requestHeaders) result.push(["access-control-allow-headers", requestHeaders]);
  result.push(["access-control-max-age", "300"]);
  return result;
}

function nowRelative(start: bigint): number {
  return Number(process.hrtime.bigint() - start) / 1e6;
}

async function listen(
  server: TcpServer | TlsServer | Http2Server | import("node:http").Server,
  host: string,
  port = 0,
): Promise<void> {
  await new Promise<void>((resolvePromise, reject) => {
    const onError = (error: Error) => {
      server.off("listening", onListening);
      reject(error);
    };
    const onListening = () => {
      server.off("error", onError);
      resolvePromise();
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(port, host);
  });
}

async function closeServer(server: { close(callback?: (error?: Error) => void): void }): Promise<void> {
  await new Promise<void>((resolvePromise, reject) => {
    server.close((error) => (error ? reject(error) : resolvePromise()));
  });
}

export class ProbeServer {
  readonly label: string;
  readonly startedAt = new Date().toISOString();
  private readonly startClock = process.hrtime.bigint();
  private readonly options: Required<Pick<ProbeServerOptions, "alpnProtocols">> & ProbeServerOptions;
  private readonly sockets = new Set<Socket>();
  private readonly tlsUpstreamConnections = new Map<number, number>();
  private readonly backendConnections = new Map<number, number>();
  private nextConnectionId = 1;
  private nextRequestId = 1;
  private readonly retryResetCases = new Set<string>();
  private readonly connectionSockets = new Map<number, Set<Socket>>();
  private outerServer?: TcpServer;
  private tlsServer?: TlsServer;
  private h1Server?: import("node:http").Server;
  private h2Server?: Http2Server;
  private outerPort = 0;
  private tlsPort = 0;
  private h1Port = 0;
  private h2Port = 0;
  private closing = false;

  readonly connections: ProbeConnectionCapture[] = [];
  readonly requests: ProbeRequestCapture[] = [];
  readonly websockets: ProbeWebSocketCapture[] = [];

  private constructor(options: ProbeServerOptions = {}) {
    this.options = {
      ...options,
      alpnProtocols: options.alpnProtocols ?? ["h2", "http/1.1"],
    };
    this.label = options.label ?? "probe";
  }

  static async start(options: ProbeServerOptions = {}): Promise<ProbeServer> {
    const probe = new ProbeServer(options);
    await probe.start();
    return probe;
  }

  get port(): number {
    return this.outerPort;
  }

  baseUrl(host = "127.0.0.1"): string {
    return `https://${host}:${this.outerPort}`;
  }

  private now(): number {
    return nowRelative(this.startClock);
  }

  private async start(): Promise<void> {
    this.h1Server = createHttpServer();
    this.h1Server.on("request", (request, response) => {
      void this.handleH1Request(request, response).catch((error) => {
        this.recordGlobalError(`h1 request handler: ${error instanceof Error ? error.message : String(error)}`);
        if (!response.headersSent) response.statusCode = 500;
        response.end();
      });
    });
    this.h1Server.on("upgrade", (request, socket, head) => {
      void this.handleWebSocketUpgrade(request, socket as Socket, head).catch((error) => {
        this.recordGlobalError(`websocket upgrade handler: ${error instanceof Error ? error.message : String(error)}`);
        socket.destroy();
      });
    });
    this.h1Server.on("connection", (socket) => this.track(socket));
    await listen(this.h1Server, "127.0.0.1");
    this.h1Port = this.portOf(this.h1Server, "h1 backend");

    this.h2Server = createHttp2Server();
    this.h2Server.on("stream", (stream, headers) => {
      void this.handleH2Stream(stream as ServerHttp2Stream, headers).catch((error) => {
        this.recordGlobalError(`h2 stream handler: ${error instanceof Error ? error.message : String(error)}`);
        stream.close(2);
      });
    });
    this.h2Server.on("connection", (socket: Socket) => this.track(socket));
    await listen(this.h2Server, "127.0.0.1");
    this.h2Port = this.portOf(this.h2Server, "h2 backend");

    const key = readFileSync(resolve(CERTS_DIR, "self-signed.key"));
    const cert = readFileSync(resolve(CERTS_DIR, "self-signed.crt"));
    this.tlsServer = createTlsServer(
      {
        key,
        cert,
        ALPNProtocols: this.options.alpnProtocols,
        // Chrome 158 sends initial key shares for X25519MLKEM768/X25519 but
        // still accepts P-256. Restricting the server to P-256 therefore
        // forces a TLS 1.3 HelloRetryRequest on supporting clients.
        ...(this.options.forceHelloRetryRequest ? { ecdhCurve: "P-256" } : {}),
        ...(this.options.minVersion ? { minVersion: this.options.minVersion } : {}),
        ...(this.options.maxVersion ? { maxVersion: this.options.maxVersion } : {}),
      },
      (socket) => this.handleSecureConnection(socket),
    );
    this.tlsServer.on("connection", (socket) => this.track(socket));
    this.tlsServer.on("secureConnection", (socket) => this.track(socket));
    await listen(this.tlsServer, "127.0.0.1");
    this.tlsPort = this.portOf(this.tlsServer, "tls terminator");

    this.outerServer = createTcpServer((clientSocket) => this.handleOuterConnection(clientSocket));
    this.outerServer.on("connection", (socket) => this.track(socket));
    await listen(this.outerServer, "::", this.options.port ?? 0);
    this.outerPort = this.portOf(this.outerServer, "outer tap");
  }

  private portOf(server: { address(): unknown }, label: string): number {
    const address = server.address();
    assert(address && typeof address === "object" && "port" in address, `${label} did not expose a port`);
    return address.port as number;
  }

  private track<T extends Socket>(socket: T): T {
    this.sockets.add(socket);
    socket.on("close", () => this.sockets.delete(socket));
    socket.on("error", () => {
      // Clients often abort during fingerprint probes; capture bytes rather than fail the harness.
    });
    return socket;
  }

  private recordGlobalError(message: string): void {
    const connection = this.connections[this.connections.length - 1];
    if (connection) connection.errors.push(message);
  }

  private handleOuterConnection(clientSocket: Socket): void {
    const connection: ProbeConnectionCapture = {
      id: this.nextConnectionId++,
      atMs: this.now(),
      ...(clientSocket.remoteAddress ? { remoteAddress: clientSocket.remoteAddress } : {}),
      encryptedChunks: [],
      plaintextChunks: [],
      errors: [],
    };
    this.connections.push(connection);
    this.registerConnectionSocket(connection.id, clientSocket);

    const plaintext = this.options.plaintext === true;
    const upstream = this.track(
      createConnection({
        host: "127.0.0.1",
        port: plaintext ? this.h1Port : this.tlsPort,
        allowHalfOpen: true,
      }),
    );
    upstream.once("connect", () => {
      if (upstream.localPort !== undefined) {
        this.tlsUpstreamConnections.set(upstream.localPort, connection.id);
        this.registerConnectionSocket(connection.id, upstream);
      }
    });
    if (plaintext) {
      // Inject the retry-after-reset fault before a complete request reaches the HTTP
      // parser. Resetting after a fully parsed request would not prove safe-retry behavior:
      // at that point the server may already have applied the write.
      let retryResetInjected = false;
      const suppressIncompleteRetryWrite = (chunk: Buffer): boolean => {
        const match = /GET \/matrix\/retry\?case=([^&\s]+)/.exec(chunk.toString("latin1"));
        const key = match?.[1];
        if (!key || retryResetInjected || this.retryResetCases.has(decodeURIComponent(key))) return true;
        retryResetInjected = true;
        this.retryResetCases.add(decodeURIComponent(key));
        queueMicrotask(() => {
          for (const socket of [clientSocket, upstream]) {
            if (typeof socket.resetAndDestroy === "function") socket.resetAndDestroy();
            else socket.destroy();
          }
        });
        return false;
      };
      // Keep raw TCP timing in encryptedChunks while exposing the same bytes as plaintext HTTP.
      this.pipeDirection(
        clientSocket,
        upstream,
        "c2s",
        connection.plaintextChunks,
        connection.encryptedChunks,
        suppressIncompleteRetryWrite,
      );
      this.pipeDirection(upstream, clientSocket, "s2c", connection.plaintextChunks, connection.encryptedChunks);
    } else {
      this.pipeDirection(clientSocket, upstream, "c2s", connection.encryptedChunks);
      this.pipeDirection(upstream, clientSocket, "s2c", connection.encryptedChunks);
    }
  }

  private handleSecureConnection(socket: TLSSocket): void {
    const connectionId =
      socket.remotePort === undefined ? undefined : this.tlsUpstreamConnections.get(socket.remotePort);
    const connection =
      this.connections.find((entry) => entry.id === connectionId) ?? this.connections[this.connections.length - 1];
    if (!connection) {
      socket.destroy();
      return;
    }
    this.registerConnectionSocket(connection.id, socket);

    if (typeof socket.alpnProtocol === "string" && socket.alpnProtocol.length > 0) {
      connection.alpn = socket.alpnProtocol;
    }
    const tlsVersion = socket.getProtocol();
    if (tlsVersion) connection.tlsVersion = tlsVersion;
    const cipher = socket.getCipher()?.name;
    if (cipher) connection.cipher = cipher;
    if (socket.servername) connection.servername = socket.servername;

    const isH2 = socket.alpnProtocol === "h2";
    const backend = this.track(
      createConnection({
        host: "127.0.0.1",
        port: isH2 ? this.h2Port : this.h1Port,
        allowHalfOpen: true,
      }),
    );
    backend.once("connect", () => {
      if (backend.localPort !== undefined) {
        this.backendConnections.set(backend.localPort, connection.id);
        this.registerConnectionSocket(connection.id, backend);
      }
    });
    this.pipeDirection(socket, backend, "c2s", connection.plaintextChunks);
    this.pipeDirection(backend, socket, "s2c", connection.plaintextChunks);
  }

  private pipeDirection(
    source: Socket | TLSSocket,
    destination: Socket,
    direction: "c2s" | "s2c",
    chunks: CaptureChunk[],
    mirrorChunks?: CaptureChunk[],
    beforeWrite?: (chunk: Buffer) => boolean,
  ): void {
    source.on("data", (chunk: Buffer) => {
      const copy = Buffer.from(chunk);
      chunks.push({ direction, atMs: this.now(), bytes: copy });
      mirrorChunks?.push({ direction, atMs: this.now(), bytes: Buffer.from(copy) });
      if (beforeWrite && !beforeWrite(copy)) return;
      if (!destination.write(chunk)) {
        source.pause();
        destination.once("drain", () => {
          if (!source.destroyed) source.resume();
        });
      }
    });
    source.on("end", () => {
      if (!destination.destroyed) destination.end();
    });
    source.on("error", () => {
      if (!destination.destroyed) destination.destroy();
    });
  }

  private registerConnectionSocket(connectionId: number, socket: Socket | TLSSocket): void {
    const sockets = this.connectionSockets.get(connectionId) ?? new Set<Socket | TLSSocket>();
    sockets.add(socket);
    this.connectionSockets.set(connectionId, sockets as Set<Socket>);
    socket.once("close", () => {
      sockets.delete(socket);
      if (sockets.size === 0) this.connectionSockets.delete(connectionId);
    });
  }

  private resetTransportConnection(connectionId: number | undefined): void {
    if (connectionId === undefined) return;
    for (const socket of this.connectionSockets.get(connectionId) ?? []) {
      if (typeof socket.resetAndDestroy === "function") socket.resetAndDestroy();
      else socket.destroy();
    }
  }

  private backendConnectionId(socket: Socket | undefined): number | undefined {
    if (!socket || socket.remotePort === undefined) return undefined;
    return this.backendConnections.get(socket.remotePort);
  }

  private async readRequestBody(request: IncomingMessage | ServerHttp2Stream): Promise<Buffer> {
    const chunks: Buffer[] = [];
    for await (const chunk of request) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    return Buffer.concat(chunks);
  }

  private async handleH1Request(request: IncomingMessage, response: ServerResponse): Promise<void> {
    response.on("error", () => {});
    const body = await this.readRequestBody(request);
    const headers = headerPairs(request.rawHeaders);
    const target = request.url ?? "/";
    const authority = request.headers.host;
    const matrix = this.routeMatrix(request.method ?? "GET", target, authority, headers, body);
    const connectionId = this.backendConnectionId(request.socket);
    const capture: ProbeRequestCapture = {
      id: this.nextRequestId++,
      ...(connectionId !== undefined ? { connectionId } : {}),
      atMs: this.now(),
      protocol: "http1",
      method: request.method ?? "GET",
      target,
      path: this.pathAndQuery(target, authority),
      ...(authority ? { authority } : {}),
      headers,
      bodyLength: body.length,
      bodySha256: sha256(body),
    };
    this.requests.push(capture);

    if (matrix.resetConnection) {
      this.resetTransportConnection(connectionId);
      if (typeof request.socket.resetAndDestroy === "function") request.socket.resetAndDestroy();
      else request.socket.destroy();
      return;
    }
    if (matrix.delayMs) await new Promise((resolve) => setTimeout(resolve, matrix.delayMs));
    if (!response.destroyed) {
      response.writeHead(matrix.status, matrix.headers);
      if (matrix.closeConnection) {
        response.setHeader("connection", "close");
      }
      response.end(matrix.body);
    }
  }

  private async handleH2Stream(
    stream: ServerHttp2Stream,
    headers: import("node:http2").IncomingHttpHeaders,
  ): Promise<void> {
    stream.on("error", () => {});
    const body = await this.readRequestBody(stream);
    const orderedHeaders = Object.keys(headers).map((name): [string, string] => {
      const value = headers[name];
      return [name, Array.isArray(value) ? value.join(", ") : String(value ?? "")];
    });
    const method = headers[":method"] ?? "GET";
    const target = headers[":path"] ?? "/";
    const authority = headers[":authority"];
    const matrix = this.routeMatrix(String(method), String(target), authority, orderedHeaders, body);
    const socket = stream.session?.socket as Socket | undefined;
    const connectionId = this.backendConnectionId(socket);
    const capture: ProbeRequestCapture = {
      id: this.nextRequestId++,
      ...(connectionId !== undefined ? { connectionId } : {}),
      atMs: this.now(),
      protocol: "h2",
      ...(stream.id !== undefined ? { streamId: stream.id } : {}),
      method: String(method),
      target: String(target),
      path: this.pathAndQuery(String(target), authority),
      ...(authority ? { authority } : {}),
      headers: orderedHeaders,
      bodyLength: body.length,
      bodySha256: sha256(body),
    };
    this.requests.push(capture);

    const responseHeaders: Record<string, string | string[]> = { ":status": String(matrix.status) };
    for (const [name, value] of matrix.headers) {
      const existing = responseHeaders[name];
      if (existing === undefined) responseHeaders[name] = value;
      else if (Array.isArray(existing)) existing.push(value);
      else responseHeaders[name] = [existing, value];
    }
    if (matrix.resetConnection) {
      this.resetTransportConnection(connectionId);
      stream.session?.destroy();
      return;
    }
    if (matrix.delayMs) await new Promise((resolve) => setTimeout(resolve, matrix.delayMs));
    if (!stream.destroyed && !stream.closed) {
      try {
        stream.respond(responseHeaders);
        stream.end(matrix.body);
      } catch {
        // The peer may reset a redirect or preload stream before the response is written.
      }
    }
  }

  private pathAndQuery(target: string, authority: string | undefined): string {
    try {
      const url = new URL(target, `https://${authority ?? "probe.invalid"}`);
      return `${url.pathname}${url.search}`;
    } catch {
      return target;
    }
  }

  private routeMatrix(
    method: string,
    target: string,
    authority: string | undefined,
    headers: Array<[string, string]>,
    body: Buffer,
  ): MatrixResponse {
    const url = new URL(target, `https://${authority ?? "probe.invalid"}`);
    const path = url.pathname;
    const cors = corsHeaders(headers);
    const echo = {
      method,
      path: `${url.pathname}${url.search}`,
      authority,
      bodyLength: body.length,
      bodySha256: sha256(body),
    };

    if (method === "OPTIONS" && path === "/matrix/fetch") {
      return {
        status: 204,
        headers: [["cache-control", "no-store"], ...cors],
        body: Buffer.alloc(0),
      };
    }

    if (path === "/" || path === "/matrix/nav" || path === "/matrix/page") {
      return htmlResponse(
        '<!doctype html><html><head><link rel="icon" href="data:,"><title>wreq differential probe</title></head><body><main>probe</main></body></html>',
        [["cache-control", "no-store"]],
      );
    }

    if (path === "/matrix/form-page") {
      const suffix = url.search;
      return htmlResponse(`<!doctype html><html><head><link rel="icon" href="data:,"></head><body>
<form method="post" action="/matrix/form-submit${suffix}">
<input type="hidden" name="alpha" value="one">
<input type="hidden" name="beta" value="two">
<button id="submit" type="submit">submit</button>
</form>
</body></html>`);
    }

    if (path === "/matrix/form-submit") {
      return htmlResponse(
        '<!doctype html><html><head><link rel="icon" href="data:,"><title>form result</title></head><body>form result</body></html>',
      );
    }

    if (path === "/matrix/fetch" || path === "/matrix/echo") {
      return jsonResponse(200, { ok: true, request: echo }, cors);
    }

    if (path === "/matrix/redirect-chain") {
      const step = Number(url.searchParams.get("step") ?? "0");
      const status = Number(url.searchParams.get("status") ?? "302");
      if (step < 2) {
        const next = new URL(`${url.pathname}${url.search}`, "https://probe.invalid");
        next.searchParams.set("step", String(step + 1));
        const location =
          url.searchParams.get("cross") === "1" && step === 0 && authority
            ? `https://alt.localhost:${authority.split(":")[1] ?? "443"}${next.pathname}${next.search}`
            : `${next.pathname}${next.search}`;
        return {
          status,
          headers: [
            ["location", location],
            ["cache-control", "no-store"],
          ],
          body: Buffer.alloc(0),
        };
      }
      return jsonResponse(200, { ok: true, redirected: true, request: echo }, cors);
    }

    if (path === "/matrix/set-cookie") {
      return jsonResponse(200, { ok: true, cookies: true }, [
        ["set-cookie", "diff_lax=cookie-value; Path=/; SameSite=Lax"],
        ["set-cookie", "diff_none=cross-value; Path=/; SameSite=None; Secure"],
        ["cache-control", "no-store"],
      ]);
    }

    if (path === "/matrix/cookie-echo") {
      return jsonResponse(200, { ok: true, cookie: headerValue(headers, "cookie") ?? "" }, cors);
    }

    if (path === "/matrix/subresources") {
      const suffix = url.search;
      return htmlResponse(
        `<!doctype html><html><head>
<link rel="icon" href="data:,">
<link rel="stylesheet" href="/matrix/style.css${suffix}">
<script src="/matrix/script.js${suffix}"></script>
</head><body><img src="/matrix/image.png${suffix}" alt="probe"></body></html>`,
        [["cache-control", "no-store"]],
      );
    }

    if (path === "/matrix/script.js") {
      return {
        ...textResponse("text/javascript", "globalThis.__wreqProbeScript = true;\n", [["cache-control", "no-store"]]),
        delayMs: 15,
      };
    }

    if (path === "/matrix/style.css") {
      return {
        ...textResponse("text/css", "body { color: rgb(1, 2, 3); }\n", [["cache-control", "no-store"]]),
        delayMs: 15,
      };
    }

    if (path === "/matrix/image.png") {
      return {
        ...textResponse("image/png", PNG_1X1, [["cache-control", "no-store"]]),
        delayMs: 15,
      };
    }

    if (path === "/matrix/cache") {
      const etag = '"probe-cache-v1"';
      if (headerValue(headers, "if-none-match") === etag) {
        return {
          status: 304,
          headers: [
            ["etag", etag],
            ["cache-control", "no-cache"],
          ],
          body: Buffer.alloc(0),
        };
      }
      return jsonResponse(200, { ok: true, cache: "initial" }, [
        ["etag", etag],
        ["cache-control", "no-cache"],
      ]);
    }

    if (path === "/matrix/retry") {
      const key = url.searchParams.get("case") ?? "missing-case";
      if (!this.retryResetCases.has(key)) {
        this.retryResetCases.add(key);
        return { status: 599, headers: [], body: Buffer.alloc(0), resetConnection: true };
      }
      return jsonResponse(200, { ok: true, retried: true, request: echo });
    }

    if (path === "/matrix/close") {
      return {
        status: 200,
        headers: [
          ["content-type", "text/plain"],
          ["connection", "close"],
          ["cache-control", "no-store"],
        ],
        body: Buffer.from("close\n"),
        closeConnection: true,
      };
    }

    return jsonResponse(404, { ok: false, error: "not-found", request: echo }, cors);
  }

  private async handleWebSocketUpgrade(request: IncomingMessage, socket: Socket, head: Buffer): Promise<void> {
    const target = request.url ?? "/";
    if (!target.startsWith("/matrix/ws")) {
      socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
      socket.end();
      return;
    }

    const headers = headerPairs(request.rawHeaders);
    const key = request.headers["sec-websocket-key"];
    if (typeof key !== "string") {
      socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
      socket.end();
      return;
    }

    const accept = createHash("sha1").update(`${key}${WS_MAGIC_STRING}`).digest("base64");
    const offeredExtensions = request.headers["sec-websocket-extensions"];
    const mode = new URL(target, "ws://probe.invalid").searchParams.get("mode") ?? "baseline";
    const compressed = typeof offeredExtensions === "string" && offeredExtensions.includes("permessage-deflate");
    const negotiatedExtensions = compressed
      ? mode === "takeover"
        ? "permessage-deflate"
        : "permessage-deflate; client_no_context_takeover; server_no_context_takeover"
      : undefined;
    const responseLines = [
      "HTTP/1.1 101 Switching Protocols",
      "Upgrade: websocket",
      "Connection: Upgrade",
      `Sec-WebSocket-Accept: ${accept}`,
    ];
    if (negotiatedExtensions) responseLines.push(`Sec-WebSocket-Extensions: ${negotiatedExtensions}`);
    responseLines.push("\r\n");
    socket.write(responseLines.join("\r\n"));

    const connectionId = this.backendConnectionId(socket);
    const capture: ProbeWebSocketCapture = {
      ...(connectionId !== undefined ? { connectionId } : {}),
      atMs: this.now(),
      target,
      path: target,
      upgradeHeaders: headers,
      ...(typeof offeredExtensions === "string" ? { offeredExtensions } : {}),
      ...(negotiatedExtensions ? { negotiatedExtensions } : {}),
      messages: [],
    };
    this.websockets.push(capture);

    let pending = Buffer.from(head);
    const record = (
      direction: "c2s" | "s2c",
      frame: { fin: boolean; rsv1: boolean; opcode: number; payload: Buffer },
    ) => {
      capture.messages.push({
        direction,
        atMs: this.now(),
        fin: frame.fin,
        rsv1: frame.rsv1,
        opcode: frame.opcode,
        payloadLength: frame.payload.length,
        payloadSha256: sha256(frame.payload),
      });
    };
    const serverDeflateContext = mode === "takeover" && compressed ? new WebSocketDeflateContext() : undefined;
    const writeFrame = async (opcode: number, payload: Buffer, compressedFlag = false) => {
      let wirePayload = payload;
      if (compressedFlag) {
        wirePayload = serverDeflateContext
          ? await serverDeflateContext.compress(payload)
          : await deflateWebSocketMessage(payload);
      }
      const encoded = encodeWebSocketFrame({ opcode, payload: wirePayload, rsv1: compressedFlag });
      record("s2c", { fin: true, rsv1: compressedFlag, opcode, payload: wirePayload });
      socket.write(encoded);
    };
    const writeFragmentedMessage = async (opcode: number, payload: Buffer, compressedFlag: boolean) => {
      let wirePayload = payload;
      if (compressedFlag) wirePayload = await deflateWebSocketMessage(payload);
      const firstEnd = Math.min(31, wirePayload.length);
      const secondEnd = Math.min(firstEnd + 4096, wirePayload.length);
      const parts = [
        { data: wirePayload.subarray(0, firstEnd), opcode, fin: false, rsv1: compressedFlag },
        { data: wirePayload.subarray(firstEnd, secondEnd), opcode: 0, fin: false, rsv1: false },
        { data: wirePayload.subarray(secondEnd), opcode: 0, fin: true, rsv1: false },
      ].filter((part, index) => part.data.length > 0 || index === 2);
      for (const part of parts) {
        const encoded = encodeWebSocketFrame({
          opcode: part.opcode,
          payload: part.data,
          fin: part.fin,
          rsv1: part.rsv1,
        });
        record("s2c", { fin: part.fin, rsv1: part.rsv1, opcode: part.opcode, payload: part.data });
        socket.write(encoded);
      }
    };

    const pingTimer = setTimeout(() => {
      if (mode === "protocol-error") {
        // RSV1 is forbidden on control frames. A correctly implemented client
        // must reject this frame, normally with close code 1002.
        const encoded = encodeWebSocketFrame({ opcode: 9, payload: Buffer.from("bad-ctl"), rsv1: true });
        record("s2c", { fin: true, rsv1: true, opcode: 9, payload: Buffer.from("bad-ctl") });
        socket.write(encoded);
      } else if (mode === "reset") {
        socket.destroy();
      } else {
        void writeFrame(9, Buffer.from("probe-ping")).catch(() => undefined);
      }
    }, 80);

    const processFrames = async () => {
      while (true) {
        const parsed = parseWebSocketFrames(pending);
        if (parsed.frames.length === 0) return;
        const consumed = pending.length - parsed.trailingBytes;
        const complete = parsed.frames;
        pending = pending.subarray(consumed);
        for (const frame of complete) {
          record("c2s", {
            fin: frame.fin,
            rsv1: frame.rsv1,
            opcode: frame.opcode,
            payload: Buffer.from(frame.payloadHex, "hex"),
          });
          const payload = Buffer.from(frame.payloadHex, "hex");
          if (frame.opcode === 9) {
            await writeFrame(10, payload);
          } else if (frame.opcode === 1 || frame.opcode === 2) {
            let decodedPayload = payload;
            if (compressed && frame.rsv1) {
              try {
                decodedPayload = Buffer.from(inflateWebSocketMessage(payload));
              } catch (error) {
                capture.messages.push({
                  direction: "c2s",
                  atMs: this.now(),
                  fin: frame.fin,
                  rsv1: frame.rsv1,
                  opcode: frame.opcode,
                  payloadLength: 0,
                  payloadSha256: sha256(Buffer.from(String(error))),
                });
                continue;
              }
            }
            if (mode === "baseline" || mode === "protocol-error" || mode === "takeover" || mode === "large") {
              // The baseline negotiates no-context-takeover, so each compressed
              // response is an independent raw-DEFLATE message. The takeover
              // mode instead intentionally uses one persistent server compression
              // context across responses, exercising client decompression state.
              const responsePayload = mode === "takeover" ? Buffer.from("takeover-echo") : decodedPayload;
              if (mode === "large") await writeFragmentedMessage(frame.opcode, responsePayload, compressed);
              else await writeFrame(frame.opcode, responsePayload, compressed);
            }
          } else if (frame.opcode === 8) {
            clearTimeout(pingTimer);
            await writeFrame(8, payload);
            socket.end();
            return;
          }
        }
      }
    };

    socket.on("data", (chunk: Buffer | string) => {
      pending = Buffer.concat([pending, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)]);
      void processFrames().catch(() => socket.destroy());
    });
    socket.on("close", () => {
      clearTimeout(pingTimer);
      serverDeflateContext?.destroy();
    });
    if (pending.length > 0) await processFrames();
  }

  reset(): void {
    this.connections.length = 0;
    this.requests.length = 0;
    this.websockets.length = 0;
    this.tlsUpstreamConnections.clear();
    this.backendConnections.clear();
    this.retryResetCases.clear();
    this.connectionSockets.clear();
  }

  analyzeConnections(): ProbeConnectionAnalysis[] {
    return this.connections.map((connection) => {
      const tls = analyzeTlsChunks(connection.encryptedChunks);
      const plaintextC2S = concatChunks(connection.plaintextChunks, "c2s");
      const plaintextS2C = concatChunks(connection.plaintextChunks, "s2c");
      const connectionSummary: ProbeConnectionAnalysis["connection"] = {
        id: connection.id,
        atMs: connection.atMs,
        ...(connection.remoteAddress ? { remoteAddress: connection.remoteAddress } : {}),
        ...(connection.alpn ? { alpn: connection.alpn } : {}),
        ...(connection.tlsVersion ? { tlsVersion: connection.tlsVersion } : {}),
        ...(connection.cipher ? { cipher: connection.cipher } : {}),
        ...(connection.servername ? { servername: connection.servername } : {}),
        errors: [...connection.errors],
      };
      const analysis: ProbeConnectionAnalysis = {
        connection: connectionSummary,
        tls,
        plaintextC2SLength: plaintextC2S.length,
        plaintextS2CLength: plaintextS2C.length,
      };

      if (connection.alpn === "h2") {
        const capture = parseH2ClientBytes(plaintextC2S);
        analysis.h2 = { capture, initialProof: initialH2Proof(capture) };
      } else {
        const split = splitFirstWebSocketUpgradeBytes(plaintextC2S);
        if (split.complete && split.head.toString("latin1").toLowerCase().includes("upgrade: websocket")) {
          const frames = parseWebSocketFrames(split.body);
          analysis.websocket = {
            upgradeHeadHex: split.head.toString("hex"),
            frames: frames.frames,
            trailingBytes: frames.trailingBytes,
            errors: frames.errors,
          };
        } else {
          analysis.http1HeadHex = plaintextC2S.subarray(0, Math.min(plaintextC2S.length, 8192)).toString("hex");
        }
      }
      return analysis;
    });
  }

  async close(): Promise<void> {
    if (this.closing) return;
    this.closing = true;
    for (const socket of this.sockets) socket.destroy();
    const closers: Array<Promise<void>> = [];
    for (const server of [this.outerServer, this.tlsServer, this.h1Server, this.h2Server]) {
      if (server) closers.push(closeServer(server).catch(() => undefined));
    }
    await Promise.all(closers);
  }
}

export function randomProbeToken(prefix = "diff"): string {
  return `${prefix}-${randomBytes(6).toString("hex")}`;
}
