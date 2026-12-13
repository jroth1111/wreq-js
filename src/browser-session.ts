/**
 * browserFetch: sends requests the way Chrome would, on top of a wreq-js Session.
 *
 * The wreq profiles default every request to a typed top-level navigation, including POSTs. This
 * adapter replaces that with the header set, order and redirect behaviour Chrome uses for the actual
 * request context (see browser-request.ts), and adds the write-safety rules callers need:
 *
 * - a 307/308 that would resend a write is refused by default (`write-redirect-refused`),
 * - a write that fails after it may have reached the server is reported as
 *   `write-outcome-unknown` with `mayHaveBeenApplied = true`, and is never retried here.
 *
 * It depends only on the small {@link BrowserSession} shape so it can be unit-tested without the
 * native binding.
 */

import {
  BrowserRequestError,
  type BrowserRequestContext,
  type BrowserRequestKind,
  type ComposedPreflight,
  type ComposedRequest,
  type FetchCredentials,
  type HeaderPair,
  type SiteResolver,
  type StorageAccessStatus,
  type WriteRedirectPolicy,
  checkChromeIdentity,
  composeBrowserRequest,
  composeRedirectHop,
  fetchSendsCredentials,
  isRedirectStatus,
  isUnsafeMethod,
  redirectRequestState,
} from "./browser-request.js";
import { type RequestCookiePolicy, RequestError } from "./types.js";

export const DEFAULT_REQUEST_TIMEOUT_MS = 300_000;

/** The slice of {@link import("./wreq-js.js").Session} browserFetch needs. */
export interface BrowserSession {
  readonly contextualCookieStore?: boolean;
  readonly defaultRequestTimeout?: number;
  getConfiguredProfileHeaders?(): Iterable<readonly [string, string]> | undefined;
  getCookies?(url: string | URL): Record<string, string>;
  getAllCookies?(): Array<{
    name: string;
    value: string;
    path?: string;
    secure?: boolean;
    expiresAtMs?: number;
    sameSite?: "lax" | "strict" | "none";
  }>;
  fetch(url: string, init: BrowserTransportInit): Promise<BrowserTransportResponse>;
}

export interface BrowserTransportInit {
  method: string;
  headers: HeaderPair[];
  body?: Uint8Array | string;
  redirect: "manual";
  disableDefaultHeaders: true;
  cookiePolicy?: RequestCookiePolicy;
  httpVersion?: "1.1" | "2";
  signal?: AbortSignal;
  timeout: number;
}

export interface BrowserTransportResponse {
  status: number;
  url: string;
  /** One tuple per header line (wreq-js `Response.rawHeaders`). */
  rawHeaders: readonly (readonly [string, string])[];
  readonly body?: Pick<ReadableStream<Uint8Array>, "cancel"> | null;
  arrayBuffer(): Promise<ArrayBuffer>;
}

export type BrowserFetchBody = string | Uint8Array | URLSearchParams | null;

export interface BrowserFetchOptions {
  /** Navigation (page load, form POST) or fetch()/XHR. Defaults to "fetch". */
  kind?: BrowserRequestKind;
  method?: string;
  /** Script-set headers (fetch only). Browser-controlled headers are rejected. */
  headers?: Iterable<readonly [string, string]> | Record<string, string>;
  body?: BrowserFetchBody;
  /** Page URL that issued the request. Required for fetch and form POSTs. */
  initiator?: string | URL;
  userActivated?: boolean;
  reload?: boolean;
  credentials?: FetchCredentials;
  storageAccess?: StorageAccessStatus;
  /** Profile navigation headers, e.g. `getEmulationHeaders("chrome_149", "macos").toTuples()`. */
  profileHeaders: Iterable<readonly [string, string]>;
  orderBook?: BrowserRequestContext["orderBook"];
  site?: SiteResolver;
  /** Protocol the transport is pinned to. Must match the request's native httpVersion. */
  httpVersion?: "1.1" | "2";
  /** Default "error": a 307/308 that would resend a write throws instead of being followed. */
  writeRedirect?: WriteRedirectPolicy;
  maxRedirects?: number;
  /** Additional caller-supplied gate, applied before dispatching any hop or its preflight. */
  allowDestination?: (url: URL, hop: number) => boolean;
  signal?: AbortSignal;
  /** Monotonic budget across preflight and all redirect hops; 0 disables the deadline. */
  timeout?: number;
}

export interface BrowserFetchResult {
  source: "network" | "cache" | "revalidated";
  configuredProfile: ReturnType<typeof checkChromeIdentity> | null;
  status: number;
  url: string;
  redirects: number;
  rawHeaders: HeaderPair[];
  response: BrowserTransportResponse;
}

interface PreflightEntry {
  expiresAt: number;
}

/** Chrome's preflight cache default when Access-Control-Max-Age is absent. */
const DEFAULT_PREFLIGHT_MAX_AGE_S = 5;
const MAX_PREFLIGHT_AGE_S = 7200;
const preflightCaches = new WeakMap<BrowserSession, Map<string, PreflightEntry>>();
interface BrowserHttpCacheEntry {
  variant: string;
  etag?: string;
  lastModified?: string;
  cacheControl: string;
  storedAt: number;
  status: number;
  url: string;
  rawHeaders: HeaderPair[];
  body?: ArrayBuffer;
}

const httpCaches = new WeakMap<BrowserSession, Map<string, BrowserHttpCacheEntry>>();

export function invalidateBrowserState(session: BrowserSession): void {
  httpCaches.delete(session);
  preflightCaches.delete(session);
}

export function invalidateBrowserResponses(session: BrowserSession): void {
  httpCaches.delete(session);
}

function browserHttpCache(session: BrowserSession): Map<string, BrowserHttpCacheEntry> {
  const cache = httpCaches.get(session) ?? new Map<string, BrowserHttpCacheEntry>();
  httpCaches.set(session, cache);
  return cache;
}

function cacheKey(url: string | URL): string {
  const copy = new URL(url);
  copy.hash = "";
  return copy.href;
}

function cacheControlDirectives(value: string): Map<string, string | true> {
  const directives = new Map<string, string | true>();
  for (const part of value.split(",")) {
    const [rawName, rawValue, extra] = part.trim().split("=");
    const name = rawName?.trim().toLowerCase();
    if (!name) continue;
    const value = rawValue?.trim().replace(/^"(.*)"$/, "$1");
    if (
      name === "max-age" &&
      (directives.has(name) ||
        extra !== undefined ||
        !/^\d+$/.test(value ?? "") ||
        !Number.isSafeInteger(Number(value)))
    ) {
      directives.set("no-store", true);
    }
    directives.set(name, value ?? true);
  }
  return directives;
}

function cacheValidationFor(
  entry: BrowserHttpCacheEntry | undefined,
  now: number,
): BrowserRequestContext["cacheValidation"] {
  if (!entry) return undefined;
  const directives = cacheControlDirectives(entry.cacheControl);
  if (directives.has("no-cache"))
    return {
      ...(entry.etag ? { etag: entry.etag } : {}),
      ...(entry.lastModified ? { lastModified: entry.lastModified } : {}),
    };
  const maxAge = directives.get("max-age");
  if (typeof maxAge === "string" && Number.isFinite(Number(maxAge))) {
    if (entry.storedAt + Number(maxAge) * 1000 <= now || directives.has("must-revalidate")) {
      return {
        ...(entry.etag ? { etag: entry.etag } : {}),
        ...(entry.lastModified ? { lastModified: entry.lastModified } : {}),
      };
    }
  }
  return undefined;
}

function cacheEntryFresh(entry: BrowserHttpCacheEntry, now: number): boolean {
  const directives = cacheControlDirectives(entry.cacheControl);
  if (directives.has("no-cache") || directives.has("must-revalidate")) return false;
  const maxAge = directives.get("max-age");
  if (typeof maxAge !== "string" || !Number.isFinite(Number(maxAge))) return false;
  return entry.storedAt + Number(maxAge) * 1000 > now;
}

function cachedTransportResponse(entry: BrowserHttpCacheEntry): BrowserTransportResponse {
  return {
    status: entry.status,
    url: entry.url,
    rawHeaders: entry.rawHeaders,
    body: null,
    arrayBuffer: async () => {
      if (entry.body === undefined) return new ArrayBuffer(0);
      return entry.body.slice(0);
    },
  };
}

function reusableResponse(response: BrowserTransportResponse): boolean {
  if (response.rawHeaders.some(([name]) => /^(vary|age|pragma|set-cookie2?|content-range)$/i.test(name))) return false;
  if (headerValues(response, "content-type").some((v) => /^multipart\/byteranges/i.test(v))) return false;
  const directives = cacheControlDirectives(headerValues(response, "cache-control").join(","));
  return !directives.has("no-store") && !directives.has("private");
}

function storeBrowserCacheEntry(
  session: BrowserSession,
  variant: string,
  url: string,
  response: BrowserTransportResponse,
  now: number,
): BrowserHttpCacheEntry | undefined {
  if (response.status !== 200 || !reusableResponse(response)) return undefined;
  const cacheControl = headerValues(response, "cache-control").join(",");
  const directives = cacheControlDirectives(cacheControl);
  if (directives.has("no-store")) return undefined;
  const etag = headerValues(response, "etag")[0];
  const lastModified = headerValues(response, "last-modified")[0];
  if (etag === undefined && lastModified === undefined) return undefined;
  const entry: BrowserHttpCacheEntry = {
    variant,
    ...(etag !== undefined ? { etag } : {}),
    ...(lastModified !== undefined ? { lastModified } : {}),
    cacheControl,
    storedAt: now,
    status: response.status,
    url: response.url,
    rawHeaders: response.rawHeaders.map(([name, value]) => [name, value] as HeaderPair),
  };
  browserHttpCache(session).set(cacheKey(url), entry);
  const readBody = response.arrayBuffer.bind(response);
  let bodyPromise: Promise<ArrayBuffer> | undefined;
  response.arrayBuffer = () => {
    bodyPromise ??= readBody().then((body) => {
      entry.body = body.slice(0);
      return body;
    });
    return bodyPromise;
  };
  return entry;
}

/**
 * A jar-wide export cannot distinguish two host-only cookies by host.
 * Only the URL-scoped result authorizes a value. Native sessions select
 * all applicable paths in the jar itself at dispatch.
 */
function browserCookiesFor(session: BrowserSession, url: string | URL) {
  if (!session.getCookies) return [];
  const target = new URL(String(url));
  const applicable = session.getCookies(target);
  if (session.contextualCookieStore) return Object.entries(applicable).map(([name, value]) => ({ name, value }));
  const stored = session.getAllCookies?.() ?? [];
  const now = Date.now();
  const out: { name: string; value: string; sameSite?: "lax" | "strict" | "none"; path?: string }[] = [];
  for (const [name, value] of Object.entries(applicable)) {
    const candidates = stored.filter((cookie) => {
      if (cookie.name !== name || cookie.value !== value) return false;
      if (cookie.secure === true && target.protocol !== "https:") return false;
      if (cookie.expiresAtMs !== undefined && cookie.expiresAtMs <= now) return false;
      const path = cookie.path ?? "/";
      return (
        target.pathname === path ||
        (target.pathname.startsWith(path) && (path.endsWith("/") || target.pathname[path.length] === "/"))
      );
    });
    if (candidates.length === 0) {
      out.push({ name, value });
      continue;
    }
    candidates.sort((a, b) => (b.path ?? "/").length - (a.path ?? "/").length);
    for (const cookie of candidates.slice(0, 1)) {
      out.push({
        name,
        value: cookie.value,
        ...(cookie.sameSite !== undefined && { sameSite: cookie.sameSite }),
        ...(cookie.path !== undefined && { path: cookie.path }),
      });
    }
  }
  return out;
}

function isInsecureHttp(url: URL): boolean {
  if (url.protocol !== "http:") return false;
  const host = url.hostname.replace(/\.$/, "");
  return (
    host !== "localhost" && !host.endsWith(".localhost") && host !== "[::1]" && !/^127\.(?:\d+\.){2}\d+$/.test(host)
  );
}
const CORS_RESPONSE_HEADERS = new Set([
  "cache-control",
  "content-language",
  "content-length",
  "content-type",
  "expires",
  "last-modified",
  "pragma",
]);

function fetchResult(
  composed: ComposedRequest,
  response: BrowserTransportResponse,
  cors: boolean,
  credentials: FetchCredentials,
  configuredProfile: BrowserFetchResult["configuredProfile"],
  source: BrowserFetchResult["source"] = "network",
): BrowserFetchResult {
  const rawHeaders: HeaderPair[] = [];
  const names = splitList(headerValues(response, "access-control-expose-headers"));
  const exposed = new Set(
    names.every((name) => /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)) ? names.map((name) => name.toLowerCase()) : [],
  );
  const wildcard = credentials !== "include" && exposed.has("*");
  for (const [name, value] of response.rawHeaders) {
    const lower = name.toLowerCase();
    if (lower === "set-cookie" || lower === "set-cookie2") continue;
    if (!cors || wildcard || CORS_RESPONSE_HEADERS.has(lower) || exposed.has(lower)) rawHeaders.push([name, value]);
  }
  return {
    source,
    configuredProfile,
    status: response.status,
    url: composed.url,
    redirects: composed.state.hop,
    rawHeaders,
    response: {
      status: response.status,
      url: composed.url,
      rawHeaders,
      ...(response.body !== undefined && { body: response.body }),
      arrayBuffer: () => response.arrayBuffer(),
    },
  };
}

/**
 * `writeAlreadySent` is true when an earlier hop of the same redirect chain was a write that reached
 * the server. A later GET failing then says nothing about whether that write was applied.
 */
export function classifyTransportFailure(
  error: unknown,
  method: string,
  writeAlreadySent = false,
): BrowserRequestError {
  if (error instanceof BrowserRequestError) return error;
  const unsafe = isUnsafeMethod(method);
  const notSent = error instanceof RequestError && error.requestPhase === "before-send";
  if (writeAlreadySent || (unsafe && !notSent)) {
    return new BrowserRequestError(
      "write-outcome-unknown",
      `${method} failed after it may have been sent; the write may already be applied. Read back state before retrying.`,
      { cause: error, mayHaveBeenApplied: true },
    );
  }
  return new BrowserRequestError("request-failed", notSent ? "request failed before dispatch" : "request failed", {
    cause: error,
  });
}

function toPairs(headers: BrowserFetchOptions["headers"]): HeaderPair[] {
  if (headers === undefined) return [];
  const entries =
    Symbol.iterator in Object(headers)
      ? [...(headers as Iterable<readonly [string, string]>)]
      : Object.entries(headers as Record<string, string>);
  return entries.map(([name, value]) => [name, value]);
}

const FORM_CONTENT_TYPE = "application/x-www-form-urlencoded;charset=UTF-8";
const TEXT_CONTENT_TYPE = "text/plain;charset=UTF-8";

function encodeBody(
  body: BrowserFetchBody | undefined,
  authorHeaders: HeaderPair[],
): { bytes: Uint8Array | undefined; headers: HeaderPair[] } {
  if (body === undefined || body === null) return { bytes: undefined, headers: authorHeaders };
  const hasType = authorHeaders.some(([name]) => name.toLowerCase() === "content-type");
  const encoder = new TextEncoder();
  if (body instanceof URLSearchParams) {
    return {
      bytes: encoder.encode(body.toString()),
      headers: hasType ? authorHeaders : [...authorHeaders, ["content-type", FORM_CONTENT_TYPE]],
    };
  }
  if (typeof body === "string") {
    return {
      bytes: encoder.encode(body),
      headers: hasType ? authorHeaders : [...authorHeaders, ["content-type", TEXT_CONTENT_TYPE]],
    };
  }
  return { bytes: body, headers: authorHeaders };
}

function headerValues(response: BrowserTransportResponse, name: string): string[] {
  const lower = name.toLowerCase();
  return response.rawHeaders.filter(([key]) => key.toLowerCase() === lower).map(([, value]) => value);
}

async function discardBody(response: BrowserTransportResponse): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // Cleanup must not mask a rejected preflight or an uncertain write outcome.
  }
}

function splitList(values: string[]): string[] {
  return values
    .flatMap((value) => value.split(","))
    .map((item) => item.trim())
    .filter((item) => item !== "");
}

function corsGrantFailure(
  response: BrowserTransportResponse,
  origin: string | undefined,
  credentials: FetchCredentials,
): string | undefined {
  const origins = headerValues(response, "access-control-allow-origin");
  if (origins.length !== 1 || (origins[0] !== origin && !(origins[0] === "*" && credentials !== "include"))) {
    return "did not allow the request origin";
  }
  if (credentials === "include") {
    const grants = headerValues(response, "access-control-allow-credentials");
    if (grants.length !== 1 || grants[0] !== "true") return "did not allow credentials";
  }
  return undefined;
}

function preflightKey(preflight: ComposedPreflight, origin: string, credentials: FetchCredentials): string {
  return [preflight.url, origin, credentials, preflight.requestMethod, preflight.requestHeaders.join(",")].join("\n");
}

async function runPreflight(
  session: BrowserSession,
  preflight: ComposedPreflight,
  credentials: FetchCredentials,
  options: BrowserFetchOptions,
  now: () => number,
  remainingTimeout: () => number,
): Promise<void> {
  const origin = preflight.headers.find(([name]) => name === "origin")?.[1] ?? "null";
  const cache = preflightCaches.get(session) ?? new Map<string, PreflightEntry>();
  preflightCaches.set(session, cache);
  const key = preflightKey(preflight, origin, credentials);
  const hit = cache.get(key);
  if (hit && hit.expiresAt > now()) return;

  const init: BrowserTransportInit = {
    method: "OPTIONS",
    headers: preflight.headers,
    redirect: "manual",
    disableDefaultHeaders: true,
    cookiePolicy: "omit",
    timeout: remainingTimeout(),
    ...(options.httpVersion !== undefined && { httpVersion: options.httpVersion }),
    ...(options.signal !== undefined && { signal: options.signal }),
  };
  let response: BrowserTransportResponse;
  try {
    response = await session.fetch(preflight.url, init);
  } catch (error) {
    // An OPTIONS preflight carries no body, so nothing was written when it fails.
    throw new BrowserRequestError("preflight-failed", "CORS preflight could not be sent", { cause: error });
  }
  await discardBody(response);
  if (response.status < 200 || response.status > 299) {
    throw new BrowserRequestError("preflight-failed", `CORS preflight returned ${response.status}`);
  }
  const grantFailure = corsGrantFailure(response, origin, credentials);
  if (grantFailure !== undefined) throw new BrowserRequestError("preflight-failed", `preflight ${grantFailure}`);
  const wildcardOk = credentials !== "include";
  const allowedMethods = splitList(headerValues(response, "access-control-allow-methods"));
  const methodOk = allowedMethods.includes(preflight.requestMethod) || (allowedMethods.includes("*") && wildcardOk);
  const safelistedMethod = ["GET", "HEAD", "POST"].includes(preflight.requestMethod);
  if (!methodOk && !safelistedMethod) {
    throw new BrowserRequestError("preflight-failed", `preflight did not allow ${preflight.requestMethod}`);
  }
  const allowedHeaders = splitList(headerValues(response, "access-control-allow-headers")).map((h) => h.toLowerCase());
  for (const name of preflight.requestHeaders) {
    // A wildcard never covers Authorization.
    const wildcardCovers = allowedHeaders.includes("*") && wildcardOk && name !== "authorization";
    if (!allowedHeaders.includes(name) && !wildcardCovers) {
      throw new BrowserRequestError("preflight-failed", `preflight did not allow header ${name}`);
    }
  }
  const maxAge = Number(headerValues(response, "access-control-max-age")[0]);
  const seconds =
    Number.isFinite(maxAge) && maxAge >= 0 ? Math.min(maxAge, MAX_PREFLIGHT_AGE_S) : DEFAULT_PREFLIGHT_MAX_AGE_S;
  for (const [entryKey, entry] of cache) {
    if (entry.expiresAt <= now()) cache.delete(entryKey);
  }
  cache.set(key, { expiresAt: now() + seconds * 1000 });
}

/**
 * Sends one request, and every redirect hop, with the header set, order and rules Chrome uses for
 * that request context. Unsupported combinations throw {@link BrowserRequestError} before anything
 * is sent.
 */
export async function browserFetch(
  session: BrowserSession,
  url: string | URL,
  options: BrowserFetchOptions,
  clock: () => number = () => performance.now(),
): Promise<BrowserFetchResult> {
  const timeout = options.timeout ?? session.defaultRequestTimeout ?? DEFAULT_REQUEST_TIMEOUT_MS;
  if (!Number.isFinite(timeout) || timeout < 0) {
    throw new BrowserRequestError("invalid-request", "timeout must be finite and non-negative");
  }
  const deadline = timeout === 0 ? Infinity : clock() + timeout;
  options.signal?.throwIfAborted();
  const remainingTimeout = () => {
    if (deadline === Infinity) return 0;
    const remaining = deadline - clock();
    if (remaining <= 0) {
      throw new BrowserRequestError("deadline-exceeded", "browserFetch deadline expired before the next request");
    }
    return Math.ceil(remaining);
  };
  const kind = options.kind ?? "fetch";
  const credentials = options.credentials ?? "same-origin";
  const author = toPairs(options.headers);
  if (kind === "navigate" && author.some(([name]) => name.toLowerCase() !== "content-type")) {
    throw new BrowserRequestError("navigation-author-headers", "script cannot set headers on a navigation");
  }
  const encoded = encodeBody(options.body, author);
  const encodedContentType = encoded.headers.find(([name]) => name.toLowerCase() === "content-type")?.[1];
  const contentType =
    kind === "navigate" && encodedContentType === FORM_CONTENT_TYPE
      ? "application/x-www-form-urlencoded"
      : encodedContentType;

  // Navigations cannot carry script headers, so a form POST's content type travels in the state.
  const authorForFetch = kind === "fetch" ? encoded.headers : [];
  const profileHeaders = [...options.profileHeaders];
  const configured = session.getConfiguredProfileHeaders?.();
  let configuredProfile: BrowserFetchResult["configuredProfile"] = null;
  if (configured !== undefined) {
    const asIdentity = (headers: Iterable<readonly [string, string]>) =>
      checkChromeIdentity(new Map([...headers].map(([key, value]) => [key.toLowerCase(), value])));
    const requested = asIdentity(profileHeaders);
    const expected = asIdentity(configured);
    configuredProfile = expected;
    if (
      requested.major !== expected.major ||
      requested.platform !== expected.platform ||
      requested.mobile !== expected.mobile
    ) {
      throw new BrowserRequestError(
        "identity-mismatch",
        "request profile does not match the session's configured identity",
      );
    }
  }
  const baseContext: BrowserRequestContext = {
    profileHeaders,
    authorHeaders: authorForFetch,
    credentials,
    ...(options.storageAccess !== undefined && { storageAccess: options.storageAccess }),
    ...(options.orderBook !== undefined && { orderBook: options.orderBook }),
    ...(options.site !== undefined && { site: options.site }),
    ...(options.httpVersion !== undefined && { httpVersion: options.httpVersion }),
  };

  const method = options.method ?? (encoded.bytes === undefined ? "GET" : "POST");
  const cookies = browserCookiesFor(session, url);
  const cache = browserHttpCache(session);
  const eligible =
    method.toUpperCase() === "GET" &&
    !options.reload &&
    !cookies.length &&
    (options.initiator === undefined || new URL(options.initiator).origin === new URL(url).origin) &&
    author.every(([name]) => /^(accept|accept-language|content-type)$/i.test(name));
  const variant = eligible
    ? JSON.stringify([
        kind,
        credentials,
        options.initiator,
        author,
        profileHeaders,
        options.storageAccess,
        options.userActivated,
      ])
    : "";
  const candidate = eligible ? cache.get(cacheKey(url)) : undefined;
  const cached = candidate?.variant === variant && candidate.body !== undefined ? candidate : undefined;
  const validation = cacheValidationFor(cached, clock());
  let composed: ComposedRequest = composeBrowserRequest({
    ...baseContext,
    cookies,
    kind,
    url,
    method,
    ...(options.initiator !== undefined && { initiator: options.initiator }),
    ...(options.userActivated !== undefined && { userActivated: options.userActivated }),
    ...(options.reload !== undefined && { reload: options.reload }),
    ...(kind === "navigate" && contentType !== undefined && { contentType }),
    ...(encoded.bytes !== undefined && { bodyLength: encoded.bytes.byteLength }),
    cacheValidation: validation,
  });

  const initialComposed = composed;
  // True once any hop of this chain was a write that reached the server.
  let writeSent = false;
  // Chrome may transparently retry an idempotent request when the connection fails
  // before any response bytes are received. It does not retry after a response starts.
  let receivedResponse = false;
  const runChain = async (): Promise<BrowserFetchResult> => {
    for (;;) {
      if (options.allowDestination && !options.allowDestination(new URL(composed.url), composed.state.hop)) {
        throw new BrowserRequestError("destination-refused", "request destination refused by caller policy");
      }
      if (
        kind === "fetch" &&
        composed.state.initiatorOrigin?.startsWith("https:") &&
        isInsecureHttp(composed.state.url)
      ) {
        throw new BrowserRequestError("mixed-content-blocked", "HTTPS documents cannot fetch insecure HTTP resources");
      }
      options.signal?.throwIfAborted();
      const activeCacheEntry = composed.state.hop === 0 && httpCaches.get(session) === cache ? cached : undefined;
      if (
        activeCacheEntry?.body !== undefined &&
        cacheEntryFresh(activeCacheEntry, clock()) &&
        composed.preflight === undefined
      ) {
        remainingTimeout();
        return fetchResult(
          composed,
          cachedTransportResponse(activeCacheEntry),
          kind === "fetch" &&
            (composed.state.taintedOrigin || composed.state.initiatorOrigin !== composed.state.url.origin),
          credentials,
          configuredProfile,
          "cache",
        );
      }
      if (composed.preflight !== undefined) {
        await runPreflight(session, composed.preflight, credentials, options, clock, remainingTimeout);
      }
      const timeout = remainingTimeout();
      // Native cross-site filtering must govern storage as well as sending.
      const native = session.contextualCookieStore;
      const omit = kind === "fetch" && !fetchSendsCredentials(composed.state, credentials);
      const hasComposedCookie = composed.headers.some(([name]) => name.toLowerCase() === "cookie");
      // A session that cannot report its jar is assumed to hold cookies, so the
      // native layer is still told not to attach any.
      const jarCanSendCookies =
        session.getCookies === undefined || Object.keys(session.getCookies(composed.url)).length > 0;
      // The native layer rejects cookiePolicy alongside an explicit Cookie header, so
      // the policy is only sent when no Cookie header was composed.
      let cookiePolicy: BrowserTransportInit["cookiePolicy"] =
        !hasComposedCookie && jarCanSendCookies ? "omit" : undefined;
      if (omit) cookiePolicy = "omit";
      else if (native && composed.state.site !== "cross-site") cookiePolicy = "same-site";
      else if (native) {
        cookiePolicy =
          kind !== "navigate"
            ? "cross-site"
            : composed.method === "GET"
              ? "cross-site-navigation-get"
              : "cross-site-navigation";
      }
      let response: BrowserTransportResponse;
      try {
        response = await session.fetch(composed.url, {
          method: composed.method,
          headers:
            native || omit ? composed.headers.filter(([name]) => name.toLowerCase() !== "cookie") : composed.headers,
          ...(composed.state.bodyLength !== undefined && encoded.bytes !== undefined && { body: encoded.bytes }),
          redirect: "manual",
          disableDefaultHeaders: true,
          ...(cookiePolicy !== undefined && { cookiePolicy }),
          timeout,
          ...(options.httpVersion !== undefined && { httpVersion: options.httpVersion }),
          ...(options.signal !== undefined && { signal: options.signal }),
        });
      } catch (error) {
        throw classifyTransportFailure(error, composed.method, writeSent);
      }
      receivedResponse = true;
      if (headerValues(response, "set-cookie").length) invalidateBrowserState(session);
      else if (isUnsafeMethod(composed.method) && response.status >= 200 && response.status < 400)
        invalidateBrowserResponses(session);
      if (isUnsafeMethod(composed.method)) writeSent = true;

      const cors =
        kind === "fetch" &&
        (composed.state.taintedOrigin || composed.state.initiatorOrigin !== composed.state.url.origin);
      if (cors) {
        const origin = composed.state.taintedOrigin ? "null" : composed.state.initiatorOrigin;
        const grantFailure = corsGrantFailure(response, origin, credentials);
        if (grantFailure !== undefined) {
          await discardBody(response);
          throw new BrowserRequestError("cors-response-blocked", `response ${grantFailure}`);
        }
      }

      if (
        response.status === 304 &&
        validation &&
        activeCacheEntry?.body !== undefined &&
        cache.get(cacheKey(composed.url)) === activeCacheEntry &&
        httpCaches.get(session) === cache
      ) {
        const tag = headerValues(response, "etag")[0];
        if (tag && activeCacheEntry.etag && tag !== activeCacheEntry.etag) {
          cache.delete(cacheKey(composed.url));
          return fetchResult(composed, response, cors, credentials, configuredProfile);
        }
        await discardBody(response);
        if (!reusableResponse(response)) cache.delete(cacheKey(composed.url));
        const updates = response.rawHeaders.filter(([name]) =>
          /^(cache-control|etag|expires|last-modified|date|vary|age)$/i.test(name),
        );
        const changed = new Set(updates.map(([name]) => name.toLowerCase()));
        activeCacheEntry.rawHeaders = activeCacheEntry.rawHeaders.filter(([name]) => !changed.has(name.toLowerCase()));
        for (const [name, value] of updates) activeCacheEntry.rawHeaders.push([name, value]);
        if (tag) activeCacheEntry.etag = tag;
        const modified = headerValues(response, "last-modified")[0];
        if (modified) activeCacheEntry.lastModified = modified;
        const responseCacheControl = headerValues(response, "cache-control").join(",");
        if (responseCacheControl !== "") activeCacheEntry.cacheControl = responseCacheControl;
        activeCacheEntry.storedAt = clock();
        return fetchResult(
          composed,
          cachedTransportResponse(activeCacheEntry),
          cors,
          credentials,
          configuredProfile,
          "revalidated",
        );
      }

      if (
        composed.state.hop === 0 &&
        composed.method === "GET" &&
        (options.reload || isRedirectStatus(response.status))
      ) {
        cache.delete(cacheKey(composed.url));
      }
      if (!isRedirectStatus(response.status)) {
        if (eligible && composed.state.hop === 0 && httpCaches.get(session) === cache) {
          cache.delete(cacheKey(composed.url));
          storeBrowserCacheEntry(session, variant, composed.url, response, clock());
        }
        return fetchResult(composed, response, cors, credentials, configuredProfile);
      }

      let decision: ReturnType<typeof redirectRequestState>;
      try {
        const locations = headerValues(response, "location");
        if (locations.length > 1) {
          throw new BrowserRequestError("redirect-failed", "redirect contains multiple Location headers");
        }
        const location = locations[0] ?? null;
        decision = redirectRequestState(composed.state, response.status, location, {
          referrerPolicy: headerValues(response, "referrer-policy").join(","),
          ...(options.site !== undefined && { site: options.site }),
          ...(options.maxRedirects !== undefined && { maxRedirects: options.maxRedirects }),
          ...(options.writeRedirect !== undefined && { writeRedirect: options.writeRedirect }),
        });
      } catch (error) {
        await discardBody(response);
        throw error;
      }
      if (decision.action === "stop") {
        return fetchResult(composed, response, cors, credentials, configuredProfile);
      }
      await discardBody(response);
      composed = composeRedirectHop(decision.state, {
        ...baseContext,
        cookies: browserCookiesFor(session, decision.state.url),
      });
    }
  };

  const canRetryTransportFailure = (error: unknown) =>
    !receivedResponse &&
    !isUnsafeMethod(method) &&
    error instanceof BrowserRequestError &&
    error.code === "request-failed" &&
    options.signal?.aborted !== true;

  try {
    try {
      return await runChain();
    } catch (error) {
      if (!canRetryTransportFailure(error)) throw error;
      composed = initialComposed;
      return await runChain();
    }
  } catch (error) {
    if (writeSent && !(error instanceof BrowserRequestError && error.mayHaveBeenApplied)) {
      const requestError = error instanceof BrowserRequestError ? error : undefined;
      throw new BrowserRequestError(
        requestError?.code ?? "write-outcome-unknown",
        requestError
          ? `${requestError.message} (a write in this request chain may already be applied)`
          : "the request chain failed after sending a write; read back state before retrying",
        { cause: error, mayHaveBeenApplied: true },
      );
    }
    throw error;
  }
}
