/**
 * Chrome request composition.
 *
 * wreq's browser profiles carry one header set: a typed top-level navigation. Chrome sends a different
 * set, in a different order, for each request context (navigation, form POST, fetch/XHR, CORS
 * preflight, redirect hop). This module computes the exact header list Chrome would put on the wire for
 * a given context so the caller can send it verbatim with `disableDefaultHeaders: true`.
 *
 * Every template here was captured from Chrome over HTTP/2 against a local echo that records header
 * names in wire order (see docs/browser-requests.md). Anything the captures did not cover fails closed
 * with a typed {@link BrowserRequestError} rather than guessing, because a wrong guess is visible to the
 * server while an error is visible only to the caller.
 *
 * The module is pure: no native binding, no I/O. {@link browserFetch} in browser-session.ts drives it.
 */

import { getDomain } from "tldts";

export type HeaderPair = [string, string];

export type BrowserRequestKind = "navigate" | "fetch" | "style" | "script" | "image";
export type SecFetchSite = "none" | "same-origin" | "same-site" | "cross-site";
export type CookieSameSite = "lax" | "strict" | "none";
export type FetchCredentials = "omit" | "same-origin" | "include";
export type StorageAccessStatus = "none" | "inactive" | "active";
/** What to do when a 307/308 would resend a request body or an unsafe method. */
export type WriteRedirectPolicy = "error" | "follow";

export type BrowserRequestErrorCode =
  | "unsupported-browser"
  | "identity-mismatch"
  | "unlearned-profile-order"
  | "forbidden-author-header"
  | "navigation-author-headers"
  | "unlearned-header-order"
  | "unsupported-method"
  | "invalid-request"
  | "too-many-redirects"
  | "redirect-failed"
  | "destination-refused"
  | "request-failed"
  | "deadline-exceeded"
  | "write-redirect-refused"
  | "preflight-failed"
  | "cors-response-blocked"
  | "mixed-content-blocked"
  | "write-outcome-unknown";

export class BrowserRequestError extends Error {
  readonly code: BrowserRequestErrorCode;
  /**
   * True when the server may have received and acted on a write. Callers must not retry such a
   * request blindly; read back the target state first.
   */
  readonly mayHaveBeenApplied: boolean;

  constructor(
    code: BrowserRequestErrorCode,
    message: string,
    options: { cause?: unknown; mayHaveBeenApplied?: boolean } = {},
  ) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = "BrowserRequestError";
    this.code = code;
    this.mayHaveBeenApplied = options.mayHaveBeenApplied ?? false;
  }
}

export interface BrowserCookie {
  name: string;
  value: string;
  /** Unset means the cookie had no SameSite attribute; Chrome treats that as Lax. */
  sameSite?: CookieSameSite;
  /** Used only to order the Cookie header (longer paths first, as Chrome does). */
  path?: string;
}

/** Maps a hostname to its registrable domain (eTLD+1). Plug a Public Suffix List resolver in here. */
export type SiteResolver = (hostname: string) => string;

/**
 * Header-order oracle for script-set ("author") headers.
 *
 * Chrome's order for fetch() requests with author headers depends on the set of header names (it is
 * deterministic across runs and Chrome launches, and independent of insertion order), so it cannot be
 * derived from a rule. Each entry records the observed order of the head region (author headers plus
 * user-agent, client hints and content-type, which Chrome interleaves) for one name set.
 */
export interface HeaderOrderBook {
  lookup(names: readonly string[]): readonly string[] | undefined;
}

export interface BrowserRequestContext {
  /** The profile's navigation headers, as returned by `getEmulationHeaders(browser, os)`. */
  profileHeaders: Iterable<readonly [string, string]>;
  /** Script-set headers for a fetch() request. Navigations cannot carry them. */
  authorHeaders?: Iterable<readonly [string, string]>;
  /** Cookies the jar would send to the request URL, before SameSite and credentials filtering. */
  cookies?: readonly BrowserCookie[];
  /** fetch() credentials mode. Defaults to "same-origin", as in browsers. */
  credentials?: FetchCredentials;
  /** Value of Sec-Fetch-Storage-Access on credentialed cross-site fetches. Defaults to "active". */
  storageAccess?: StorageAccessStatus;
  orderBook?: HeaderOrderBook;
  site?: SiteResolver;
  /** Protocol the transport will use. HTTP/1.1 changes header order and omits Priority. */
  httpVersion?: "1.1" | "2";
  /** Browser-owned cache validators for a stored response requiring revalidation. */
  cacheValidation?:
    | {
        etag?: string;
        lastModified?: string;
      }
    | undefined;
}

export interface BrowserRequestInit extends BrowserRequestContext {
  kind: BrowserRequestKind;
  url: string | URL;
  method?: string;
  /**
   * URL of the document that started the request. Omit it for a browser-initiated navigation (typed
   * URL, bookmark), which Chrome reports as Sec-Fetch-Site: none. Required for fetch().
   */
  initiator?: string | URL;
  /** A navigation started by a real click or key press (Sec-Fetch-User: ?1). */
  userActivated?: boolean;
  /** A reload of a browser-initiated navigation. */
  reload?: boolean;
  /** Content-Type of the body, exactly as Chrome would send it. */
  contentType?: string;
  /** Body length in bytes. Omit for a request without a body. */
  bodyLength?: number;
}

/** Redirect-chain state Chrome carries from hop to hop. */
export interface BrowserRequestState {
  readonly kind: BrowserRequestKind;
  readonly url: URL;
  readonly method: string;
  readonly hop: number;
  readonly initiatorOrigin: string | undefined;
  readonly referrer: URL | undefined;
  readonly referrerPolicy: string;
  readonly site: SecFetchSite;
  readonly taintedOrigin: boolean;
  readonly userActivated: boolean;
  readonly reload: boolean;
  readonly contentType: string | undefined;
  readonly bodyLength: number | undefined;
  readonly dropAuthorization: boolean;
  /** Set by a reload or a form POST; Chrome keeps Cache-Control: max-age=0 on every later hop. */
  readonly maxAgeZero: boolean;
  /** A 301/302/303 turned the request into a GET; Content-Type and the other body headers are gone. */
  readonly bodyHeadersStripped: boolean;
  /** Hop on which the Origin header first appeared; Chrome slots a late Origin differently. */
  readonly originFirstHop: number | undefined;
}

export interface ComposedRequest {
  url: string;
  method: string;
  headers: HeaderPair[];
  /** Always true: the list is complete and must not be merged with the profile defaults. */
  disableDefaultHeaders: true;
  secFetchSite: SecFetchSite;
  /** The CORS preflight Chrome would send first, when one is required. */
  preflight: ComposedPreflight | undefined;
  state: BrowserRequestState;
}

export interface ComposedPreflight {
  url: string;
  method: "OPTIONS";
  headers: HeaderPair[];
  disableDefaultHeaders: true;
  /** The method and non-safelisted header names the preflight asks permission for. */
  requestMethod: string;
  requestHeaders: string[];
}

export type RedirectDecision =
  | { action: "follow"; state: BrowserRequestState; resendsBody: boolean }
  | { action: "stop"; reason: string };

// --- Constants --------------------------------------------------------------------------------------

const H = {
  accept: "accept",
  acceptEncoding: "accept-encoding",
  acceptLanguage: "accept-language",
  acrHeaders: "access-control-request-headers",
  acrMethod: "access-control-request-method",
  authorization: "authorization",
  cacheControl: "cache-control",
  contentLength: "content-length",
  contentType: "content-type",
  cookie: "cookie",
  ifModifiedSince: "if-modified-since",
  ifNoneMatch: "if-none-match",
  origin: "origin",
  priority: "priority",
  referer: "referer",
  secChUa: "sec-ch-ua",
  secChUaMobile: "sec-ch-ua-mobile",
  secChUaPlatform: "sec-ch-ua-platform",
  secFetchDest: "sec-fetch-dest",
  secFetchMode: "sec-fetch-mode",
  secFetchSite: "sec-fetch-site",
  secFetchStorageAccess: "sec-fetch-storage-access",
  secFetchUser: "sec-fetch-user",
  upgradeInsecureRequests: "upgrade-insecure-requests",
  userAgent: "user-agent",
} as const;

const PROFILE_REQUIRED = [
  H.secChUa,
  H.secChUaMobile,
  H.secChUaPlatform,
  H.userAgent,
  H.accept,
  H.acceptEncoding,
  H.acceptLanguage,
] as const;

/** Measured order of a top-level navigation (typed, clicked, script-started, form POST, reload). */
const NAVIGATION_ORDER: readonly string[] = [
  H.contentLength,
  H.cacheControl,
  H.secChUa,
  H.secChUaMobile,
  H.secChUaPlatform,
  H.upgradeInsecureRequests,
  H.contentType,
  H.userAgent,
  H.origin,
  H.accept,
  H.secFetchSite,
  H.secFetchMode,
  H.secFetchUser,
  H.secFetchDest,
  H.referer,
  H.acceptEncoding,
  H.acceptLanguage,
  H.ifNoneMatch,
  H.ifModifiedSince,
  H.cookie,
  H.priority,
];

/** On every redirect hop of a navigation Chrome re-adds the client hints after Sec-Fetch-Dest. */
const NAVIGATION_REDIRECT_ORDER: readonly string[] = [
  H.contentLength,
  H.cacheControl,
  H.upgradeInsecureRequests,
  H.contentType,
  H.userAgent,
  H.origin,
  H.accept,
  H.secFetchSite,
  H.secFetchMode,
  H.secFetchUser,
  H.secFetchDest,
  H.secChUa,
  H.secChUaMobile,
  H.secChUaPlatform,
  H.referer,
  H.acceptEncoding,
  H.acceptLanguage,
  H.ifNoneMatch,
  H.ifModifiedSince,
  H.cookie,
  H.priority,
];

/** Placeholder for the head region of a fetch(): author headers interleaved with UA and hints. */
const HEAD = "\u0000head";

const FETCH_ORDER: readonly string[] = [
  H.contentLength,
  HEAD,
  H.accept,
  H.origin,
  H.secFetchSite,
  H.secFetchMode,
  H.secFetchDest,
  H.secFetchStorageAccess,
  H.referer,
  H.acceptEncoding,
  H.acceptLanguage,
  H.ifNoneMatch,
  H.ifModifiedSince,
  H.cookie,
  H.priority,
];

/** An Origin header first added on a redirect hop lands after Sec-Fetch-Dest. */
const FETCH_LATE_ORIGIN_ORDER: readonly string[] = [
  H.contentLength,
  HEAD,
  H.accept,
  H.secFetchSite,
  H.secFetchMode,
  H.secFetchDest,
  H.origin,
  H.secFetchStorageAccess,
  H.referer,
  H.acceptEncoding,
  H.acceptLanguage,
  H.ifNoneMatch,
  H.ifModifiedSince,
  H.cookie,
  H.priority,
];

const PREFLIGHT_ORDER: readonly string[] = [
  H.accept,
  H.acrMethod,
  H.acrHeaders,
  H.origin,
  H.userAgent,
  H.secFetchMode,
  H.secFetchSite,
  H.secFetchDest,
  H.referer,
  H.acceptEncoding,
  H.acceptLanguage,
  H.priority,
];

const HEAD_BASE = [H.secChUaPlatform, H.userAgent, H.secChUa, H.secChUaMobile] as const;

/**
 * Head-region orders observed from Chrome 158 (macOS, HTTP/2). Each entry is one name set; the
 * learn-header-order script records more.
 */
export const CHROME_HEAD_ORDERS: readonly (readonly string[])[] = [
  [H.secChUaPlatform, H.userAgent, H.secChUa, H.secChUaMobile],
  [H.secChUaPlatform, H.userAgent, H.accept, H.secChUa, H.secChUaMobile],
  [H.secChUaPlatform, H.userAgent, H.secChUa, H.contentType, H.secChUaMobile],
  [H.secChUaPlatform, H.authorization, H.userAgent, H.secChUa, H.secChUaMobile],
  [H.secChUaPlatform, "x-stream-name", H.userAgent, H.accept, H.secChUa, H.secChUaMobile],
  ["x-alpha", H.secChUaPlatform, H.userAgent, H.secChUa, H.secChUaMobile],
  ["x-zeta", H.secChUaPlatform, H.userAgent, H.secChUa, H.secChUaMobile],
  ["x-zeta", "x-alpha", H.secChUaPlatform, H.authorization, H.userAgent, H.secChUa, H.secChUaMobile],
  ["x-zeta", "x-alpha", H.secChUaPlatform, H.authorization, H.secChUa, H.secChUaMobile, H.userAgent, H.contentType],
  ["x-alpha", H.secChUaPlatform, H.authorization, H.userAgent, H.secChUa, H.contentType, H.secChUaMobile],
];

/** Fetch-spec forbidden request headers, plus the ones Chrome silently ignores from script. */
const FORBIDDEN_AUTHOR_HEADERS = new Set([
  "accept-charset",
  "accept-encoding",
  "access-control-request-headers",
  "access-control-request-method",
  "connection",
  "content-length",
  "cookie",
  "cookie2",
  "date",
  "dnt",
  "expect",
  "host",
  "keep-alive",
  "origin",
  "priority",
  "referer",
  "set-cookie",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "user-agent",
  "via",
]);
const FORBIDDEN_AUTHOR_PREFIXES = ["proxy-", "sec-"];

/** Chrome normalises only these method names to upper case; "patch" goes out as typed. */
const NORMALISED_METHODS = new Set(["DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT"]);
const FORBIDDEN_METHODS = new Set(["CONNECT", "TRACE", "TRACK"]);
const SAFE_METHODS = new Set(["GET", "HEAD"]);
const CORS_SAFELISTED_METHODS = new Set(["GET", "HEAD", "POST"]);
const CORS_SAFELISTED_CONTENT_TYPES = new Set([
  "application/x-www-form-urlencoded",
  "multipart/form-data",
  "text/plain",
]);
/** Chromium adds Content-Length: 0 to a bodiless request only for these methods. */
const EMPTY_BODY_LENGTH_METHODS = new Set(["POST", "PUT"]);
const REQUEST_BODY_HEADERS = new Set(["content-encoding", "content-language", "content-location", "content-type"]);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const METHOD_TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

const PRIORITY_NAVIGATION = "u=0, i";
const PRIORITY_FETCH = "u=1, i";

// --- Identity ---------------------------------------------------------------------------------------

export interface ChromeIdentity {
  major: number;
  platform: string;
  mobile: boolean;
}

const UA_PLATFORMS: readonly [RegExp, string][] = [
  [/\bAndroid\b/, "Android"],
  [/\bCrOS\b/, "Chrome OS"],
  [/\bWindows NT\b/, "Windows"],
  [/\bMacintosh\b/, "macOS"],
  [/\bX11\b|\bLinux\b/, "Linux"],
];

/**
 * Checks that the profile's identity signals agree with each other: the UA's Chrome major matches the
 * sec-ch-ua brands, the platform hint matches the UA platform, the mobile hint matches the UA, and
 * nothing says "Headless". A mismatch is the cheapest bot signal a server can check.
 */
export function checkChromeIdentity(profile: ReadonlyMap<string, string>): ChromeIdentity {
  for (const name of PROFILE_REQUIRED) {
    if (!profile.has(name)) {
      throw new BrowserRequestError(
        "unsupported-browser",
        `profile lacks ${name}; browser requests are modelled for Chromium profiles only`,
      );
    }
  }
  const ua = profile.get(H.userAgent) ?? "";
  const brands = profile.get(H.secChUa) ?? "";
  if (/Headless/i.test(ua) || /Headless/i.test(brands)) {
    throw new BrowserRequestError("identity-mismatch", "profile advertises a headless browser");
  }
  const uaMajor = /\bChrome\/(\d+)\./.exec(ua)?.[1];
  if (uaMajor === undefined || /\bCriOS\//.test(ua)) {
    throw new BrowserRequestError("unsupported-browser", "user-agent is not a Chromium desktop or Android browser");
  }
  const brandMajor = /"Chromium";v="(\d+)"/.exec(brands)?.[1] ?? /"Google Chrome";v="(\d+)"/.exec(brands)?.[1];
  if (brandMajor !== uaMajor) {
    throw new BrowserRequestError(
      "identity-mismatch",
      `user-agent says Chrome ${uaMajor} but sec-ch-ua says ${brandMajor ?? "nothing"}`,
    );
  }
  const platform = UA_PLATFORMS.find(([pattern]) => pattern.test(ua))?.[1];
  const hintedPlatform = (profile.get(H.secChUaPlatform) ?? "").replace(/^"|"$/g, "");
  if (platform === undefined || platform !== hintedPlatform) {
    throw new BrowserRequestError(
      "identity-mismatch",
      `user-agent platform ${platform ?? "unknown"} disagrees with sec-ch-ua-platform ${hintedPlatform}`,
    );
  }
  const mobile = /\bMobile\b/.test(ua);
  if ((profile.get(H.secChUaMobile) === "?1") !== mobile) {
    throw new BrowserRequestError("identity-mismatch", "sec-ch-ua-mobile disagrees with the user-agent");
  }
  return { major: Number(uaMajor), platform, mobile };
}

function readProfile(profileHeaders: Iterable<readonly [string, string]>): {
  values: Map<string, string>;
  order: string[];
} {
  const values = new Map<string, string>();
  const order: string[] = [];
  for (const [rawName, value] of profileHeaders) {
    const name = rawName.toLowerCase();
    if (!values.has(name)) order.push(name);
    values.set(name, value);
  }
  return { values, order };
}

/** The profile's own navigation order must agree with the captured template, or nothing is known. */
function assertProfileOrder(order: readonly string[]): void {
  let last = -1;
  for (const name of order) {
    const index = NAVIGATION_ORDER.indexOf(name);
    if (index === -1 || index < last) {
      throw new BrowserRequestError(
        "unlearned-profile-order",
        `profile header order (${order.join(", ")}) differs from the captured Chrome navigation order`,
      );
    }
    last = index;
  }
}

// --- Order book -------------------------------------------------------------------------------------

function orderKey(names: Iterable<string>): string {
  return [...names].sort().join("\n");
}

export function createHeaderOrderBook(entries: readonly (readonly string[])[]): HeaderOrderBook {
  const book = new Map<string, readonly string[]>();
  for (const entry of entries) {
    const lowered = entry.map((name) => name.toLowerCase());
    if (new Set(lowered).size !== lowered.length) {
      throw new BrowserRequestError("invalid-request", `order-book entry repeats a name: ${entry.join(", ")}`);
    }
    for (const required of HEAD_BASE) {
      if (!lowered.includes(required)) {
        throw new BrowserRequestError("invalid-request", `order-book entry lacks ${required}: ${entry.join(", ")}`);
      }
    }
    book.set(orderKey(lowered), lowered);
  }
  return { lookup: (names) => book.get(orderKey(names)) };
}

export const CHROME_HEADER_ORDER_BOOK: HeaderOrderBook = createHeaderOrderBook(CHROME_HEAD_ORDERS);

// --- Sites, origins, referrers ----------------------------------------------------------------------

/** Registrable host under the Public Suffix List, including privately operated suffixes. */
export function defaultSiteResolver(hostname: string): string {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  return getDomain(host, { allowPrivateDomains: true }) ?? host;
}

function siteOf(url: URL, resolver: SiteResolver): string {
  // Schemeful same-site: http://a.test and https://a.test are different sites.
  return `${url.protocol}//${resolver(url.hostname)}`;
}

function classifySite(initiatorOrigin: string, target: URL, resolver: SiteResolver): SecFetchSite {
  if (initiatorOrigin === target.origin) return "same-origin";
  if (initiatorOrigin === "null") return "cross-site";
  return siteOf(new URL(initiatorOrigin), resolver) === siteOf(target, resolver) ? "same-site" : "cross-site";
}

const SITE_RANK: Record<SecFetchSite, number> = { none: 0, "same-origin": 1, "same-site": 2, "cross-site": 3 };

function worstSite(a: SecFetchSite, b: SecFetchSite): SecFetchSite {
  return SITE_RANK[a] >= SITE_RANK[b] ? a : b;
}

/**
 * strict-origin-when-cross-origin, Chrome's default policy. Chrome feeds the previous hop's referrer
 * into the next hop, so once a hop strips the referrer to an origin it never grows back.
 */
const DEFAULT_REFERRER_POLICY = "strict-origin-when-cross-origin";
const REFERRER_POLICIES = new Set([
  "no-referrer",
  "no-referrer-when-downgrade",
  "origin",
  "origin-when-cross-origin",
  "same-origin",
  "strict-origin",
  DEFAULT_REFERRER_POLICY,
  "unsafe-url",
]);

function applyReferrerPolicy(referrer: URL | undefined, target: URL, policy: string): URL | undefined {
  if (!referrer || referrer.origin === "null") return undefined;
  const sameOrigin = referrer.origin === target.origin;
  const downgrade = referrer.protocol === "https:" && target.protocol !== "https:";
  if (policy === "no-referrer" || (policy === "same-origin" && !sameOrigin)) return undefined;
  if (downgrade && (policy.startsWith("strict-origin") || policy === "no-referrer-when-downgrade")) return undefined;
  const originOnly =
    policy === "origin" ||
    policy === "strict-origin" ||
    (!sameOrigin && (policy === "origin-when-cross-origin" || policy === DEFAULT_REFERRER_POLICY));
  if (!originOnly) {
    const full = new URL(referrer.href);
    full.hash = "";
    full.username = "";
    full.password = "";
    return full;
  }
  return new URL(`${referrer.origin}/`);
}

function parseUrl(value: string | URL, what: string): URL {
  try {
    const url = new URL(value.toString());
    if (url.protocol !== "https:" && url.protocol !== "http:") {
      throw new BrowserRequestError("invalid-request", `${what} must be http(s): ${url.protocol}`);
    }
    return url;
  } catch (error) {
    if (error instanceof BrowserRequestError) throw error;
    throw new BrowserRequestError("invalid-request", `${what} is not a valid URL`, { cause: error });
  }
}

function fetchUrl(url: URL): string {
  const serialized = url.href;
  const fragment = serialized.indexOf("#");
  return fragment === -1 ? serialized : serialized.slice(0, fragment);
}

// --- Methods and bodies -----------------------------------------------------------------------------

export function normaliseMethod(method: string | undefined, kind: BrowserRequestKind): string {
  const raw = method ?? "GET";
  if (!METHOD_TOKEN.test(raw)) {
    throw new BrowserRequestError("unsupported-method", `invalid method token: ${raw}`);
  }
  const upper = raw.toUpperCase();
  if (FORBIDDEN_METHODS.has(upper)) {
    throw new BrowserRequestError("unsupported-method", `browsers refuse the ${upper} method`);
  }
  const normalised = NORMALISED_METHODS.has(upper) ? upper : raw;
  if (kind === "navigate" && normalised !== "GET" && normalised !== "POST") {
    throw new BrowserRequestError("unsupported-method", "navigations are GET or POST");
  }
  return normalised;
}

/** Methods whose request may change server state; their failures are reported, never retried. */
export function isUnsafeMethod(method: string): boolean {
  const upper = method.toUpperCase();
  return !SAFE_METHODS.has(upper) && upper !== "OPTIONS";
}

function contentLengthFor(method: string, bodyLength: number | undefined): string | undefined {
  if (bodyLength !== undefined) return String(bodyLength);
  return EMPTY_BODY_LENGTH_METHODS.has(method) ? "0" : undefined;
}

function mimeEssence(contentType: string): string {
  return (contentType.split(";")[0] ?? "").trim().toLowerCase();
}

// --- Author headers ---------------------------------------------------------------------------------

function isForbiddenAuthorHeader(name: string): boolean {
  return FORBIDDEN_AUTHOR_HEADERS.has(name) || FORBIDDEN_AUTHOR_PREFIXES.some((prefix) => name.startsWith(prefix));
}

function readAuthorHeaders(authorHeaders: Iterable<readonly [string, string]> | undefined): {
  headers: Map<string, string>;
  contentType: string | undefined;
} {
  const headers = new Map<string, string>();
  let contentType: string | undefined;
  for (const [rawName, value] of authorHeaders ?? []) {
    const name = rawName.trim().toLowerCase();
    if (isForbiddenAuthorHeader(name)) {
      throw new BrowserRequestError("forbidden-author-header", `browsers do not let script set ${name}`);
    }
    if (name === H.contentType) {
      contentType = value;
      continue;
    }
    // fetch() joins repeated author headers with ", ".
    const previous = headers.get(name);
    headers.set(name, previous === undefined ? value : `${previous}, ${value}`);
  }
  return { headers, contentType };
}

function isCorsSafelistedHeader(name: string, value: string): boolean {
  // CORS-unsafe request-header bytes, and the 128-byte cap, from the Fetch spec.
  // biome-ignore lint/suspicious/noControlCharactersInRegex: these control bytes are explicitly forbidden by Fetch.
  if (value.length > 128 || /[\u0000-\u0008\u000a-\u001f"():<>?@[\\\]{}\u007f]/.test(value)) {
    return false;
  }
  switch (name) {
    case H.accept:
      return true;
    case H.acceptLanguage:
    case "content-language":
      // The Fetch spec limits these two to a narrower byte set than the generic check above.
      return /^[0-9A-Za-z *,.;=-]*$/.test(value);
    case H.contentType:
      return CORS_SAFELISTED_CONTENT_TYPES.has(mimeEssence(value));
    default:
      return false;
  }
}

// --- Cookies ----------------------------------------------------------------------------------------

function cookieAllowed(cookie: BrowserCookie, state: BrowserRequestState): boolean {
  if (state.site !== "cross-site") return true;
  const sameSite = cookie.sameSite ?? "lax";
  if (sameSite === "none") return true;
  // Lax cookies ride along on a cross-site top-level GET navigation only.
  return sameSite === "lax" && state.kind === "navigate" && state.method === "GET";
}

export function fetchSendsCredentials(state: BrowserRequestState, credentials: FetchCredentials): boolean {
  if (credentials === "omit") return false;
  if (credentials === "include") return true;
  return !state.taintedOrigin && state.initiatorOrigin === state.url.origin;
}

function cookieHeader(cookies: readonly BrowserCookie[], state: BrowserRequestState): string | undefined {
  const allowed = cookies
    .filter((cookie) => cookieAllowed(cookie, state))
    .map((cookie, index) => ({ cookie, index }))
    // Chrome sorts by path length (longest first), then by creation order; the jar yields creation order.
    .sort((a, b) => (b.cookie.path?.length ?? 0) - (a.cookie.path?.length ?? 0) || a.index - b.index);
  if (allowed.length === 0) return undefined;
  return allowed.map(({ cookie }) => `${cookie.name}=${cookie.value}`).join("; ");
}

// --- State ------------------------------------------------------------------------------------------

export function initialRequestState(init: BrowserRequestInit): BrowserRequestState {
  const kind = init.kind;
  const url = parseUrl(init.url, "url");
  if (url.username !== "" || url.password !== "") {
    throw new BrowserRequestError("invalid-request", "request URLs cannot contain embedded credentials");
  }
  const method = normaliseMethod(init.method, kind);
  const reload = init.reload === true;
  if (reload && (kind !== "navigate" || init.initiator !== undefined || method !== "GET")) {
    throw new BrowserRequestError("invalid-request", "reload models a browser-initiated GET navigation");
  }
  const initiator = init.initiator === undefined ? undefined : parseUrl(init.initiator, "initiator");
  if (initiator === undefined && (kind !== "navigate" || method !== "GET")) {
    throw new BrowserRequestError("invalid-request", "fetch() and form POSTs always have an initiating document");
  }
  if (init.bodyLength !== undefined && (!Number.isInteger(init.bodyLength) || init.bodyLength < 0)) {
    throw new BrowserRequestError("invalid-request", "bodyLength must be a non-negative integer");
  }
  if (init.bodyLength !== undefined && SAFE_METHODS.has(method.toUpperCase())) {
    throw new BrowserRequestError("invalid-request", `${method} requests cannot have a body`);
  }
  const initiatorOrigin = initiator?.origin;
  return {
    kind,
    url,
    method,
    hop: 0,
    initiatorOrigin,
    referrer: applyReferrerPolicy(initiator, url, DEFAULT_REFERRER_POLICY),
    referrerPolicy: DEFAULT_REFERRER_POLICY,
    site: initiatorOrigin === undefined ? "none" : classifySite(initiatorOrigin, url, init.site ?? defaultSiteResolver),
    taintedOrigin: false,
    userActivated: init.userActivated === true || (kind === "navigate" && initiator === undefined),
    reload,
    contentType: init.contentType,
    bodyLength: init.bodyLength,
    dropAuthorization: false,
    maxAgeZero: kind === "navigate" && (reload || method === "POST"),
    bodyHeadersStripped: false,
    originFirstHop: undefined,
  };
}

/**
 * Applies Chrome's redirect rules to a 3xx response. Returns the next hop's state, or "stop" when the
 * response is not a redirect Chrome would follow.
 */
export function redirectRequestState(
  state: BrowserRequestState,
  status: number,
  location: string | null,
  options: {
    site?: SiteResolver;
    maxRedirects?: number;
    writeRedirect?: WriteRedirectPolicy;
    referrerPolicy?: string;
  } = {},
): RedirectDecision {
  if (!REDIRECT_STATUSES.has(status)) return { action: "stop", reason: `status ${status} is not a redirect` };
  if (location === null) return { action: "stop", reason: "redirect without Location" };
  const maxRedirects = options.maxRedirects ?? 20;
  if (state.hop >= maxRedirects) {
    throw new BrowserRequestError("too-many-redirects", `more than ${maxRedirects} redirects`, {
      mayHaveBeenApplied: isUnsafeMethod(state.method),
    });
  }
  let next: URL;
  try {
    next = new URL(location, state.url);
  } catch (error) {
    throw new BrowserRequestError("redirect-failed", "redirect Location is not a valid URL", {
      cause: error,
      mayHaveBeenApplied: isUnsafeMethod(state.method),
    });
  }
  if (next.protocol !== "https:" && next.protocol !== "http:") {
    throw new BrowserRequestError("redirect-failed", `redirect to ${next.protocol} is not followed`, {
      mayHaveBeenApplied: isUnsafeMethod(state.method),
    });
  }
  const crossOriginHop = next.origin !== state.url.origin;
  if (next.username !== "" || next.password !== "") {
    throw new BrowserRequestError("redirect-failed", "redirect to a URL with embedded credentials", {
      mayHaveBeenApplied: isUnsafeMethod(state.method),
    });
  }

  const upper = state.method.toUpperCase();
  const becomesGet =
    ((status === 301 || status === 302) && upper === "POST") || (status === 303 && !SAFE_METHODS.has(upper));
  const method = becomesGet ? "GET" : state.method;
  const resendsBody = !becomesGet && (state.bodyLength !== undefined || isUnsafeMethod(method));
  if (resendsBody && (options.writeRedirect !== "follow" || crossOriginHop)) {
    throw new BrowserRequestError(
      "write-redirect-refused",
      `${status} would resend ${state.method} to ${next.origin}${next.pathname}; refusing to repeat a write`,
      { mayHaveBeenApplied: true },
    );
  }

  const tainted =
    state.taintedOrigin ||
    (state.initiatorOrigin !== undefined && crossOriginHop && state.initiatorOrigin !== state.url.origin);
  const site =
    state.initiatorOrigin === undefined
      ? "none"
      : worstSite(state.site, classifySite(state.initiatorOrigin, next, options.site ?? defaultSiteResolver));
  const referrerPolicy =
    options.referrerPolicy
      ?.split(",")
      .map((token) => token.trim())
      .reverse()
      .find((token) => REFERRER_POLICIES.has(token)) ?? state.referrerPolicy;
  return {
    action: "follow",
    resendsBody,
    state: {
      ...state,
      url: next,
      method,
      hop: state.hop + 1,
      referrer: applyReferrerPolicy(state.referrer, next, referrerPolicy),
      referrerPolicy,
      site,
      taintedOrigin: tainted,
      contentType: becomesGet ? undefined : state.contentType,
      bodyLength: becomesGet ? undefined : state.bodyLength,
      dropAuthorization: state.dropAuthorization || crossOriginHop,
      bodyHeadersStripped: state.bodyHeadersStripped || becomesGet,
    },
  };
}

// --- Rendering --------------------------------------------------------------------------------------

function originValue(state: BrowserRequestState): string | undefined {
  if (state.initiatorOrigin === undefined) return undefined;
  const upper = state.method.toUpperCase();
  const needsOrigin =
    state.kind === "navigate"
      ? upper === "POST"
      : !SAFE_METHODS.has(upper) || state.initiatorOrigin !== state.url.origin || state.taintedOrigin;
  if (!needsOrigin) return undefined;
  return state.taintedOrigin ? "null" : state.initiatorOrigin;
}

function arrange(order: readonly string[], values: ReadonlyMap<string, string>, head: readonly string[]): HeaderPair[] {
  const out: HeaderPair[] = [];
  const placed = new Set<string>();
  for (const slot of order) {
    const names = slot === HEAD ? head : [slot];
    for (const name of names) {
      if (placed.has(name)) continue;
      const value = values.get(name);
      if (value !== undefined) {
        out.push([name, value]);
        placed.add(name);
      }
    }
  }
  for (const name of values.keys()) {
    if (!placed.has(name)) {
      throw new BrowserRequestError("unlearned-header-order", `no captured slot for ${name}`);
    }
  }
  return out;
}

function effectiveContentType(state: BrowserRequestState, fromAuthor: string | undefined): string | undefined {
  if (state.bodyHeadersStripped) return undefined;
  if (fromAuthor !== undefined && state.contentType !== undefined && fromAuthor !== state.contentType) {
    throw new BrowserRequestError("invalid-request", "content-type given twice with different values");
  }
  return state.contentType ?? fromAuthor;
}

export interface RenderedRequest {
  headers: HeaderPair[];
  preflight: ComposedPreflight | undefined;
}

/**
 * Chrome's HTTP/1.1 wire form is the HTTP/2 header list without Priority, preceded by Host and
 * Connection. Captured Chrome 158 navigations and fetch() requests both follow this shape.
 */
const HTTP1_HEADER_CASE = new Map([
  ["host", "Host"],
  ["connection", "Connection"],
  ["content-length", "Content-Length"],
  ["content-type", "Content-Type"],
  ["upgrade-insecure-requests", "Upgrade-Insecure-Requests"],
  ["user-agent", "User-Agent"],
  ["accept", "Accept"],
  ["origin", "Origin"],
  ["sec-fetch-site", "Sec-Fetch-Site"],
  ["sec-fetch-mode", "Sec-Fetch-Mode"],
  ["sec-fetch-user", "Sec-Fetch-User"],
  ["sec-fetch-dest", "Sec-Fetch-Dest"],
  ["referer", "Referer"],
  ["accept-encoding", "Accept-Encoding"],
  ["accept-language", "Accept-Language"],
  ["if-none-match", "If-None-Match"],
  ["if-modified-since", "If-Modified-Since"],
  ["cookie", "Cookie"],
  ["authorization", "Authorization"],
]);

function http1Case(name: string): string {
  return HTTP1_HEADER_CASE.get(name) ?? name;
}

function http1Headers(headers: HeaderPair[], url: URL, lowercaseNames: ReadonlySet<string> = new Set()): HeaderPair[] {
  return [
    ["Host", url.host],
    ["Connection", "keep-alive"],
    ...headers
      .filter(([name]) => name !== H.priority && name !== "host" && name !== "connection")
      .map(([name, value]): HeaderPair => [lowercaseNames.has(name) ? name : http1Case(name), value]),
  ];
}

export function renderRequest(state: BrowserRequestState, context: BrowserRequestContext): RenderedRequest {
  const profile = readProfile(context.profileHeaders);
  checkChromeIdentity(profile.values);
  assertProfileOrder(profile.order);
  const author = readAuthorHeaders(context.authorHeaders);
  if (state.dropAuthorization) author.headers.delete(H.authorization);
  if (state.bodyHeadersStripped) {
    for (const name of REQUEST_BODY_HEADERS) author.headers.delete(name);
  }
  if (state.kind !== "fetch" && (author.headers.size > 0 || author.contentType !== undefined)) {
    throw new BrowserRequestError(
      "navigation-author-headers",
      "script cannot set headers on browser-controlled resource requests",
    );
  }

  const values = new Map<string, string>();
  const set = (name: string, value: string | undefined) => {
    if (value !== undefined) values.set(name, value);
  };
  const contentType = effectiveContentType(state, author.contentType);
  const origin = originValue(state);
  const contentLength = contentLengthFor(state.method.toUpperCase(), state.bodyLength);

  for (const name of [H.secChUa, H.secChUaMobile, H.secChUaPlatform, H.userAgent, H.acceptEncoding, H.acceptLanguage]) {
    set(name, profile.values.get(name));
  }
  set(H.contentLength, contentLength);
  set(H.contentType, contentType);
  set(H.origin, origin);
  set(H.referer, state.referrer?.href);
  set(H.secFetchSite, state.site);
  set(H.ifNoneMatch, context.cacheValidation?.etag);
  set(H.ifModifiedSince, context.cacheValidation?.lastModified);

  if (state.kind === "navigate") {
    set(H.cacheControl, state.maxAgeZero ? "max-age=0" : undefined);
    set(H.upgradeInsecureRequests, profile.values.get(H.upgradeInsecureRequests) ?? "1");
    set(H.accept, profile.values.get(H.accept));
    set(H.secFetchMode, "navigate");
    set(H.secFetchUser, state.userActivated ? "?1" : undefined);
    set(H.secFetchDest, "document");
    set(H.cookie, cookieHeader(context.cookies ?? [], state));
    set(H.priority, PRIORITY_NAVIGATION);
    const order = state.hop > 0 ? NAVIGATION_REDIRECT_ORDER : NAVIGATION_ORDER;
    const arranged = arrange(order, values, []);
    return {
      headers: context.httpVersion === "1.1" ? http1Headers(arranged, state.url) : arranged,
      preflight: undefined,
    };
  }

  if (state.kind === "style" || state.kind === "script" || state.kind === "image") {
    const subresource = {
      style: { accept: "text/css,*/*;q=0.1", dest: "style", priority: "u=0" },
      script: { accept: "*/*", dest: "script", priority: "u=1" },
      image: {
        accept: "image/jxl,image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
        dest: "image",
        priority: "u=2, i",
      },
    }[state.kind];
    set(H.accept, subresource.accept);
    set(H.secFetchMode, "no-cors");
    set(H.secFetchDest, subresource.dest);
    set(H.cookie, cookieHeader(context.cookies ?? [], state));
    set(H.priority, subresource.priority);
    const arranged = arrange(FETCH_ORDER, values, HEAD_BASE);
    return {
      headers: context.httpVersion === "1.1" ? http1Headers(arranged, state.url) : arranged,
      preflight: undefined,
    };
  }

  const credentials = context.credentials ?? "same-origin";
  const sendsCredentials = fetchSendsCredentials(state, credentials);
  for (const [name, value] of author.headers) values.set(name, value);
  set(H.accept, author.headers.get(H.accept) ?? "*/*");
  set(H.secFetchMode, "cors");
  set(H.secFetchDest, "empty");
  if (credentials === "include" && state.site === "cross-site") {
    set(H.secFetchStorageAccess, context.storageAccess ?? "active");
  }
  set(H.cookie, sendsCredentials ? cookieHeader(context.cookies ?? [], state) : undefined);
  set(H.priority, PRIORITY_FETCH);

  const headNames = [...HEAD_BASE, ...author.headers.keys()];
  if (contentType !== undefined) headNames.push(H.contentType);
  const head = (context.orderBook ?? CHROME_HEADER_ORDER_BOOK).lookup(headNames);
  if (head === undefined) {
    throw new BrowserRequestError(
      "unlearned-header-order",
      `Chrome's order for header set {${[...author.headers.keys(), ...(contentType ? [H.contentType] : [])].join(", ")}} has not been captured; record it with scripts/learn-header-order.mjs`,
    );
  }
  const lateOrigin = origin !== undefined && state.originFirstHop !== undefined && state.originFirstHop > 0;
  const arranged = arrange(lateOrigin ? FETCH_LATE_ORIGIN_ORDER : FETCH_ORDER, values, head);
  const authorLowercaseNames = new Set(author.headers.keys());
  if (author.contentType !== undefined) authorLowercaseNames.add(H.contentType);
  return {
    headers: context.httpVersion === "1.1" ? http1Headers(arranged, state.url, authorLowercaseNames) : arranged,
    preflight: preflightFor(state, values, author.headers, contentType, profile.values),
  };
}

function preflightFor(
  state: BrowserRequestState,
  values: ReadonlyMap<string, string>,
  author: ReadonlyMap<string, string>,
  contentType: string | undefined,
  profile: ReadonlyMap<string, string>,
): ComposedPreflight | undefined {
  if (state.initiatorOrigin === state.url.origin && !state.taintedOrigin) return undefined;
  const unsafe = [...author].filter(([name, value]) => !isCorsSafelistedHeader(name, value)).map(([name]) => name);
  if (contentType !== undefined && !isCorsSafelistedHeader(H.contentType, contentType)) unsafe.push(H.contentType);
  const methodNeedsPreflight = !CORS_SAFELISTED_METHODS.has(state.method);
  if (unsafe.length === 0 && !methodNeedsPreflight) return undefined;
  const requestHeaders = [...new Set(unsafe)].sort();
  const preflightValues = new Map<string, string>([
    [H.accept, "*/*"],
    [H.acrMethod, state.method],
    [H.origin, values.get(H.origin) ?? state.initiatorOrigin ?? "null"],
    [H.secFetchMode, "cors"],
    [H.secFetchSite, state.site],
    [H.secFetchDest, "empty"],
    [H.priority, PRIORITY_FETCH],
  ]);
  if (requestHeaders.length > 0) preflightValues.set(H.acrHeaders, requestHeaders.join(","));
  for (const name of [H.userAgent, H.acceptEncoding, H.acceptLanguage]) {
    const value = profile.get(name);
    if (value !== undefined) preflightValues.set(name, value);
  }
  const referer = values.get(H.referer);
  if (referer !== undefined) preflightValues.set(H.referer, referer);
  return {
    url: fetchUrl(state.url),
    method: "OPTIONS",
    headers: arrange(PREFLIGHT_ORDER, preflightValues, []),
    disableDefaultHeaders: true,
    requestMethod: state.method,
    requestHeaders,
  };
}

function finish(state: BrowserRequestState, context: BrowserRequestContext): ComposedRequest {
  const withOriginHop =
    state.originFirstHop === undefined && originValue(state) !== undefined
      ? { ...state, originFirstHop: state.hop }
      : state;
  const rendered = renderRequest(withOriginHop, context);
  return {
    url: withOriginHop.kind === "fetch" ? fetchUrl(withOriginHop.url) : withOriginHop.url.href,
    method: withOriginHop.method,
    headers: rendered.headers,
    disableDefaultHeaders: true,
    secFetchSite: withOriginHop.site,
    preflight: rendered.preflight,
    state: withOriginHop,
  };
}

/** Composes the first request of a chain. */
export function composeBrowserRequest(init: BrowserRequestInit): ComposedRequest {
  return finish(initialRequestState(init), init);
}

/** Composes a redirect hop from the state {@link redirectRequestState} returned. */
export function composeRedirectHop(state: BrowserRequestState, context: BrowserRequestContext): ComposedRequest {
  return finish(state, context);
}

export function isRedirectStatus(status: number): boolean {
  return REDIRECT_STATUSES.has(status);
}
