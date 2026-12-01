export type ScenarioId =
  | "h2-navigation"
  | "h2-fetch-same-origin"
  | "h2-query-encoding"
  | "h2-fetch-post"
  | "h2-preflight-post"
  | "h2-fetch-cross-origin"
  | "h2-form-post-navigation"
  | "h2-redirect-navigation"
  | "h2-credentialed-cookie-fetch"
  | "h2-subresources"
  | "h2-cache-validation"
  | "h2-cross-origin-redirect-navigation"
  | "h2-concurrent-fetch"
  | "h1-retry-after-reset"
  | "h1-cache-validation"
  | "h1-navigation"
  | "h1-fetch-same-origin"
  | "websocket"
  | "websocket-context-takeover"
  | "websocket-large-fragmentation"
  | "websocket-protocol-error"
  | "websocket-reset"
  | "tls-resumption"
  | "tls-hrr-navigation"
  | "tls-cert-compression-navigation"
  | "tls12-navigation";

export interface ScenarioDefinition {
  id: ScenarioId;
  description: string;
  protocolMode: "h2" | "h1" | "http" | "ws" | "tls12";
  wreqImplemented: boolean;
  compareH2Initial: boolean;
}

export const SCENARIOS: Record<ScenarioId, ScenarioDefinition> = {
  "h2-navigation": {
    id: "h2-navigation",
    description: "typed top-level HTTP/2 navigation",
    protocolMode: "h2",
    wreqImplemented: true,
    compareH2Initial: true,
  },
  "h2-fetch-same-origin": {
    id: "h2-fetch-same-origin",
    description: "same-origin fetch() with an author Accept header",
    protocolMode: "h2",
    wreqImplemented: true,
    compareH2Initial: true,
  },
  "h2-query-encoding": {
    id: "h2-query-encoding",
    description: "same-origin fetch() exercising browser query percent-encoding and raw printable ASCII bytes",
    protocolMode: "h2",
    wreqImplemented: true,
    compareH2Initial: true,
  },
  "h2-fetch-post": {
    id: "h2-fetch-post",
    description: "same-origin POST fetch() with a JSON body",
    protocolMode: "h2",
    wreqImplemented: true,
    compareH2Initial: true,
  },
  "h2-preflight-post": {
    id: "h2-preflight-post",
    description: "cross-origin POST fetch() requiring a CORS preflight",
    protocolMode: "h2",
    wreqImplemented: true,
    compareH2Initial: true,
  },
  "h2-fetch-cross-origin": {
    id: "h2-fetch-cross-origin",
    description: "credentialed cross-origin simple GET fetch()",
    protocolMode: "h2",
    wreqImplemented: true,
    compareH2Initial: true,
  },
  "h2-form-post-navigation": {
    id: "h2-form-post-navigation",
    description: "top-level application/x-www-form-urlencoded POST navigation",
    protocolMode: "h2",
    wreqImplemented: true,
    compareH2Initial: true,
  },
  "h2-redirect-navigation": {
    id: "h2-redirect-navigation",
    description: "top-level navigation through a two-hop redirect chain",
    protocolMode: "h2",
    wreqImplemented: true,
    compareH2Initial: true,
  },
  "h2-credentialed-cookie-fetch": {
    id: "h2-credentialed-cookie-fetch",
    description: "cookie-setting navigation followed by a credentialed same-origin fetch",
    protocolMode: "h2",
    wreqImplemented: true,
    compareH2Initial: true,
  },
  "h2-subresources": {
    id: "h2-subresources",
    description: "document navigation that loads script, stylesheet, and image destinations",
    protocolMode: "h2",
    wreqImplemented: true,
    compareH2Initial: true,
  },
  "h2-cache-validation": {
    id: "h2-cache-validation",
    description: "cacheable fetch revalidation using an ETag across repeated requests",
    protocolMode: "h2",
    wreqImplemented: true,
    compareH2Initial: true,
  },
  "h2-cross-origin-redirect-navigation": {
    id: "h2-cross-origin-redirect-navigation",
    description: "top-level navigation redirected across origins",
    protocolMode: "h2",
    wreqImplemented: true,
    compareH2Initial: true,
  },
  "h2-concurrent-fetch": {
    id: "h2-concurrent-fetch",
    description: "three concurrent same-origin fetches exercising HTTP/2 stream concurrency and connection reuse",
    protocolMode: "h2",
    wreqImplemented: true,
    compareH2Initial: true,
  },
  "h1-cache-validation": {
    id: "h1-cache-validation",
    description: "plaintext HTTP cache revalidation using an ETag across repeated requests",
    protocolMode: "http",
    wreqImplemented: true,
    compareH2Initial: false,
  },
  "h1-retry-after-reset": {
    id: "h1-retry-after-reset",
    description: "idempotent plaintext HTTP/1 navigation after the first connection is reset before a response",
    protocolMode: "http",
    wreqImplemented: true,
    compareH2Initial: false,
  },
  "h1-navigation": {
    id: "h1-navigation",
    description: "typed top-level HTTP/1.1 navigation",
    protocolMode: "h1",
    wreqImplemented: true,
    compareH2Initial: false,
  },
  "h1-fetch-same-origin": {
    id: "h1-fetch-same-origin",
    description: "same-origin HTTP/1.1 fetch()",
    protocolMode: "h1",
    wreqImplemented: true,
    compareH2Initial: false,
  },
  websocket: {
    id: "websocket",
    description: "WebSocket upgrade, text/binary sends, ping/pong, and close",
    protocolMode: "ws",
    wreqImplemented: true,
    compareH2Initial: false,
  },
  "websocket-context-takeover": {
    id: "websocket-context-takeover",
    description: "permessage-deflate with sliding-window context takeover across repeated messages",
    protocolMode: "ws",
    wreqImplemented: true,
    compareH2Initial: false,
  },
  "websocket-large-fragmentation": {
    id: "websocket-large-fragmentation",
    description: "large binary WebSocket message fragmentation and frame boundaries",
    protocolMode: "ws",
    wreqImplemented: true,
    compareH2Initial: false,
  },
  "websocket-protocol-error": {
    id: "websocket-protocol-error",
    description: "client close behavior after a server protocol error",
    protocolMode: "ws",
    wreqImplemented: true,
    compareH2Initial: false,
  },
  "websocket-reset": {
    id: "websocket-reset",
    description: "client behavior when the server resets an established WebSocket connection",
    protocolMode: "ws",
    wreqImplemented: true,
    compareH2Initial: false,
  },
  "tls-resumption": {
    id: "tls-resumption",
    description: "two sequential TLS connections to the same origin after connection close",
    protocolMode: "h1",
    wreqImplemented: true,
    compareH2Initial: false,
  },
  "tls-hrr-navigation": {
    id: "tls-hrr-navigation",
    description: "navigation against a server restricted to P-256, forcing TLS 1.3 HelloRetryRequest",
    protocolMode: "h1",
    wreqImplemented: true,
    compareH2Initial: false,
  },
  "tls-cert-compression-navigation": {
    id: "tls-cert-compression-navigation",
    description: "certificate-compression offer and negative-control handshake against a non-compressing server",
    protocolMode: "h1",
    wreqImplemented: true,
    compareH2Initial: false,
  },
  "tls12-navigation": {
    id: "tls12-navigation",
    description: "navigation against a TLS 1.2-only server",
    protocolMode: "tls12",
    wreqImplemented: true,
    compareH2Initial: false,
  },
};

export const DEFAULT_MATRIX: ScenarioId[] = [
  "h2-navigation",
  "h2-fetch-same-origin",
  "h2-query-encoding",
  "h2-fetch-post",
  "h2-preflight-post",
  "h2-fetch-cross-origin",
  "h2-form-post-navigation",
  "h2-redirect-navigation",
  "h2-credentialed-cookie-fetch",
  "h2-subresources",
  "h2-cache-validation",
  "h2-cross-origin-redirect-navigation",
  "h2-concurrent-fetch",
  "h1-cache-validation",
  "h1-retry-after-reset",
  "h1-navigation",
  "h1-fetch-same-origin",
  "websocket",
  "websocket-context-takeover",
  "websocket-large-fragmentation",
  "websocket-protocol-error",
  "websocket-reset",
  "tls-resumption",
  "tls-hrr-navigation",
  "tls-cert-compression-navigation",
  "tls12-navigation",
];

export interface ScenarioTarget {
  scenario: ScenarioId;
  sampleIndex: number;
  caseToken: string;
  host: string;
  altHost: string;
  port: number;
}

export function makeScenarioTarget(options: {
  scenario: ScenarioId;
  sampleIndex: number;
  host: string;
  altHost: string;
  port: number;
}): ScenarioTarget {
  return {
    scenario: options.scenario,
    sampleIndex: options.sampleIndex,
    caseToken: `${options.scenario}-s${options.sampleIndex}`,
    host: options.host,
    altHost: options.altHost,
    port: options.port,
  };
}

function withCase(path: string, target: ScenarioTarget): string {
  const separator = path.includes("?") ? "&" : "?";
  return `${path}${separator}case=${target.caseToken}`;
}

export function targetUrl(target: ScenarioTarget, path: string, alt = false): string {
  const host = alt ? target.altHost : target.host;
  const scheme = SCENARIOS[target.scenario].protocolMode === "http" ? "http" : "https";
  return `${scheme}://${host}:${target.port}${withCase(path, target)}`;
}

export function targetWsUrl(target: ScenarioTarget, path = "/matrix/ws"): string {
  return `wss://${target.host}:${target.port}${withCase(path, target)}`;
}

export function targetOrigin(target: ScenarioTarget, alt = false): string {
  const scheme = SCENARIOS[target.scenario].protocolMode === "http" ? "http" : "https";
  return `${scheme}://${alt ? target.altHost : target.host}:${target.port}`;
}
