/**
 * Converts the fingerprint strings other impersonation tools publish into wreq-js emulation options.
 *
 * - {@link parseJa3}: JA3 text (`version,ciphers,extensions,curves,pointFormats`) -> {@link CustomTlsOptions}
 * - {@link parseAkamaiH2}: Akamai HTTP/2 text (`SETTINGS|WINDOW_UPDATE|PRIORITY|pseudo`) -> {@link CustomHttp2Options}
 *
 * A JA3 string cannot express everything a ClientHello contains (signature algorithms, ALPN, certificate
 * compression, record size limit, delegated credentials, the ECH/ALPS codepoint choice), and wreq-js
 * cannot express some things a ClientHello contains (trust_anchors, key-share contents). Where a string
 * lacks data the options need, the caller must supply it in `extras`; where wreq cannot reproduce an
 * input, parsing throws. It never guesses, because a silently different handshake defeats the purpose.
 *
 * The cipher and curve names target BoringSSL (OpenSSL spelling). They have not been exercised against
 * the native binding in this repository's tests; treat them as a hypothesis until a captured handshake
 * confirms the resulting JA3/JA4.
 */

import type {
  AlpnProtocol,
  AlpsProtocol,
  CustomHttp2Options,
  CustomTlsOptions,
  Http2PseudoHeaderId,
  Http2Priority,
  Http2SettingId,
} from "./types.js";

export type FingerprintParseErrorCode =
  | "malformed"
  | "unsupported-version"
  | "unknown-cipher"
  | "unknown-curve"
  | "unknown-extension"
  | "needs-native-support"
  | "missing-extra"
  | "unsupported-point-format"
  | "unknown-setting";

export class FingerprintParseError extends Error {
  readonly code: FingerprintParseErrorCode;
  constructor(code: FingerprintParseErrorCode, message: string) {
    super(message);
    this.name = "FingerprintParseError";
    this.code = code;
  }
}

/** Data a JA3 string does not carry. */
export interface Ja3Extras {
  /** Signature algorithms, BoringSSL spelling joined with ":" (extension 13). */
  sigalgs?: string;
  /** Order matters. Defaults to ["HTTP2", "HTTP1"] when extension 16 is present. */
  alpn?: AlpnProtocol[];
  /** Certificate compression algorithms in advertised order (extension 27). */
  certCompression?: Array<"zlib" | "brotli" | "zstd">;
  /** Extension 28. */
  recordSizeLimit?: number;
  /** Extension 34, signature algorithm list. */
  delegatedCredentials?: string;
  /**
   * Required. Chrome shuffles extension order on every connection, and a JA3 string records one sample
   * of that shuffle. `true` reproduces the shuffle; `false` pins the sampled order, which no real Chrome
   * repeats. There is no safe default, so the caller decides.
   */
  permute: boolean;
  /** Whether the ClientHello carries GREASE values. JA3 strings usually have them stripped. */
  grease?: boolean;
}

export interface Ja3Result {
  tlsOptions: CustomTlsOptions;
  /** What the string implied but wreq-js cannot reproduce, or dropped on purpose. */
  notes: string[];
}

const TLS12 = 771;

const CIPHERS: Readonly<Record<number, string>> = {
  4865: "TLS_AES_128_GCM_SHA256",
  4866: "TLS_AES_256_GCM_SHA384",
  4867: "TLS_CHACHA20_POLY1305_SHA256",
  49195: "ECDHE-ECDSA-AES128-GCM-SHA256",
  49196: "ECDHE-ECDSA-AES256-GCM-SHA384",
  49199: "ECDHE-RSA-AES128-GCM-SHA256",
  49200: "ECDHE-RSA-AES256-GCM-SHA384",
  52393: "ECDHE-ECDSA-CHACHA20-POLY1305",
  52392: "ECDHE-RSA-CHACHA20-POLY1305",
  49161: "ECDHE-ECDSA-AES128-SHA",
  49162: "ECDHE-ECDSA-AES256-SHA",
  49171: "ECDHE-RSA-AES128-SHA",
  49172: "ECDHE-RSA-AES256-SHA",
  49187: "ECDHE-ECDSA-AES128-SHA256",
  49188: "ECDHE-ECDSA-AES256-SHA384",
  49191: "ECDHE-RSA-AES128-SHA256",
  49192: "ECDHE-RSA-AES256-SHA384",
  156: "AES128-GCM-SHA256",
  157: "AES256-GCM-SHA384",
  47: "AES128-SHA",
  53: "AES256-SHA",
  60: "AES128-SHA256",
  61: "AES256-SHA256",
  49160: "ECDHE-ECDSA-DES-CBC3-SHA",
  49170: "ECDHE-RSA-DES-CBC3-SHA",
  10: "DES-CBC3-SHA",
};

const CURVES: Readonly<Record<number, string>> = {
  29: "X25519",
  23: "P-256",
  24: "P-384",
  25: "P-521",
  4588: "X25519MLKEM768",
  25497: "X25519Kyber768Draft00",
};

/** Extensions the TLS stack always sends; a JA3 without them cannot be reproduced by removing them. */
const ALWAYS_PRESENT = new Set([0, 10, 11, 13, 23, 43, 45, 51]);
const EXT = {
  sni: 0,
  ocsp: 5,
  curves: 10,
  pointFormats: 11,
  sigalgs: 13,
  alpn: 16,
  sct: 18,
  padding: 21,
  extendedMasterSecret: 23,
  certCompression: 27,
  recordSizeLimit: 28,
  delegatedCredentials: 34,
  sessionTicket: 35,
  preSharedKey: 41,
  supportedVersions: 43,
  pskKeyExchangeModes: 45,
  keyShare: 51,
  alpsOld: 17513,
  alpsNew: 17613,
  echGrease: 65037,
  renegotiation: 65281,
  trustAnchors: 51764,
} as const;

function isGrease(value: number): boolean {
  return value >> 8 === (value & 0xff) && (value & 0x0f) === 0x0a;
}

function parseInts(field: string, what: string): number[] {
  if (field === "") return [];
  return field.split("-").map((part) => {
    if (!/^\d+$/.test(part)) throw new FingerprintParseError("malformed", `${what} contains "${part}"`);
    const value = Number(part);
    if (value > 0xffff) throw new FingerprintParseError("malformed", `${what} contains an out-of-range identifier`);
    return value;
  });
}

export function parseJa3(ja3: string, extras: Ja3Extras): Ja3Result {
  if (typeof extras?.permute !== "boolean") {
    throw new FingerprintParseError("missing-extra", "extras.permute must be true or false; it has no default");
  }
  const fields = ja3.trim().split(",");
  if (fields.length !== 5) {
    throw new FingerprintParseError("malformed", `JA3 needs 5 comma-separated fields, got ${fields.length}`);
  }
  const [versionField = "", cipherField = "", extField = "", curveField = "", formatField = ""] = fields;
  if (!/^\d+$/.test(versionField)) {
    throw new FingerprintParseError("malformed", "JA3 version must be a decimal number");
  }
  if (Number(versionField) !== TLS12) {
    throw new FingerprintParseError(
      "unsupported-version",
      `JA3 version ${versionField}; only 771 (TLS 1.2 field) is modelled`,
    );
  }
  const formats = parseInts(formatField, "point formats");
  if (formats.some((format) => format !== 0)) {
    throw new FingerprintParseError("unsupported-point-format", "only the uncompressed point format (0) is supported");
  }

  const notes = [
    "TLS 1.2–1.3 bounds are adapter defaults; JA3 does not encode the supported_versions payload",
    "native TLS 1.3 cipher ordering and session resumption are not established by this translation",
  ];
  const rawCiphers = parseInts(cipherField, "ciphers");
  const ciphers = rawCiphers.filter((id) => !isGrease(id));
  if (ciphers.length === 0) throw new FingerprintParseError("malformed", "JA3 needs at least one non-GREASE cipher");
  const names = ciphers.map((id) => {
    const name = CIPHERS[id];
    if (name === undefined)
      throw new FingerprintParseError("unknown-cipher", `cipher ${id} has no BoringSSL name here`);
    return name;
  });

  const rawCurves = parseInts(curveField, "curves");
  const curves = rawCurves
    .filter((id) => !isGrease(id))
    .map((id) => {
      const name = CURVES[id];
      if (name === undefined)
        throw new FingerprintParseError("unknown-curve", `curve ${id} has no BoringSSL name here`);
      return name;
    });

  const rawExts = parseInts(extField, "extensions");
  const exts = rawExts.filter((id) => !isGrease(id));
  const present = new Set(exts);
  if (present.has(10) && curves.length === 0) {
    throw new FingerprintParseError("malformed", "supported-groups extension requires a non-empty curve list");
  }
  for (const required of ALWAYS_PRESENT) {
    if (!present.has(required)) {
      throw new FingerprintParseError(
        "needs-native-support",
        `extension ${required} is missing from the JA3 but the TLS stack always sends it`,
      );
    }
  }

  const known = new Set<number>(Object.values(EXT));
  for (const id of exts) {
    if (id === EXT.trustAnchors) {
      throw new FingerprintParseError(
        "needs-native-support",
        "extension 51764 (trust_anchors) needs native support; update the emulation profile in rust/Cargo.toml instead",
      );
    }
    if (!known.has(id)) throw new FingerprintParseError("unknown-extension", `extension ${id} is not modelled`);
  }

  const need = <T>(value: T | undefined, extension: number, key: keyof Ja3Extras): T => {
    if (value === undefined) {
      throw new FingerprintParseError("missing-extra", `extension ${extension} is in the JA3; supply extras.${key}`);
    }
    return value;
  };

  const tls: CustomTlsOptions = {
    cipherList: names.join(":"),
    curvesList: curves.join(":"),
    minTlsVersion: "1.2",
    maxTlsVersion: "1.3",
    sigalgsList: need(extras.sigalgs, EXT.sigalgs, "sigalgs"),
    greaseEnabled: extras.grease ?? rawCiphers.length !== ciphers.length,
    enableOcspStapling: present.has(EXT.ocsp),
    enableSignedCertTimestamps: present.has(EXT.sct),
    sessionTicket: present.has(EXT.sessionTicket),
    preSharedKey: present.has(EXT.preSharedKey),
    enableEchGrease: present.has(EXT.echGrease),
    renegotiation: present.has(EXT.renegotiation),
  };

  if (present.has(EXT.alpn)) {
    tls.alpnProtocols = extras.alpn ?? ["HTTP2", "HTTP1"];
    if (extras.alpn === undefined) notes.push("ALPN defaults to HTTP2, HTTP1; JA3 does not encode the protocols");
  }
  if (present.has(EXT.certCompression)) {
    tls.certificateCompressionAlgorithms = need(extras.certCompression, EXT.certCompression, "certCompression");
  }
  if (present.has(EXT.recordSizeLimit)) {
    tls.recordSizeLimit = need(extras.recordSizeLimit, EXT.recordSizeLimit, "recordSizeLimit");
  }
  if (present.has(EXT.delegatedCredentials)) {
    tls.delegatedCredentials = need(extras.delegatedCredentials, EXT.delegatedCredentials, "delegatedCredentials");
  }
  if (present.has(EXT.alpsOld) || present.has(EXT.alpsNew)) {
    const protocols: AlpsProtocol[] = ["HTTP2"];
    tls.alpsProtocols = protocols;
    tls.alpsUseNewCodepoint = present.has(EXT.alpsNew);
    notes.push("ALPS defaults to HTTP2; JA3 does not encode the protocols");
  }
  if (present.has(EXT.padding)) {
    notes.push("extension 21 (padding) dropped: the TLS stack decides padding from the final ClientHello length");
  }

  if (extras.permute === true) {
    tls.permuteExtensions = true;
  } else {
    tls.permuteExtensions = false;
    tls.extensionPermutation = exts.filter((id) => id !== EXT.padding);
    notes.push("extension order is fixed to the JA3 order; a real Chrome shuffles it (pass extras.permute: true)");
  }
  return { tlsOptions: tls, notes };
}

const SETTING_BY_ID: Readonly<Record<number, Http2SettingId>> = {
  1: "HeaderTableSize",
  2: "EnablePush",
  3: "MaxConcurrentStreams",
  4: "InitialWindowSize",
  5: "MaxFrameSize",
  6: "MaxHeaderListSize",
  8: "EnableConnectProtocol",
  9: "NoRfc7540Priorities",
};

const PSEUDO_BY_LETTER: Readonly<Record<string, Http2PseudoHeaderId>> = {
  m: "Method",
  a: "Authority",
  s: "Scheme",
  p: "Path",
};

/** Initial flow-control window every HTTP/2 connection starts with; WINDOW_UPDATE adds to it. */
const H2_DEFAULT_WINDOW = 65535;
const H2_MAX_WINDOW = 0x7fffffff;

function toUint(text: string, what: string, max = 0xffffffff, min = 0): number {
  if (!/^\d+$/.test(text)) throw new FingerprintParseError("malformed", `${what} must be a number, got "${text}"`);
  const value = Number(text);
  if (value < min || value > max) {
    throw new FingerprintParseError("malformed", `${what} is outside ${min}..${max}`);
  }
  return value;
}

export interface AkamaiResult {
  http2Options: CustomHttp2Options;
  notes: string[];
}

export function parseAkamaiH2(akamai: string): AkamaiResult {
  const parts = akamai.trim().split("|");
  if (parts.length !== 4) {
    throw new FingerprintParseError("malformed", `Akamai H2 string needs 4 "|" fields, got ${parts.length}`);
  }
  const [settingsField = "", windowField = "", priorityField = "", pseudoField = ""] = parts;
  const http2: CustomHttp2Options = {};
  const notes: string[] = [];

  const order: Http2SettingId[] = [];
  const settings = settingsField === "" ? [] : settingsField.split(/[;,]/);
  for (const pair of settings) {
    const [idText = "", valueText = "", extra] = pair.split(":");
    if (extra !== undefined) throw new FingerprintParseError("malformed", "expected setting id:value");
    const id = toUint(idText, "setting id");
    const max = id === 4 ? H2_MAX_WINDOW : id === 5 ? 0xffffff : [2, 8, 9].includes(id) ? 1 : 0xffffffff;
    const value = toUint(valueText, `setting ${id}`, max, id === 5 ? 16384 : 0);
    const name = SETTING_BY_ID[id];
    if (name === undefined) throw new FingerprintParseError("unknown-setting", `HTTP/2 setting ${id} is not modelled`);
    if (order.includes(name)) throw new FingerprintParseError("malformed", `duplicate HTTP/2 setting ${id}`);
    order.push(name);
    switch (name) {
      case "HeaderTableSize":
        http2.headerTableSize = value;
        break;
      case "EnablePush":
        http2.enablePush = value !== 0;
        break;
      case "MaxConcurrentStreams":
        http2.maxConcurrentStreams = value;
        break;
      case "InitialWindowSize":
        http2.initialWindowSize = value;
        break;
      case "MaxFrameSize":
        http2.maxFrameSize = value;
        break;
      case "MaxHeaderListSize":
        http2.maxHeaderListSize = value;
        break;
      case "EnableConnectProtocol":
        http2.enableConnectProtocol = value !== 0;
        break;
      case "NoRfc7540Priorities":
        http2.noRfc7540Priorities = value !== 0;
        break;
    }
  }
  if (order.length > 0) http2.settingsOrder = order;

  const increment = toUint(windowField, "WINDOW_UPDATE", H2_MAX_WINDOW - H2_DEFAULT_WINDOW);
  if (increment > 0) http2.initialConnectionWindowSize = H2_DEFAULT_WINDOW + increment;

  if (priorityField !== "0" && priorityField !== "") {
    const priorities: Http2Priority[] = [];
    const streams = new Set<number>();
    let maxPriorityStreamId = 0;
    for (const frame of priorityField.split(",")) {
      const [streamText = "", exclusiveText = "", dependencyText = "", weightText = "", extra] = frame.split(":");
      if (extra !== undefined) throw new FingerprintParseError("malformed", "expected four priority fields");
      const displayed = toUint(weightText, "priority weight", 256, 1);
      const streamId = toUint(streamText, "priority stream", H2_MAX_WINDOW, 1);
      const dependencyId = toUint(dependencyText, "priority dependency", H2_MAX_WINDOW);
      if (streams.has(streamId) || streamId === dependencyId) {
        throw new FingerprintParseError("malformed", `invalid or duplicate priority stream ${streamId}`);
      }
      streams.add(streamId);
      maxPriorityStreamId = Math.max(maxPriorityStreamId, streamId);
      priorities.push({
        streamId,
        dependency: {
          dependencyId,
          // Akamai prints wire weight + 1.
          weight: displayed - 1,
          exclusive: toUint(exclusiveText, "priority exclusive", 1) === 1,
        },
      });
    }
    const initialStreamId = maxPriorityStreamId + (maxPriorityStreamId % 2 === 0 ? 1 : 2);
    if (initialStreamId > H2_MAX_WINDOW) {
      throw new FingerprintParseError("malformed", "no request stream ID remains after the priority streams");
    }
    http2.initialStreamId = initialStreamId;
    http2.priorities = priorities;
    notes.push("initialStreamId defaults to the first odd stream ID after the parsed priority streams");
  }

  const pseudo = pseudoField.split(",");
  if (new Set(pseudo).size !== pseudo.length) {
    throw new FingerprintParseError("malformed", "pseudo-header order contains duplicates");
  }
  http2.headersPseudoOrder = pseudo.map((letter) => {
    const id = PSEUDO_BY_LETTER[letter];
    if (id === undefined) throw new FingerprintParseError("malformed", `unknown pseudo-header letter "${letter}"`);
    return id;
  });
  notes.push("initialConnectionWindowSize = 65535 + WINDOW_UPDATE increment");
  return { http2Options: http2, notes };
}
