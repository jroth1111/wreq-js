import type { CustomEmulationOptions, HeaderTuple } from "./types.js";

export interface Chrome158MacosOptions {
  /** Browser language chain. Captured machines often differ; Chrome does not use one universal value. */
  acceptLanguage?: string;
  /** Use the UA exposed by headless Chrome instead of the normal desktop UA. */
  headless?: boolean;
}

const CIPHER_LIST = [
  "TLS_AES_128_GCM_SHA256",
  "TLS_AES_256_GCM_SHA384",
  "TLS_CHACHA20_POLY1305_SHA256",
  "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
  "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
  "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
  "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
  "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
  "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
  "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
  "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
  "TLS_RSA_WITH_AES_128_GCM_SHA256",
  "TLS_RSA_WITH_AES_256_GCM_SHA384",
  "TLS_RSA_WITH_AES_128_CBC_SHA",
  "TLS_RSA_WITH_AES_256_CBC_SHA",
].join(":");

const VERIFY_ALGORITHM_PREFS = [
  0x0904, // mldsa44
  0x0905, // mldsa65
  0x0906, // mldsa87
  0x0403, // ecdsa_secp256r1_sha256
  0x0804, // rsa_pss_rsae_sha256
  0x0401, // rsa_pkcs1_sha256
  0x0503, // ecdsa_secp384r1_sha384
  0x0805, // rsa_pss_rsae_sha384
  0x0501, // rsa_pkcs1_sha384
  0x0806, // rsa_pss_rsae_sha512
  0x0601, // rsa_pkcs1_sha512
] as const;

const TRUST_ANCHORS =
  "0582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f";

const SIGALGS_LIST = [
  "mldsa44",
  "mldsa65",
  "mldsa87",
  "ecdsa_secp256r1_sha256",
  "rsa_pss_rsae_sha256",
  "rsa_pkcs1_sha256",
  "ecdsa_secp384r1_sha384",
  "rsa_pss_rsae_sha384",
  "rsa_pkcs1_sha384",
  "rsa_pss_rsae_sha512",
  "rsa_pkcs1_sha512",
].join(":");

/** Navigation template captured from Chrome 158 on macOS. */
export function chrome158MacosProfileHeaders(options: Chrome158MacosOptions = {}): HeaderTuple[] {
  const uaVersion = options.headless ? "HeadlessChrome/158.0.0.0" : "Chrome/158.0.0.0";
  return [
    ["sec-ch-ua", '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"'],
    ["sec-ch-ua-mobile", "?0"],
    ["sec-ch-ua-platform", '"macOS"'],
    ["upgrade-insecure-requests", "1"],
    [
      "user-agent",
      `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) ${uaVersion} Safari/537.36`,
    ],
    [
      "accept",
      "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
    ],
    ["sec-fetch-site", "none"],
    ["sec-fetch-mode", "navigate"],
    ["sec-fetch-user", "?1"],
    ["sec-fetch-dest", "document"],
    ["accept-encoding", "gzip, deflate, br, zstd"],
    ["accept-language", options.acceptLanguage ?? "en-US,en;q=0.9"],
    ["priority", "u=0, i"],
  ];
}

/**
 * Standalone emulation for Chrome 158 on macOS.
 *
 * The TLS and HTTP/2 transport values are the Chrome 131+ family still used by Chrome 158.
 * Chrome 158 trust-anchor IDs are the Chromium public trust-anchor list captured on macOS.
 * ML-DSA signature algorithms are pinned numerically in wire order, while the pinned btls git
 * revision implements ML-DSA, signature-algorithm GREASE, and trust anchors.
 */
export function chrome158MacosEmulation(options: Chrome158MacosOptions = {}): CustomEmulationOptions {
  const headers = chrome158MacosProfileHeaders(options);
  return {
    tlsOptions: {
      greaseEnabled: true,
      greaseSigalgsEnabled: true,
      enableOcspStapling: true,
      enableSignedCertTimestamps: true,
      curvesList: "X25519MLKEM768:X25519:P-256:P-384",
      sigalgsList: SIGALGS_LIST,
      verifyAlgorithmPrefs: [...VERIFY_ALGORITHM_PREFS],
      requestedTrustAnchors: TRUST_ANCHORS,
      cipherList: CIPHER_LIST,
      minTlsVersion: "1.2",
      maxTlsVersion: "1.3",
      permuteExtensions: true,
      preSharedKey: true,
      enableEchGrease: true,
      alpsProtocols: ["HTTP2"],
      alpsUseNewCodepoint: true,
      aesHwOverride: true,
      certificateCompressionAlgorithms: ["brotli"],
    },
    http2Options: {
      initialWindowSize: 6291456,
      initialConnectionWindowSize: 15728640,
      maxHeaderListSize: 262144,
      headerTableSize: 65536,
      enablePush: false,
      headersStreamDependency: { dependencyId: 0, weight: 255, exclusive: true },
      headersPseudoOrder: ["Method", "Authority", "Scheme", "Path"],
      settingsOrder: [
        "HeaderTableSize",
        "EnablePush",
        "MaxConcurrentStreams",
        "InitialWindowSize",
        "MaxFrameSize",
        "MaxHeaderListSize",
        "EnableConnectProtocol",
        "NoRfc7540Priorities",
      ],
    },
    headers,
    origHeaders: headers.map(([name]) => name),
  };
}
