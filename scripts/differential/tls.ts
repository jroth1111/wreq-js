import { createHash } from "node:crypto";

export type CaptureDirection = "c2s" | "s2c";

export interface CaptureChunk {
  direction: CaptureDirection;
  atMs: number;
  bytes: Buffer;
}

export interface TlsRecordCapture {
  index: number;
  direction: CaptureDirection;
  contentType: number;
  legacyVersion: number;
  length: number;
  byteOffset: number;
  atMsFirst: number;
  atMsLast: number;
  tcpChunks: number;
  payloadSha256: string;
  payload: Buffer;
}

export interface TlsRecordParseResult {
  records: TlsRecordCapture[];
  trailingBytes: number;
}

export interface ClientHelloExtension {
  id: number;
  raw: Buffer;
}

export interface ParsedClientHello {
  legacyVersion: number;
  random: Buffer;
  sessionId: Buffer;
  cipherSuites: number[];
  compressionMethods: number[];
  extensions: ClientHelloExtension[];
  rawBody: Buffer;
  rawMessage: Buffer;
}

export interface KeyShareSummary {
  group: number;
  groupToken: string;
  keyLength: number;
}

export interface EchSummary {
  payloadLength: number;
  type?: number;
}

export interface NormalizedClientHello {
  fixed: unknown;
  fixedSha256: string;
  variable: {
    randomLength: number;
    sessionIdLength: number;
    extensionOrder: string[];
    grease: {
      cipherSuites: Array<{ position: number; value: number }>;
      supportedGroups: Array<{ position: number; value: number }>;
      signatureAlgorithms: Array<{ position: number; value: number }>;
      extensions: Array<{ position: number; value: number }>;
    };
    keyShares: KeyShareSummary[];
    ech?: EchSummary;
    alpn?: string[];
    signatureAlgorithms: number[];
    supportedGroups: number[];
    supportedVersions: number[];
    certificateCompressionAlgorithms?: number[];
  };
}

export interface TlsAnalysis {
  records: TlsRecordCapture[];
  trailingRecordBytes: number;
  tcpChunks: Array<{
    direction: CaptureDirection;
    atMs: number;
    length: number;
    sha256: string;
  }>;
  clientHello?: {
    rawHex: string;
    parsed: ParsedClientHello;
    normalized: NormalizedClientHello;
  };
  clientHellos: Array<{
    rawHex: string;
    parsed: ParsedClientHello;
    normalized: NormalizedClientHello;
  }>;
  errors: string[];
}

export function isGrease(value: number): boolean {
  return (value & 0x0f0f) === 0x0a0a && (value & 0xff) === value >> 8;
}

export function greaseToken(value: number): string {
  return isGrease(value) ? "GREASE" : `0x${value.toString(16).padStart(4, "0")}`;
}

function sha256(buffer: Buffer): string {
  return createHash("sha256").update(buffer).digest("hex");
}

function sha256Text(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((entry) => canonicalJson(entry)).join(",")}]`;
  }
  const object = value as Record<string, unknown>;
  const keys = Object.keys(object).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(object[key])}`).join(",")}}`;
}

export function concatChunks(chunks: readonly CaptureChunk[], direction: CaptureDirection): Buffer {
  return Buffer.concat(chunks.filter((chunk) => chunk.direction === direction).map((chunk) => chunk.bytes));
}

export function parseTlsRecords(chunks: readonly CaptureChunk[], direction: CaptureDirection): TlsRecordParseResult {
  const directed = chunks.filter((chunk) => chunk.direction === direction);
  const data = concatChunks(chunks, direction);
  const boundaries: Array<{ start: number; end: number; atMs: number }> = [];
  let cursor = 0;
  for (const chunk of directed) {
    boundaries.push({ start: cursor, end: cursor + chunk.bytes.length, atMs: chunk.atMs });
    cursor += chunk.bytes.length;
  }

  const timeAt = (offset: number): number => {
    const boundary = boundaries.find((entry) => offset < entry.end) ?? boundaries[boundaries.length - 1];
    return boundary?.atMs ?? 0;
  };
  const chunksOverlapping = (start: number, end: number): number =>
    boundaries.filter((entry) => start < entry.end && end > entry.start).length;

  const records: TlsRecordCapture[] = [];
  let offset = 0;
  while (offset + 5 <= data.length) {
    const contentType = data.readUInt8(offset);
    const legacyVersion = data.readUInt16BE(offset + 1);
    const length = data.readUInt16BE(offset + 3);
    if (offset + 5 + length > data.length) {
      break;
    }
    const payload = data.subarray(offset + 5, offset + 5 + length);
    records.push({
      index: records.length,
      direction,
      contentType,
      legacyVersion,
      length,
      byteOffset: offset,
      atMsFirst: timeAt(offset),
      atMsLast: timeAt(offset + 5 + length - 1),
      tcpChunks: chunksOverlapping(offset, offset + 5 + length),
      payloadSha256: sha256(payload),
      payload,
    });
    offset += 5 + length;
  }

  return { records, trailingBytes: data.length - offset };
}

interface HandshakeMessage {
  type: number;
  body: Buffer;
  rawMessage: Buffer;
}

function handshakeMessages(records: readonly TlsRecordCapture[]): HandshakeMessage[] {
  const data = Buffer.concat(records.filter((record) => record.contentType === 22).map((record) => record.payload));
  const messages: HandshakeMessage[] = [];
  let offset = 0;
  while (offset + 4 <= data.length) {
    const type = data.readUInt8(offset);
    const length = data.readUIntBE(offset + 1, 3);
    if (offset + 4 + length > data.length) break;
    messages.push({
      type,
      body: data.subarray(offset + 4, offset + 4 + length),
      rawMessage: data.subarray(offset, offset + 4 + length),
    });
    offset += 4 + length;
  }
  return messages;
}

class Reader {
  offset = 0;

  constructor(private readonly buffer: Buffer) {}

  remaining(): number {
    return this.buffer.length - this.offset;
  }

  u8(): number {
    this.require(1);
    const value = this.buffer.readUInt8(this.offset);
    this.offset += 1;
    return value;
  }

  u16(): number {
    this.require(2);
    const value = this.buffer.readUInt16BE(this.offset);
    this.offset += 2;
    return value;
  }

  u24(): number {
    this.require(3);
    const value = this.buffer.readUIntBE(this.offset, 3);
    this.offset += 3;
    return value;
  }

  u32(): number {
    this.require(4);
    const value = this.buffer.readUInt32BE(this.offset);
    this.offset += 4;
    return value;
  }

  bytes(length: number): Buffer {
    this.require(length);
    const value = this.buffer.subarray(this.offset, this.offset + length);
    this.offset += length;
    return value;
  }

  private require(length: number): void {
    if (this.remaining() < length) {
      throw new Error("truncated TLS structure");
    }
  }
}

export function parseClientHello(messageBody: Buffer, rawMessage = messageBody): ParsedClientHello {
  const reader = new Reader(messageBody);
  const legacyVersion = reader.u16();
  const random = reader.bytes(32);
  const sessionId = reader.bytes(reader.u8());
  const cipherLength = reader.u16();
  if (cipherLength % 2 !== 0) {
    throw new Error("odd cipher suite vector length");
  }
  const cipherBytes = reader.bytes(cipherLength);
  const cipherSuites: number[] = [];
  for (let index = 0; index + 1 < cipherBytes.length; index += 2) {
    cipherSuites.push(cipherBytes.readUInt16BE(index));
  }
  const compressionLength = reader.u8();
  const compressionMethods = [...reader.bytes(compressionLength)];
  const extensionsLength = reader.u16();
  const extensionsEnd = reader.offset + extensionsLength;
  if (extensionsEnd > messageBody.length) {
    throw new Error("truncated ClientHello extensions");
  }
  const extensions: ClientHelloExtension[] = [];
  while (reader.offset < extensionsEnd) {
    const id = reader.u16();
    const length = reader.u16();
    extensions.push({ id, raw: reader.bytes(length) });
  }
  if (reader.offset !== extensionsEnd) {
    throw new Error("ClientHello extension length mismatch");
  }
  return {
    legacyVersion,
    random: Buffer.from(random),
    sessionId: Buffer.from(sessionId),
    cipherSuites,
    compressionMethods,
    extensions,
    rawBody: Buffer.from(messageBody),
    rawMessage: Buffer.from(rawMessage),
  };
}

function extensionBody(hello: ParsedClientHello, id: number): Buffer | undefined {
  return hello.extensions.find((extension) => extension.id === id)?.raw;
}

function parseU16List(body: Buffer, lengthBytes: 1 | 2): number[] | undefined {
  try {
    const reader = new Reader(body);
    const length = lengthBytes === 1 ? reader.u8() : reader.u16();
    const list = reader.bytes(length);
    if (list.length % 2 !== 0) return undefined;
    const result: number[] = [];
    for (let index = 0; index + 1 < list.length; index += 2) result.push(list.readUInt16BE(index));
    return result;
  } catch {
    return undefined;
  }
}

function parseSupportedVersions(body: Buffer): number[] {
  if (body.length === 0) return [];
  const length = body[0] ?? 0;
  const result: number[] = [];
  for (let index = 1; index + 1 < 1 + length && index + 1 < body.length; index += 2) {
    result.push(body.readUInt16BE(index));
  }
  return result;
}

function parseAlpn(body: Buffer): string[] {
  try {
    const reader = new Reader(body);
    const total = reader.u16();
    const end = reader.offset + total;
    const result: string[] = [];
    while (reader.offset < end && reader.remaining() > 0) {
      const length = reader.u8();
      result.push(reader.bytes(length).toString("ascii"));
    }
    return result;
  } catch {
    return [];
  }
}

function parseKeyShares(body: Buffer): KeyShareSummary[] {
  try {
    const reader = new Reader(body);
    const total = reader.u16();
    const end = reader.offset + total;
    const result: KeyShareSummary[] = [];
    while (reader.offset < end) {
      const group = reader.u16();
      const length = reader.u16();
      reader.bytes(length);
      result.push({ group, groupToken: greaseToken(group), keyLength: length });
    }
    return result;
  } catch {
    return [];
  }
}

function canonicalizeGreaseU16Vectors(body: Buffer, lengthBytes: 1 | 2): Buffer {
  const out = Buffer.from(body);
  try {
    const length = lengthBytes === 1 ? (out[0] ?? 0) : out.readUInt16BE(0);
    const start = lengthBytes;
    const end = Math.min(out.length, start + length);
    for (let index = start; index + 1 < end; index += 2) {
      if (isGrease(out.readUInt16BE(index))) {
        out.writeUInt16BE(0x0a0a, index);
      }
    }
  } catch {
    // Malformed input is still compared byte-for-byte below.
  }
  return out;
}

function normalizeKeyShareBody(body: Buffer): Buffer {
  const out = Buffer.from(body);
  try {
    const total = out.readUInt16BE(0);
    let offset = 2;
    const end = 2 + total;
    while (offset + 4 <= end && offset + 4 <= out.length) {
      if (isGrease(out.readUInt16BE(offset))) {
        out.writeUInt16BE(0x0a0a, offset);
      }
      const keyLength = out.readUInt16BE(offset + 2);
      const keyStart = offset + 4;
      if (keyStart + keyLength > out.length) break;
      out.fill(0, keyStart, keyStart + keyLength);
      offset = keyStart + keyLength;
    }
  } catch {
    // Malformed input is still compared byte-for-byte below.
  }
  return out;
}

function normalizePreSharedKeyBody(body: Buffer): Buffer {
  const out = Buffer.from(body);
  try {
    let offset = 0;
    const identitiesLength = out.readUInt16BE(offset);
    offset += 2;
    const identitiesEnd = offset + identitiesLength;
    while (offset + 2 <= identitiesEnd) {
      const identityLength = out.readUInt16BE(offset);
      offset += 2;
      out.fill(0, offset, offset + identityLength);
      offset += identityLength;
      // The obfuscated ticket age changes with time and ticket age.
      out.fill(0, offset, offset + 4);
      offset += 4;
    }
    offset = identitiesEnd;
    const bindersLength = out.readUInt16BE(offset);
    offset += 2;
    const bindersEnd = offset + bindersLength;
    while (offset < bindersEnd && offset < out.length) {
      const binderLength = out.readUInt8(offset);
      offset += 1;
      out.fill(0, offset, offset + binderLength);
      offset += binderLength;
    }
  } catch {
    // Malformed input is still compared byte-for-byte below.
  }
  return out;
}

function normalizeExtensionPayload(id: number, body: Buffer): Buffer {
  if (isGrease(id)) {
    return Buffer.alloc(body.length);
  }
  if (id === 10 || id === 13) {
    return canonicalizeGreaseU16Vectors(body, 2);
  }
  if (id === 43) {
    return canonicalizeGreaseU16Vectors(body, 1);
  }
  if (id === 41) {
    // PSK identities, tickets, and binders are resumption secrets/randomness; retain their
    // length through the fixed-size container but compare no secret bytes.
    return Buffer.alloc(body.length);
  }
  if (id === 51) {
    return normalizeKeyShareBody(body);
  }
  if (id === 41) {
    return normalizePreSharedKeyBody(body);
  }
  if (id === 0xfe0d && body.length > 1) {
    // ECH GREASE payload length is intentionally variable. The exact length belongs in the
    // distribution surface, not in fixed equality, so use a two-byte marker here.
    return Buffer.from([body[0] ?? 0, 0]);
  }
  return body;
}

function positionsOfGrease(values: readonly number[]): Array<{ position: number; value: number }> {
  return values.flatMap((value, position) => (isGrease(value) ? [{ position, value }] : []));
}

function withoutGrease(values: readonly number[]): number[] {
  return values.filter((value) => !isGrease(value));
}

export function normalizeClientHello(hello: ParsedClientHello): NormalizedClientHello {
  const supportedGroupsBody = extensionBody(hello, 10);
  const signatureBody = extensionBody(hello, 13);
  const supportedVersionsBody = extensionBody(hello, 43);
  const alpnBody = extensionBody(hello, 16);
  const keyShareBody = extensionBody(hello, 51);
  const echBody = extensionBody(hello, 0xfe0d);

  const supportedGroups = supportedGroupsBody ? (parseU16List(supportedGroupsBody, 2) ?? []) : [];
  const signatureAlgorithms = signatureBody ? (parseU16List(signatureBody, 2) ?? []) : [];
  const supportedVersions = supportedVersionsBody ? parseSupportedVersions(supportedVersionsBody) : [];
  const alpn = alpnBody ? parseAlpn(alpnBody) : [];
  const compressionBody = extensionBody(hello, 0x001b);
  const certificateCompressionAlgorithms = compressionBody ? (parseU16List(compressionBody, 1) ?? []) : undefined;
  const keyShares = keyShareBody ? parseKeyShares(keyShareBody) : [];

  const normalizedExtensions = hello.extensions
    .map((extension) => ({
      id: greaseToken(extension.id),
      payloadHex: normalizeExtensionPayload(extension.id, extension.raw).toString("hex"),
      payloadLength: extension.id === 0xfe0d ? 2 : extension.id === 41 ? 0 : extension.raw.length,
    }))
    .sort((a, b) => (a.id === b.id ? a.payloadHex.localeCompare(b.payloadHex) : a.id.localeCompare(b.id)));

  const fixed = {
    alpn,
    cipherSuites: withoutGrease(hello.cipherSuites),
    compressionMethods: hello.compressionMethods,
    extensions: normalizedExtensions,
    keyShares: keyShares.map((share) => ({ group: share.groupToken, keyLength: share.keyLength })),
    legacyVersion: hello.legacyVersion,
    sessionIdLength: hello.sessionId.length,
    signatureAlgorithms: withoutGrease(signatureAlgorithms),
    supportedGroups: withoutGrease(supportedGroups),
    supportedVersions: withoutGrease(supportedVersions),
  };

  return {
    fixed,
    fixedSha256: sha256Text(canonicalJson(fixed)),
    variable: {
      randomLength: hello.random.length,
      sessionIdLength: hello.sessionId.length,
      extensionOrder: hello.extensions.map((extension) => greaseToken(extension.id)),
      grease: {
        cipherSuites: positionsOfGrease(hello.cipherSuites),
        supportedGroups: positionsOfGrease(supportedGroups),
        signatureAlgorithms: positionsOfGrease(signatureAlgorithms),
        extensions: hello.extensions.flatMap((extension, position) =>
          isGrease(extension.id) ? [{ position, value: extension.id }] : [],
        ),
      },
      keyShares,
      ...(echBody
        ? {
            ech: {
              payloadLength: echBody.length,
              ...(echBody.length > 0 ? { type: echBody[0] } : {}),
            },
          }
        : {}),
      ...(alpn.length > 0 ? { alpn } : {}),
      signatureAlgorithms,
      supportedGroups,
      supportedVersions,
      ...(certificateCompressionAlgorithms ? { certificateCompressionAlgorithms } : {}),
    },
  };
}

export function analyzeTlsChunks(chunks: readonly CaptureChunk[]): TlsAnalysis {
  const errors: string[] = [];
  const c2s = parseTlsRecords(chunks, "c2s");
  const s2c = parseTlsRecords(chunks, "s2c");
  const records = [...c2s.records, ...s2c.records].sort(
    (a, b) => a.atMsFirst - b.atMsFirst || a.byteOffset - b.byteOffset,
  );
  const clientHelloMessages = handshakeMessages(c2s.records).filter((message) => message.type === 1);
  const clientHellos: NonNullable<TlsAnalysis["clientHellos"]> = [];
  if (clientHelloMessages.length === 0) {
    errors.push("no complete client handshake message in c2s TLS records");
  }
  for (const message of clientHelloMessages) {
    try {
      const parsed = parseClientHello(message.body, message.rawMessage);
      clientHellos.push({
        rawHex: message.rawMessage.toString("hex"),
        parsed,
        normalized: normalizeClientHello(parsed),
      });
    } catch (error) {
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }
  const clientHello = clientHellos[0];

  return {
    records,
    trailingRecordBytes: c2s.trailingBytes,
    tcpChunks: chunks.map((chunk) => ({
      direction: chunk.direction,
      atMs: chunk.atMs,
      length: chunk.bytes.length,
      sha256: sha256(chunk.bytes),
    })),
    ...(clientHello ? { clientHello } : {}),
    clientHellos,
    errors,
  };
}
