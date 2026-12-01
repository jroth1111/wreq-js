import zlib from "node:zlib";

export interface WebSocketFrameCapture {
  index: number;
  offset: number;
  fin: boolean;
  rsv1: boolean;
  rsv2: boolean;
  rsv3: boolean;
  opcode: number;
  opcodeName: string;
  masked: boolean;
  maskKeyHex?: string;
  wirePayloadLength: number;
  payloadLength: number;
  payloadHex: string;
}

export interface WebSocketFramesParse {
  frames: WebSocketFrameCapture[];
  trailingBytes: number;
  errors: string[];
}

const OPCODES = new Map<number, string>([
  [0, "continuation"],
  [1, "text"],
  [2, "binary"],
  [8, "close"],
  [9, "ping"],
  [10, "pong"],
]);

function opcodeName(opcode: number): string {
  return OPCODES.get(opcode) ?? `unknown_${opcode}`;
}

export function parseWebSocketFrames(data: Buffer): WebSocketFramesParse {
  const frames: WebSocketFrameCapture[] = [];
  const errors: string[] = [];
  let offset = 0;

  while (offset + 2 <= data.length) {
    const frameOffset = offset;
    const first = data.readUInt8(offset++);
    const second = data.readUInt8(offset++);
    const fin = (first & 0x80) !== 0;
    const rsv1 = (first & 0x40) !== 0;
    const rsv2 = (first & 0x20) !== 0;
    const rsv3 = (first & 0x10) !== 0;
    const opcode = first & 0x0f;
    const masked = (second & 0x80) !== 0;
    let payloadLength = second & 0x7f;

    if (payloadLength === 126) {
      if (offset + 2 > data.length) {
        offset = frameOffset;
        break;
      }
      payloadLength = data.readUInt16BE(offset);
      offset += 2;
    } else if (payloadLength === 127) {
      if (offset + 8 > data.length) {
        offset = frameOffset;
        break;
      }
      const wide = data.readBigUInt64BE(offset);
      offset += 8;
      if (wide > BigInt(Number.MAX_SAFE_INTEGER)) {
        errors.push("websocket frame length exceeds Number.MAX_SAFE_INTEGER");
        break;
      }
      payloadLength = Number(wide);
    }

    let mask: Buffer | undefined;
    if (masked) {
      if (offset + 4 > data.length) {
        offset = frameOffset;
        break;
      }
      mask = data.subarray(offset, offset + 4);
      offset += 4;
    }
    if (offset + payloadLength > data.length) {
      offset = frameOffset;
      break;
    }
    const wirePayload = data.subarray(offset, offset + payloadLength);
    offset += payloadLength;
    const payload = Buffer.from(wirePayload);
    if (mask) {
      for (let index = 0; index < payload.length; index += 1) {
        payload[index] = (payload[index] ?? 0) ^ (mask[index % 4] ?? 0);
      }
    }

    frames.push({
      index: frames.length,
      offset: frameOffset,
      fin,
      rsv1,
      rsv2,
      rsv3,
      opcode,
      opcodeName: opcodeName(opcode),
      masked,
      ...(mask ? { maskKeyHex: mask.toString("hex") } : {}),
      wirePayloadLength: payloadLength,
      payloadLength: payload.length,
      payloadHex: payload.toString("hex"),
    });
  }

  return { frames, trailingBytes: data.length - offset, errors };
}

export function splitHttpUpgradeBytes(data: Buffer): { head: Buffer; body: Buffer; complete: boolean } {
  const marker = data.indexOf("\r\n\r\n");
  if (marker < 0) {
    return { head: data, body: Buffer.alloc(0), complete: false };
  }
  return {
    head: data.subarray(0, marker + 4),
    body: data.subarray(marker + 4),
    complete: true,
  };
}

export function splitFirstWebSocketUpgradeBytes(data: Buffer): { head: Buffer; body: Buffer; complete: boolean } {
  const latin1 = data.toString("latin1");
  const requestLine = /(?:^|\r\n)(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|CONNECT|PATCH) /g;
  for (let match = requestLine.exec(latin1); match; match = requestLine.exec(latin1)) {
    const prefixLength = match[0].startsWith("\r\n") ? 2 : 0;
    const start = match.index + prefixLength;
    const marker = data.indexOf("\r\n\r\n", start);
    if (marker < 0) break;
    const head = data.subarray(start, marker + 4);
    const lower = head.toString("latin1").toLowerCase();
    if (lower.includes("upgrade: websocket") && lower.includes("sec-websocket-key")) {
      return { head, body: data.subarray(marker + 4), complete: true };
    }
  }
  return splitHttpUpgradeBytes(data);
}

export function encodeWebSocketFrame(options: {
  opcode: number;
  payload?: Buffer;
  fin?: boolean;
  rsv1?: boolean;
  masked?: boolean;
  maskKey?: Buffer;
}): Buffer {
  const payload = options.payload ?? Buffer.alloc(0);
  const fin = options.fin ?? true;
  const first = (fin ? 0x80 : 0) | (options.rsv1 ? 0x40 : 0) | (options.opcode & 0x0f);
  const mask = options.masked ?? false;
  let lengthBytes: Buffer;
  if (payload.length < 126) {
    lengthBytes = Buffer.from([payload.length]);
  } else if (payload.length <= 0xffff) {
    lengthBytes = Buffer.alloc(3);
    lengthBytes[0] = 126;
    lengthBytes.writeUInt16BE(payload.length, 1);
  } else {
    lengthBytes = Buffer.alloc(9);
    lengthBytes[0] = 127;
    lengthBytes.writeBigUInt64BE(BigInt(payload.length), 1);
  }
  lengthBytes[0] = (lengthBytes[0] ?? 0) | (mask ? 0x80 : 0);

  const parts = [Buffer.from([first]), lengthBytes];
  let wirePayload = payload;
  if (mask) {
    const maskKey = options.maskKey ?? Buffer.from([0, 0, 0, 0]);
    wirePayload = Buffer.from(payload);
    for (let index = 0; index < wirePayload.length; index += 1) {
      wirePayload[index] = (wirePayload[index] ?? 0) ^ (maskKey[index % 4] ?? 0);
    }
    parts.push(maskKey);
  }
  parts.push(wirePayload);
  return Buffer.concat(parts);
}

export class WebSocketDeflateContext {
  private readonly stream = zlib.createDeflateRaw();
  private chunks: Buffer[] = [];

  constructor() {
    this.stream.on("data", (chunk: Buffer) => this.chunks.push(chunk));
  }

  async compress(payload: Buffer): Promise<Buffer> {
    this.chunks = [];
    this.stream.write(payload);
    await new Promise<void>((resolve, reject) => {
      this.stream.flush(zlib.constants.Z_SYNC_FLUSH, (error?: Error | null) => {
        if (error) reject(error);
        else resolve();
      });
    });
    const compressed = Buffer.concat(this.chunks);
    return compressed.subarray(0, Math.max(0, compressed.length - 4));
  }

  destroy(): void {
    this.stream.destroy();
  }
}

export async function deflateWebSocketMessage(payload: Buffer): Promise<Buffer> {
  return await new Promise((resolve, reject) => {
    const deflater = zlib.createDeflateRaw();
    const chunks: Buffer[] = [];
    deflater.on("data", (chunk: Buffer) => chunks.push(chunk));
    deflater.on("error", reject);
    deflater.write(payload);
    deflater.flush(zlib.constants.Z_SYNC_FLUSH, () => {
      const compressed = Buffer.concat(chunks);
      deflater.destroy();
      resolve(compressed.subarray(0, Math.max(0, compressed.length - 4)));
    });
  });
}

export function inflateWebSocketMessage(payload: Buffer): Buffer {
  return zlib.inflateRawSync(Buffer.concat([payload, Buffer.from([0, 0, 0xff, 0xff])]), {
    finishFlush: zlib.constants.Z_SYNC_FLUSH,
  });
}
