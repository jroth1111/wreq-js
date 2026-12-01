export interface H2Frame {
  index: number;
  offset: number;
  length: number;
  type: number;
  typeName: string;
  flags: number;
  streamId: number;
  payloadHex: string;
  settings?: Array<{ id: number; value: number }>;
  windowIncrement?: number;
  priority?: {
    exclusive: boolean;
    dependency: number;
    weight: number;
  };
}

export interface H2ClientCapture {
  prefaceHex: string;
  prefaceValid: boolean;
  frames: H2Frame[];
  trailingBytes: number;
  errors: string[];
}

export interface H2InitialProof {
  prefaceHex: string;
  prefaceValid: boolean;
  frames: Array<{
    type: number;
    typeName: string;
    flags: number;
    streamId: number;
    length: number;
    payloadHex: string;
    settings?: Array<{ id: number; value: number }>;
    windowIncrement?: number;
    priority?: H2Frame["priority"];
    decodedHpack?: HpackFieldCapture[];
  }>;
  firstHeadersStreamId?: number;
  firstHeadersPayloadHex?: string;
  unexpectedPreHeadersFrames: string[];
  preHeadersSettingsAckCount: number;
}

export const H2_CLIENT_PREFACE = Buffer.from("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "ascii");

const FRAME_NAMES = new Map<number, string>([
  [0, "DATA"],
  [1, "HEADERS"],
  [2, "PRIORITY"],
  [3, "RST_STREAM"],
  [4, "SETTINGS"],
  [5, "PUSH_PROMISE"],
  [6, "PING"],
  [7, "GOAWAY"],
  [8, "WINDOW_UPDATE"],
  [9, "CONTINUATION"],
]);

function frameName(type: number): string {
  return FRAME_NAMES.get(type) ?? `UNKNOWN_${type}`;
}

export function parseH2ClientBytes(data: Buffer): H2ClientCapture {
  const errors: string[] = [];
  const preface = data.subarray(0, H2_CLIENT_PREFACE.length);
  const prefaceValid = preface.equals(H2_CLIENT_PREFACE);
  if (!prefaceValid) {
    errors.push("client connection preface did not match the HTTP/2 prior-knowledge preface");
  }

  const frames: H2Frame[] = [];
  let offset = H2_CLIENT_PREFACE.length;
  while (offset + 9 <= data.length) {
    const length = data.readUIntBE(offset, 3);
    const type = data.readUInt8(offset + 3);
    const flags = data.readUInt8(offset + 4);
    const streamId = data.readUInt32BE(offset + 5) & 0x7fffffff;
    if (offset + 9 + length > data.length) {
      break;
    }
    const payload = data.subarray(offset + 9, offset + 9 + length);
    const frame: H2Frame = {
      index: frames.length,
      offset,
      length,
      type,
      typeName: frameName(type),
      flags,
      streamId,
      payloadHex: payload.toString("hex"),
    };

    if (type === 4 && length % 6 === 0) {
      const settings: Array<{ id: number; value: number }> = [];
      for (let index = 0; index + 5 < payload.length; index += 6) {
        settings.push({ id: payload.readUInt16BE(index), value: payload.readUInt32BE(index + 2) });
      }
      frame.settings = settings;
    }
    if (type === 8 && payload.length === 4) {
      frame.windowIncrement = payload.readUInt32BE(0) & 0x7fffffff;
    }
    if ((type === 1 && (flags & 0x20) !== 0 && payload.length >= 5) || (type === 2 && payload.length === 5)) {
      const dependencyWord = payload.readUInt32BE(0);
      frame.priority = {
        exclusive: (dependencyWord & 0x80000000) !== 0,
        dependency: dependencyWord & 0x7fffffff,
        weight: (payload.readUInt8(4) ?? 0) + 1,
      };
    }

    frames.push(frame);
    offset += 9 + length;
  }

  return {
    prefaceHex: preface.toString("hex"),
    prefaceValid,
    frames,
    trailingBytes: data.length - offset,
    errors,
  };
}

interface HpackInteger {
  value: number;
  offset: number;
}

export interface HpackFieldCapture {
  representation:
    | "indexed"
    | "literal-incremental"
    | "literal-without-indexing"
    | "literal-never-indexed"
    | "table-size-update";
  index?: number;
  reference?: "static" | "dynamic" | "literal";
  nameRawHex?: string;
  nameHuffman?: boolean;
  valueRawHex?: string;
  valueHuffman?: boolean;
  tableSize?: number;
  error?: string;
}

function readHpackInteger(data: Buffer, offset: number, prefixBits: number): HpackInteger {
  const mask = (1 << prefixBits) - 1;
  const first = data[offset] ?? 0;
  let value = first & mask;
  let cursor = offset + 1;
  if (value < mask) return { value, offset: cursor };
  let shift = 0;
  for (;;) {
    const byte = data[cursor];
    if (byte === undefined) throw new Error("truncated HPACK integer");
    cursor += 1;
    value += (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
    if (shift > 28) throw new Error("oversized HPACK integer");
  }
  return { value, offset: cursor };
}

function readHpackString(data: Buffer, offset: number): { rawHex: string; huffman: boolean; offset: number } {
  const huffman = ((data[offset] ?? 0) & 0x80) !== 0;
  const length = readHpackInteger(data, offset, 7);
  const end = length.offset + length.value;
  if (end > data.length) throw new Error("truncated HPACK string");
  return { rawHex: data.subarray(length.offset, end).toString("hex"), huffman, offset: end };
}

export function decodeHpackStructure(
  block: Buffer,
  dynamicTable: Array<{ nameRawHex: string; valueRawHex: string; nameHuffman: boolean; valueHuffman: boolean }> = [],
): HpackFieldCapture[] {
  const fields: HpackFieldCapture[] = [];
  let offset = 0;
  while (offset < block.length) {
    const byte = block[offset] ?? 0;
    try {
      if ((byte & 0x80) !== 0) {
        const index = readHpackInteger(block, offset, 7);
        offset = index.offset;
        const dynamic = index.value > 61 ? dynamicTable[index.value - 62] : undefined;
        fields.push({
          representation: "indexed",
          index: index.value,
          reference: index.value <= 61 ? "static" : "dynamic",
          ...(dynamic
            ? {
                nameRawHex: dynamic.nameRawHex,
                nameHuffman: dynamic.nameHuffman,
                valueRawHex: dynamic.valueRawHex,
                valueHuffman: dynamic.valueHuffman,
              }
            : {}),
        });
        continue;
      }
      if ((byte & 0xe0) === 0x20) {
        const size = readHpackInteger(block, offset, 5);
        offset = size.offset;
        fields.push({ representation: "table-size-update", tableSize: size.value });
        continue;
      }
      const incremental = (byte & 0xc0) === 0x40;
      const never = (byte & 0xf0) === 0x10;
      const index = readHpackInteger(block, offset, incremental ? 6 : 4);
      offset = index.offset;
      let nameRawHex: string | undefined;
      let nameHuffman: boolean | undefined;
      let reference: "static" | "dynamic" | "literal" = "literal";
      if (index.value === 0) {
        const name = readHpackString(block, offset);
        nameRawHex = name.rawHex;
        nameHuffman = name.huffman;
        offset = name.offset;
      } else {
        reference = index.value <= 61 ? "static" : "dynamic";
        const dynamic = index.value > 61 ? dynamicTable[index.value - 62] : undefined;
        if (dynamic) {
          nameRawHex = dynamic.nameRawHex;
          nameHuffman = dynamic.nameHuffman;
        }
      }
      const value = readHpackString(block, offset);
      offset = value.offset;
      const field: HpackFieldCapture = {
        representation: incremental
          ? "literal-incremental"
          : never
            ? "literal-never-indexed"
            : "literal-without-indexing",
        index: index.value,
        reference,
        ...(nameRawHex !== undefined ? { nameRawHex } : {}),
        ...(nameHuffman !== undefined ? { nameHuffman } : {}),
        valueRawHex: value.rawHex,
        valueHuffman: value.huffman,
      };
      fields.push(field);
      if (incremental) {
        dynamicTable.unshift({
          nameRawHex: nameRawHex ?? "",
          nameHuffman: nameHuffman ?? false,
          valueRawHex: value.rawHex,
          valueHuffman: value.huffman,
        });
      }
    } catch (error) {
      fields.push({
        representation: "literal-without-indexing",
        error: error instanceof Error ? error.message : String(error),
      });
      break;
    }
  }
  return fields;
}

function headerBlockPayload(frame: H2Frame): Buffer {
  const payload = Buffer.from(frame.payloadHex, "hex");
  let start = 0;
  let end = payload.length;
  if ((frame.flags & 0x8) !== 0) {
    const padding = payload[0] ?? 0;
    start += 1;
    end -= padding;
  }
  if ((frame.flags & 0x20) !== 0) start += 5;
  return payload.subarray(start, Math.max(start, end));
}

function comparableFrame(frame: H2Frame): H2InitialProof["frames"][number] {
  return {
    type: frame.type,
    typeName: frame.typeName,
    flags: frame.flags,
    streamId: frame.streamId,
    length: frame.length,
    payloadHex: frame.payloadHex,
    ...(frame.settings ? { settings: frame.settings } : {}),
    ...(frame.windowIncrement !== undefined ? { windowIncrement: frame.windowIncrement } : {}),
    ...(frame.priority ? { priority: frame.priority } : {}),
    ...(frame.type === 1 ? { decodedHpack: decodeHpackStructure(headerBlockPayload(frame)) } : {}),
  };
}

/**
 * The proof surface for a fresh connection: preface plus every client frame through the first
 * HEADERS frame. Keeping raw HPACK bytes makes indexed/literal and table-size choices visible.
 */
export function initialH2Proof(capture: H2ClientCapture): H2InitialProof {
  const frames: H2InitialProof["frames"] = [];
  const unexpectedPreHeadersFrames: string[] = [];
  let firstHeaders: H2Frame | undefined;
  let preHeadersSettingsAckCount = 0;
  for (const frame of capture.frames) {
    if (frame.type === 4 && frame.flags === 1) {
      preHeadersSettingsAckCount += 1;
      continue;
    }
    frames.push(comparableFrame(frame));
    if (frame.type === 1) {
      firstHeaders = frame;
      break;
    }
    if (frame.type !== 4 && frame.type !== 8 && frame.type !== 2) {
      unexpectedPreHeadersFrames.push(frame.typeName);
    }
  }

  return {
    prefaceHex: capture.prefaceHex,
    prefaceValid: capture.prefaceValid,
    frames,
    ...(firstHeaders
      ? {
          firstHeadersStreamId: firstHeaders.streamId,
          firstHeadersPayloadHex: firstHeaders.payloadHex,
        }
      : {}),
    unexpectedPreHeadersFrames,
    preHeadersSettingsAckCount,
  };
}
