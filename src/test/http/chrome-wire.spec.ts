import assert from "node:assert";
import { once } from "node:events";
import { createServer } from "node:net";
import { describe, test } from "node:test";
import { chrome158MacosEmulation, fetch as wreqFetch } from "../../wreq-js.js";

type ParsedClientHello = {
  extensionIds: number[];
  signatureAlgorithms: number[];
  trustAnchors: Buffer | undefined;
};

function u16(buffer: Buffer, offset: number): number {
  return buffer.readUInt16BE(offset);
}

function isGrease(value: number): boolean {
  return (value & 0x0f0f) === 0x0a0a && (value & 0xff) === value >> 8;
}

function parseClientHello(record: Buffer): ParsedClientHello {
  assert.strictEqual(record[0], 22);
  const recordLength = u16(record, 3);
  assert(record.length >= recordLength + 5, "incomplete TLS record");

  let offset = 5;
  assert.strictEqual(record[offset++], 1);
  offset += 3 + 2 + 32;
  const sessionIdLength = record[offset++];
  assert(sessionIdLength !== undefined, "truncated session ID length");
  offset += sessionIdLength;
  const cipherLength = u16(record, offset);
  offset += 2 + cipherLength;
  const compressionLength = record[offset++];
  assert(compressionLength !== undefined, "truncated compression length");
  offset += compressionLength;
  const extensionsLength = u16(record, offset);
  offset += 2;
  const extensionsEnd = offset + extensionsLength;

  const extensions = new Map<number, Buffer>();
  const extensionIds: number[] = [];
  while (offset + 4 <= extensionsEnd) {
    const id = u16(record, offset);
    const length = u16(record, offset + 2);
    offset += 4;
    extensionIds.push(id);
    extensions.set(id, record.subarray(offset, offset + length));
    offset += length;
  }

  const signatureAlgorithms: number[] = [];
  const signatureExtension = extensions.get(13);
  assert(signatureExtension, "signature_algorithms extension missing");
  const signatureLength = u16(signatureExtension, 0);
  for (let index = 2; index + 1 < 2 + signatureLength; index += 2) {
    signatureAlgorithms.push(u16(signatureExtension, index));
  }

  return {
    extensionIds,
    signatureAlgorithms,
    trustAnchors: extensions.get(51764),
  };
}

async function captureClientHello(): Promise<ParsedClientHello> {
  let resolveCapture!: (buffer: Buffer) => void;
  let rejectCapture!: (error: Error) => void;
  const captured = new Promise<Buffer>((resolve, reject) => {
    resolveCapture = resolve;
    rejectCapture = reject;
  });

  const server = createServer((socket) => {
    const chunks: Buffer[] = [];
    socket.on("data", (chunk) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      const buffer = Buffer.concat(chunks);
      if (buffer.length >= 5 && buffer.length >= 5 + u16(buffer, 3)) {
        resolveCapture(buffer);
        socket.destroy();
        server.close();
      }
    });
    socket.on("error", () => socket.destroy());
  });
  server.on("error", rejectCapture);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert(address && typeof address !== "string");

  const timeout = setTimeout(() => {
    rejectCapture(new Error("timed out waiting for ClientHello"));
    server.close();
  }, 3000);

  try {
    void wreqFetch(`https://127.0.0.1:${address.port}/`, {
      emulation: chrome158MacosEmulation(),
      insecure: true,
      timeout: 3000,
    }).catch(() => undefined);
    return parseClientHello(await captured);
  } finally {
    clearTimeout(timeout);
    server.close();
  }
}

describe("Chrome 158 raw ClientHello", () => {
  test("sends sigalgs GREASE, ML-DSA, and trust anchors on the wire", { timeout: 5000 }, async () => {
    const hello = await captureClientHello();

    assert.ok(isGrease(hello.signatureAlgorithms[0]!), "first signature algorithm should be GREASE");
    assert.deepEqual(
      hello.signatureAlgorithms.slice(1),
      [0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601],
    );
    assert.ok(hello.extensionIds.includes(51764), "trust_anchors extension missing");
    assert.equal(hello.trustAnchors?.length, 186);
    assert.equal(
      hello.trustAnchors?.subarray(0, 2).toString("hex"),
      "00b8",
      "trust_anchors should carry its outer list length",
    );
  });
});
