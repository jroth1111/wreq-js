import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const target = process.env.WREQ_PLATFORM_ARCH;
if (!target || !/^(darwin-(?:x64|arm64)|linux-(?:x64|arm64)-gnu)$/.test(target)) {
  throw new Error("Set WREQ_PLATFORM_ARCH to a supported macOS or Linux glibc build");
}

const scratch = mkdtempSync(join(tmpdir(), "wreq-bun-package-"));
function pack(cwd) {
  const result = execFileSync("npm", ["pack", "--silent", "--ignore-scripts", "--pack-destination", scratch], {
    cwd,
    encoding: "utf8",
  }).trim();
  if (!/^[a-z0-9@._-]+\.tgz$/i.test(result)) throw new Error("npm pack did not report one tarball");
  return join(scratch, result);
}

try {
  const binding = join(scratch, "binding");
  const consumer = join(scratch, "consumer");
  mkdirSync(binding);
  mkdirSync(consumer);
  const binary = `wreq-js.${target}.node`;
  copyFileSync(join(root, "npm", target, "package.json"), join(binding, "package.json"));
  copyFileSync(join(root, "rust", binary), join(binding, binary));
  execFileSync(
    "npm",
    [
      "install",
      "--omit=optional",
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      "--prefer-offline",
      pack(root),
      pack(binding),
    ],
    { cwd: consumer, stdio: "inherit" },
  );
  execFileSync(
    "bun",
    [
      "-e",
      `
    import assert from "node:assert/strict";
    import { browserFetch, createSession, fetch as request, getEmulationHeaders } from "wreq-js";
    assert.match(import.meta.resolve("wreq-js"), /wreq-js\\.cjs$/);
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("loopback") });
    const url = "http://127.0.0.1:" + server.port + "/";
    let session;
    try {
      assert.equal(await (await request(url, { timeout: 2000 })).text(), "loopback");
      session = await createSession({ browser: "chrome_149", os: "macos" });
      const response = await browserFetch(session, url, {
        initiator: url,
        httpVersion: "1.1",
        timeout: 2000,
        profileHeaders: getEmulationHeaders("chrome_149", "macos").toTuples(),
      });
      assert.equal(new TextDecoder().decode(await response.response.arrayBuffer()), "loopback");
    } finally {
      await session?.close();
      await server.stop(true);
    }
    console.log("Bun package export and native loopback requests passed");
  `,
    ],
    { cwd: consumer, stdio: "inherit", timeout: 20_000 },
  );
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
