import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

const chrome = process.argv[2] ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const profile = await mkdtemp(join(tmpdir(), "wreq-stock-chrome-"));
let userAgent;
const server = createServer((request, response) => {
  if (request.url === "/start") {
    response.writeHead(302, { location: "/probe" }).end();
  } else if (request.url === "/probe") {
    userAgent = request.headers["user-agent"];
    response.setHeader("content-type", "text/html");
    response.end("<!doctype html><title>wreq loopback</title>");
  } else {
    response.writeHead(404).end();
  }
});

try {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert(address && typeof address !== "string");
  const child = spawn(chrome, [
    "--headless",
    "--dump-dom",
    "--no-first-run",
    "--disable-background-networking",
    `--user-data-dir=${profile}`,
    `http://127.0.0.1:${address.port}/start`,
  ]);
  let dom = "";
  child.stdout.setEncoding("utf8").on("data", (chunk) => {
    dom += chunk;
  });
  child.stderr.resume();
  const timer = setTimeout(() => child.kill("SIGKILL"), 15_000);
  try {
    const [code] = await once(child, "close");
    assert.equal(code, 0, "stock Chrome did not complete loopback navigation");
    assert.match(dom, /<title>wreq loopback<\/title>/);
    assert.match(userAgent ?? "", /\b(?:Headless)?Chrome\/158\./);
    console.log(userAgent);
  } finally {
    clearTimeout(timer);
  }
} finally {
  server.closeAllConnections();
  server.close();
  await rm(profile, { recursive: true, force: true });
}
