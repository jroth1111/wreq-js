import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { Headers, Response } from "../../wreq-js.js";

describe("Headers.getAll", () => {
  it("returns each repeated value separately, unlike get()", () => {
    const headers = new Headers([
      ["Link", '<a>; rel="next", <b>; rel="last"'],
      ["link", "<c>; rel=prev"],
      ["set-cookie", "a=1; Path=/"],
      ["Set-Cookie", "b=2; Path=/"],
    ]);
    assert.deepEqual(headers.getAll("LINK"), ['<a>; rel="next", <b>; rel="last"', "<c>; rel=prev"]);
    assert.equal(headers.get("link"), '<a>; rel="next", <b>; rel="last", <c>; rel=prev');
    assert.deepEqual(headers.getAll("set-cookie"), ["a=1; Path=/", "b=2; Path=/"]);
    assert.deepEqual(headers.getAll("missing"), []);
  });

  it("returns a copy", () => {
    const headers = new Headers([["x-a", "1"]]);
    headers.getAll("x-a").push("2");
    assert.deepEqual(headers.getAll("x-a"), ["1"]);
  });
});

describe("Response.rawHeaders", () => {
  it("preserves native tuple order and duplicates without exposing mutable tuples", () => {
    const url = "https://example.test/";
    const response = new Response(
      {
        url,
        status: 200,
        headers: [
          ["link", "<a>, <b>"],
          ["link", "<c>"],
          ["x-other", "1"],
        ],
        bodyBytes: null,
        bodyHandle: null,
        contentLength: null,
        cookies: [],
      },
      url,
    );
    assert.deepEqual(response.rawHeaders, [
      ["link", "<a>, <b>"],
      ["link", "<c>"],
      ["x-other", "1"],
    ]);
    const copy = response.rawHeaders;
    copy[0]?.splice(1, 1, "changed");
    copy.pop();
    assert.deepEqual(response.headers.getAll("link"), ["<a>, <b>", "<c>"]);
    assert.equal(response.rawHeaders.length, 3);
    assert.deepEqual(response.rawHeaders[0], ["link", "<a>, <b>"]);
  });
});
