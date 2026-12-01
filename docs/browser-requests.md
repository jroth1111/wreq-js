# Browser-coherent requests

`browserFetch` composes context-specific request headers, handles redirects explicitly, and checks
cross-origin preflight grants before sending the actual request. It is not a browser or a complete
implementation of Fetch. Local captures verified native header order for specific HTTP/1.1 and
HTTP/2 requests. Those captures do not establish browser equivalence: the Chrome comparison used
different browser majors, and it did not compare TLS ClientHello messages.

The installed Chrome 158 is a separate test client, not a native profile. Run
`node scripts/check-installed-chrome.mjs` to verify it directly against a loopback redirect fixture.

## Why

wreq's profiles carry one header set: a typed top-level navigation (`upgrade-insecure-requests`,
`sec-fetch-mode: navigate`, `sec-fetch-dest: document`, `accept: text/html…`). Sent on an API POST, that
set looks like a page load that carries a JSON body. Chrome sends a different set, in a different order,
for `fetch()`.

```ts
import { createSession, getEmulationHeaders, browserFetch } from "wreq-js";

const session = await createSession({ browser: "chrome_149", os: "macos" });
const profileHeaders = getEmulationHeaders("chrome_149", "macos").toTuples();

const result = await browserFetch(session, "https://app.example/api/items", {
  method: "POST",
  initiator: "https://app.example/items",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ name: "x" }),
  profileHeaders,
});
```

## What it does

| Context                   | Behavior                                                                                                                                                                                                                                                                                                                                                                                                           |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `kind: "fetch"` (default) | `accept: */*`, `sec-fetch-mode: cors`, `sec-fetch-dest: empty`, `priority: u=1, i`. The composer adds `origin` for methods other than GET/HEAD, cross-origin requests, or a tainted redirect chain.                                                                                                                                                                                                                |
| `kind: "navigate"`        | the profile's navigation set; form POST adds `origin`, `referer`, `content-length`, `cache-control: max-age=0`                                                                                                                                                                                                                                                                                                     |
| Redirect hop              | A redirect that changes the method to GET strips body headers and recomputes `origin` for the next hop. A cross-origin hop strips `authorization`.                                                                                                                                                                                                                                                                 |
| Cross-origin fetch        | Failed preflight blocks the actual request. Successful grants are cached by session, URL, origin, credentials mode, method and header names. Each cross-origin response must independently grant access before it is returned or its redirect is followed. Returned headers are limited to CORS-safelisted and explicitly exposed names (or a noncredentialed wildcard); cookie-setting headers are always hidden. |
| Cookies                   | Caller-supplied `cookie` headers are rejected. The native jar applies the hop's cookie policy at dispatch and on receipt. Preflights and credential-omitted requests neither attach nor store cookies. Same-name cookies keep their individual scopes.                                                                                                                                                             |

Header order for script-set headers is not derivable from a rule: Chrome's order depends on the set of
names. `CHROME_HEAD_ORDERS` holds the sets captured so far. A set that has not been captured throws
`unlearned-header-order` instead of guessing. Capture more with `scripts/learn-header-order.mjs` and pass
them through `createHeaderOrderBook`.

## Write safety

- A redirect that would resend a body or an unsafe method throws `write-redirect-refused` by default.
  Resending a write can apply it twice or send it to another host. When it throws,
  read the target's state back before sending the write again.
  `writeRedirect: "follow"` only permits same-origin replay. Use it per call, only when the endpoint is
  safe to repeat (idempotent or carrying an idempotency key) and you have seen that endpoint redirect.
  The client cannot verify idempotency.
- A write (anything but GET/HEAD/OPTIONS) that fails after it may have reached the server throws
  `write-outcome-unknown` with `mayHaveBeenApplied: true`. The adapter does not retry; read the
  target state back before sending it again. Recognized native TCP or DNS connection failures
  are `request-failed` with `mayHaveBeenApplied: false` if no earlier hop sent a write.

`classifyTransportFailure` only treats a write as unsent when the native transport reports a
connection-phase failure before dispatch. An ambiguous transport error is treated as possibly sent.

The native client builders disable wreq's protocol retry policy. Local HTTP/2 tests verify that
neither session-backed nor ephemeral requests replay a refused POST stream.

The request timeout is one monotonic budget for the preflight and redirect chain.
A timeout of zero disables that deadline.
Use `allowDestination` to apply a caller-defined URL policy before the initial
request, each redirect hop, and any associated preflight. URL checks do not replace
DNS/address validation for applications that accept untrusted destinations.

## Response headers

`Response.rawHeaders` returns one `[name, value]` tuple per header line, and `Headers.getAll(name)`
returns every value for a name. Neither joins values with `", "`. The native layer collects headers into
an `http::HeaderMap`, so lines that share a name keep their relative order, but the original
interleaving across names is not preserved.

## Fingerprint strings

`parseJa3(ja3, extras)` (`extras.permute` is required: Chrome shuffles extensions per connection, so pinning the order is a choice the caller must make) and `parseAkamaiH2(string)` turn published JA3 and Akamai HTTP/2 strings into
`emulation` options. The parsers reject malformed input and known unsupported fields. JA3 does not
encode extension payloads such as signature algorithms or certificate compression; supply those
through the required extras. Parsing success does not guarantee native support or wire equivalence.
For Akamai strings, SETTINGS may use commas or semicolons. Priority tuples must use
`stream:exclusive:dependency:weight` with a displayed weight of 1–256. The Firefox
fingerprint in the custom emulation reference uses a different priority format and
is not a valid input to this parser.

## Known limits

- The built-in header order book covers a limited set of headers and contexts. Its fixtures are not
  evidence of parity across browser builds, platforms or HTTP versions.
- The adapter disables both profile headers and session default headers. Supply allowed
  request-specific headers through `browserFetch` so its redirect and preflight rules apply.
- When the session's configuration declares a browser identity, the supplied request profile
  must agree with it. A headerless custom transport cannot make that assertion.
- Site classification uses the Public Suffix List, including private suffixes such as `github.io`.
  The optional `site` resolver override also affects SameSite cookie decisions.
- This module does not change the native TLS stack. The JA3 adapter rejects extension 51764
  (`trust_anchors`) rather than approximating it.
- See the [session audit](session-audit-181e678f.md) for the native build, local wire captures,
  and test results. Run `npm run typecheck` and the full suite when changing these modules.
