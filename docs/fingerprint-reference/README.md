# Browser fingerprint references

`chrome-158-h3-fp.impersonate.pro.json` is a fresh live capture from the installed
Chrome 158 against `fp.impersonate.pro/api/http3`, captured with
`scripts/fp-chrome-capture.ts h3-navigation`.

Key normalized facts:

- HTTP/3 normalized PERK hash: `6e80be5b2458ae4a3acf7600c697305c`
- HTTP/3 settings order: `1:65536;6:262144;7:100;51:1;GREASE`
- pseudo-header order: `m,a,s,p`
- QUIC transport normalized values include idle timeout `30000`, initial MTU `1472`,
  connection data `15728640`, stream data `6291456`, `100` bidirectional streams,
  `103` unidirectional streams, datagram size `65536`, and Chrome-specific parameter
  `12584:0x4f524947`.
- HTTP/3 uses a different TLS ClientHello from HTTP/2: only TLS 1.3 ciphers,
  ALPN `h3`, and additional extensions `57` and `51764`.

This is reference material for the future QUIC implementation. It is not evidence
that wreq-js currently implements HTTP/3.
