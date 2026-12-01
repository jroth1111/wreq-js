import json
import os
import time

out_path = os.environ.get("WREQ_MITM_EVENTS", "mitm-events.jsonl")
out = open(out_path, "a", buffering=1)


def write(event):
    event["time"] = time.time()
    out.write(json.dumps(event, sort_keys=True) + "\n")


def scalar_list(value):
    if value is None:
        return []
    try:
        return [int(x) for x in value]
    except Exception:
        return [str(x) for x in value]


def headers_multi(headers):
    for method in ("items",):
        try:
            return [[str(k), str(v)] for k, v in getattr(headers, method)(multi=True)]
        except Exception:
            pass
    try:
        return [[str(k), str(v)] for k, v in headers.fields]
    except Exception:
        return [[str(k), str(v)] for k, v in headers]


class WreqDifferentialOracle:
    def tls_clienthello(self, data):
        hello = data.client_hello
        extensions = []
        try:
            for extension in hello.extensions:
                try:
                    ext_id, payload = extension
                    extensions.append({"id": int(ext_id), "length": len(payload)})
                except Exception:
                    extensions.append({"repr": repr(extension)})
        except Exception:
            pass
        try:
            raw_length = len(hello.raw_bytes())
        except Exception:
            raw_length = None
        write({
            "type": "client_hello",
            "sni": getattr(hello, "sni", None),
            "alpn": [x.decode("ascii", "replace") if isinstance(x, bytes) else str(x) for x in getattr(hello, "alpn", []) or []],
            "cipherSuites": scalar_list(getattr(hello, "cipher_suites", [])),
            "extensions": extensions,
            "rawLength": raw_length,
        })

    def request(self, flow):
        write({
            "type": "request",
            "method": flow.request.method,
            "scheme": flow.request.scheme,
            "host": flow.request.host,
            "port": flow.request.port,
            "path": flow.request.path,
            "httpVersion": flow.request.http_version,
            "headers": headers_multi(flow.request.headers),
            "contentLength": len(flow.request.content or b""),
        })

    def websocket_message(self, flow):
        message = flow.websocket.messages[-1]
        content = message.content if isinstance(message.content, bytes) else str(message.content).encode()
        write({
            "type": "websocket_message",
            "fromClient": bool(message.from_client),
            "opcode": int(message.opcode),
            "payloadHex": content.hex(),
        })

    def done(self):
        out.close()


addons = [WreqDifferentialOracle()]
