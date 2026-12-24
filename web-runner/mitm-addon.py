import json
import os
import time
import uuid

from mitmproxy import http

FLOW_FILE = os.environ.get("WEB_PROXY_FLOW_FILE", "/data/web-proxy/flows.jsonl")
MAX_BODY = int(os.environ.get("WEB_PROXY_MAX_BODY", "200000"))


def _text(value):
    if value is None:
        return None
    try:
        if isinstance(value, bytes):
            value = value.decode("utf-8", "replace")
        else:
            value = str(value)
    except Exception:
        return None
    if "\x00" in value:
        return None
    return value[:MAX_BODY]


def _headers(headers):
    output = {}
    try:
        for name, value in headers.items():
            output[str(name)] = str(value)[:4000]
    except Exception:
        pass
    return output


def response(flow: http.HTTPFlow) -> None:
    if flow.response is None:
        return
    request = flow.request
    response = flow.response
    entry = {
        "id": str(uuid.uuid4()),
        "ts": time.time(),
        "method": request.method,
        "url": request.pretty_url,
        "status": response.status_code,
        "request_headers": _headers(request.headers),
        "request_body": _text(request.get_text(strict=False)),
        "response_headers": _headers(response.headers),
        "response_body": _text(response.get_text(strict=False)),
        "content_type": response.headers.get("content-type"),
        "duration_ms": int(max(0, (flow.response.timestamp_end - flow.request.timestamp_start) * 1000)),
    }
    try:
        os.makedirs(os.path.dirname(FLOW_FILE), exist_ok=True)
        with open(FLOW_FILE, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        # A capture failure must never take down the proxy.
        pass
