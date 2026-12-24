import json
import os
import time
from mitmproxy import http

OUT = os.environ.get("MITM_CAPTURE_FILE", "/tmp/mitm-capture.jsonl")
MAX = 4096


def _body(data):
    if not data:
        return ""
    try:
        return data.decode("utf-8", "replace")[:MAX]
    except Exception:
        return ""


def response(flow: http.HTTPFlow):
    record = {
        "id": getattr(flow, "id", None),
        "started_at": time.time(),
        "method": flow.request.method,
        "url": flow.request.pretty_url,
        "status": flow.response.status_code if flow.response else None,
        "request_headers": dict(flow.request.headers),
        "response_headers": dict(flow.response.headers) if flow.response else {},
        "request_body": _body(flow.request.content),
        "response_body": _body(flow.response.content) if flow.response else "",
    }
    with open(OUT, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")


def error(flow: http.HTTPFlow):
    record = {
        "id": getattr(flow, "id", None),
        "started_at": time.time(),
        "method": flow.request.method if flow.request else None,
        "url": flow.request.pretty_url if flow.request else None,
        "status": None,
        "error": str(flow.error) if flow.error else "unknown",
        "request_headers": dict(flow.request.headers) if flow.request else {},
        "response_headers": {},
        "request_body": "",
        "response_body": "",
    }
    with open(OUT, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")
