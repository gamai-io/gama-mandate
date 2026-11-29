"""Drop-in MCP gateway: scan both directions and write the verdict into the chain.

The existing `mcp proxy` needs a signed lock — correct for a frozen tool list, awkward as a first
step. A bank's team usually wants to point their agent at one address and see what happens. This
gateway does that: one stdio relay or one HTTP endpoint, an optional allow/deny list, response
scanning, and — unlike every other gateway — a **verdict record per call appended to the mandate
ledger**, so "we scanned it" becomes something an auditor can check rather than a log line the
operator can delete.

    mandate mcp gateway --cmd "python server.py" --ledger gateway.jsonl          # stdio relay
    mandate mcp gateway --cmd "python server.py" --http 8787 --ledger g.jsonl    # HTTP endpoint

What it is not: authentication for the endpoint (put it behind the bank's own ingress), a full MCP
feature set (resources/prompts pass through unscanned only if `--scan-all` is off), or a replacement
for the signed lock when the tool list must be frozen.
"""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import core, firewall


class GatewayError(core.MandateError):
    pass


def _findings(scan: dict | None) -> list[str]:
    """Both directions, de-duplicated: an inbound injection and an outbound secret are both verdicts."""
    kinds: list[str] = []
    for side in ("inbound", "outbound"):
        for finding in ((scan or {}).get(side) or {}).get("findings") or []:
            kind = str(finding.get("kind") or "")
            if kind and kind not in kinds:
                kinds.append(kind)
    return kinds


def verdict(tool: str, decision: str, scan: dict | None = None, response=None,
            audience: str = "", note: str = "") -> dict:
    text = json.dumps(response, ensure_ascii=False, sort_keys=True) if response is not None else ""
    return {
        "v": 1, "type": "control", "action": "mcp_verdict",
        "tool": str(tool or ""), "decision": decision,
        "findings": _findings(scan)[:8],
        "response_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest() if text else "",
        "response_bytes": len(text.encode("utf-8")),
        "tainted": decision == "block",
        "audience": str(audience or ""), "note": str(note or ""),
        "ts": int(time.time()),
    }


class Gateway:
    """One child process, one message at a time, a ledger entry per call."""

    def __init__(self, cmd: str, ledger: str = "gateway.jsonl", allow=None, deny=None,
                 audience: str = "", scan_responses: bool = True, env: dict | None = None,
                 max_calls: int = 0, window_s: int = 60):
        self.cmd = str(cmd)
        self.ledger = ledger
        self.allow = {str(x) for x in (allow or []) if str(x)}
        self.deny = {str(x) for x in (deny or []) if str(x)}
        self.audience = audience
        self.scan_responses = scan_responses
        self.env = {**os.environ, **(env or {})}
        self._lock = threading.Lock()
        # A gate that allows every tool forever is a gate with no rate. `max_calls` per `window_s`
        # bounds an agent that loops, and the refusal is written to the same ledger as any other verdict.
        self.max_calls = int(max_calls or 0)
        self.window_s = max(1, int(window_s or 60))
        self._calls: list[float] = []
        self.proc = subprocess.Popen(shlex.split(self.cmd), stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=sys.stderr,
                                     text=True, bufsize=1, env=self.env)

    # ---------------------------------------------------------------- transport
    def handle(self, message: dict) -> dict | None:
        method = str(message.get("method") or "")
        mid = message.get("id")
        params = message.get("params") or {}
        name = str(params.get("name") or "") if method == "tools/call" else ""
        if self.max_calls and method in ("tools/call", "tools/list", "resources/read",
                                         "resources/list", "prompts/get", "prompts/list"):
            now = time.time()
            self._calls = [ts for ts in self._calls if now - ts < self.window_s]
            if len(self._calls) >= self.max_calls:
                if self.ledger:
                    core.append_receipt(self.ledger, verdict(
                        name, "block", audience=self.audience,
                        note="budget: %d calls in %ds" % (self.max_calls, self.window_s)))
                return {"jsonrpc": "2.0", "id": mid,
                        "error": {"code": -32004,
                                  "message": "mandate: budget exhausted (%d calls per %ds)"
                                             % (self.max_calls, self.window_s)}}
            self._calls.append(now)
        if method == "tools/call":
            if name in self.deny or (self.allow and name not in self.allow):
                decision = "block"
                if self.ledger:
                    core.append_receipt(self.ledger, verdict(name, decision, audience=self.audience,
                                                             note="tool not allowed"))
                return {"jsonrpc": "2.0", "id": mid,
                        "error": {"code": -32003,
                                  "message": "mandate: tool %r is not allowed by this gateway" % name}}
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()
        raw = self.proc.stdout.readline()
        if not raw:
            # a closed child pipe is not an empty success: without a result there is nothing to scan
            # and nothing to log as allowed
            if self.ledger:
                core.append_receipt(self.ledger, verdict(name, "error", audience=self.audience,
                                                         note="child closed the pipe"))
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32006, "message": "mandate: the wrapped server closed the pipe"}}
        try:
            reply = json.loads(raw)
        except ValueError:
            if self.ledger:
                core.append_receipt(self.ledger, verdict(name, "error", audience=self.audience,
                                                         note="child returned non-JSON"))
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32007, "message": "mandate: the wrapped server returned non-JSON"}}
        decision, scan = "allow", None
        if method == "tools/call" and "result" not in reply:
            decision = "error"
        if method == "tools/call" and self.scan_responses:
            scan = firewall.scan_mcp_result(reply.get("result") or {})
            if not scan.get("ok"):
                decision = "block"
                reply = {"jsonrpc": "2.0", "id": mid,
                         "error": {"code": -32005, "message":
                                   "mandate: response blocked (%s)"
                                   % ", ".join(_findings(scan))[:200],
                                   "data": {"findings": _findings(scan)[:8]}}}
        if self.ledger and method == "tools/call":
            core.append_receipt(self.ledger, verdict(name, decision, scan, reply,
                                                     self.audience))
        return reply

    def relay(self, in_stream=None, out_stream=None) -> int:
        in_stream = in_stream or sys.stdin
        out_stream = out_stream or sys.stdout
        for line in in_stream:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                out_stream.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {
                    "code": -32700, "message": "parse error"}}) + "\n")
                out_stream.flush()
                continue
            with self._lock:
                reply = self.handle(message)
            if reply is not None:
                out_stream.write(json.dumps(reply, ensure_ascii=False) + "\n")
                out_stream.flush()
        return 0

    def close(self) -> None:
        try:
            self.proc.terminate()
        except OSError:
            pass

    # ---------------------------------------------------------------- HTTP
    MAX_BODY = 1 << 20
    MAX_BATCH = 64

    def serve_http(self, port: int = 8787, host: str = "127.0.0.1",
                   allow_public: bool = False) -> ThreadingHTTPServer:
        if host not in ("127.0.0.1", "localhost", "::1") and not allow_public:
            raise core.MandateError(
                "refusing to bind the MCP gate to %s without --allow-public: the endpoint has no "
                "authentication" % host)
        gateway = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "mandate-mcp-gateway/1"

            def do_POST(self):  # noqa: N802
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    self._send(400, {"jsonrpc": "2.0", "id": None,
                                     "error": {"code": -32700, "message": "bad Content-Length"}})
                    return
                if length < 0 or length > Gateway.MAX_BODY:
                    self._send(413, {"jsonrpc": "2.0", "id": None,
                                     "error": {"code": -32600, "message": "body too large"}})
                    return
                try:
                    payload = json.loads(self.rfile.read(length) or b"{}")
                except ValueError:
                    self._send(400, {"jsonrpc": "2.0", "id": None,
                                     "error": {"code": -32700, "message": "parse error"}})
                    return
                with gateway._lock:
                    if isinstance(payload, list):
                        if len(payload) > Gateway.MAX_BATCH:
                            self._send(413, {"jsonrpc": "2.0", "id": None,
                                             "error": {"code": -32600,
                                                       "message": "batch larger than %d"
                                                                  % Gateway.MAX_BATCH}})
                            return
                        reply = [gateway.handle(item) for item in payload]
                    else:
                        reply = gateway.handle(payload)
                self._send(200, reply)

            def do_GET(self):  # noqa: N802
                self._send(200, {"service": "mandate-mcp-gateway", "post": "/mcp"})

            def _send(self, status: int, body) -> None:
                raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                return

        server = ThreadingHTTPServer((host, port), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server


def allow_from_policy(policy: dict | None) -> tuple[list[str], list[str]]:
    """`mcp_tools: {allow: [...], deny: [...]}` in the policy; deny wins in the gateway."""
    block = (policy or {}).get("mcp_tools") or {}
    allow = [str(x) for x in (block.get("allow") or [])]
    deny = [str(x) for x in (block.get("deny") or [])]
    return allow, deny
