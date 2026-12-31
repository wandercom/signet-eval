"""A pretend model for the real-program tests.

A local HTTP server that speaks just enough of the two model protocols for
one scripted turn: Claude Code's (Anthropic Messages) and Codex's (OpenAI
Responses).  It asks for ONE tool call, and once the program reports the
tool's outcome it says a closing word.  It accepts a made-up key and records
every request, so a test can check which key arrived and what the program
told the model about the tool call.

It is a double: it sets the condition (which tool the program is asked to
run).  It is never the evidence that the tool ran or was blocked.

Python 3 standard library only.
"""

import http.server
import json
import threading


def _sse(events):
    out = []
    for name, data in events:
        out.append("event: %s\ndata: %s\n\n" % (name, json.dumps(data)))
    return "".join(out).encode("utf-8")


class PretendModel(object):
    """``script`` is ``{"tool": name, "input": {...}}`` for Claude Code, or
    ``{"item": {...}}`` (one Responses output item) for Codex; either may be
    a function of the request body, so the caller can pick among the tools
    the program actually offered."""

    def __init__(self, script):
        self.script = script
        self.requests = []       # (method, path, headers dict, parsed body or None)
        self.problems = []
        self.asked = 0           # how many times the tool call was issued
        self._lock = threading.Lock()
        model = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _reply(self, status, body, content_type="application/json"):
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

            def do_GET(self):
                model._record("GET", self.path, self.headers, None)
                self._reply(200, b'{"data": [], "object": "list"}')

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw.decode("utf-8")) if raw else None
                except ValueError:
                    body = None
                model._record("POST", self.path, self.headers, body)
                try:
                    status, payload, kind = model._answer(self.path, body)
                except Exception as exc:  # shown by the test
                    model.problems.append("%s: %r" % (self.path, exc))
                    status, payload, kind = 500, b'{"error": "pretend model"}', "application/json"
                self._reply(status, payload, kind)

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        self.url = "http://127.0.0.1:%d" % self.port
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.05})
        self._thread.daemon = True
        self._thread.start()

    def stop(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(10)
        if self._thread.is_alive():
            raise AssertionError("the pretend model did not stop")

    def _record(self, method, path, headers, body):
        with self._lock:
            self.requests.append((method, path, dict(headers.items()), body))

    def keys_seen(self):
        """Every credential any request carried."""
        seen = set()
        with self._lock:
            for _, _, headers, _ in self.requests:
                for name, value in headers.items():
                    if name.lower() in ("x-api-key", "authorization"):
                        seen.add(value)
        return seen

    def bodies(self, suffix):
        with self._lock:
            return [body for (method, path, _, body) in self.requests
                    if method == "POST" and path.split("?")[0].endswith(suffix) and body is not None]

    # -- answers ---------------------------------------------------------

    def _answer(self, path, body):
        route = path.split("?")[0]
        if route.endswith("/messages/count_tokens"):
            return 200, b'{"input_tokens": 10}', "application/json"
        if route.endswith("/messages"):
            return self._anthropic(body or {})
        if route.endswith("/responses"):
            return self._responses(body or {})
        return 404, b'{"error": {"message": "no such route in the pretend model"}}', "application/json"

    def _script_for(self, body):
        return self.script(body) if callable(self.script) else self.script

    # Anthropic Messages --------------------------------------------------

    def _anthropic(self, body):
        script = self._script_for(body)
        offered = [tool.get("name") for tool in body.get("tools") or []]
        reported = any(
            isinstance(block, dict) and block.get("type") == "tool_result"
            for message in body.get("messages") or []
            if isinstance(message.get("content"), list)
            for block in message["content"])
        model = body.get("model") or "pretend-model"
        ask = False
        with self._lock:
            if script and script["tool"] in offered and not reported and self.asked == 0:
                self.asked += 1
                ask = True
        if ask:
            content = [{"type": "tool_use", "id": "toolu_pretend0001", "name": script["tool"],
                        "input": script["input"]}]
            stop = "tool_use"
        else:
            content = [{"type": "text", "text": "Done."}]
            stop = "end_turn"
        usage = {"input_tokens": 10, "output_tokens": 5,
                 "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
        if not body.get("stream"):
            message = {"id": "msg_pretend0001", "type": "message", "role": "assistant",
                       "model": model, "content": content, "stop_reason": stop,
                       "stop_sequence": None, "usage": usage}
            return 200, json.dumps(message).encode("utf-8"), "application/json"
        events = [("message_start", {"type": "message_start", "message": {
            "id": "msg_pretend0001", "type": "message", "role": "assistant", "model": model,
            "content": [], "stop_reason": None, "stop_sequence": None, "usage": usage}})]
        block = content[0]
        if block["type"] == "tool_use":
            events.append(("content_block_start", {"type": "content_block_start", "index": 0,
                           "content_block": dict(block, input={})}))
            events.append(("content_block_delta", {"type": "content_block_delta", "index": 0,
                           "delta": {"type": "input_json_delta",
                                     "partial_json": json.dumps(block["input"])}}))
        else:
            events.append(("content_block_start", {"type": "content_block_start", "index": 0,
                           "content_block": {"type": "text", "text": ""}}))
            events.append(("content_block_delta", {"type": "content_block_delta", "index": 0,
                           "delta": {"type": "text_delta", "text": block["text"]}}))
        events.append(("content_block_stop", {"type": "content_block_stop", "index": 0}))
        events.append(("message_delta", {"type": "message_delta",
                       "delta": {"stop_reason": stop, "stop_sequence": None},
                       "usage": {"output_tokens": 5}}))
        events.append(("message_stop", {"type": "message_stop"}))
        return 200, _sse(events), "text/event-stream"

    # OpenAI Responses ----------------------------------------------------

    def _responses(self, body):
        script = self._script_for(body)
        items = body.get("input") if isinstance(body.get("input"), list) else []
        reported = any(isinstance(item, dict) and str(item.get("type", "")).endswith("_output")
                       for item in items)
        ask = False
        with self._lock:
            if script and not reported and self.asked == 0:
                self.asked += 1
                ask = True
        if ask:
            item = script["item"]
        else:
            item = {"type": "message", "role": "assistant", "id": "msg_pretend0001",
                    "content": [{"type": "output_text", "text": "Done."}]}
        response = {"id": "resp_pretend0001", "object": "response", "status": "completed",
                    "output": [item],
                    "usage": {"input_tokens": 10, "input_tokens_details": {"cached_tokens": 0},
                              "output_tokens": 5, "output_tokens_details": {"reasoning_tokens": 0},
                              "total_tokens": 15}}
        events = [
            ("response.created", {"type": "response.created",
                                  "response": {"id": response["id"], "status": "in_progress"}}),
            ("response.output_item.done", {"type": "response.output_item.done",
                                           "output_index": 0, "item": item}),
            ("response.completed", {"type": "response.completed", "response": response}),
        ]
        return 200, _sse(events), "text/event-stream"
