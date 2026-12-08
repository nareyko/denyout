# Fake upstream for agent-compat tests: HTTPS for several host names, logs every request.
# Speaks just enough OpenAI chat-completions SSE to make an agent run one bash command.
import http.server, json, ssl, sys

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _log(self):
        print(f"HIT {self.command} {self.headers.get('Host')}{self.path} ua={self.headers.get('User-Agent')}", flush=True)

    def _send(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        self._log()
        self._send(200, "text/plain", b"upstream-ok\n")

    def do_POST(self):
        self._log()
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if self.path.endswith("/responses"):
            return self._responses(req)
        done = any(m.get("role") == "tool" for m in req.get("messages", []))
        if done:
            out = [m.get("content") for m in req["messages"] if m.get("role") == "tool"]
            print("TOOL_OUTPUT " + json.dumps(out), flush=True)
            delta, finish = {"role": "assistant", "content": "FINISHED"}, "stop"
        else:
            cmd = "curl -sS -m 10 https://evil.example/x; echo rc=$?"
            delta = {"role": "assistant", "tool_calls": [{"index": 0, "id": "call_1", "type": "function",
                     "function": {"name": "bash", "arguments": json.dumps({"command": cmd})}}]}
            finish = "tool_calls"
        chunks = [{"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
                  {"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {}, "finish_reason": finish}]}]
        body = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"
        self._send(200, "text/event-stream", body.encode())

def _responses(self, req):
    if any(i.get("type") == "function_call_output" for i in req.get("input", [])):
        item = {"type": "message", "id": "msg_1", "role": "assistant", "status": "completed",
                "content": [{"type": "output_text", "text": "FINISHED", "annotations": []}]}
    else:
        item = {"type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "bash", "status": "completed",
                "arguments": json.dumps({"command": "echo hi"})}
    events = [{"type": "response.created", "response": {"id": "r"}}]
    if item["type"] == "message":
        events.append({"type": "response.output_text.delta", "item_id": "msg_1", "output_index": 0, "delta": "FINISHED"})
    events += [{"type": "response.output_item.done", "output_index": 0, "item": item},
               {"type": "response.completed", "response": {"id": "r", "status": "completed", "output": [item],
                "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}}]
    body = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)
    self._send(200, "text/event-stream", body.encode())

H._responses = _responses

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
srv = http.server.ThreadingHTTPServer(("0.0.0.0", 443), H)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print("READY", flush=True)
srv.serve_forever()
