# Fake upstream for agent-compat tests: HTTPS for several host names, logs every request.
# Speaks just enough OpenAI chat-completions, OpenAI responses and Anthropic messages SSE
# to make an agent run one shell command that tries a denied host.
import http.server, json, ssl, sys

CMD = "curl -sS -m 10 https://evil.example/from-agent-tool; echo rc=$?"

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
        if self.path.split("?")[0].endswith("/messages"):
            return self._messages(req)
        if self.path.endswith("/messages/count_tokens?beta=true"):
            return self._send(200, "application/json", b'{"input_tokens":1}')
        if self.path.endswith("/responses"):
            return self._responses(req)
        done = any(m.get("role") == "tool" for m in req.get("messages", []))
        if done:
            out = [m.get("content") for m in req["messages"] if m.get("role") == "tool"]
            print("TOOL_OUTPUT " + json.dumps(out), flush=True)
            delta, finish = {"role": "assistant", "content": "FINISHED"}, "stop"
        else:
            cmd = CMD
            delta = {"role": "assistant", "tool_calls": [{"index": 0, "id": "call_1", "type": "function",
                     "function": {"name": "bash", "arguments": json.dumps({"command": cmd})}}]}
            finish = "tool_calls"
        chunks = [{"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
                  {"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {}, "finish_reason": finish}]}]
        body = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"
        self._send(200, "text/event-stream", body.encode())

def _responses(self, req):
    outs = [i.get("output") for i in req.get("input", []) if i.get("type") == "function_call_output"]
    if outs:
        print("TOOL_OUTPUT " + json.dumps(outs), flush=True)
        item = {"type": "message", "id": "msg_1", "role": "assistant", "status": "completed",
                "content": [{"type": "output_text", "text": "FINISHED", "annotations": []}]}
    else:
        names = [t.get("name") or t.get("type") for t in req.get("tools", [])]
        print("TOOLS " + json.dumps(names), flush=True)
        name = next((n for n in ("bash", "exec_command", "shell_command", "shell") if n in names), "bash")
        args = {"exec_command": {"cmd": CMD}, "shell": {"command": ["bash", "-lc", CMD]}}.get(name, {"command": CMD})
        item = {"type": "function_call", "id": "fc_1", "call_id": "call_1", "name": name, "status": "completed",
                "arguments": json.dumps(args)}
    events = [{"type": "response.created", "response": {"id": "r"}}]
    if item["type"] == "message":
        events.append({"type": "response.output_text.delta", "item_id": "msg_1", "output_index": 0, "delta": "FINISHED"})
    events += [{"type": "response.output_item.done", "output_index": 0, "item": item},
               {"type": "response.completed", "response": {"id": "r", "status": "completed", "output": [item],
                "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}}]
    body = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)
    self._send(200, "text/event-stream", body.encode())

H._responses = _responses

def _messages(self, req):
    outs = [b.get("content") for m in req.get("messages", []) if isinstance(m.get("content"), list)
            for b in m["content"] if b.get("type") == "tool_result"]
    names = [t.get("name") for t in req.get("tools", [])]
    use_tool = "Bash" in names and not outs
    if outs:
        print("TOOL_OUTPUT " + json.dumps(outs), flush=True)
    start = {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {}} if use_tool else {"type": "text", "text": ""}
    delta = ({"type": "input_json_delta", "partial_json": json.dumps({"command": CMD})} if use_tool
             else {"type": "text_delta", "text": "FINISHED"})
    msg = {"id": "msg_1", "type": "message", "role": "assistant", "model": req.get("model"), "content": [],
           "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}}
    events = [{"type": "message_start", "message": msg},
              {"type": "content_block_start", "index": 0, "content_block": start},
              {"type": "content_block_delta", "index": 0, "delta": delta},
              {"type": "content_block_stop", "index": 0},
              {"type": "message_delta", "delta": {"stop_reason": "tool_use" if use_tool else "end_turn", "stop_sequence": None},
               "usage": {"output_tokens": 1}},
              {"type": "message_stop"}]
    body = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)
    self._send(200, "text/event-stream", body.encode())

H._messages = _messages

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
srv = http.server.ThreadingHTTPServer(("0.0.0.0", 443), H)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print("READY", flush=True)
srv.serve_forever()
