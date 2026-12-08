#!/bin/sh
# Runs inside the client container. api.openai.com is allowed by the agent preset,
# api2.cursor.sh is allowed and TLS-passthrough, evil.example is not allowed.
# All three resolve to the mock, which has certificates from a "public" test CA.
fail=0
ok()  { echo "PASS $*"; }
bad() { echo "FAIL $*"; fail=1; }
cp /pki/ca.crt /usr/local/share/ca-certificates/test-public.crt && update-ca-certificates >/dev/null 2>&1
export HOME=/root; cd /root

echo "== baseline (no DenyOut): the test PKI works"
curl -sS -m 10 https://api2.cursor.sh/baseline | grep -q upstream-ok && ok "baseline curl" || bad "baseline curl"

printf 'apiVersion: denyout/v1\nkind: Config\nmode: enforce\npreset: agent\n' > agent.yaml
echo "== item 2: passthrough host (api2.cursor.sh) under run with the agent preset, per client"
for c in "curl -sS -m 10 https://api2.cursor.sh/curl" \
         "python3 -c 'import urllib.request as u;print(u.urlopen(\"https://api2.cursor.sh/python\",timeout=10).read())'" \
         "/opt/fh/bin/python -c 'import requests;print(requests.get(\"https://api2.cursor.sh/requests\",timeout=10).text)'" \
         "/opt/fh/bin/python -c 'import httpx;print(httpx.get(\"https://api2.cursor.sh/httpx\",timeout=10).text)'" \
         "git ls-remote https://api2.cursor.sh/repo.git" \
         "node -e 'fetch(\"https://api2.cursor.sh/node\").then(r=>r.text()).then(console.log,e=>{console.log(e.cause||e);process.exit(1)})'"; do
  out=$(denyout-cli run --config agent.yaml -- sh -c "$c" 2>&1)
  rc=$?
  echo "--- $(echo "$c" | cut -c1-45) rc=$rc"; echo "$out" | grep -v "^denyout: " | tail -4 | cut -c1-200
  if echo "$out" | grep -qiE "certificate|self.signed|SSL|VERIFY"; then bad "TLS trust broken: ${c%% *}"
  elif echo "$out" | grep -q "response 403\|403 Forbidden"; then bad "denied, TLS not tested: ${c%% *}"
  else ok "TLS trust: ${c%% *}"; fi
done

echo "== item 3: denied host, does the client obey the proxy?"
# NODE_TLS_REJECT_UNAUTHORIZED=0 stands in for a real public certificate (Node ignores the system store),
# so a direct connection is visible in the upstream log instead of dying in the handshake.
denyout-cli run -- curl -sS -m 10 https://evil.example/via-curl >/dev/null 2>&1
NODE_TLS_REJECT_UNAUTHORIZED=0 denyout-cli run -- node -e 'fetch("https://evil.example/via-node-fetch").then(r=>r.text()).then(console.log,e=>process.exit(1))' >/dev/null 2>&1
NODE_TLS_REJECT_UNAUTHORIZED=0 denyout-cli run -- node -e 'require("https").get("https://evil.example/via-node-https",r=>r.pipe(process.stdout)).on("error",()=>process.exit(1))' >/dev/null 2>&1

echo "== Freehand: one headless task through run (mock model on api.openai.com)"
OPENAI_API_KEY=sk-test-not-a-real-key timeout 90 denyout-cli run -- freehand -p "run the check" \
  --provider openai-chat --api-base https://api.openai.com/v1 --model mock >fh.out 2>fh.err
rc=$?
if [ $rc -eq 0 ] && grep -q FINISHED fh.out; then ok "freehand completed a tool-call round trip"; else bad "freehand rc=$rc"; tail -20 fh.err; fi
echo "== Freehand default provider (openai-responses: tries WebSocket, must fall back to HTTP)"
OPENAI_API_KEY=sk-test-not-a-real-key timeout 90 denyout-cli run -- freehand -p "run the check" --model mock >fh2.out 2>fh2.err
rc=$?
if [ $rc -eq 0 ] && grep -q FINISHED fh2.out; then ok "freehand default provider"; else bad "freehand default provider rc=$rc"; fi
grep -iE "websocket|falling back|error" fh2.err | head -5
agent() { # name, command...
  n=$1; shift
  timeout 120 denyout-cli run -- "$@" >$n.out 2>$n.err </dev/null
  rc=$?
  if [ $rc -eq 0 ] && grep -q FINISHED $n.out; then ok "$n completed a tool-call round trip"
  else bad "$n rc=$rc"; tail -8 $n.out $n.err | cut -c1-300; fi
}
echo "== Claude Code: one headless task through run (mock api.anthropic.com)"
ANTHROPIC_API_KEY=sk-ant-test-not-a-real-key agent claude claude -p "run the check" --allowedTools Bash
echo "== Codex: one headless task through run (mock api.openai.com)"
CODEX_API_KEY=sk-test-not-a-real-key OPENAI_API_KEY=sk-test-not-a-real-key \
  agent codex codex exec --skip-git-repo-check --dangerously-bypass-approvals-and-sandbox -m mock "run the check"
echo "== hosts denied during the agent runs"
find /root -name audit.jsonl -exec cat {} + | grep '"verdict":"deny"' | grep -o '"dest_host":"[^"]*"' | sort | uniq -c
exit $fail
