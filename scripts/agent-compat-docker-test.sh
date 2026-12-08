#!/bin/sh
# Agent compatibility in Docker: hermetic (internal network, mock upstream, no API keys,
# never touches the host network). Covers TLS trust on passthrough hosts, proxy bypass
# by Node, and headless Freehand, Claude Code and Codex runs. Usage: sh scripts/agent-compat-docker-test.sh [denyout-cli]
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d); NET=denyout-compat-$$; IMG=denyout-compat
trap 'docker rm -f $NET-mock >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; rm -rf "$TMP"' EXIT
if [ $# -ge 1 ]; then cp "$1" "$TMP/denyout-cli"; else (cd "$ROOT" && CGO_ENABLED=0 go build -o "$TMP/denyout-cli" ./cmd/denyout-cli); fi
docker build -q -t $IMG - >/dev/null <<'D'
FROM node:24-bookworm-slim
RUN apt-get update -qq && apt-get install -y -qq python3 python3-venv curl git ca-certificates openssl >/dev/null
RUN python3 -m venv /opt/fh && /opt/fh/bin/pip install -q freehand-ai==0.1.3 requests==2.34.2 httpx==0.29.0
RUN npm install -g --silent @anthropic-ai/claude-code@2.1.337 @openai/codex@0.174.0 >/dev/null
ENV PATH=/opt/fh/bin:$PATH
D
mkdir "$TMP/pki"
( cd "$TMP/pki"
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=test-public-ca -keyout ca.key -out ca.crt 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj /CN=mock -keyout srv.key -out srv.csr 2>/dev/null
  echo "subjectAltName=DNS:api.openai.com,DNS:api2.cursor.sh,DNS:evil.example,DNS:api.anthropic.com" > ext
  openssl x509 -req -in srv.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile ext -out srv.crt 2>/dev/null )
# A public-looking subnet on an --internal network: not a private/unsafe IP for the policy, no real egress.
docker network create --internal --subnet 11.77.0.0/24 $NET >/dev/null
docker run -d --name $NET-mock --network $NET --ip 11.77.0.10 -v "$TMP/pki:/pki:ro" \
  -v "$ROOT/scripts/docker/agent-compat-mock.py:/mock.py:ro" $IMG python3 /mock.py /pki/srv.crt /pki/srv.key >/dev/null
sleep 2
rc=0
docker run --rm --network $NET --add-host api.openai.com:11.77.0.10 --add-host api2.cursor.sh:11.77.0.10 \
  --add-host evil.example:11.77.0.10 --add-host api.anthropic.com:11.77.0.10 -v "$TMP/pki:/pki:ro" -v "$TMP/denyout-cli:/usr/local/bin/denyout-cli:ro" \
  -v "$ROOT/scripts/docker/agent-compat-test.sh:/test.sh:ro" $IMG sh /test.sh || rc=1
LOG=$(docker logs $NET-mock 2>&1)
echo "== what reached the upstream"; printf '%s\n' "$LOG" | grep -E "^(HIT|TOOL_OUTPUT|TOOLS)" | cut -c1-200
for p in via-curl via-node-fetch via-node-https; do
  if printf '%s\n' "$LOG" | grep -q "evil.example/$p"; then echo "FAIL denied host reached upstream: $p"; rc=1; else echo "PASS blocked: $p"; fi
done
if printf '%s\n' "$LOG" | grep -q "evil.example/from-agent-tool"; then echo "FAIL denied host reached from an agent's shell tool"; rc=1; else echo "PASS blocked: agent shell tools"; fi
# Freehand (x2), Claude Code and Codex must each have run the command and been refused.
n=$(printf '%s\n' "$LOG" | grep '^TOOL_OUTPUT' | grep -c 'response 403')
if [ "$n" -ge 4 ]; then echo "PASS agent tool commands got 403 ($n)"; else echo "FAIL only $n agent tool commands show 403"; rc=1; fi
[ $rc -eq 0 ] && echo "agent-compat: OK" || echo "agent-compat: FAILED"
exit $rc
