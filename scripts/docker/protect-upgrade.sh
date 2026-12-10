#!/bin/bash
# Runs inside a throwaway container (see ../protect-upgrade-docker-test.sh).
#   UPGRADE_PATH=server   an administrator runs the command from the release notes
#   UPGRADE_PATH=desktop  the user turns Protect on; it elevates once (sudo stands in
#                         for the password window)
set -u
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1
apt-get install -y -qq curl ca-certificates iproute2 nftables procps util-linux libcap2-bin sudo openssl >/dev/null 2>&1 ||
  { echo "FAIL: could not install test tools"; exit 1; }
fails=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
refuse() { local d=$1; shift; if "$@" >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi; }

getent passwd 1000 >/dev/null || useradd -u 1000 -m -s /bin/bash owner
OWNER=$(getent passwd 1000 | cut -d: -f1)
HOMEDIR=$(getent passwd 1000 | cut -d: -f6)
BINDIR=$HOMEDIR/.local/bin
CLI=$BINDIR/denyout-cli
CA=$HOMEDIR/.config/denyout/ca
as_owner() { setpriv --reuid=1000 --regid=1000 --init-groups env HOME="$HOMEDIR" PATH="$BINDIR:/usr/bin:/bin" "$@"; }
issuer_is_denyout() { as_owner curl -sv -o /dev/null -m 20 https://example.com/ 2>&1 | grep -qi 'issuer:.*DenyOut'; }
helpers() { pgrep -f '[h]ostctl helper-serve' | wc -l; }
PORT=18443

echo "--- install $OLD_TAG and turn Protect on"
install -m 644 /install.sh /tmp/install.sh
as_owner env DENYOUT_VERSION="$OLD_TAG" DENYOUT_NO_DESKTOP=1 sh /tmp/install.sh --server </dev/null >/tmp/install.log 2>&1
check "installed $OLD_TAG" sh -c "$CLI version | grep -q '${OLD_TAG#v}'"
"$CLI" hostctl helper-install --uid 1000 --no-elevate >/tmp/old-helper.log 2>&1
as_owner mkdir -p "$CA"
as_owner env DENYOUT_POLICY_PROFILE=browse "$CLI" hostctl proxyd --port $PORT --ca-dir "$CA" >/tmp/proxyd.log 2>&1 &
for _ in $(seq 1 80); do ss -ltn | grep -q ":$PORT" && break; sleep 0.1; done
# As the desktop does: through the helper, so that its watchdog follows the proxy.
as_owner "$CLI" hostctl apply --port $PORT --ca "$CA/ca.crt" --uid 1000 >/tmp/old-apply.log 2>&1
# The old release grants its proxy a file capability; apply again after the proxy
# restarts so that it runs with it, as on a real installation.
pkill -f '[h]ostctl proxyd'; sleep 0.5
as_owner env DENYOUT_POLICY_PROFILE=browse "$CLI" hostctl proxyd --port $PORT --ca-dir "$CA" >>/tmp/proxyd.log 2>&1 &
sleep 2
check "old: rules present" nft list table inet denyout
check "old: traffic goes through the proxy" issuer_is_denyout
old_cap=$(getcap "$CLI" /usr/lib/denyout/denyout-cli 2>/dev/null)
echo "     old file capabilities: ${old_cap:-none}"
old_fp=$(openssl x509 -noout -fingerprint -in "$CA/ca.crt" 2>/dev/null || true)

echo "--- upgrade"
pkill -f '[h]ostctl proxyd'   # what install.sh does
# The old helper notices and reports that. The new one must not keep showing it.
STATE=/run/denyout-hostguard.state
for _ in $(seq 1 30); do grep -q '^degraded' $STATE 2>/dev/null && break; sleep 1; done
check "old helper reports degraded once its proxy is stopped" grep -q '^degraded' $STATE
echo "     helper state: $(cat $STATE 2>/dev/null || echo none)"
install -o 1000 -g 1000 -m 755 /new/denyout-cli "$CLI.new" && mv "$CLI.new" "$CLI"
if [ "$UPGRADE_PATH" = server ]; then
  check "release-notes command" "$CLI" hostctl apply --uid 1000 --no-elevate
else
  echo "$OWNER ALL=(ALL) NOPASSWD: ALL" >/etc/sudoers.d/test
  check "Protect on, elevating once" as_owner "$CLI" hostctl apply --uid 1000
  rm /etc/sudoers.d/test
fi
sleep 1
check "exactly one helper is running" test "$(helpers)" = 1
check "it is the new one" sh -c "$CLI hostctl caps | grep -q sep1"
check "proxy runs as denyout-proxy" test "$(ps -o user:32= -p "$(pgrep -f '[h]ostctl managed-proxy')" | tr -d ' ')" = denyout-proxy
refuse "old proxy is gone" pgrep -f '[h]ostctl proxyd'
check "rules present" nft list table inet denyout
check "state reports protected" grep -q '^protected' $STATE
refuse "no packet-mark exemption left" sh -c 'nft list table inet denyout | grep -q "meta mark"'
refuse "old file capability removed" sh -c "getcap $CLI /usr/lib/denyout/denyout-cli /usr/local/bin/denyout-cli 2>/dev/null | grep -q cap_"
refuse "old approved-CA files removed" sh -c 'ls /var/lib/denyout/trusted_ca.*'
check "traffic goes through the new proxy" issuer_is_denyout
check "HTTPS works" test "$(as_owner curl -s -o /dev/null -m 20 -w '%{http_code}' https://example.com/)" = 200
new_fp=$(openssl x509 -noout -fingerprint -in /var/lib/denyout/ca.crt 2>/dev/null)
check "a new CA was created (the old key was readable by the user)" test -n "$new_fp" -a "$new_fp" != "$old_fp"
check "system trust store has the new CA" test "$(openssl x509 -noout -fingerprint -in /usr/local/share/ca-certificates/denyout.crt)" = "$new_fp"
refuse "user cannot turn it off" as_owner "$CLI" hostctl remove --uid 1000

sleep 8   # several watchdog ticks
check "state still reports protected" grep -q '^protected' $STATE
echo "     helper state: $(cat $STATE 2>/dev/null || echo none)"

echo "--- uninstall"
if [ "$UPGRADE_PATH" = server ]; then
  "$CLI" uninstall --yes >/tmp/uninstall.log 2>&1
else
  echo "$OWNER ALL=(ALL) NOPASSWD: ALL" >/etc/sudoers.d/test
  as_owner "$CLI" uninstall --yes >/tmp/uninstall.log 2>&1
  rm /etc/sudoers.d/test
fi
sleep 2
sed 's/^/     | /' /tmp/uninstall.log | grep -E 'OK|FAIL|warning' 
refuse "no rules" nft list table inet denyout
refuse "no helper" pgrep -f '[h]ostctl helper-serve'
refuse "no proxy" pgrep -f '[h]ostctl managed-proxy'
refuse "no system user" id denyout-proxy
refuse "no helper data" test -e /var/lib/denyout
refuse "no installed copy" test -e /usr/lib/denyout
refuse "no system CA" test -e /usr/local/share/ca-certificates/denyout.crt
check "HTTPS works afterwards" test "$(as_owner curl -s -o /dev/null -m 20 -w '%{http_code}' https://example.com/)" = 200

if [ "$fails" = 0 ]; then echo "protect-upgrade ($UPGRADE_PATH): OK"; else
  echo "protect-upgrade ($UPGRADE_PATH): $fails FAILED"
  for f in /tmp/install.log /tmp/old-helper.log /tmp/old-apply.log /tmp/proxyd.log /tmp/uninstall.log; do echo "== $f"; tail -8 $f 2>/dev/null; done
  exit 1
fi
