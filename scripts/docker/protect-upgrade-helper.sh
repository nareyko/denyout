#!/bin/bash
# Runs inside a throwaway container (see ../protect-upgrade-docker-test.sh).
# Upgrade between two releases that both use the root helper (v0.4.21 and later): the
# helper, its policy, its CA and the allow list must carry over untouched.
#   OLD_TAG       published release installed first (downloaded by install.sh)
#   NEW_TAG       tag the current tree is packaged as (install.sh from a local directory)
#   UPGRADE_PATH=server   an administrator runs the release-notes command afterwards
#   UPGRADE_PATH=desktop  the desktop turns Protect on again as the user, with no password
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
HELPER_BIN=/usr/lib/denyout/denyout-cli
STATE=/run/denyout-hostguard.state
ALLOWED=https://www.iana.org    # added to the allow list before the upgrade
UNLISTED=https://example.org    # never allowed: blocked under "Agents only"
CANARY='https://www.iana.org/pixel.png?api_key=DENYOUT_CANARY_UPGRADE'
as_owner() { setpriv --reuid=1000 --regid=1000 --init-groups env HOME="$HOMEDIR" PATH="$BINDIR:/usr/bin:/bin" "$@"; }
status_of() { as_owner curl -s -o /dev/null -m 20 -w '%{http_code}' "$1"; }
intercepted() { as_owner curl -sv -o /dev/null -m 20 "$ALLOWED" 2>&1 | grep -qi 'issuer:.*DenyOut'; }
helpers() { pgrep -f '[h]ostctl helper-serve' | wc -l; }
proxy_pid() { pgrep -f '[h]ostctl managed-proxy' | tail -1; }
ca_fp() { openssl x509 -noout -fingerprint -sha256 -in "$1" 2>/dev/null; }
policy() { "$HELPER_BIN" hostctl policy show 2>/dev/null; }
sudo_on() { echo "$OWNER ALL=(ALL) NOPASSWD: ALL" >/etc/sudoers.d/test; }
sudo_off() { rm -f /etc/sudoers.d/test; }
wait_for() { for _ in $(seq 1 100); do "$@" >/dev/null 2>&1 && return 0; sleep 0.1; done; return 1; }

check "internet is reachable before Protect" test "$(status_of $ALLOWED)" = 200

echo "--- install $OLD_TAG, turn Protect on (Agents only) and allow one site"
install -m 644 /install.sh /tmp/install.sh
as_owner env DENYOUT_VERSION="$OLD_TAG" sh /tmp/install.sh --server </dev/null >/tmp/install-old.log 2>&1
check "installed $OLD_TAG" sh -c "$CLI version | grep -q '${OLD_TAG#v}'"
"$CLI" hostctl apply --uid 1000 --no-elevate --set profile=agent >/tmp/old-apply.log 2>&1 || bad "old: apply as administrator"
"$HELPER_BIN" hostctl policy allow="${ALLOWED#https://}" >/tmp/old-policy.log 2>&1 || bad "old: allow ${ALLOWED#https://}"
sleep 1
check "old: helper is $OLD_TAG" sh -c "$HELPER_BIN version | grep -q '${OLD_TAG#v}'"
check "old: state reports protected" grep -q '^protected' $STATE
check "old: traffic goes through the proxy" intercepted
check "old: allowed site loads" test "$(status_of $ALLOWED)" = 200
check "old: unlisted site is blocked" test "$(status_of $UNLISTED)" != 200
check "old: secret in a URL is denied" test "$(status_of "$CANARY")" = 403
old_policy=$(policy)
old_fp=$(ca_fp /var/lib/denyout/ca.crt)
old_key=$(sha256sum /var/lib/denyout/ca/ca.key 2>/dev/null | cut -d' ' -f1)
old_rules=$(nft list table inet denyout 2>/dev/null | grep -v counter)
old_helper_pid=$(pgrep -f '[h]ostctl helper-serve')
echo "     policy: $(echo "$old_policy" | tr -d ' \n')"
echo "     CA: ${old_fp:-none}"

echo "--- upgrade to $NEW_TAG with install.sh (the current tree, packaged as a release)"
mkdir -p /tmp/rel/pkg
install -m 755 /new/denyout-cli /tmp/rel/pkg/denyout-cli
tar -C /tmp/rel/pkg -czf "/tmp/rel/denyout-cli_${NEW_TAG#v}_linux_amd64.tar.gz" denyout-cli
(cd /tmp/rel && sha256sum "denyout-cli_${NEW_TAG#v}_linux_amd64.tar.gz" >SHA256SUMS)
chmod -R a+rX /tmp/rel
if as_owner env DENYOUT_VERSION="$NEW_TAG" DENYOUT_BASE_URL=file:///tmp/rel DENYOUT_VERIFY_SIG=skip \
  sh /tmp/install.sh --server </dev/null >/tmp/install-new.log 2>&1; then ok "install.sh upgrade"; else bad "install.sh upgrade"; fi
check "user binary is the current build" cmp -s /new/denyout-cli "$CLI"
refuse "installer did not think Protect was interrupted" grep -q 'upgrade stopped it' /tmp/install-new.log
# Nothing else has run yet: protection must not have had a gap.
check "right after the upgrade: still protected" grep -q '^protected' $STATE
check "right after the upgrade: traffic goes through the proxy" intercepted

if [ "$UPGRADE_PATH" = server ]; then
  check "release-notes command" "$CLI" hostctl apply --uid 1000 --no-elevate
else
  # The desktop turns Protect on at start; with the helper in place no password is asked.
  check "Protect on as the user, without a password" as_owner "$CLI" hostctl apply --uid 1000
fi
sleep 1
echo "     helper binary: $("$HELPER_BIN" version 2>&1 | head -1)  (pid $old_helper_pid -> $(pgrep -f '[h]ostctl helper-serve' | tr '\n' ' '))"
check "exactly one helper is running" test "$(helpers)" = 1
# On the desktop path the old helper stays until "Update" (protect-helper-update-docker-test.sh).
[ "$UPGRADE_PATH" != server ] || check "cron and SSH get the CA for Node" grep -qx 'NODE_EXTRA_CA_CERTS=/var/lib/denyout/ca.crt' /etc/environment
check "the helper speaks the current protocol" sh -c "$CLI hostctl caps | grep -q sep1"
check "proxy runs as denyout-proxy" test "$(ps -o user:32= -p "$(proxy_pid)" | tr -d ' ')" = denyout-proxy
check "proxy has no capabilities" grep -Eq '^CapEff:\s+0+$' "/proc/$(proxy_pid)/status"
check "state reports protected" grep -q '^protected' $STATE
refuse "state does not report degraded" grep -q '^degraded' $STATE
check "rules unchanged (same port, same exemption)" test "$(nft list table inet denyout | grep -v counter)" = "$old_rules"
check "policy preserved" test "$(policy)" = "$old_policy"
check "allowed site still listed" sh -c "$HELPER_BIN hostctl policy show | grep -q '\"${ALLOWED#https://}\"'"
check "CA preserved" test "$(ca_fp /var/lib/denyout/ca.crt)" = "$old_fp"
check "CA key preserved" test "$(sha256sum /var/lib/denyout/ca/ca.key | cut -d' ' -f1)" = "$old_key"
check "system trust store still has that CA" test "$(ca_fp /usr/local/share/ca-certificates/denyout.crt)" = "$old_fp"
check "CA key still private to root" test "$(stat -c '%U %a' /var/lib/denyout/ca)" = "root 700"
check "traffic goes through the proxy" intercepted
check "allowed site loads" test "$(status_of $ALLOWED)" = 200
check "unlisted site is still blocked" test "$(status_of $UNLISTED)" != 200
check "secret in a URL is still denied" test "$(status_of "$CANARY")" = 403
refuse "user cannot turn it off" as_owner "$CLI" hostctl remove --uid 1000
refuse "user cannot loosen the policy" as_owner "$CLI" hostctl policy profile=browse

sleep 8   # several watchdog ticks
check "state still reports protected" grep -q '^protected' $STATE
echo "     helper state: $(cat $STATE 2>/dev/null || echo none)"

echo "--- Protect off"
if [ "$UPGRADE_PATH" = server ]; then
  check "administrator turns Protect off" "$CLI" hostctl remove --no-elevate --uid 1000
else
  sudo_on
  check "user turns Protect off, elevating once" as_owner "$CLI" hostctl remove --uid 1000
  sudo_off
fi
refuse "rules gone" nft list table inet denyout
check "proxy stopped" wait_for sh -c '! pgrep -f "[h]ostctl managed-proxy"'
refuse "traffic no longer intercepted" intercepted
check "unlisted site loads directly" test "$(status_of $UNLISTED)" = 200
sleep 6
refuse "no resurrection after Off" nft list table inet denyout

echo "--- uninstall"
if [ "$UPGRADE_PATH" = server ]; then
  "$CLI" uninstall --yes >/tmp/uninstall.log 2>&1
else
  sudo_on
  as_owner "$CLI" uninstall --yes >/tmp/uninstall.log 2>&1
  sudo_off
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
refuse "uninstall takes the Node variable out of /etc/environment" grep -q NODE_EXTRA_CA_CERTS /etc/environment
check "HTTPS works afterwards" test "$(status_of $UNLISTED)" = 200

if [ "$fails" = 0 ]; then echo "protect-upgrade $OLD_TAG -> $NEW_TAG ($UPGRADE_PATH): OK"; else
  echo "protect-upgrade $OLD_TAG -> $NEW_TAG ($UPGRADE_PATH): $fails FAILED"
  for f in /tmp/install-old.log /tmp/old-apply.log /tmp/old-policy.log /tmp/install-new.log /tmp/uninstall.log; do echo "== $f"; tail -8 $f 2>/dev/null; done
  exit 1
fi
