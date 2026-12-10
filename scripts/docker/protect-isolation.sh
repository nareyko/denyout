#!/bin/bash
# Runs inside a throwaway container as root; $1 = static denyout-cli under test.
set -u
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1
apt-get install -y -qq iproute2 nftables netcat-openbsd util-linux ca-certificates curl openssl procps libcap2-bin passwd >/dev/null 2>&1 ||
  { echo "FAIL: could not install test tools"; exit 1; }

fails=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }
check() { # description, command...
  local d=$1; shift
  if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi
}
refuse() { # description, command that must fail
  local d=$1; shift
  if "$@" >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi
}

useradd -u 1000 -m -s /bin/bash owner
install -d -o owner -g owner /home/owner/.local/bin
install -o owner -g owner -m 755 "$1" /home/owner/.local/bin/denyout-cli
CLI=/home/owner/.local/bin/denyout-cli
as_owner() { setpriv --reuid=1000 --regid=1000 --init-groups env HOME=/home/owner "$@"; }
SITE=https://example.com/
OTHER=https://www.iana.org/
status_of() { as_owner curl -s -o /dev/null -m 20 -w '%{http_code}' "$1"; }
issuer_of() { as_owner curl -sv -o /dev/null -m 20 "$1" 2>&1 | grep -i '^\*  issuer:'; }
proxy_pid() { pgrep -f 'hostctl managed-proxy' | tail -1; }
wait_for() { for _ in $(seq 1 100); do "$@" >/dev/null 2>&1 && return 0; sleep 0.1; done; return 1; }

check "internet is reachable before Protect" test "$(status_of $SITE)" = 200

echo "--- install"
"$CLI" hostctl apply --uid 1000 --no-elevate || bad "apply as administrator"
check "system user exists" id denyout-proxy
check "system user cannot log in" sh -c 'getent passwd denyout-proxy | grep -q nologin'
check "proxy process runs" proxy_pid
check "proxy runs as denyout-proxy" test "$(ps -o user:32= -p "$(proxy_pid)" | tr -d ' ')" = denyout-proxy
check "proxy has no capabilities" grep -Eq '^CapEff:\s+0+$' "/proc/$(proxy_pid)/status"
check "rules exempt only the proxy user" sh -c "nft list table inet denyout | grep -q 'skuid $(id -u denyout-proxy) return\|skuid \"denyout-proxy\" return'"
refuse "no packet-mark exemption" sh -c 'nft list table inet denyout | grep -q "meta mark"'
check "helper binary is a root-owned copy" test "$(stat -c '%U %a' /usr/lib/denyout/denyout-cli)" = "root 755"
refuse "no file capability on either binary" sh -c "getcap $CLI /usr/lib/denyout/denyout-cli | grep -q cap_"
check "policy file is private to root" test "$(stat -c '%U %a' /var/lib/denyout/policy.json 2>/dev/null || echo 'root 600')" = "root 600"
check "CA key directory is private to root" test "$(stat -c '%U %a' /var/lib/denyout/ca)" = "root 700"

echo "--- traffic"
check "owner's HTTPS goes through the proxy" sh -c "setpriv --reuid=1000 --regid=1000 --init-groups curl -sv -o /dev/null -m 20 $SITE 2>&1 | grep -i 'issuer:.*DenyOut'"
check "allowed site loads through the proxy" test "$(status_of $SITE)" = 200
check "plain HTTP loads through the proxy" test "$(status_of http://example.com/)" = 200
refuse "root is not redirected" sh -c "curl -sv -o /dev/null -m 20 $SITE 2>&1 | grep -qi 'issuer:.*DenyOut'"
check "proxy writes a log the owner can read" as_owner grep -q example.com /var/log/denyout/audit.jsonl

echo "--- what the protected user cannot do"
refuse "read the CA key" as_owner cat /var/lib/denyout/ca/ca.key
refuse "read the policy file" as_owner cat /var/lib/denyout/policy.json
refuse "write into the helper directory" as_owner touch /var/lib/denyout/x
refuse "replace the helper binary" as_owner sh -c 'echo x > /usr/lib/denyout/denyout-cli'
refuse "edit the proxy log" as_owner sh -c 'echo x >> /var/log/denyout/audit.jsonl'
refuse "kill the proxy" as_owner kill -9 "$(proxy_pid)"
refuse "read the proxy's memory" as_owner cat "/proc/$(proxy_pid)/environ"
send() { printf '%s\n' "$1" | as_owner timeout 40 nc -U -N /run/denyout-hostguard.sock | head -1; }
rules_before=$(nft list table inet denyout | grep -v counter)
until_ts=$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)
for req in 'remove 0 0 -' 'teardown 0 0 -' 'uninstall-helper 0 0 -' \
  'policy-set 0 0 allow=evil.example' "policy-set 0 0 allow-until=evil.example@$until_ts" \
  'policy-set 0 0 quic=allow' 'policy-set 0 0 private=allow' 'policy-set 0 0 feed:urlhaus-hosts=off' \
  'policy-set 0 0 tun=on' 'tun-start 0 0 real' 'vpn-egress-apply 0 0 wg0' 'vpn-egress-remove 0 0 -' \
  '{"verb":"remove","port":1}'; do
  r=$(send "$req")
  case "$r" in
    *"authorisation required"*) ok "refused: $req" ;;
    *) bad "not refused: $req -> $r" ;;
  esac
done
refuse "CLI remove without administrator rights" as_owner "$CLI" hostctl remove --uid 1000
refuse "CLI teardown without administrator rights" as_owner "$CLI" hostctl teardown --uid 1000
refuse "CLI helper-uninstall without administrator rights" as_owner "$CLI" hostctl helper-uninstall
refuse "CLI policy allow without administrator rights" as_owner "$CLI" hostctl policy allow=evil.example
check "rules unchanged after all of that" test "$(nft list table inet denyout | grep -v counter)" = "$rules_before"
check "still protected" sh -c "setpriv --reuid=1000 --regid=1000 --init-groups curl -sv -o /dev/null -m 20 $SITE 2>&1 | grep -i 'issuer:.*DenyOut'"
port=$(nft list table inet denyout | grep -o 'redirect to :[0-9]*' | head -1 | grep -o '[0-9]*$')
send "apply 9 0 -" >/dev/null
check "a request cannot move the redirect to another port" sh -c "nft list table inet denyout | grep -q 'redirect to :$port'"
refuse "no other redirect port appears" sh -c "nft list table inet denyout | grep 'redirect to' | grep -v ':$port\$'"
refuse "owner cannot take the proxy port" as_owner timeout 2 nc -l 127.0.0.1 "$port"

echo "--- the user may make protection stricter; loosening needs an administrator"
check "switch to Agents only without a password" as_owner "$CLI" hostctl policy profile=agent
sleep 1
check "unlisted site is now blocked" test "$(status_of $OTHER)" != 200
refuse "switch back without a password" as_owner "$CLI" hostctl policy profile=browse
check "administrator allows one site" /usr/lib/denyout/denyout-cli hostctl policy allow=www.iana.org
sleep 1
check "that site loads" test "$(status_of $OTHER)" = 200
check "port unchanged across policy changes" sh -c "nft list table inet denyout | grep -q 'redirect to :$port'"
check "user removes it again" as_owner "$CLI" hostctl policy unallow=www.iana.org
sleep 1
check "blocked again" test "$(status_of $OTHER)" != 200
check "set fail-closed without a password" as_owner "$CLI" hostctl fail-policy closed
refuse "set fail-open without a password" as_owner "$CLI" hostctl fail-policy open
check "temporary allow by the administrator" /usr/lib/denyout/denyout-cli hostctl policy "allow-until=www.iana.org@$(date -u -d '+20 seconds' +%Y-%m-%dT%H:%M:%SZ)"
sleep 1
check "allowed while it lasts" test "$(status_of $OTHER)" = 200
sleep 36
check "ends by itself, with no desktop running" test "$(status_of $OTHER)" != 200

echo "--- the proxy or the helper stops"
old=$(proxy_pid)
kill -9 "$old"
check "helper restarts a killed proxy" wait_for sh -c "p=\$(pgrep -f '[h]ostctl managed-proxy' | tail -1); [ -n \"\$p\" ] && [ \"\$p\" != $old ]"
sleep 1
/usr/lib/denyout/denyout-cli hostctl policy allow=example.com
sleep 1
check "traffic goes through the new proxy" test "$(status_of $SITE)" = 200
check "(through it, not around it)" sh -c "setpriv --reuid=1000 --regid=1000 --init-groups curl -sv -o /dev/null -m 20 $SITE 2>&1 | grep -i 'issuer:.*DenyOut'"
helper=$(pgrep -f 'hostctl helper-serve')
kill -TERM "$helper"
check "stopping the helper stops the proxy" wait_for sh -c '! pgrep -f "[h]ostctl managed-proxy"'
refuse "and removes the rules" nft list table inet denyout
/usr/lib/denyout/denyout-cli hostctl helper-serve >/tmp/helper.log 2>&1 &
check "a restarted helper (as after a reboot) restores protection" wait_for nft list table inet denyout
check "with the same port" sh -c "nft list table inet denyout | grep -q 'redirect to :$port'"
sleep 1
check "and the same policy" test "$(status_of $OTHER)" != 200
kill -9 "$(pgrep -f 'hostctl helper-serve')"
check "the proxy does not outlive a killed helper" wait_for sh -c '! pgrep -f "[h]ostctl managed-proxy"'
/usr/lib/denyout/denyout-cli hostctl helper-serve >/tmp/helper.log 2>&1 &
check "protection comes back" wait_for pgrep -f 'hostctl managed-proxy'
sleep 1

echo "--- off, on"
check "administrator turns protection off" /usr/lib/denyout/denyout-cli hostctl remove --no-elevate --uid 1000
refuse "rules gone" nft list table inet denyout
check "proxy stopped" wait_for sh -c '! pgrep -f "[h]ostctl managed-proxy"'
check "traffic direct" test "$(status_of $OTHER)" = 200
check "user turns it back on without a password" as_owner "$CLI" hostctl apply --uid 1000
sleep 1
check "protected again" test "$(status_of $OTHER)" != 200

echo "--- uninstall"
check "administrator teardown" /usr/lib/denyout/denyout-cli hostctl teardown --no-elevate --uid 1000
sleep 1
refuse "no rules" nft list table inet denyout
refuse "no helper" pgrep -f 'hostctl helper-serve'
refuse "no proxy" pgrep -f 'hostctl managed-proxy'
refuse "no system user" id denyout-proxy
refuse "no helper data" test -e /var/lib/denyout
refuse "no log directory" test -e /var/log/denyout
refuse "no installed binary" test -e /usr/lib/denyout
refuse "no system CA" test -e /usr/local/share/ca-certificates/denyout.crt
refuse "no polkit action" test -e /usr/share/polkit-1/actions/com.denyout.hostctl.policy
check "internet works" test "$(status_of $SITE)" = 200

echo
if [ "$fails" = 0 ]; then echo "protect-isolation: OK"; else echo "protect-isolation: $fails FAILED"; echo "--- helper log"; cat /tmp/helper.log 2>/dev/null | tail -20; exit 1; fi
