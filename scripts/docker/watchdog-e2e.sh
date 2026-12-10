#!/bin/bash
# Runs inside a NET_ADMIN container. $1 = denyout-cli. Checks the helper watchdog, the
# fail policy, restarts, and the IPv6 listener.
set -u
apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq iproute2 nftables ca-certificates procps util-linux passwd >/dev/null 2>&1
id -u owner >/dev/null 2>&1 || useradd -u 1000 -M -s /usr/sbin/nologin owner
BIN=$1
HB=/usr/lib/denyout/denyout-cli
fail=0
ok()  { echo "PASS: $*"; }
bad() { echo "FAIL: $*"; fail=1; }
has_table() { nft list tables 2>/dev/null | grep -q "inet denyout"; }
has_redirect() { nft list ruleset 2>/dev/null | grep -q "redirect"; }
STATE=/run/denyout-hostguard.state
state() { head -n1 $STATE 2>/dev/null; }
wait_state() { for i in $(seq 1 "$2"); do state | grep -Eq "$1" && return 0; sleep 1; done; return 1; }
wait_gone() { for i in $(seq 1 "$1"); do has_table || return 0; sleep 1; done; return 1; }
wait_table() { for i in $(seq 1 "$1"); do has_table && return 0; sleep 1; done; return 1; }
proxy_pid() { pgrep -f '[h]ostctl managed-proxy' | tail -1; }
fstatus() { $BIN hostctl fail-policy status 2>&1; }
as_owner() { setpriv --reuid=1000 --regid=1000 --clear-groups "$@"; }
stop_helper() { pkill -9 -f '[h]ostctl helper-serve'; sleep 0.5; rm -f /run/denyout-hostguard.sock; }
start_helper() { rm -f /run/denyout-hostguard.sock; "$@" $HB hostctl helper-serve >>/tmp/helper.log 2>&1 & for i in $(seq 1 50); do [ -S /run/denyout-hostguard.sock ] && break; sleep 0.1; done; sleep 1; }
# A proxy that cannot start: the helper keeps retrying and the watchdog takes over.
break_proxy() { mv $HB $HB.good; printf '#!/bin/sh\nexit 1\n' >$HB; chmod 755 $HB; kill -9 "$(proxy_pid)"; }
fix_proxy() { mv $HB.good $HB; }

$BIN hostctl apply --uid 1000 --no-elevate >/tmp/apply.txt 2>&1 || { cat /tmp/apply.txt; bad "apply"; }
has_table && ok "rules applied" || bad "rules not applied"
PORT=$(nft list ruleset | grep -o 'redirect to :[0-9]*' | head -1 | grep -o '[0-9]*$')
ss -ltn | grep -q "\[::1\]:$PORT" && ok "proxy also listens on [::1]:$PORT (IPv6 redirect target)" || bad "no IPv6 listener"
nft list ruleset | grep -q "ip6 daddr" && ok "ruleset has IPv6 redirect" || bad "no IPv6 redirect rule"

echo "== proxy cannot run: expect degrade (rules removed) within ~15s"
break_proxy
wait_gone 18 && ok "rules removed after proxy loss" || bad "rules still present with no proxy (orphan blackhole)"
wait_state '^degraded' 5 && ok "state=degraded" || bad "state not degraded: $(state)"

echo "== proxy can run again: the helper restarts it and re-applies the rules"
fix_proxy
wait_table 40 && ok "rules re-applied after recovery" || bad "rules not restored"
wait_state '^protected' 10 && ok "state=protected" || bad "state not protected: $(state)"
nft list ruleset | grep -q "redirect to :$PORT" && ok "same port" || bad "port changed"

echo "== fail policy: default is open"
fstatus | grep -q "policy=open" && ok "status: open" || bad "default status: $(fstatus)"

echo "== fail policy closed (set by the user): rules stay and block while the proxy is down"
as_owner $HB hostctl fail-policy closed | grep -q "policy=closed source=setting" && ok "set closed -> effective closed" || bad "set closed: $(fstatus)"
grep -q '"fail_closed": true' /var/lib/denyout/policy.json && ok "closed persisted in the policy" || bad "fail policy not persisted"
as_owner $HB hostctl fail-policy open >/dev/null 2>&1 && bad "user switched back to open without authorisation" || ok "user cannot switch back to open"
break_proxy
wait_state '^blocked' 18 && ok "state=blocked with no proxy (closed)" || bad "state not blocked: $(state)"
sleep 3
has_table && has_redirect && ok "closed: redirect kept, web traffic blocked" || bad "closed: rules were removed"

echo "== administrator switches closed -> open while the proxy is down"
$BIN hostctl fail-policy open | grep -q "policy=open source=setting" && ok "switched to open" || bad "switch to open"
wait_gone 14 && ok "open: rules removed within ~14s" || bad "open: rules still present"
wait_state '^degraded' 5 && ok "state=degraded" || bad "state not degraded: $(state)"

echo "== open -> closed while degraded: rules are put back at once"
$BIN hostctl fail-policy closed >/dev/null
wait_table 8 && ok "closed: rules restored (tightening)" || bad "rules not restored on tighten"
wait_state '^blocked' 8 && ok "state=blocked" || bad "state not blocked after tighten: $(state)"
fix_proxy
wait_state '^protected' 40 && ok "state=protected after recovery (closed)" || bad "state after recovery: $(state)"

echo "== environment of the service overrides the setting and is reported"
stop_helper; start_helper env DENYOUT_FAIL_POLICY=open
fstatus | grep -q "policy=open source=env:DENYOUT_FAIL_POLICY configured=closed" && ok "env open overrides persisted closed" || bad "env override status: $(fstatus)"
stop_helper; start_helper env DENYOUT_FAIL_POLICY=open DENYOUT_FAIL_CLOSED=1
fstatus | grep -q "policy=closed source=env:DENYOUT_FAIL_CLOSED" && ok "DENYOUT_FAIL_CLOSED=1 beats DENYOUT_FAIL_POLICY" || bad "legacy precedence: $(fstatus)"

echo "== helper crash (kill -9): rules stay, restart brings the proxy back with the same policy"
stop_helper
has_table && ok "rules survive helper crash" || bad "rules vanished"
sleep 1
[ -z "$(proxy_pid)" ] && ok "proxy ended with the helper" || bad "orphan proxy"
start_helper env
wait_state '^protected' 10 && ok "protection restored" || bad "no restore: $(state)"
[ -n "$(proxy_pid)" ] && ok "proxy running" || bad "no proxy"
fstatus | grep -q "policy=closed source=setting" && ok "closed kept across restart" || bad "policy lost: $(fstatus)"

echo "== reboot: no rules, protection was on -> restored"
stop_helper; nft flush ruleset; rm -f $STATE
start_helper env
wait_table 10 && ok "protection restored after reboot" || bad "not restored after reboot"

echo "== Protect Off: nothing comes back"
$HB hostctl remove --no-elevate --uid 1000 >/tmp/remove.txt 2>&1 || { cat /tmp/remove.txt; bad "remove failed"; }
has_table && bad "rules still present after remove" || ok "rules removed"
[ -e /var/lib/denyout/helper_state.json ] && bad "helper_state.json kept after Protect Off" || ok "persisted state cleared"
sleep 6
has_table && bad "watchdog re-applied rules after Protect Off" || ok "no resurrection after Protect Off"
stop_helper; start_helper env
has_table && bad "restart re-enabled protection" || ok "restart leaves protection off"

echo "== state left by an earlier release, rules gone -> must NOT re-apply"
stop_helper
printf '%s' '{"version":1,"spec":{"ProxyPort":18443,"UID":1000}}' >/var/lib/denyout/helper_state.json
start_helper env
sleep 1
has_table && bad "stale state re-enabled protection" || ok "stale state ignored"

echo "== audit trail survives helper restarts"
AT=$($HB hostctl audit-tail 200 2>&1)
echo "$AT" | grep -q ' remove .*uid=0' && ok "earlier remove still in the trail" || bad "trail lost across restarts: $AT"
[ "$(stat -c '%a %U' /var/lib/denyout/helper_audit.jsonl)" = "600 root" ] && ok "audit file 0600 root" || bad "audit file mode"

[ $fail = 0 ] && echo "watchdog-e2e: OK" || { echo "watchdog-e2e: FAILED"; tail -20 /tmp/helper.log; }
exit $fail
