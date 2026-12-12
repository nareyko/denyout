#!/bin/bash
# Runs inside a throwaway container (see ../protect-helper-update-docker-test.sh).
# After an upgrade from OLD_TAG (v0.4.21 or later), the running helper is the old one
# (revision 0 before v0.5.1). The update must replace it with the current build with no
# moment where web traffic goes out unfiltered, and keep the policy, CA and allow list.
#   UPGRADE_PATH=desktop  the app's Update action (hostguard.UpdateHelper, run as the user
#                         by /work/update.test); first a stale CLI and a refused password,
#                         which must leave the old helper protecting
#   UPGRADE_PATH=server   `hostctl caps` prints the command; an administrator runs it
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
ALLOWED=https://www.iana.org
UNLISTED=https://example.org
CANARY='https://www.iana.org/pixel.png?api_key=DENYOUT_CANARY_UPGRADE'
as_owner() { setpriv --reuid=1000 --regid=1000 --init-groups env HOME="$HOMEDIR" PATH="$BINDIR:/usr/bin:/bin" "$@"; }
status_of() { as_owner curl -s -o /dev/null -m 20 -w '%{http_code}' "$1"; }
intercepted() { as_owner curl -sv -o /dev/null -m 20 "$ALLOWED" 2>&1 | grep -qi 'issuer:.*DenyOut'; }
helper_pid() { pgrep -f '[h]ostctl helper-serve'; }
ca_fp() { openssl x509 -noout -fingerprint -sha256 -in "$1" 2>/dev/null; }
policy() { "$HELPER_BIN" hostctl policy show 2>/dev/null; }
revision() { as_owner "$CLI" hostctl caps 2>/dev/null | grep -o 'rev[0-9]*' | head -1; }
sudo_on() { echo "$OWNER ALL=(ALL) NOPASSWD: ALL" >/etc/sudoers.d/test; }
sudo_off() { rm -f /etc/sudoers.d/test; }
wait_for() { for _ in $(seq 1 100); do "$@" >/dev/null 2>&1 && return 0; sleep 0.1; done; return 1; }
# An installer stuck in the hand-over (holds and re-arms the block) until killed.
start_guard() {
  DENYOUT_E2E_HANDOVER=1 DENYOUT_E2E_UID=1000 /work/update.test -test.run TestE2EHoldHandoverGuard -test.v >/tmp/guard.log 2>&1 &
  GPID=$!
  wait_for nft list table inet denyout_handover
}
# The app's Update button. PATH decides which denyout-cli it finds, as for the GUI.
app_update() { setpriv --reuid=1000 --regid=1000 --init-groups env HOME="$HOMEDIR" PATH="$1:/usr/bin:/bin" \
  DENYOUT_E2E_HELPER_UPDATE=1 DENYOUT_E2E_UID=1000 /work/update.test -test.run TestE2EUpdateHelper -test.v 2>&1 | grep update-result; }

# Probe the unlisted site as the owner until stopped; a 200 means traffic left unfiltered.
probe_start() {
  : >/tmp/probe.log
  ( while [ ! -e /tmp/probe.stop ]; do
      echo "$(date +%s.%N) $(as_owner curl -s -o /dev/null -m 3 -w '%{http_code}' "$UNLISTED") $(as_owner curl -s -o /dev/null -m 3 -w '%{http_code}' http://example.org)" >>/tmp/probe.log
      sleep 0.05
    done ) &
  PROBE=$!
}
probe_stop() { touch /tmp/probe.stop; wait "$PROBE"; rm -f /tmp/probe.stop; }
probe_leaks() { awk '$2 == "200" || $3 == "200"' /tmp/probe.log | wc -l; }

echo "--- install $OLD_TAG, turn Protect on (Agents only) and allow one site"
install -m 644 /install.sh /tmp/install.sh
as_owner env DENYOUT_VERSION="$OLD_TAG" sh /tmp/install.sh --server </dev/null >/tmp/install-old.log 2>&1
check "installed $OLD_TAG" sh -c "$CLI version | grep -q '${OLD_TAG#v}'"
cp "$CLI" /tmp/old-cli && chmod 755 /tmp/old-cli
# Revisions as tags ("rev1"); releases before v0.5.1 report none.
NEW_REV=$(/new/denyout-cli version --helper-revision)
mkdir -p /tmp/oldbin && cp "$CLI" /tmp/oldbin/denyout-cli && chmod -R a+rX /tmp/oldbin
"$CLI" hostctl apply --uid 1000 --no-elevate --set profile=agent >/tmp/old-apply.log 2>&1 || bad "old: apply as administrator"
OLD_REV=$(revision)
OLD_N=${OLD_REV#rev}; OLD_N=${OLD_N:-0}
"$HELPER_BIN" hostctl policy allow="${ALLOWED#https://}" >/tmp/old-policy.log 2>&1 || bad "old: allow ${ALLOWED#https://}"
sleep 1
check "old: unlisted site is blocked" test "$(status_of $UNLISTED)" != 200
old_policy=$(policy)
old_fp=$(ca_fp /var/lib/denyout/ca.crt)
old_key=$(sha256sum /var/lib/denyout/ca/ca.key 2>/dev/null | cut -d' ' -f1)
old_rules=$(nft list table inet denyout 2>/dev/null | grep -v counter)
old_bin=$(sha256sum $HELPER_BIN | cut -d' ' -f1)

echo "--- upgrade to $NEW_TAG with install.sh"
mkdir -p /tmp/rel/pkg
install -m 755 /new/denyout-cli /tmp/rel/pkg/denyout-cli
tar -C /tmp/rel/pkg -czf "/tmp/rel/denyout-cli_${NEW_TAG#v}_linux_amd64.tar.gz" denyout-cli
(cd /tmp/rel && sha256sum "denyout-cli_${NEW_TAG#v}_linux_amd64.tar.gz" >SHA256SUMS)
chmod -R a+rX /tmp/rel
as_owner env DENYOUT_VERSION="$NEW_TAG" DENYOUT_BASE_URL=file:///tmp/rel DENYOUT_VERIFY_SIG=skip \
  sh /tmp/install.sh --server </dev/null >/tmp/install-new.log 2>&1 || bad "install.sh upgrade"
check "user binary is the current build" cmp -s /new/denyout-cli "$CLI"
check "the upgrade left the old helper running (revision $OLD_N)" test "$(sha256sum $HELPER_BIN | cut -d' ' -f1)" = "$old_bin"
check "the new CLI has $NEW_REV" test "$(as_owner "$CLI" version --helper-revision)" = "$NEW_REV"
check "the old helper still reports revision $OLD_N" test "$(revision)" = "$OLD_REV"
as_owner "$CLI" hostctl caps >/tmp/caps.out 2>/tmp/caps.err
check "caps notes the outdated helper" grep -q "The protection service is out of date (revision $OLD_N, this version needs ${NEW_REV#rev})" /tmp/caps.err
check "caps prints the update command" grep -q "sudo \"$CLI\" hostctl helper-install --uid 1000 --no-elevate" /tmp/caps.err
sed 's/^/     | /' /tmp/caps.err
old_pid=$(helper_pid)

if [ "$UPGRADE_PATH" = desktop ]; then
  echo "--- the app finds only an old denyout-cli: refused before any password"
  sudo_on
  out=$(app_update /tmp/oldbin); echo "     $out"
  check "stale CLI refused" sh -c "echo '$out' | grep -q 'not newer than the running protection service'"
  check "helper untouched" test "$(helper_pid)" = "$old_pid"
  sudo_off

  echo "--- password refused: the old helper keeps protecting"
  probe_start
  out=$(app_update "$BINDIR"); echo "     $out"
  sleep 1
  probe_stop
  check "update reports not authorised" sh -c "echo '$out' | grep -q 'not authorised'"
  check "same helper process" test "$(helper_pid)" = "$old_pid"
  check "installed copy unchanged" test "$(sha256sum $HELPER_BIN | cut -d' ' -f1)" = "$old_bin"
  check "still revision $OLD_N (notice stays)" test "$(revision)" = "$OLD_REV"
  check "still protected" grep -q '^protected' $STATE
  check "unlisted site still blocked" test "$(status_of $UNLISTED)" != 200
  check "no unfiltered request ($(wc -l </tmp/probe.log) probes)" test "$(probe_leaks)" = 0
fi

echo "--- update ($UPGRADE_PATH)"
probe_start
sleep 0.5
if [ "$UPGRADE_PATH" = desktop ]; then
  sudo_on
  out=$(app_update "$BINDIR"); echo "     $out"
  sudo_off
  check "update succeeded" sh -c "echo '$out' | grep -q 'updated=true err=<nil>'"
else
  cmd=$(grep -o 'sudo ".*' /tmp/caps.err | sed 's/^sudo //')
  echo "     running: $cmd"
  check "administrator runs the printed command" sh -c "$cmd"
fi
sleep 2
probe_stop
echo "     probes during the update: $(wc -l </tmp/probe.log), codes: $(awk '{print $2"/"$3}' /tmp/probe.log | sort | uniq -c | tr '\n' ' ')"
check "no unfiltered request during the update" test "$(probe_leaks)" = 0
check "hand-over block removed" sh -c '! nft list table inet denyout_handover'
check "helper reports $NEW_REV" test "$(revision)" = "$NEW_REV"
check "installed copy is the current build" cmp -s /new/denyout-cli $HELPER_BIN
check "cron and SSH get the CA for Node" grep -qx 'NODE_EXTRA_CA_CERTS=/var/lib/denyout/ca.crt' /etc/environment
check "installed copy is root-owned, not writable by others" test "$(stat -c '%U %a' $HELPER_BIN)" = "root 755"
check "a new helper process" test "$(helper_pid)" != "$old_pid"
check "exactly one helper" test "$(helper_pid | wc -l)" = 1
as_owner "$CLI" hostctl caps >/dev/null 2>/tmp/caps2.err
check "caps no longer notes an update" test ! -s /tmp/caps2.err
check "state reports protected" grep -q '^protected' $STATE
check "rules unchanged" test "$(nft list table inet denyout | grep -v counter)" = "$old_rules"
check "policy preserved" test "$(policy)" = "$old_policy"
check "CA preserved" test "$(ca_fp /var/lib/denyout/ca.crt)" = "$old_fp"
check "CA key preserved" test "$(sha256sum /var/lib/denyout/ca/ca.key | cut -d' ' -f1)" = "$old_key"
check "traffic goes through the proxy" intercepted
check "allowed site loads" test "$(status_of $ALLOWED)" = 200
check "unlisted site is blocked" test "$(status_of $UNLISTED)" != 200
check "secret in a URL is denied" test "$(status_of "$CANARY")" = 403

if [ "$UPGRADE_PATH" = desktop ]; then
  echo "--- second click: nothing to do, no password"
  out=$(app_update "$BINDIR"); echo "     $out"
  check "no-op without elevation" sh -c "echo '$out' | grep -q 'updated=false err=<nil>'"
fi

echo "--- an older app against the new helper"
check "old CLI reads caps" sh -c "setpriv --reuid=1000 --regid=1000 --init-groups /tmp/old-cli hostctl caps | grep -q 'sep1.*$NEW_REV'"
check "old CLI turns Protect on without a password" setpriv --reuid=1000 --regid=1000 --init-groups env HOME="$HOMEDIR" /tmp/old-cli hostctl apply --uid 1000
check "old CLI reads the policy" sh -c "setpriv --reuid=1000 --regid=1000 --init-groups env HOME=$HOMEDIR /tmp/old-cli hostctl policy show | grep -q '${ALLOWED#https://}'"
echo "--- an installer killed while it holds the hand-over block"
start_guard
kill -9 "$GPID"; wait "$GPID" 2>/dev/null
check "Protect Off as administrator" "$CLI" hostctl remove --no-elevate --uid 1000
refuse "Protect Off removed the block" nft list table inet denyout_handover
check "unlisted site loads after Off" test "$(status_of $UNLISTED)" = 200
start_guard
check "the block holds while the installer runs" test "$(status_of $UNLISTED)" != 200
sleep 7   # past one re-arm
check "still held after a re-arm" test "$(status_of $UNLISTED)" != 200
kill -9 "$GPID"; wait "$GPID" 2>/dev/null
t0=$(date +%s); freed=no
while [ $(( $(date +%s) - t0 )) -lt 45 ]; do
  if [ "$(status_of $UNLISTED)" = 200 ]; then freed=yes; break; fi
  sleep 1
done
echo "     block cleared $(( $(date +%s) - t0 ))s after the installer was killed"
check "a killed installer leaves no permanent block" test $freed = yes
start_guard
kill -9 "$GPID"; wait "$GPID" 2>/dev/null
"$CLI" uninstall --yes >/tmp/uninstall.log 2>&1
refuse "uninstall removed the block" nft list table inet denyout_handover
refuse "uninstall removed the helper" pgrep -f '[h]ostctl helper-serve'

if [ "$fails" = 0 ]; then echo "protect-helper-update $OLD_TAG -> $NEW_TAG ($UPGRADE_PATH): OK"; else
  echo "protect-helper-update $OLD_TAG -> $NEW_TAG ($UPGRADE_PATH): $fails FAILED"
  for f in /tmp/install-old.log /tmp/old-apply.log /tmp/install-new.log /tmp/caps.err; do echo "== $f"; tail -8 $f 2>/dev/null; done
  exit 1
fi
