# Changelog

## Unreleased

- Fixed: the desktop app no longer crashes on exit, or when the desktop session ends before it does (Linux).
- Fixed: a damaged settings file no longer resets your settings without a word. DenyOut uses the last saved copy, keeps the damaged file next to it as `desktop.json.damaged`, and says so in Problems.

## 0.5.3 - Certificate trust stays put; allow controls say what they do (2026-12-12)

**Node tools such as Claude Code keep trusting DenyOut when Protect is switched off and on, DenyOut tells you when a program refuses its certificate, and the Allow controls now do what they say.** On Linux with Protect on, update the protection service after upgrading.

### Upgrade (Linux with Protect on)

The upgrade does not replace the protection service (revision 3), and the certificate features are in it.

- **Desktop:** open Problems and click **Update** under "Protection service needs an update". Your password is asked once.
- **Server and CLI:** run once:

  ```sh
  sudo "$(command -v denyout-cli)" hostctl helper-install --uid "$(id -u)" --no-elevate
  ```

### Certificates

- Changed: `NODE_EXTRA_CA_CERTS` is set at the first Protect On and stays until you uninstall, so Claude Code and other Node tools no longer fail after Protect is switched off and on. Node therefore keeps trusting the DenyOut certificate while Protect is off. On Linux it is also written to `/etc/environment`, for cron and SSH, unless you set the variable yourself.
- New: after Protect On, DenyOut names running programs that started before its certificate was installed, so you can restart them.
- New: when a program keeps refusing the certificate for a site, DenyOut tells you. You can choose **Do not inspect** for that site (asks for your password). Nothing sent to such a site is scanned. DenyOut never does this on its own.

### Desktop app

- Fixed: History and Home kept offering **Allow this site** for a site that was already allowed. They now show **Allowed**, **Allowed until HH:MM** or the agent's equivalent, with **Remove** beside it. An agent's block counts as allowed only if that agent has the site: the computer-wide list does not reach agents.
- Changed: in the History drawer, **Always for this site** is now **Allow this site**, as everywhere else. For an agent's block **Allow once** is now **Allow for this run**, shown only while the agent runs. A silenced block shows **Silenced** with **Remove**. In Settings every entry is removed with **Remove**.
- Fixed: allowing or removing the same site twice could restart protection and ask for your password again, and applying a pack that added nothing restarted a running agent.
- Fixed: **Allow once** said it had allowed the site when nothing had changed (agent not running, or password prompt cancelled).
- Fixed: a block still waiting for an answer is no longer asked about after you allow the site.
- Fixed: the app said allowing a site does not release a secret block, while it does. It now says that an allowed site is no longer checked for secrets (canary values are still blocked), and every confirmation of **Allow this site** says so.
- Fixed: Allow buttons were offered on blocks an allow cannot release (canary, deny list, address guards). A bulk allow skips those rows.
- Fixed: **Undo** in the tray's "What was blocked" list allowed the site. It is now **Remove allow** and takes the allow back.
- Fixed: **Allow this site** on an agent's secret block stopped working when the agent restarted, and did nothing for a site already on the agent's list.

## 0.5.2 - Fewer false blocks under Protect computer (2026-12-12)

**Ordinary browsing under Protect computer is no longer blocked as a leak, WebSockets work in Browse, and Claude Code and other Node tools can trust DenyOut.** Read the WebSocket note below before you rely on Browse. On Linux with Protect on, update the protection service after upgrading.

### Upgrade (Linux with Protect on)

The upgrade does not replace the protection service, and the blocking and WebSocket fixes are in it.

- **Desktop:** open Problems and click **Update** under "Protection service needs an update". Your password is asked once.
- **Server and CLI:** run once:

  ```sh
  sudo "$(command -v denyout-cli)" hostctl helper-install --uid "$(id -u)" --no-elevate
  ```

### Safe desktop (Browse)

- **Fixed: sign-in and session traffic of sites you use was blocked.** DenyOut now ignores some token shapes in Browse only: a JWT in the `Cookie` header; claude.ai's own session cookie on `claude.ai`; a JWT sent to a sign-in address of the same site as the page; and a few known browser and site services (Chrome sync, the Intercom messenger, the Cloudflare check). **This relaxes a rule:** whoever sends a request chooses its address and `Origin`, so a malicious program can pass a JWT this way. Agent mode is unchanged.
- **Changed: WebSockets work.** The opening request is checked. **The messages sent after it are not inspected:** any program on your computer can send data, including secrets, through a WebSocket to any host Browse allows. Agent mode still refuses WebSockets.

### Desktop app

- **Changed (Linux):** allowing several sites at once asks for your password once, not once per site. Allowing a site no longer restarts protection, and cancelling the password prompt leaves the site blocked and your settings unchanged.
- Changed: Your setup shows where you stand and folds the longer explanation away.
- Fixed: dialogs taller than the window (Your setup, Jump to, New agent) ran off both edges with their buttons out of reach. Dialogs now fit the window and scroll, with the buttons kept in view.
- Fixed: on first run, choosing Protect computer closed the chooser instead of showing what it changes and asking you to confirm.

### Linux Protect

- **New: Node tools and Claude Code work under Protect computer.** DenyOut sets `NODE_EXTRA_CA_CERTS` for your account while Protect is on and removes it when it is off; a value you set yourself is left alone. Log out and back in after turning Protect on for the first time.
- The protection service is now revision 2.

### Install and update

- Fixed (Linux, macOS): installing or updating DenyOut could close unrelated programs. Any process with a file or folder named `denyout` among its arguments (an editor, a shell, a git command) was taken for an old copy of DenyOut and ended. Only DenyOut's own programs are stopped now.

## 0.5.1 - New design and protection service updates (2026-12-12)

**New look, and a safe way to update the Linux protection service.** Settings are unchanged. Includes a security update of dependencies: on Linux with Protect on, the app tells you that the protection service is out of date and updates it when you click Update (below).

### Desktop app

- **New design across the app:** a navy side navigation with the new logo, light cards on a light grey field, status shown as tinted pills, one set of button styles (green to act, blue outline to see more, red outline to stop or remove), and a dismissible tip banner.
- **History and My agents:** the reason in History and the agent status in My agents are shown as small status chips.
- **Tray pages** (the tray window and the allow page) use the same design.
- **New logo and icons:** the app icon, the tray icons and the logo files are redrawn from the new mark.
- **DM Sans is bundled with the app.** No font is downloaded, so the design works offline. The font is under the SIL Open Font License 1.1; see `NOTICE`.

### CLI

- **The `denyout-cli gui` page** uses the new design, logo and bundled font.

### Icons

- The Windows app and CLI files have the new icon, and so do the Linux autostart entry and notifications.

### Dependencies

- **Security: Go 1.27.5 and golang.org/x/net 0.64.0 fix GO-2026-7052 in HTTP/2, reachable from the proxy.**
- **Linux with Protect on:** the upgrade does not replace the protection service, so the running proxy keeps the old libraries until the service is updated (see Linux Protect).

### Linux Protect

- **New: the app tells you when the protection service is out of date.** Problems shows "Protection service needs an update" with an Update button, and the Problems item gets a dot. Your password is asked only when you click Update. Protection stays on during the update: web traffic is blocked for a moment while the service restarts, and your settings, certificate and allowed sites stay the same. If you cancel, the current service keeps running and the notice stays.
- **Server and CLI:** `denyout-cli hostctl caps` says when the service is out of date and prints the command to update it. Run it once after upgrading; your settings stay:

  ```sh
  sudo "$(command -v denyout-cli)" hostctl helper-install --uid "$(id -u)" --no-elevate
  ```

  `hostctl apply --uid "$(id -u)" --no-elevate` also updates it, and turns Protect on.
- The service reports its revision in `hostctl caps` (`rev1`). This version does not replace a newer service, and does not reinstall the service from its own copy or from a `denyout-cli` that is not newer. Older apps (0.4.21 and earlier) do not check this and can still replace a newer service with their own.
- **Fixed: web traffic could go out unfiltered for a moment while the service was reinstalled.** The installer now keeps it blocked until the new service has restored protection. The block clears itself about 30 seconds after the installer stops; see [known issues](docs/known-issues.md) to clear it at once.


## 0.4.21 - Security release: Linux protection runs as its own user (2026-12-10)

**Security release. All users should upgrade.** The helper issues affect v0.4.0 to v0.4.19. On Linux, upgrading the binary is not enough: the old helper keeps running until it is reinstalled.

- **Desktop (Linux):** upgrade, then turn Protect on again. DenyOut asks for your password once and reinstalls the helper. If you have allowed sites, it shows them first so you can confirm them.
- **Server (Linux):** upgrade, then run this once. The helper now starts the proxy itself, so stop starting `hostctl proxyd` (remove it from your own units or scripts). A CA of your own is no longer used: the helper creates a new one and adds it to the system trust store.

  ```sh
  sudo "$(command -v denyout-cli)" hostctl apply --uid "$(id -u)" --no-elevate --set profile=agent
  ```

  `--set profile=agent` (Agents only: only listed sites) is what `hostctl proxyd` enforced by default. Leave it out if you ran proxyd with `DENYOUT_POLICY_PROFILE=browse`: without it a new installation uses Safe desktop, which allows far more. Other settings you used to pass to the proxy are policy changes too: add `--set allow=api.example.com` once for each site in `DENYOUT_ALWAYS_ALLOW`.
- **Check:** `denyout-cli hostctl caps` lists `sep1` when the new helper is running.

### Linux Protect

- **Security: fixed privilege issues in the Linux root helper and its installation.**
- **Security: the filtering proxy runs as a dedicated system user, `denyout-proxy`.** The policy and the certificate authority key are stored where your user account cannot change or read them, and the firewall rules exempt only that user. The `denyout-cli` binary no longer gets a file capability.
- **Changed: making protection weaker needs an administrator password.** That includes turning Protect off or pausing it, quitting DenyOut while it is on, allowing a blocked site (also temporarily), switching from Agents only to Safe desktop, allowing QUIC, switching a threat list off, "keep the internet working" when the proxy stops, and uninstalling. Making it stricter, and turning it on, do not.
- **Changed: protection stays on without the app.** The helper runs the proxy, restores protection after a reboot, and ends temporary allows on time.
- **Changed: the proxy log is `/var/log/denyout/audit.jsonl`.** The desktop copies it into your History.
- New: `denyout-cli hostctl policy` shows or changes what is enforced.
- Fixed: with Protect on, Firefox and Chromium installed as snaps (the Ubuntu default) rejected every HTTPS site. DenyOut now adds its certificate to the browser stores of snap, Flatpak and regular packages, including profiles created later, and removes it when Protect is turned off or DenyOut is uninstalled. This needs `certutil`: the installer offers to install it, and otherwise turning Protect on installs it with the administrator password (apt, dnf, pacman, zypper). Restart a browser that was already open if it still shows a certificate error.
- Fixed: after an upgrade, the app could keep reporting "Protection is degraded" although the new helper was filtering.
- Fixed: confirmation dialogs no longer say that no password is needed right before one is asked.

### All platforms

- **Security: dialog and elevation scripts receive text as data, not as part of the script.**
- **Security: cloud settings sync asks locally before it reduces protection.**
- **Security: the tray's local control endpoint requires a per-run token.**
- **Security: tightened URL secret scanning.**

macOS and Windows keep the previous design for Protect: the proxy runs under your account, so programs running as you can change its settings.

## 0.4.19 - Scanner and port 80 hardening (2026-12-09)

- **Security: the body scanner no longer skips bodies by `Content-Type`.** A secret sent as `image/png`, `application/zip` and similar types was not scanned. Every request body is scanned now (first `body_scan_max_bytes`, as before).
- **Security: stacked `Content-Encoding` (`gzip, identity`) is decoded for the scan.** `br` and `zstd` are still scanned as raw bytes only (see known issues).
- **Fixed (Protect, port 80): the transparent HTTP path had no idle limits, no `Expect: 100-continue` handling, and passed redirects to denied hosts through.** It now uses the same idle limits as HTTPS, answers `100 Continue` itself, and strips a `Location` that points at a denied host.
- **Fixed: `::` was reachable with `allow_private`.** Unspecified addresses are always refused.
- **Fixed: the per-host rate-limit table no longer grows without bound** in very long sessions.
- **CI: `actions/checkout` and `actions/setup-go` pinned by commit in `ci.yml` and `soak.yml`.**

## 0.4.18 - Review fixes: helper CA symlink, CONNECT early bytes, install signature policy (2026-12-09)

- **Security: the root helper no longer creates files in an owner-chosen directory.** When Protect started the TUN/MITM path it called `LoadOrCreatePersistentCA` as root, so a `ca.crt` symlink planted by any process of the owner made the helper overwrite an arbitrary file with a fresh certificate. It now only loads an existing CA and refuses symlinks (`LoadPersistentCA`). Found in code review; affects releases with the helper (v0.4.12 and later).
- **Fixed: `CONNECT` lost bytes the client sent before reading the 200.** A ClientHello pipelined behind `CONNECT` stayed in the hijack buffer and was dropped (handshake hang, corrupted passthrough stream).
- **Fixed: `run` left `bundle.crt` in `/tmp/denyout-ca-*`**, and a user-pinned CA bundle (`SSL_CERT_FILE` etc.) was widened with the system roots. A user bundle is now used as is, plus the session CA.
- **Fixed: Protect On failed when the home or config path contains a space** (the helper request was split on spaces). Such paths now go to the helper as JSON.
- **install.sh: stricter signature policy.** With `cosign` installed, a missing signature on a release that ships one (CLI v0.4.13+, GUI v0.4.14+) is an error in `auto` mode, and the certificate identity must be the exact requested tag (no replaying another signed release). Without `cosign` it still prints a note.
- **CI: `release-desktop` hardening.** `upload_tag` goes through `env`, is validated, and must match the tag the run was started from, so a manual run from a branch cannot publish that branch's build under a release.

## 0.4.17 - Dependency updates, agent compatibility CI (2026-12-09)

- **Dependencies.** Go: `x/net` 0.63, `quic-go` 0.66, `sqlite` 1.64. Frontend: `vite` 8.4, `@vitejs/plugin-react` 6.3.1, `@types/react`. CI and release actions: `setup-go` 7, `setup-node` 7.2, `cosign-installer` 3.10.1, `action-gh-release` 3. No behaviour change in the binary.
- **CI: agent compatibility.** `scripts/agent-compat-docker-test.sh` now also runs Claude Code 2.1.337 and Codex 0.174.0 headless through `run` against mock model APIs and runs in the `docker-security` job.

## 0.4.16 - Node no longer bypasses run; CA bundle for child tools (2026-12-08)

- **Fixed: Node under `denyout-cli run` bypassed the proxy.** `fetch` and `http`/`https` ignore `HTTP(S)_PROXY` by default, so denied hosts were reachable. `run` now sets `NODE_USE_ENV_PROXY=1` (Node 22.21+ / 24+).
- **Fixed: `requests`, `httpx` and Node rejected real certificates on TLS-passthrough hosts** (Cursor). The CA variables now point at system roots (plus your own CA files) and the session CA, not the session CA alone.
- New `scripts/agent-compat-docker-test.sh`: hermetic Docker check of both, plus a headless Freehand run.

## 0.4.15 - Install reliability, proxy hardening, release tests (2026-11-24)

Release candidates: v0.4.14-rc1 to rc4 and v0.4.15-rc1. Platform status (Ubuntu supported, macOS Preview, Windows Preview, Protect not available on Windows) is in the release notes.

- **Proxy hardening (code review).** One shared intercept loop now serves both the CONNECT and the transparent path. Idle timeouts on client and upstream connections (a stalled peer no longer pins a goroutine forever), correct handling of EOF-delimited responses (the connection is not reused), `Upgrade: websocket` answered 501 instead of silently hanging, an early upstream answer to a stalled upload is delivered within 2 s, port-range check and accept backoff on the transparent listener. New end-to-end tests for each.
- **CI hygiene.** `install-verify-test-docker.sh` now fails the job when a check fails (the trailing pipe hid the exit code); `m4-smoke` and `desktop-docker` no longer cancel each other across tags (concurrency per tag); the dispatched tag is passed through `env` and validated.

- **Upgrade tells you when it stops Protect.** If Protect this computer is On (its proxy is running), `install.sh` now ends with a clear notice: the upgrade stopped it, web traffic is unfiltered after about 10 seconds (default fail policy), and how to turn Protect on again. A fresh install prints nothing. Checked by the upgrade Docker test (v0.4.13 to a new release).

- **Docker tests on the published release: upgrade and helper exploits.** `scripts/upgrade-docker-test.sh <old> <new>` upgrades v0.4.13 to a new release while Protect is On and checks there is no permanent blackhole, the new binary enforces, and Off/teardown are clean. `scripts/release-security-docker-test.sh <tag>` downloads the release binary, verifies it against `SHA256SUMS` and runs the helper exploit regression (T1-T8) on it instead of a fresh build. Both run in the `desktop-docker` workflow. Finding documented by the upgrade test: `install.sh` stops the running proxy on purpose, so with Protect On the redirect rules stay for about 10 s (a short outage), then the helper watchdog applies the fail policy (default: rules removed, web works unprotected until Protect is turned on again).

- **M3 on a real agent.** `scripts/m3-live-agent.sh` runs ten prompts through `denyout-cli run` with a real agent CLI (`M3_AGENT='claude -p'`), counts runs that hit a false deny or hang from the audit log, and uploads 2 MiB through the proxy. Prompts: `examples/m3/live-prompts.txt`.

- **CI: `desktop-docker` workflow.** Runs the Ubuntu desktop install test and the Protect On/Off test against a published release in Docker. `release-desktop` dispatches it once the Linux GUI archive is attached; it also runs on edits to its own files and on demand (`workflow_dispatch` with a tag).

- **Fixed: with Protect this computer On, a denied HTTPS request hung the client.** The transparent (nft redirect) path answered 403 with `Connection: close` but kept the connection open: `curl` got the status and the body, then timed out. It now closes after any deny or error, drains a bounded part of an unread upload (as the `run` path does since #88) and applies the same Host-header check as the CONNECT path (a Host that differs from the SNI host is answered 421). Found by the new Docker test `scripts/desktop-protect-docker-test.sh`, which installs a published release, switches Protect On and Off in a `NET_ADMIN` container and checks interception, deny, Off and teardown.

- **Ubuntu desktop install: Docker test and a clearer failure.** New `scripts/desktop-docker-test.sh <tag>` installs a real release with `--desktop` in throw-away Ubuntu containers (non-root user, Xvfb, session bus) and checks the installer, GUI checksum, headless start, `desktop --install` side effects, re-install and `uninstall`. When GTK 3 / WebKitGTK 4.1 are missing, `install.sh` now says which packages to install and does not keep a GUI binary that cannot start (CLI tray still works); before, it printed `error while loading shared libraries` and `desktop --install` reported "started".

- **GUI archive integrity.** `release-desktop` publishes a `.sha256` next to each GUI archive and `install.sh` verifies it; a mismatch skips the GUI and keeps the CLI install. Releases without `.sha256` keep the signature-only check.
- **CI: wider M4 smoke.** `m4-smoke` also covers ubuntu-arm and macOS Intel, has a time-boxed macOS default (desktop) install job, and `release.yml` dispatches it for each tag.

- **Fixed: a denied request on an intercepted HTTPS connection could hang the client.** The proxy answered 403 with `Connection: close` but left the connection open, so clients that wait for the end of the body sat until their own timeout. Every deny or error path now closes the connection.
- **Fixed: large uploads through the proxy.** `curl` sends `Expect: 100-continue` for POST bodies over 1 MiB; the proxy never answered it and relayed the upstream's interim `100` as the final response, so such uploads hung (30 s, 0 bytes). The proxy now sends the interim `100` itself and skips upstream `1xx` responses. A denied large upload also ended in a connection reset (curl exit 56) instead of the 403; the proxy now reads up to 8 MiB of the unread body (3 s limit) before closing.
- **Faster, quieter install.** `install.sh` no longer retries a missing optional asset (the GUI archive and signatures do not exist for every OS/arch; a missing GUI archive cost about 3 minutes of retries, also with `--server`), and it finds the latest release through the `github.com/.../releases/latest` redirect before the rate-limited API.
- **Windows install guide matches the release.** `docs/install-windows.md` named files that do not exist (`denyout_*.zip`, `denyout.exe`); the CLI zip holds `denyout-cli.exe`. System `curl.exe` (Schannel) ignores `CURL_CA_BUNDLE`, so the guide passes `--cacert`. Added a platform support table to the README.
- **CI: M4 smoke and wider tests.** New `m4-smoke` workflow times the public install path (install, version, canary deny, HTTPS allow, HTTPS deny) on Ubuntu, macOS and Windows runners; `portable-tests` now also runs `proxy`, `run` and `accept` on macOS and Windows and a smoke of the freshly built binary. New end-to-end tests drive the real proxy through TLS interception.

- **Owner-uid detection: the helper now keeps an audit trail and the app tells you when something else changes Protect.** Any process running as your user (including a sandboxed agent) could always ask the root helper to turn Protect off; that boundary is unchanged and this is detection, not prevention. The helper records every mutating request and every refused one as a JSONL event in `/var/lib/denyout/helper_audit.jsonl` (root only, 1 MiB cap with one rotated copy): time, verb, result, peer pid, uid, program path, process name and the validated effective values, never command lines, environment or request payloads; read-only requests are only counted. New read-only verb `audit-tail N` and `denyout-cli hostctl audit-tail [N] [--json]` (lowering requests from non-DenyOut programs are marked `SUSPICIOUS`). While Protect is on, the desktop polls the trail every 5 seconds; a request that lowers protection (remove, teardown, uninstall, tun-stop, fail-policy open, a moved redirect) from anything other than the desktop itself raises a notification and a new Needs attention reason `tampered`: "Protect was changed by <program> (pid N) at <time>", with **Restore protection** and **It was me**. Docs: [`docs/10-security-boundaries.md`](docs/10-security-boundaries.md). Docker tests (`helper-exploits.sh` T8, `watchdog-e2e.sh`) and the helper regression/e2e containers now also get `CAP_SYS_PTRACE` so the helper can read peer programs as it can in production.
- **Design: running agents under a separate uid.** [`docs/design-agent-uid-split.md`](docs/design-agent-uid-split.md) works out the real fix for the owner-uid boundary (Linux first, macOS/Windows sketched): install, privilege drop, file access, nft rules keyed on the agent uid, helper auth, what breaks, opt-in migration, Docker test plan and explicit residual risks. Design only; nothing is implemented.
- **Internal: lower CRAP in `internal/desktop`.** The tray label, tooltip and icon logic, native dialog commands and output parsers, the quit prompt, agent-wizard profile building and screen-lock parsing are now small pure functions with table tests; no behaviour change.
- **Shorter first run.** The windowed app now needs one chooser (Protect computer expands the list of what it changes: helper and certificate, then one confirm) and one final screen ("Protected and verified", Fix buttons, optional "Start DenyOut when I log in" checkbox, unchecked). The separate confirm modal and the "how chatty" question are gone from first run. Not now is a single screen and installs nothing. Native dialogs (zenity, kdialog, osascript) go from 3 to 2, and Not now to 1; Windows gets a PowerShell Yes / No / Cancel choice instead of silently choosing Not now. Docs: [`docs/first-run-flow.md`](docs/first-run-flow.md).
- **Proxy-loss policy is now a real setting.** Settings > "If DenyOut's proxy stops": *Keep the internet working* (default) or *Block web traffic until it recovers*. It is saved in the state file (`fail_policy`, schema v1 -> v2), sent to the root helper in the typed protocol (optional `fail=` token on `apply`, new `fail-policy` / `fail-status` verbs; legacy lines still work), persisted in `helper_state.json`, applied by the watchdog live without a restart, and reported back with its source. Precedence: `DENYOUT_FAIL_CLOSED=1` > `DENYOUT_FAIL_POLICY` > setting > open; the UI notes when an env var overrides the choice. Cloud sync can only set `closed`, never `open`. Tray/Home reasons say which policy is active. `denyout-cli hostctl fail-policy [open|closed|status]`. The watchdog e2e now covers both policies, live switching and helper restart, and removes rules through the helper instead of the local `--no-elevate` path.
- Internal: no behaviour change; tun packet routing, helper verb dispatch, the helper watchdog tick and CONNECT handling were split into small unit-tested functions (CRAP report: StartRealOpts, readLoop, helperTunVerb, executeHelperRequest, runWatchdog, handleCONNECT).
- **Login launch is never defaulted on.** The tray path that enabled autostart silently after setup now asks, and with no dialog toolkit the answer is No.
- Internal: `cmd/denyout-cli/main.go` is split into one file per command with pure argument parsing separated from side effects (no flag, output or exit-code change; characterization tests pin them), taking every function there to cyclomatic complexity <= 15.

- Dependencies: sqlite 1.62, wails 2.17.1; frontend React 19, Vite 8, plugin-react 6, TypeScript 7. beeep stays on 0.11.3 (0.12 breaks the darwin link). CI now builds the frontend on every PR.

## 0.4.13 - Security review, refactor series, signed releases (2026-11-18)

### Security

Full code review (stability + security); details and residual risks in [`docs/security-review-2026-11.md`](docs/security-review-2026-11.md).

- **Root helper (Linux):** `vpn-egress-apply` no longer shell-executes the interface name (root command injection); helper socket is owner-only with deny-by-default peer auth; redirect rules always target the configured owner uid; `apply` only reads a plain PEM CA certificate owned by the owner/root; the systemd unit runs a root-owned copy of the binary; nft replace is one atomic transaction; SIGTERM removes rules.
- **Proxy/policy:** body scanning no longer skips multipart/octet-stream/ndjson/gzip; all headers are scanned; token-as-username URLs and `custom_regex` are enforced; dials are pinned to validated IPs (DNS-rebinding SSRF); transparent HTTP scans headers/body; Host header must match the tunnel host (domain fronting); handshake/idle deadlines; port range check; CGNAT/metadata/NAT64/multicast IPs blocked; QUIC-MITM verifies upstream certificates (`DENYOUT_TLS_INSECURE_UPSTREAM=1` only for the lab); data race between `Evaluate` and `AllowHost/RevokeHost` fixed.
- **Privacy:** tokens are redacted from audit paths, URL userinfo and `blocks.jsonl`.
- **Sync/updates:** remote sync settings are validated and can no longer switch off BodyPureA/AntiChunk; cloud API and update manifest require https; update links open only trusted https hosts; truncated threat feeds are rejected; corrupt threat cache self-heals; state files are written atomically; profile ids cannot escape the profiles dir.
- **IPv6 / fail-safe:** the transparent proxy also listens on `[::1]`; under TUN the IPv6 redirect and IPv6 QUIC drop stay in place (IPv6 was a full bypass); a helper **watchdog** removes the redirect when the proxy is down for ~6s (no more orphan-REDIRECT blackhole) and re-applies on recovery, never after Protect Off. `DENYOUT_FAIL_CLOSED=1` keeps rules (strict).
- **Release integrity:** `SHA256SUMS` is signed with keyless cosign in CI; `install.sh` verifies it (`DENYOUT_VERIFY_SIG=auto|require|skip`), validates the tag and `DENYOUT_BASE_URL`, and matches checksums by exact name.
- **Follow-ups:** desktop release archives are cosign-signed and `install.sh` verifies the GUI archive (it was installed unverified before); a `degraded` helper (proxy down, redirect removed) now shows as *Needs attention* in tray/Home; protocol-relative / backslash `Location` redirects are re-evaluated; audit sink reopens its file after a failed rotation; `TailEvents` is O(limit) memory and skips oversized lines; IDN hosts compare in punycode and multiple trailing dots are stripped; "Always allow" on a bare TLD wildcard (`*.com`) no longer grants blanket trust.
- **Continuous assurance:** CI `supply-chain` job (go mod verify/tidy, govulncheck, npm audit, outdated report), least-privilege workflow permissions, actions pinned to SHAs, Dependabot, scheduled `fuzz.yml` over all `Fuzz*` targets; new fuzz targets for the helper protocol and host matching.
- **Fixed (found by fuzzing):** IDNA dot variants (`evil.com\uff61`) no longer slip past host rules (trailing dot survived normalisation).
- **Remote clients:** cloud sync, update manifest and threat-feed clients refuse https->http redirects and long redirect chains; `/api/check` body capped.
- **Local web UI:** Host/Origin/Content-Type guard (DNS rebinding / cross-site POST).
- **Dependencies:** `x/net`, `x/crypto`, `x/sys`, `x/text` bumped; `govulncheck` clean.
- **Tests (Docker only):** `scripts/security-helper-regression-docker.sh`, `scripts/watchdog-e2e-docker.sh`, `scripts/install-verify-test-docker.sh`; fuzz tests for scanners and feed parsing.

### Behaviour changes to know about

- Header and body scanning is broader; expect a few more denies on APIs that put tokens in custom headers toward hosts that are not user-allowed.
- If the proxy dies the helper now *opens* the redirect after ~6s (state `degraded`) instead of blackholing HTTPS; set `DENYOUT_FAIL_CLOSED=1` for the old strict behaviour.
- The helper needs a non-root owner uid (`/var/lib/denyout/owner_uid`); Docker labs set it.

### Added

- **Configuration layer:** new `internal/settings` (typed settings, one `Spec` per setting, precedence flag > env > state file > default, validation) and a single reference, [`docs/configuration.md`](docs/configuration.md), enforced by a test against every `DENYOUT_*` variable in the tree. `desktop.json` is now versioned (`schema_version: 1`); older files migrate on read (fixtures in tests), newer files are never downgraded. `hostctl proxyd` env parsing goes through the shared helpers (same semantics).
- **CLI:** `denyout-cli policy check <file>` (line-accurate errors, exit 2; `policy validate` stays as an alias), `denyout-cli config show [--json]` (effective settings with the source of each value, secrets redacted), `denyout-cli profile export <id> <file>` / `profile import [--force] <id> <file>` (id cannot escape the profiles dir; imports cannot use TLS passthrough, unknown presets/sandboxes, wildcard-everything allows, or unknown keys).
- **Platform seams:** new `internal/platform` interfaces (`Redirector`, `TrustStore`, `Autostart`) with `platformtest` contract suites and fakes; `hostguard.Apply/Remove/Teardown` and desktop autostart go through them (no behaviour change, signatures unchanged). CI now runs platform-neutral unit tests on `macos-15` and `windows-latest` and compiles all test binaries there. Docs: [`docs/platform-packaging.md`](docs/platform-packaging.md) (incl. missing Apple notarization / Windows Authenticode plan).
- **Stability:** new `internal/protectstate` package is the single source of truth for the protection state (off / protected / agents / session / paused / degraded / needs_attention) with a pure `Compute` and a stable reason (`App.ProtectReason()`); desktop snapshot, Problems, tray and the helper's degraded check all use it (UI output unchanged, proven by an exhaustive equivalence test). Typed fail-soft policy `protectstate.FailPolicy` (open/closed) wired to the helper watchdog: `DENYOUT_FAIL_CLOSED=1` still works, plus `DENYOUT_FAIL_POLICY=open|closed` and `hostguard.SetFailPolicy`. The tray raises a notification when protection transitions into degraded (`protectstate.Tracker`, `hostguard.SetDegradedHook`).
- **Tests:** `scripts/soak-docker.sh` (`SOAK_SECONDS`, `SOAK_CONC`; `make soak-docker`) soaks the proxy with concurrent clients and repeated proxy/helper SIGKILL restarts, asserting bounded goroutines/fds, state back to protected and no orphan redirect; optional non-blocking `soak.yml` workflow (manual/weekly). `DENYOUT_DEBUG_STATS=1` makes `proxyd` print its goroutine count on SIGUSR1 (soak only).
- **Explainable blocks:** every denial in History now shows a plain-language title, what happened, which rule fired (with scanner ids for secret blocks) and the safe next step, from one table in `internal/explain` (a test fails when a reason code emitted by `internal/policy`, the scanners or the proxy has no entry). One-click **Keep blocked / Allow once (15 min) / Always for this site** on the block without opening logs (`UIDenialAction`). Blocks about content or destination (secrets, canary, private/raw IPs) no longer offer a site allow, because it would not release them.
- **Verify step in first-run:** "Your setup" now runs an in-process self-check (CA present and valid, can mint certificates, loopback TLS handshake accepted by a client that trusts only the DenyOut CA, system trust) and shows each problem with a **Fix** button that reuses the existing consent-gated actions. No host networking or trust store changes happen during the check.
- **Diagnostics:** `denyout-cli doctor [--json] [-n N] [--proxy-port P] [--strict]` and a Diagnostics panel on Problems print a redacted report (version, OS, helper, proxy, CA self-check, threat list freshness, last N denials, last error) for bug reports. URLs go through the inspect redaction; free text is token-scanned; tests assert no secret from the scanner token set appears in text or JSON.
- **Threat lists: Block ads & trackers (default OFF):** Basic toggle gates Advanced OISD / StevenBlack. Category-specific deny reasons (`threat_phishing` / `threat_malware` / `threat_ads`) so tracker hits no longer read as phishing/malware. Legacy `threat_list` still accepted.

### Fixed

- **Allow this site = allow-all for that host:** Book B Always / Once (`user_always` / `user_once`) now skips non-canary secret scanners (Cookie/Bearer/URL/body) as well as threat lists. Fixes Claude.ai and similar sites where session cookies looked like secrets after Allow. Canaries still deny. Pack/preset allows unchanged.
- **`denyout version` no longer starts a second tray:** GUI handles `version` / `--version` / `-V` / `help` before detach; CLI verbs (`check`, `run`, `hostctl`, …) and unknown bare words print a `denyout-cli …` hint and exit instead of launching Wails.
- **desktop.log no longer doubles every line** after tray detach (stderr was redirected to the same file as AppendDesktopLog).
- **Richer Protect/deny diagnostics:** `protect_on` events include Always-allow host list; header secret hits tag detectors as `header:<name>:<detector>` (e.g. `header:cookie:…`) without values.

## 0.4.12 - Experimental Settings + TUN G6 (2026-11-16)

### Added

- **Settings → Advanced → Experimental (Linux):** toggles for `TunDataplane` and `QuicMITM` (same gates as `DENYOUT_TUN_E2E` / `DENYOUT_QUIC_MITM`; default off).
- **DenyOut → VPN egress (locked):** [`docs/design-vpn-egress.md`](docs/design-vpn-egress.md) — policy first, then VPN via mark `0x646e79` → table `646`. `hostctl vpn-egress-plan` (render) + `vpn-egress-apply` / `vpn-egress-remove` behind `DENYOUT_VPN_EGRESS_E2E=1`.
- **TUN G2–G5:** [`docs/tun-implementation-plan.md`](docs/tun-implementation-plan.md) — real `denyout0` + UDP/443 steer/drop in helper (`tun-start --real`); Protect On gated by `DENYOUT_TUN_E2E=1` or `TunDataplane` pref (default off); `hostctl tun-device-plan` / `caps` / `helper-install`.
- **TUN G6 epic (opt-in):** gVisor TCP-via-TUN (T3); QUIC SNI sighting (Q1); `quic-go` MITM skeleton + HTTP/3 policy hook (Q2); prefs `TunDataplane` / `QuicMITM` (default off); Cursor never QUIC-MITM.
- **Docker G6 lab dogfood:** `scripts/closed-loop-tun-g6-docker-dogfood.sh` (TCP HTTPS via TUN, QUIC sight/`tun-stats`, QuicMITM HTTP/3, teardown invariants). Defaults stay off.
- **Helper refresh:** Protect On runs `EnsureHelperFresh` so stale helpers pick up `quic1`/`tun1`/`vpn1` caps.

### Fixed

- **Orphan redirect blackhole:** uninstall and Protect Off no longer kill proxyd before removing nft/pf redirects (HTTPS `connection refused` to e.g. `api.github.com`). Concurrent `denyout uninstall` processes are excluded from the kill list.
- **Cross-OS build:** non-Linux `helperTunCall` uses `tun.HelperReply` (was undefined `tunHelperReply`, breaking darwin/windows release builds).

## 0.4.11 - Cursor passthrough tunnel half-close (2026-11-16)

### Fixed

- **Cursor silent under Protect:** TLS passthrough tunnels now wait for both copy directions and half-close with `CloseWrite` instead of RSTing the peer after the first EOF (api2 reconnect storm). Dial failures audit as `passthrough_dial_*` / `passthrough_tunnel_error`.

## 0.4.10 - TUN VM preflight (closed-loop) (2026-11-16)

### Added

- **TUN VM dogfood preflight:** [`docs/tun-vm-dogfood.md`](docs/tun-vm-dogfood.md) + `scripts/closed-loop-tun-preflight.sh` (CI); invariant that stubs never claim `enabled=true`.
- **`hostctl tun-rollback-plan`:** prints T1→T0 restore steps (not executed).

## 0.4.9 - TUN reasons + closed-loop CI smoke (2026-11-16)

### Added

- **TUN helper reasons:** `tun-start|stop|stats` replies include `reason=flag_off` (default) or `reason=stub_no_device` when `DENYOUT_TUN_E2E=1` but no real device yet.
- **Closed-loop release smoke:** `scripts/closed-loop-release-smoke.sh` (supports `DENYOUT_BIN`) verifies a release tree or local build without touching `~/.local` or elevating Protect; wired into CI.

## 0.4.8 - TUN T1 closed-loop (no device) (2026-11-16)

### Added

- **TUN T1 closed-loop:** `internal/tun` IPv4/IPv6 UDP classify, DropLog counter (`source=tun`), nft steer table render + helper verb lines — still no `/dev/net/tun` or Protect default change ([design](docs/design-tun-egress.md)).
- **TUN helper stubs:** `hostctl tun-start|tun-stop|tun-stats` and helper verbs reply `OK tun1 enabled=false` (no device). `quic-stats` lines now include `source=nft`.
- **TUN Protect lifecycle:** Protect Off emits `tun_drop_stats` + `tun_stop`; Protect On emits `tun_start_skipped` unless `DENYOUT_TUN_E2E=1`. `hostctl render --tun` previews the T1 nft table without applying it.
- **TUN coexistence denylist:** `tun.ShouldSkipIface` for docker/WireGuard/WARP/Tailscale/ZeroTier-style names (string contract only).

## 0.4.7 - AIza FP, QUIC stats, Cursor passthrough (2026-11-15)

### Fixed

- **Google browser API keys:** `AIza...` in query on first-party Google hosts (`*.google.com`, `*.googleapis.com`, `*.gstatic.com`, ...) no longer trips `secret_in_url`. Same key on a non-Google host still denies.

### Added

- **QUIC drop counters:** nft UDP/443 drop rule now has a `counter`; `denyout-cli hostctl quic-stats` and an `events.jsonl` `quic_drop_stats` line on Protect Off (before rules are removed).
- **Cursor TLS passthrough:** `*.cursor.sh` / `*.cursor.com` skip MITM under Protect (HTTP/2 agent APIs); L1 host/threat policy still applies. MITM handshake / HTTP/2 mismatches now audit as verdict `error` instead of silent close.
- **TUN egress spike (docs + plan only):** [`docs/design-tun-egress.md`](docs/design-tun-egress.md) and `internal/tun` decision helpers - no real TUN device in CI or default Protect.

## 0.4.6 - Block browser QUIC + diagnostics (2026-11-15)

### Added

- **Protect offer on every launch:** window always shows; if Protect is Off (and not paused / first-run), opens the existing enable-protect confirm.
- **Diagnostics JSONL:** `notify.jsonl` (every toast attempt, shown or suppressed), `events.jsonl` (lifecycle: protect on/off, pause, restore skip, quit, setup), `blocks.jsonl` (every deny from proxyd/session/wrap + user Ask/Keep/Allow/timed/undo decisions - not routine allows). Mirrored as `INFO event=` / `INFO block=` in `desktop.log`.
- **History "This week":** local analytics from `blocks.jsonl` / `events.jsonl` (blocked / you allowed / asked, Protect timeline, banner quieting) - stays on this computer.
- **Block browser QUIC:** Protect On drops UDP/443 (IPv4+IPv6) for the user UID so Chrome falls back to TCP MITM; cleared on Off/Quit. Default on; **Settings → Advanced → Browser QUIC** to allow HTTP/3. Pre-QUIC helpers are refreshed on the next elevated Protect On (password once).

### Changed

- **Binary names:** Wails tray/UI is now **`denyout`**; CLI/proxy/hostctl is **`denyout-cli`** (was `denyout` + `denyout-desktop`). Fallback shell: `denyout-cli desktop`.
- **Linux Protect CA paths:** `denyout.crt` / `denyout.pem` (was `denyout-desktop.*`); NSS nickname `DenyOut CA`. User systemd unit `denyout.service`.

### Fixed

- **Tray Open / Quit:** raise hidden window (Unminimise + brief always-on-top) before navigate so Home and Quit modal appear after the window was closed to tray.
- **Quit while Ask is open:** toast instead of silent no-op; Quit modal notes when the helper means no password.
- **Tray menu:** Open DenyOut... first (GNOME often maps left-click to the menu, not OnClick).
- **Quit left tray icon:** `runtime.Quit` was caught by Hide-to-tray `OnBeforeClose` after unload succeeded - process stayed. Quit now sets a flag, cancels the tray loop, allows close, and `os.Exit` fallback.
- **Terminal launch:** `denyout` from a TTY now detaches to the background (tray) and returns the shell; use `--foreground` to keep logs in the terminal.

## 0.4.5 - Upgrade install + obsolete last-error (2026-11-15)

### Fixed

- **Upgrade install** keeps `setup_done` and soft prefs (Quiet / Stay quiet / tips); still forces Protect Off. No longer re-opens first-run on every `install.sh --desktop`.
- **Obsolete last-error** from fixed elevate bugs (`--action-id=…`, test/CI skip) cleared on install and desktop start so Problems stays honest.

## 0.4.4 - pkexec Protect fix (2026-11-15)

### Fixed

- **Protect computer elevate:** when `com.denyout.hostctl.policy` is installed, DenyOut no longer passes invalid `pkexec --action-id=…` (polkit treats it as the program → “Cannot run program --action-id=…”). Plain `pkexec <denyout> hostctl …` again shows the password dialog.

## 0.4.3 - Elevate-skip honesty + URLhaus mirror (2026-11-15)

### Fixed

- **Test/CI elevate skip** (`DENYOUT_TEST_NO_ELEVATE` / `GITHUB_ACTIONS`) no longer sticky **Off (unavailable)** or claim a password window appeared — that path never shows pkexec.
- **Block known malware** feed: abuse.ch keyless URLhaus hostfile returns HTTP 410; switched to the maintained `urlhaus-filter` hosts mirror (no Auth-Key). Settings label: **URLhaus filter (malware)**.

## 0.4.2 - Quit unload, in-app Undo, quiet phrase (2026-11-15)

### Added

- **In-app Undo** after Allow (~10s) and after auto-resume from pause (~5s). No OS Undo button; tray shows `Undo available — open DenyOut`.
- **Quieting phrase** shared on Home, chrome, and tray: `Quiet · away` / `fullscreen` / `snoozed until …`, plus a slate-blue tray icon while quieting.
- **Fullscreen detect** chain: X11 → GNOME Eval/Introspect → Hyprland → Sway; Settings warns when detection is unavailable (common on locked-down GNOME Wayland).

### Changed

- **Quit** always fully unloads (no “keep protection on”); cancelled admin password keeps the tray running. OS DenyOut banners dismissed on Quit/uninstall (`CloseAll`).
- Desktop/notify tests stub `notify-send` so suites do not litter the notification shade.
- Docs: D19 / desktop UX match unload-only Quit; OS toast whitelist no longer promises Undo.

### Fixed

- **Uninstall:** always stop/remove Linux `denyout-hostguard.service` (helper-serve). Previously, if the helper was up, teardown could leave the unit running after binaries were deleted.

## 0.4.0 - Quiet while away + honest desktop (2026-11-15)

### Added

- **Stay quiet while away** (default on): while the screen is locked or idle, DenyOut keeps protecting but does not spam OS notifications; the tray shows a quiet count.
- **While you were away** return summary in DenyOut (one in-app card, not a lock-screen wall). Soft “Open DenyOut” nudge only when Quiet/Normal allows and the app is closed.
- Settings knobs for quiet-while-away, return digest, snooze, night quiet, sound-only-when-answer, silent-when-focused, respect fullscreen.

### Changed

- Screens and tray name **Protect / Agents only / Session** consistently (pause, quit, Jump, Off copy, History empty states).
- History and Settings honesty: Needs attention, filter empty vs truly empty, threat lists hidden until loaded (Retry load), Allowed-site changes confirm restart when proxy is live.
- Pause-blocked buttons explain why (Ask/block or tray pause open). Find no longer confuses `log` with Autostart.

## 0.3.0 - Uninstall + install/quit hygiene (2026-11-14)

### Added

- **`denyout uninstall`**: full local tear-down - stop tray/proxyd, `hostctl teardown` (redirect + system CA, one admin prompt), NSS untrust, autostart, XDG data, binaries in install dir. Flag `--keep-config`. Docs: [`docs/07-desktop.md`](docs/07-desktop.md) §6.
- Install upgrade hygiene: harder stop of previous desktop/proxyd, PATH stale warnings.
- **Optional Account + sync** (Settings -> Advanced): magic-link sign-in / sign out. **Sync now** pull/push with last-write-wins. **Delete cloud data** (server account + blob). Local-only when signed out. Protect never requires an account. UX: [`docs/07-desktop-ux.md`](docs/07-desktop-ux.md), [`docs/cloud-sync.md`](docs/cloud-sync.md).
- **Cloud sync schema** (`internal/cloudsync` + desktop export/apply map): versioned settings blob for optional signed-in sync. Never includes audit/secrets.
- **App updates (no account):** `internal/updates` public JSON client + desktop **Check for updates** (Settings -> Diagnostics). Home/Problems tip when newer. Fail-open if offline. Example: [`docs/updates/desktop.example.json`](docs/updates/desktop.example.json).
- **Threat lists (Book C):** Phishing Army + URLhaus (on after first good fetch) + optional Stronger (HaGeZi TIF medium). Settings Basic toggles, poll interval, Refresh now. Reason `threat_list` -> post-block HITL. Advanced optional OISD / StevenBlack (off). Product unbreak (Book D) + read-only Product exceptions. Plan/QA: [`docs/ux-iters/threat-lists-plan.md`](docs/ux-iters/threat-lists-plan.md), [`docs/ux-iters/threat-lists-qa.md`](docs/ux-iters/threat-lists-qa.md).
- **Agent allow packs:** `cursor-starter` / `claude-starter`. Ask on new agent. Undo pack in My agents.
- Docs: normative desktop UX inventory [`docs/07-desktop-ux.md`](docs/07-desktop-ux.md) (install, tray, menu, every screen).
- **`denyout-desktop`** (Wails v2 + React/TS): Activity / My agents / Settings / Problems. Tray **Open DenyOut...**. Close hides to tray.
- Dual artifacts: static **`denyout`** (CLI/proxy) + CGO **`denyout-desktop`**. `Install.sh` fetches both when present. Autostart prefers desktop binary.
- **Your setup** dialog after first-run / install (mode, what to expect, Activity / Problems pointers).
- **Post-block confirm** on Safe desktop clear threats: 15s **Keep blocked** / **Allow this site**. Keep remembered per host+reason.
- **Activity:** Time / Site / Why. Drawer URL + codes. Always allow / Allow this site.
- Post-block / deny toasts include **redacted URL** when known (secrets -> `***`).

### Changed

- Tray **Quit DenyOut** fully unloads hostguard (admin once if needed) and exits; no longer leave-on restore. Window close still hides to tray.
- **Desktop UX backlog:** compact tray. Left-click -> Activity. Toast **Keep blocked / Allow this site**. Settings **Basic | Advanced**.
- **UX2 polish:** nav **My agents**. Agents only -> Advanced. Tips one-at-a-time. Activity **Select...** + Group by host under Filters. Human reason labels. Your setup **Open DenyOut** / Got it. Tray My agents opens window. Top bar Needs attention. Empty Activity CTA. Settings find + Jump sections.
