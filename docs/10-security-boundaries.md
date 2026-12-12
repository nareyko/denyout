# D10 - Security boundaries (claims & non-claims)

This document is **normative for marketing, README badges, and sales talk tracks**. Violating it is a product bug.

## 1. Allowed claims

DenyOut **may** claim that, when used as documented:

1. With **Protect this computer** On (Agent profile), it **default-denies** this user's outbound HTTP/HTTPS except the agent allowlist (or Ask), via transparent redirect into DenyOut - Rule of Two on the egress leg. Browse profile restores allow-web + scanners; the scanners do **not** see inside WebSocket connections there (see §2). 
2. It **blocks** configured secret-in-URL / canary patterns and hard SSRF/unsafe destinations visible at the configured inspection depth. 
3. In **Ask** mode (default on for new installs), it **denies unknown hosts** until the user allows once/always. 
4. For `denyout run` / Advanced wrap, it **default-denies** destinations not on the allowlist (models/agent preset) for that process tree. 
5. On server, with NetworkPolicy, workloads that cannot bypass the sidecar are constrained accordingly. 
6. It **emits** an audit event for each decision. 
7. It **reduces** blast radius for R-20-style exfiltration on traffic that actually traverses DenyOut.

## 2. Forbidden claims

DenyOut **must not** claim that it:

1. "Makes agents safe" / "stops prompt injection." 
2. Is "unbypassable" (UDP, DoH, custom stacks, root killers, and missing divert drivers remain residual). 
3. Protects traffic when Protect this computer is **Off**, or when hostguard failed and the tray shows Needs admin / Error. 
4. Detects **all** secrets or all DLP cases. 
5. Replaces IAM, vault, endpoint security, or corporate SWG for all traffic. 
6. Guarantees integrity of audit logs if the attacker has root on the host. 
7. Stops exfiltration to an **allowlisted** / allowed-web host when TLS passthrough is used and body scanners cannot see ciphertext.
8. Inspects WebSocket traffic. **Frame contents are not inspected.**

### WebSocket

In the Browse profile (policy mode `blocklist`) DenyOut checks the opening request of a WebSocket (host, port, address, URL, headers) and then copies bytes both ways without inspecting them. A program on this computer can send any data, including secrets and canaries, inside the frames to any host Browse allows. In every other mode (`enforce`, `ask`, `audit`) the upgrade is refused, so an agent confined to **Agents only** or `run` gets no unscanned channel this way. At most 256 relays are open at once; further ones are closed at once. Each relay is recorded in the audit log with the reason `websocket_uninspected`; the number of bytes and the time it closed are not recorded.

### Residual limits added by the 2026-11 review

- The helper is fail-soft by default: after ~6s with a dead proxy the redirect is removed (state `degraded`) to avoid blackholing HTTPS. Strict users pick "Block web traffic until it recovers" in Settings (`fail_policy`), or set `DENYOUT_FAIL_CLOSED=1` / `DENYOUT_FAIL_POLICY=closed` for the helper; the tray notifies when the state enters `degraded`.
- **Linux:** programs running as the protected user (including an agent) cannot turn Protect off or loosen it: the proxy runs as `denyout-proxy`, the helper owns the policy and the CA key, and anything that lets more through needs administrator authorisation. See "Linux: what the protected user can change" below for what this does not cover.
- **macOS and Windows:** the proxy runs under the user's own account, so programs running as that user can stop it or change its settings.
- IPv6 is protected via the nft redirect + QUIC drop, not through the TUN data plane. DNS (and DoH), non-80/443 TCP and other UIDs are out of scope.
- Release authenticity needs the cosign signature check (`DENYOUT_VERIFY_SIG=require`); a bare checksum only detects corruption.

### Linux: what the protected user can change

| Without a password (stricter or neutral) | Needs administrator authorisation |
| --- | --- |
| Turn Protect on | Turn it off, pause it, uninstall |
| Switch to Agents only | Switch to Safe desktop |
| Remove an allowed site, switch a threat list on | Allow a site (also temporarily), switch a threat list off |
| "Block web traffic" when the proxy stops | "Keep the internet working" when it stops |
| | Allow QUIC or private addresses; TUN, VPN egress |

The helper runs the proxy as the `denyout-proxy` system user, keeps the policy and the CA key under `/var/lib/denyout`, chooses the listening port itself, restores protection after a reboot and restarts the proxy if it stops. The redirect rules exempt only `denyout-proxy`.

Not covered:

- A user who can become root without being asked (passwordless `sudo`, membership in `docker` or a similar group, a cached `sudo` session in the same terminal) can do anything root can, and so can their agents.
- A program can raise the password window itself, hoping you type the password. Read what the window asks for.
- On X11, a program running as you can watch your keyboard, including the password.
- The desktop app, its autostart entry and the first-install copy of `denyout-cli` are files you own. A program that replaces them before the first install gets what you authorise.
- Traffic of other users and of subordinate uids (rootless containers) is not redirected. Only TCP 80/443 and UDP 443 are covered; DNS and other ports are not.
- The default fail policy is still "keep the internet working": if the proxy cannot run, the rules are removed until it can. Choose "Block web traffic until it recovers" for the strict behaviour.

### Helper audit trail

Every request the helper handles that changes something, and every refused request, is one JSONL event in `/var/lib/denyout/helper_audit.jsonl` (root, `0600`; read with `denyout-cli hostctl audit-tail [N] [--json]`): time, verb, result, reason, peer pid/uid/executable, and the fail policy or interface where relevant. Policy changes are recorded by verb only. The file is capped at 1 MiB with one rotated copy. While Protect is on, the desktop warns about a change that lowered protection without administrator rights.

## 3. Honest comparison statements

| Phrase | OK? |
| --- | --- |
| "Seatbelt for agent egress" | Yes |
| "Zero-trust for agents" | Only with qualification (egress layer, not full ZT) |
| "Firewall for MCP" | Only if MCP traffic actually traverses DenyOut |
| "Military-grade" | No |
| "AI-powered detection" | No for MVP regex/canary engine |

## 4. Severity of bypass classes

| Bypass | Protect computer On | Process wrap only | Server hardened |
| --- | --- | --- | --- |
| Ignore `HTTPS_PROXY` | Closed for TCP 80/443 via redirect (when hostguard active) | Likely works | Should fail (no route) |
| UDP / DoH / non-HTTP | Residual | Residual | Residual |
| Secret in body to allowed host, passthrough | Not stopped | Not stopped | Not stopped |
| Secret in URL, intercept | Stopped | Stopped | Stopped |
| Secret inside a WebSocket frame | Not stopped in Browse; upgrade refused in Agent profile | Upgrade refused unless the policy is `blocklist` | Upgrade refused unless the policy is `blocklist` |
| User allowlists attacker / Ask Always | Allowed (user action) | Same | Same |
| Open-redirect hop1->evil hop2 | Absolute Location re-eval strips hop2 (0.1.9+). Relative/open-fetch proxies on allowlisted hosts remain residual | Same | Same |
| Agent kills DenyOut / turns Off | Possible | Possible | Hard if RBAC + separate container |
| Windows without WinDivert bridge | Must show unsupported / Needs setup - never fake On | N/A | N/A |

## 5. Disclosure requirements

README **MUST** include a "Security boundaries" section linking here (ship-check M5). 
`denyout run` **SHOULD** print a one-line residual when wrapping without an OS sandbox. 
Marketing one-liners **MUST** match §1-§2 (no "unbypassable").

## 6. Vulnerability reporting

GitHub Security Advisories on [`nareyko/denyout`](https://github.com/nareyko/denyout). Mailbox `security@denyout.com` (forwarding live). 
Fix policy: fail-closed bugs prioritized over UX bugs.

## 7. Ship-check (M5)

Last verified against public tree: 2026-11-13.

- [x] README links this doc and states Protect-On / not-unbypassable 
- [x] Pitch lines do not claim unbypassable or prompt-injection cure 
- [x] Process wrap vs Protect this computer claims distinguished 
- [x] Windows WinDivert residual documented 
- [x] Forbidden browser claim removed for Protect-On (browser is in scope when On)

## 8. Trust boundaries and what covers each

| # | Boundary (untrusted -> trusted) | Attacker controls | Enforced by | Covered by |
| --- | --- | --- | --- | --- |
| B1 | Agent process -> network egress | any outbound TCP 80/443, headers, bodies, URLs | transparent redirect / TUN, `internal/proxy`, `internal/policy`, `internal/secrets`, `internal/inspect` | `internal/accept` (AT-01..09), `internal/proxy` tests, `FuzzScanAndRedact`, `FuzzScanRedactInvariant`, `FuzzHostMatch` |
| B2 | Destination name -> dial | hostnames, DNS answers, redirects, Host vs SNI | pinned dials, `UnsafeIP`, Host/SNI check, absolute and relative `Location` re-evaluation | `internal/policy` and `internal/proxy` tests, `FuzzHostMatch` (normalisation/IDNA) |
| B3 | Owner-uid process -> root helper socket | one request line (legacy or JSON) | owner-only socket, peer auth, closed verb set, `ParseRequest` validation (requests carry no file paths); **detection**: audit trail + desktop "Protect was changed" (owner uid itself stays inside the boundary) | `FuzzParseRequest`, `scripts/security-helper-regression-docker.sh`, `scripts/docker/helper-exploits.sh` (incl. T8 audit), `internal/hostguard/audit*_test.go`, `internal/desktop/tamper_test.go` |
| B4 | Helper -> kernel rules and system trust store | interface name, port, expected CA fingerprint | no shell, `privexec.Valid*`, atomic nft transaction, watchdog; the helper trusts only the CA recorded by a password-authorised apply, kept root-only in `/var/lib/denyout` | `scripts/watchdog-e2e-docker.sh`, rules unit tests (Docker only), `internal/hostguard/ca_approved_linux_test.go` |
| B5 | Remote service -> client (cloud sync, update manifest, threat feeds) | JSON bodies, feed bytes, redirects, truncation | https-only bases, size caps, `internal/httpsafe` (no https->http redirects), tighten-only sync validation, link allow-list | unit tests in `internal/cloudsync`, `internal/updates`, `internal/threatlists`, `internal/httpsafe`, `FuzzParse` |
| B6 | Browser/web page -> local web UI / desktop API | Host/Origin/Content-Type, request size | `guardLocal`, body caps, JSON-only | `internal/gui` tests |
| B7 | Release artifact -> installed binary | download mirror, archive | SHA256SUMS + keyless cosign, installer verification | `scripts/install-verify-test-docker.sh` |
| B8 | Dependencies / CI -> repository | upstream modules, actions | `go mod verify`, `govulncheck`, SHA-pinned actions, Dependabot, least-privilege `permissions:` | `.github/workflows/ci.yml` (`supply-chain`), `fuzz.yml` (scheduled) |

Not a boundary DenyOut defends (see §2 and `docs/security-review-2026-11.md`): the owner uid itself (detected after the fact, see "Owner-uid detection"), other uids, DNS/DoH, non-80/443 TCP, UDP other than QUIC, a root attacker.
