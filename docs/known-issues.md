# Known issues

Short honest list. Full discussion: [GitHub Issues](https://github.com/nareyko/denyout/issues).

## Current

0. **Linux Protect asks for a password to get weaker.** Turning it off, pausing, quitting the app while it is on, and allowing a blocked site all need administrator authorisation. Without a polkit agent (some minimal window managers) use `sudo denyout-cli hostctl ...` in a terminal. macOS and Windows still run the proxy under your account.

1. **macOS and Windows are behind Linux.** `denyout-cli run` is the supported path on both. **Protect this computer** is unavailable on Windows (the WinDivert bridge is not packaged) and is preview on macOS: the pf redirect has not been verified on a real Mac, and it appends rules to `/etc/pf.conf` that Protect Off does not remove. Release binaries are unsigned (no Developer ID, no Authenticode), so Gatekeeper or SmartScreen may warn on first run.
2. **Optional account sync** uses an interim API. Cloud sessions are not a substitute for local Protect. Settings sync needs a signed-in account. Protect does not.
3. **Threat list refresh** can lag offline. Protect keeps the last good cache and stays usable.
4. **Agents only (whole PC)** can break messengers and many sites - intentional confirm in Settings, Advanced. Prefer My agents for tools.
5. **Cursor on Safe:** `*.cursor.sh` / `*.cursor.com` use **TLS passthrough** (no MITM) so HTTP/2 agent APIs work under Protect. L1 host/threat checks still apply; body/URL secret scanners do **not** see Cursor API traffic. Other apps still get MITM. QUIC/UDP 443 remains dropped for the whole UID (including Cursor) so HTTP/3 cannot bypass; Cursor must use TCP. If the agent still looks silent under Protect, check `audit.jsonl` for many short `api2.cursor.sh` passthrough allows — that was a tunnel half-close bug (fixed in 0.4.11+); upgrade and retry.
6. **Chrome HTTP/3 (QUIC):** Without a UDP/443 drop, Chrome may bypass TCP MITM. Protect **defaults to blocking browser QUIC** (nft/pf drop UDP 443 for your UID). Turn off under **Settings -> Advanced -> Browser QUIC** if you need HTTP/3. Requires a current hostguard helper (reinstall/upgrade if an older helper ignored the flag). QUIC drops are counted (`hostctl quic-stats` / `quic_drop_stats` on Protect Off).
7. **MITM HTTP/2:** Non-passthrough hosts that speak only HTTP/2 after TLS may log `mitm_http2_unsupported` (audit verdict `error`) instead of failing silently.
8. **Orphan redirect blackhole (fixed in tree after 0.4.11; helper watchdog added after 0.4.12):** If nft/pf still **REDIRECT**s TCP 80/443 to the local proxyd port but proxyd is dead, HTTPS clients see `connection refused` (including `gh` / `api.github.com`). Cause was uninstall/Protect Off killing proxyd **before** removing rules (or stacked `denyout uninstall` processes killing each other). Recovery on an affected build: `denyout-cli hostctl teardown` (or `remove`) with admin, or upgrade and re-run uninstall. Fixed builds tear down rules first and keep proxyd until Remove succeeds.
9. **Experimental TUN / HTTP/3 MITM:** Settings → Advanced → **Experimental** (Linux) or env `DENYOUT_TUN_E2E` / `DENYOUT_QUIC_MITM`. Default off. QUIC MITM is early (`quic-go`); expect breakage on some sites. Cursor hosts are never QUIC-MITM’d. Dogfood on a VM first ([tun-vm-dogfood.md](tun-vm-dogfood.md)).

10. **Residual (see [security review](security-review-2026-11.md)):** no IPv6 inside the TUN data plane itself (IPv6 stays on the nft redirect path), DNS and non-80/443 TCP are not covered, Sigstore signature verification in `install.sh` needs `cosign` installed, `srt` sandbox does not restrict file reads by default.

11. **WebSocket frames are not inspected.** In Safe desktop (Browse profile, policy mode `blocklist`) a WebSocket is relayed after its opening request passes the usual checks (host, port, address, URL, headers). Everything sent over it afterwards, in either direction, is **not scanned**: a secret or canary inside a frame is not detected. An open relay is also not re-checked when rules or threat lists change; it ends when either side closes it, after 10 minutes without traffic, or when the proxy stops (which includes Protect Off). In every other mode (`enforce`, `ask`, `audit`, so **Agents only** and `run`) the upgrade is answered 501 and tools that need a WebSocket on a non-passthrough host fail. Other `Upgrade` protocols are never relayed. There is no per-host passthrough setting (only Cursor hosts are built in); the whole run can use `--tls-mode=passthrough`, which keeps host rules but turns off URL and body scanning.

12. **`run` is cooperative.** It relies on `HTTP(S)_PROXY`. Node reads it only from 22.21 / 24 (DenyOut sets `NODE_USE_ENV_PROXY=1`); older Node, and any program that opens its own sockets, connects directly. Use Protect or a sandbox when that matters.

13. **Body and URL scanner gaps (open after 0.4.19).** The body scanner can be evaded by a payload past the first 64 KB, or `br`/`zstd` content encoding. `deny *.evil.com` does not match the apex `evil.com` (add it as its own rule). Treat the scanner as a seatbelt for accidental leaks, not as a barrier against an agent that tries to hide data.

14. **Unusual IPv4 spellings.** Decimal or hex forms of an address (for example `2130706433`) can be resolved differently by a CGO build (the desktop GUI) than by the proxy's own check. Pure Go builds (`denyout-cli`) are not affected.

16. **Linux: web traffic is blocked for a moment while the protection service is updated or reinstalled.** The installer blocks your account's web traffic until the new service has restored Protect, so nothing goes out unfiltered. The block clears itself about 30 seconds after the installer stops, also if it was killed. To clear it at once: `sudo nft delete table inet denyout_handover`. Protect Off and uninstall also remove it. An app from before 0.5.1 (0.4.21 included) does not check the service revision and can still replace a newer service with its older one; update the app, then click Update in Problems.

17. **Linux: Node tools need a new login after the first Protect On.** Node, and tools built on it such as Claude Code, ignore the system certificate store, so under Protect they can fail with `UNABLE_TO_VERIFY_LEAF_SIGNATURE`. At the first Protect On the desktop app sets `NODE_EXTRA_CA_CERTS=/var/lib/denyout/ca.crt` for your account (`~/.config/environment.d/95denyout-node-ca.conf` and `systemctl --user set-environment`), and the protection service adds it to `/etc/environment` for cron and SSH. Both stay until you uninstall. This adds the DenyOut certificate to Node's own roots and replaces nothing, so Node keeps trusting that certificate while Protect is off; its private key stays readable by root only. It cannot change programs that are already running:
    - Log out and back in for terminals and desktop apps to see it. New systemd user units see it at once; a service that is already running needs a restart.
    - Containers, `sudo` and other users do not read these files. Set the variable there yourself.
    - If `NODE_EXTRA_CA_CERTS` is already set, DenyOut leaves it alone: add `/var/lib/denyout/ca.crt` to your file. A shell startup file (`.bashrc`, `.profile`) that sets it wins over DenyOut's value.
    - The per-account file is written by the desktop app. With only `denyout-cli`, you get the `/etc/environment` line. macOS and Windows are unchanged: Protect does not set the variable there.
    - The list of programs to restart and the **Do not inspect** choice are Linux only. **Do not inspect** does not apply to HTTP/3 when QUIC interception is switched on.

15. **Small items:** a short HTTP/1.0 request can stall the first read for a moment; passthrough tunnels are not closed on proxy shutdown.

## Reporting

Prefer GitHub Issues with OS, DenyOut version (`denyout version` or `denyout-cli version`), and whether Protect or wrap was on. Do not paste real secrets or full audit URLs.
