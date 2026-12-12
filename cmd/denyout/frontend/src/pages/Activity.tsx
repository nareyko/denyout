import { useCallback, useEffect, useMemo, useState } from "react";
import { ALLOW_EFFECT, AllowStatus, notForAgentNote, useRemoveAllow } from "../components/AllowControl";
import { ConfirmModal } from "../components/ConfirmModal";
import { Tip, tipGone } from "../components/Tip";
import { formatUntil } from "../formatUntil";
import { humanReasonLabel } from "../reasonLabels";
import { api, DenialView, LocalAnalytics, UISnapshot } from "../wails";

function timelineLabel(t: string): string {
  switch (t) {
    case "protect_on":
      return "Protect on";
    case "protect_off":
      return "Protect off";
    case "protect_pause":
      return "Paused";
    case "restore_skipped":
      return "Did not restore";
    case "launch_offer_protect":
      return "Offered Protect";
    case "quit":
      return "Quit";
    default:
      return t.replace(/_/g, " ");
  }
}

const REASONS: { value: string; label: string }[] = [
 { value: "", label: "All reasons" },
 { value: "secret_in_url", label: "Secret in link" },
 { value: "secret_in_header", label: "Secret in header" },
 { value: "secret_in_body", label: "Secret in body" },
 { value: "canary_detected", label: "Canary detected" },
 { value: "host_denied", label: "Host denied" },
 { value: "unsafe_ip", label: "Unsafe IP" },
 { value: "ip_literal", label: "Raw IP (agents)" },
 { value: "threat_phishing", label: "Phishing list" },
 { value: "threat_malware", label: "Malware list" },
 { value: "threat_ads", label: "Ads / trackers list" },
 { value: "threat_list", label: "Threat list (legacy)" },
 { value: "host_not_allowed", label: "Host not allowed" },
];

function looksLikeIP(host: string): boolean {
 const h = (host || "").trim();
 if (!h) return false;
 if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return true;
 if (h.includes(":")) return true;
 return false;
}

export function Activity({
 snap,
 onTipDismiss,
 tipsEnabled = true,
 onOpenSettingsAdvanced,
}: {
 snap?: UISnapshot | null;
 onTipDismiss?: () => void;
 tipsEnabled?: boolean;
 onOpenSettingsAdvanced?: () => void;
}) {
 const [rows, setRows] = useState<DenialView[]>([]);
 const [search, setSearch] = useState("");
 const [reason, setReason] = useState("");
 const [rememberedOnly, setRememberedOnly] = useState(false);
 const [showFilters, setShowFilters] = useState(false);
 const [groupByHost, setGroupByHost] = useState(false);
 const [selectMode, setSelectMode] = useState(false);
 const [selected, setSelected] = useState<DenialView | null>(null);
 const [checked, setChecked] = useState<Record<string, boolean>>({});
 const [err, setErr] = useState("");
 const [info, setInfo] = useState("");
 const [busy, setBusy] = useState(false);
 const [allowRow, setAllowRow] = useState<DenialView | null>(null);
 const [allowBusy, setAllowBusy] = useState(false);
 const [decisionBusy, setDecisionBusy] = useState(false);
 const [week, setWeek] = useState<LocalAnalytics | null>(null);

 const dismissed = snap?.dismissed_tips;

 const load = useCallback(async (opts?: { preserveErr?: boolean }) => {
 setBusy(true);
 if (!opts?.preserveErr) setErr("");
 try {
 const [list, analytics] = await Promise.all([
 api.listDenials({
 search: showFilters ? search : "",
 reason: showFilters ? reason : "",
 remembered_only: showFilters && rememberedOnly,
 limit: 200,
 }),
 api.localAnalytics(7).catch(() => null),
 ]);
 setRows(list ?? []);
 if (analytics) setWeek(analytics);
 setSelected((prev) => {
 if (!prev) return null;
 return (list ?? []).find((r) => r.id === prev.id) ?? null;
 });
 } catch (e) {
 if (!opts?.preserveErr) setErr(String(e));
 } finally {
 setBusy(false);
 }
 }, [search, reason, rememberedOnly, showFilters]);

 useEffect(() => {
 void load();
 }, [load]);

 useEffect(() => {
 const poll = window.setInterval(() => {
 // Poll must not wipe Allow / bulk failure under ConfirmModal.
 void load({ preserveErr: true });
 }, 4000);
 return () => window.clearInterval(poll);
 }, [load]);

 const displayRows = useMemo(() => {
 if (!groupByHost) return rows;
 const best = new Map<string, DenialView>();
 for (const r of rows) {
 const key = (r.host || "").toLowerCase() || r.id;
 const prev = best.get(key);
 if (!prev || r.ts > prev.ts) best.set(key, r);
 }
 return Array.from(best.values()).sort((a, b) => (a.ts < b.ts ? 1 : -1));
 }, [rows, groupByHost]);

 // Bulk allow writes the computer-wide list, so hosts already on it are left out.
 const [selectedHosts, alreadyAllowed] = useMemo(() => {
 const hosts = new Set<string>();
 const done = new Set<string>();
 for (const r of displayRows) {
 // A bulk allow must not turn checks off for a site it would not unblock.
if (!checked[r.id] || !r.host || r.allow_helps === false) continue;
 (r.allow?.computer === "always" ? done : hosts).add(r.host);
 }
 return [Array.from(hosts), done.size];
 }, [checked, displayRows]);

 const removal = useRemoveAllow(
 snap,
 async (host) => {
 setErr("");
 setInfo("Removed the allow for " + host);
 await load();
 },
 (e) => {
 setInfo("");
 setErr(String(e));
 },
 );

 /** The Keep blocked choice in force for a row, if any. */
 function silence(row: DenialView): { label: string; remove: () => Promise<void> } | null {
 const code = denialReason(row);
 const host = (row.host || "").toLowerCase();
 if (row.remembered) {
 return { label: "Silenced", remove: () => api.forgetKeep(row.host, code) };
 }
 const timed = (snap?.timed_denies || []).find(
 (t) => t.host.toLowerCase() === host && (t.reason || "") === code,
 );
 if (!timed) return null;
 return {
 label: "Silenced until " + formatUntil(timed.expires_at),
 remove: () => api.removeTimedDeny(timed.host, code),
 };
 }

 async function removeSilence(remove: () => Promise<void>) {
 setDecisionBusy(true);
 setErr("");
 try {
 await remove();
 setInfo("Removed. DenyOut will ask about this block again.");
 await load();
 } catch (e) {
 setInfo("");
 setErr(String(e));
 } finally {
 setDecisionBusy(false);
 }
 }

 function denialReason(row: DenialView): string {
 return row.primary_reason || row.reasons?.[0] || "";
 }

 function requestAlwaysAllow(row: DenialView) {
 if (looksLikeIP(row.host)) {
 setErr("Raw IP addresses cannot be always-allowed.");
 return;
 }
 setAllowRow(row);
 }

 async function confirmAlwaysAllow() {
 const row = allowRow;
 if (!row) return;
 const code = denialReason(row);
 setAllowBusy(true);
 setErr("");
 try {
 await api.alwaysAllow(row.host, code, row.process || "");
 setAllowRow(null);
 setErr("");
 setInfo("Allowed " + row.host);
 await load();
 } catch (e) {
 setInfo("");
 setErr(String(e));
 // Keep failure visible on ConfirmModal — do not clear err via load().
 await load({ preserveErr: true });
 } finally {
 setAllowBusy(false);
 }
 }

 async function decide(row: DenialView, action: "allow_once" | "keep") {
 setDecisionBusy(true);
 setErr("");
 try {
 const msg = await api.denialAction(row.host, denialReason(row), row.process || "", action);
 setInfo(msg || "Done.");
 await load();
 } catch (e) {
 setInfo("");
 setErr(String(e));
 await load({ preserveErr: true });
 } finally {
 setDecisionBusy(false);
 }
 }

 async function bulkAllow() {
 const hosts = selectedHosts.filter((h) => !looksLikeIP(h));
 if (hosts.length === 0) {
 setErr("Selected rows are raw IPs — they cannot be always-allowed.");
 return;
 }
 try {
 const msg = await api.bulkAlwaysAllow(hosts);
 setErr("");
 setInfo(msg || "Allowed selected sites.");
 setChecked({});
 await load();
 } catch (e) {
 // Partial success still updates disk — reload rows, keep failure message.
 setInfo("");
 setErr(String(e));
 await load({ preserveErr: true });
 }
 }

 function copy(text: string) {
 void navigator.clipboard.writeText(text);
 }

 function toggleCheck(id: string) {
 setChecked((c) => ({ ...c, [id]: !c[id] }));
 }

 function toggleSelectMode() {
 setSelectMode((v) => {
 if (v) setChecked({});
 return !v;
 });
 }

 return (
 <div className="stack">
 {tipsEnabled && (
 <Tip id="activity" dismissed={tipGone(dismissed, "activity")} onDismiss={onTipDismiss}>
 This is your block history. Open a row to decide Allow this site - only when you trust it.
 </Tip>
 )}

 {week && (
 <section className="this-week" aria-label="This week">
 <h3>This week</h3>
 {week.quiet_week ? (
 <p className="muted">Quiet week — that is OK.</p>
 ) : (
 <p>
 Blocked <strong>{week.blocked}</strong>
 {" · "}
 You allowed <strong>{week.you_allowed}</strong>
 {" · "}
 Asked about sites <strong>{week.asked}</strong>
 </p>
 )}
 {week.protect_timeline?.length > 0 && (
 <div className="this-week-timeline">
 <p className="muted">Protection</p>
 <ul>
 {week.protect_timeline.map((ev, i) => (
 <li key={`${ev.ts}-${i}`}>
 {timelineLabel(ev.type)}
 {ev.note ? ` (${ev.note})` : ""}
 </li>
 ))}
 </ul>
 </div>
 )}
 {(week.banners_shown > 0 || week.banners_held_back > 0) && (
 <p className="muted">
 System banners shown {week.banners_shown}, held back {week.banners_held_back}
 </p>
 )}
 <p className="muted">{week.privacy_note}</p>
 <div className="row-actions">
 <button className="btn subtle" type="button" onClick={() => void api.openLogs()}>
 Open diagnostics
 </button>
 </div>
 </section>
 )}

 <div className="toolbar">
 <button className="btn" onClick={() => setShowFilters((v) => !v)}>
 {showFilters ? "Hide filters" : "Filters"}
 </button>
 <button className="btn" onClick={toggleSelectMode}>
 {selectMode ? "Done selecting" : "Select..."}
 </button>
 {selectMode && selectedHosts.length > 0 && (
 <button className="btn primary" onClick={() => void bulkAllow()}>
 Allow selected ({selectedHosts.length})
 </button>
 )}
 {selectMode && alreadyAllowed > 0 && (
 <span className="muted">Already allowed: {alreadyAllowed}</span>
 )}
 <button className="btn subtle" onClick={() => void load()} disabled={busy}>
 Refresh
 </button>
 </div>

 {showFilters && (
 <div className="toolbar">
 <input
 placeholder="Search host, URL, why..."
 value={search}
 onChange={(e) => setSearch(e.target.value)}
 />
 <select value={reason} onChange={(e) => setReason(e.target.value)}>
 {REASONS.map((r) => (
 <option key={r.value || "all"} value={r.value} title={r.value || r.label}>
 {r.label}
 </option>
 ))}
 </select>
 <label className="muted">
 <input
 type="checkbox"
 checked={rememberedOnly}
 onChange={(e) => setRememberedOnly(e.target.checked)}
 />{" "}
 Silenced only
 </label>
 <label className="muted">
 <input
 type="checkbox"
 checked={groupByHost}
 onChange={(e) => setGroupByHost(e.target.checked)}
 />{" "}
 Group by host
 </label>
 </div>
 )}

 {err && <p className="warn-box">{err}</p>}
 {info && !err ? <p className="muted">{info}</p> : null}
 {snap && (snap.problems_alert || snap.mode !== "safe") && (
 <p className="notice-box">
 {snap.problems_alert
 ? "Needs attention — protection may not be working. History can look empty even when you expect blocks. Open Problems or try again from Home."
 : snap.mode === "agents"
   ? "Agents only is on — everyday browsing is not protected like Protect computer. History may show agent blocks. Switch from Home when you want Protect computer."
   : snap.mode === "session"
     ? "Session protection is limited. Switch to Protect computer from Home for everyday browsing."
     : (snap.policy_profile || "").toLowerCase() === "agent"
       ? "Last mode was Agents only — everyday browsing is not protected. Turn Agents only on from Home, or switch to Protect computer from Settings. History may only show My agents blocks until then."
       : "Everyday browsing is not protected right now. History may be empty or only show My agents blocks. Turn on Protect computer from Home when you want that."}
 </p>
 )}
 {displayRows.length === 0 ? (
 <div className="empty card">
 {showFilters && (search.trim() || reason || rememberedOnly) ? (
 <>
 <p>
 <strong>No matches for these filters.</strong>
 </p>
 <p className="muted">
 Clear search, reason, or Silenced only to see the full History again.
 </p>
 <div className="row-actions">
 <button
 className="btn subtle"
 type="button"
 onClick={() => {
 setSearch("");
 setReason("");
 setRememberedOnly(false);
 }}
 >
 Clear filters
 </button>
 </div>
 </>
 ) : (
 <>
 <p>
 <strong>Nothing blocked yet - that is OK.</strong>
 </p>
 <p>
 Every block is recorded here.
 {snap?.problems_alert
 ? " Fix Needs attention from Home or Problems first — until then, DenyOut may not be asking about blocks as usual."
 : snap?.mode === "safe" || snap?.mode === "agents" || snap?.mode === "session"
   ? snap?.quiet_while_away === false
     ? " When you are at the computer, DenyOut asks Keep blocked / Allow this site in the app. Stay quiet while away is off — Ask/block dialogs can still appear while locked or idle (~5 min). Soft OS banners still follow How chatty / System banners (Quiet keeps them off except Protect failed and the tray-hidden hint). Fullscreen quiet is separate (Advanced → Respect fullscreen)."
     : " When you are at the computer, DenyOut asks Keep blocked / Allow this site in the app. With Stay quiet while away on, locked or idle (~5 min) stays quiet and shows one summary when you return. Soft OS banners stay off while away too (Protect failed and tray-hidden on window close can still show). Fullscreen quiet is separate (Advanced → Respect fullscreen)."
   : (snap?.policy_profile || "").toLowerCase() === "agent"
     ? " Last mode was Agents only. Turn it on from Home (or run My agents) to start recording blocks here."
     : " Turn on Protect computer (or run My agents) to start recording blocks here."}
 </p>
 <div className="row-actions">
 <button
 className="btn subtle"
                  onClick={() =>
                    void api
                      .testProtection()
                      .then((m) => {
                        const t = m || "Checked.";
                        // Backend returns a plain string for unhealthy — style as warning.
                        if (/did not stay on|did not start correctly/i.test(t)) {
                          setInfo("");
                          setErr(t);
                        } else {
                          setErr("");
                          setInfo(t);
                        }
                      })
                      .catch((e) => {
                        setInfo("");
                        setErr(String(e));
                      })
                  }
                >
                  Try a safe check...
                </button>
 {onOpenSettingsAdvanced ? (
 <button className="btn subtle" onClick={onOpenSettingsAdvanced}>
 Open diagnostics
 </button>
 ) : null}
 </div>
 </>
 )}
 </div>
 ) : (
 <div className="layout-split">
 <div className="table-wrap">
 <table>
 <thead>
 <tr>
 {selectMode ? <th style={{ width: 36 }} /> : null}
 <th>Time</th>
 <th>Site</th>
 <th>Why</th>
 <th />
 </tr>
 </thead>
 <tbody>
 {displayRows.map((r) => (
 <tr
 key={r.id}
 className={selected?.id === r.id ? "selected" : undefined}
 onClick={() => setSelected(r)}
 >
 {selectMode ? (
 <td onClick={(e) => e.stopPropagation()}>
 <input
 type="checkbox"
 checked={!!checked[r.id]}
 onChange={() => toggleCheck(r.id)}
 aria-label={`Select ${r.host}`}
 />
 </td>
 ) : null}
 <td className="mono">{formatTime(r.ts)}</td>
 <td>
 {r.host || " - "}
 {r.remembered ? <div className="muted">Silenced</div> : null}
 {groupByHost ? <div className="muted">Latest for host</div> : null}
 </td>
 <td title={r.why}>
 <span className={`chip${/threat(?!_ads)|phish|malware/i.test(denialReason(r)) ? " chip-red" : ""}`}>
 {r.title || r.why}
 </span>
 </td>
 <td onClick={(e) => e.stopPropagation()}>
 <div className="row-actions">
 {looksLikeIP(r.host) ? (
 <span className="muted">IP — no allow</span>
 ) : r.allow_helps === false ? (
 <span className="muted">Open for options</span>
 ) : r.allow?.scope ? (
 <AllowStatus
state={r.allow}
busy={removal.busy}
listOnly={r.allow.scope === "agent_list" && denialReason(r) !== "host_not_allowed"}
onAlways={() => requestAlwaysAllow(r)}
 onRemove={() => removal.request(r.allow!, r.host)}
 />
 ) : (
 <>
 <button className="btn subtle" onClick={() => requestAlwaysAllow(r)}>
 Allow this site
 </button>
 {notForAgentNote(r.allow) ? (
 <span className="muted">{notForAgentNote(r.allow)}</span>
 ) : null}
 </>
 )}
 </div>
 </td>
 </tr>
 ))}
 </tbody>
 </table>
 </div>
 <aside className="drawer">
 {selected ? (
 <>
 <h3>{selected.host || "Blocked"}</h3>
 <p>
 <strong>{selected.title || "Blocked"}</strong>
 </p>
 <p>{selected.explain || selected.why || "Blocked for your safety."}</p>
 {selected.rule ? (
 <p className="muted">
 Rule that fired: <strong>{selected.rule}</strong>
 </p>
 ) : null}
 {selected.fix ? <p className="muted">{selected.fix}</p> : null}
 <p className="url muted">{selected.url || " - "}</p>
 <div className="row-actions">
 {(() => {
 const state = selected.allow;
 const noAllow = looksLikeIP(selected.host) || selected.allow_helps === false;
 const allowed = !noAllow && state?.scope ? state : null;
 const kept = silence(selected);
 const agentRow = (selected.process || "").startsWith("wrap:");
 // An allow never releases these, so "Keep blocked" still means something.
 const stillBlocks = ["canary_detected", "host_denied"].includes(denialReason(selected));
 return (
 <>
 {allowed ? (
 <AllowStatus
state={allowed}
busy={removal.busy}
listOnly={allowed.scope === "agent_list" && denialReason(selected) !== "host_not_allowed"}
 onAlways={() => requestAlwaysAllow(selected)}
 onRemove={() => removal.request(allowed, selected.host)}
 />
 ) : null}
 {/* "Keep blocked" on an allowed site would not block it, so it is not offered. */}
 {allowed && !stillBlocks ? null : kept ? (
 <>
 <span className="chip" title="You chose Keep blocked">
 {kept.label}
 </span>
 <button
 className="btn subtle"
 disabled={decisionBusy}
 onClick={() => void removeSilence(kept.remove)}
 >
 Remove
 </button>
 </>
 ) : (
 <button
 className="btn primary"
 disabled={decisionBusy}
 onClick={() => void decide(selected, "keep")}
 >
 Keep blocked
 </button>
 )}
 {looksLikeIP(selected.host) ? (
 <p className="muted" style={{ margin: 0 }}>
 Raw IPs cannot be allowed here. Under Protect computer, many public IPs are
 allowed; some blocks still depend on the reason.
 </p>
 ) : selected.allow_helps === false ? (
 <p className="muted" style={{ margin: 0 }}>
 Allowing the site would not release this block.
 </p>
 ) : allowed ? null : (
 <>
 {agentRow && !state?.agent_running ? null : (
 <button
 className="btn"
 disabled={decisionBusy}
 title={
 agentRow
 ? "Allows this site until the agent stops"
 : "Allows this site for 15 minutes, then blocks again"
 }
 onClick={() => void decide(selected, "allow_once")}
 >
 {agentRow ? "Allow for this run" : "Allow once (15 min)"}
 </button>
 )}
 <button
 className="btn"
 disabled={decisionBusy}
 onClick={() => requestAlwaysAllow(selected)}
 >
 Allow this site
 </button>
 {notForAgentNote(state) ? (
 <p className="muted" style={{ margin: 0 }}>
 {notForAgentNote(state)}
 </p>
 ) : null}
 </>
 )}
 </>
 );
 })()}
 <button className="btn subtle" onClick={() => copy(selected.url || selected.host)}>
 Copy URL
 </button>
 </div>
 <p className="muted drawer-note">
 Secrets in URLs are redacted in the UI. Allow this site matches the in-app prompt.
 </p>
 <details className="tech-details">
 <summary>Technical details</summary>
 <dl>
 <dt>Reason codes</dt>
 <dd className="mono" title={selected.reasons?.join(", ")}>
 {(selected.reasons || []).map(humanReasonLabel).join(", ") || " - "}
 </dd>
 <dt>Primary</dt>
 <dd title={selected.primary_reason || undefined}>
 {selected.primary_reason
 ? humanReasonLabel(selected.primary_reason)
 : " - "}
 {selected.primary_reason ? (
 <span className="mono muted" style={{ marginLeft: 6 }}>
 ({selected.primary_reason})
 </span>
 ) : null}
 </dd>
 <dt>Method</dt>
 <dd>{selected.method || " - "}</dd>
 <dt>Process</dt>
 <dd className="mono">{selected.process || " - "}</dd>
 <dt>Policy</dt>
 <dd className="mono">{selected.policy_profile || " - "}</dd>
 <dt>Detectors</dt>
 <dd className="mono">{selected.detectors?.join(", ") || " - "}</dd>
 <dt>When</dt>
 <dd className="mono">{selected.ts}</dd>
 </dl>
 </details>
 </>
 ) : (
 <p className="muted">Select a row to see why it was blocked and what you can do.</p>
 )}
 </aside>
 </div>
 )}

 {allowRow ? (
 <ConfirmModal
 title={`Allow ${allowRow.host}?`}
 body={
 (allowRow.process || "").startsWith("wrap:")
 ? snap?.mode === "safe" && snap?.protection_on
   ? `Allow this site for Protect computer and this agent?\n\n${ALLOW_EFFECT}`
   : `Always allow for this agent (and on the global allow list). ${ALLOW_EFFECT}`
: ALLOW_EFFECT
 }
 busy={allowBusy}
 error={err}
 confirmLabel="Allow this site"
 onCancel={() => setAllowRow(null)}
 onConfirm={() => void confirmAlwaysAllow()}
 />
 ) : null}
 {removal.modal}
 </div>
 );
}

function formatTime(ts: string): string {
  const t = Date.parse(ts || "");
  if (Number.isNaN(t)) return ts || " - ";
  const d = new Date(t);
  const now = new Date();
  const sameDay =
    d.getFullYear() === now.getFullYear() &&
    d.getMonth() === now.getMonth() &&
    d.getDate() === now.getDate();
  if (sameDay) {
    return d.toLocaleTimeString(undefined, {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}
