/**
 * One way to show "this host is already allowed" and to remove it, used by History,
 * Home and Settings. The state comes from the backend, which matches hosts the way
 * the proxy does; the UI does not re-match them.
 */
import { useState } from "react";
import { formatUntil } from "../formatUntil";
import { AllowState, api, UISnapshot } from "../wails";
import { ConfirmModal } from "./ConfirmModal";

export function allowLabel(s: AllowState): string {
  switch (s.scope) {
    case "always":
      return "Allowed";
    case "timed":
      return `Allowed until ${formatUntil(s.until || "")}`;
    case "run":
      return "Allowed until protection stops";
    case "agent":
      return "Allowed for this agent";
    case "agent_list":
      return "On this agent’s allow list";
    case "agent_run":
      return "Allowed until this agent stops";
    default:
      return "";
  }
}

function allowTitle(s: AllowState): string {
  const parts: string[] = [];
  if (s.entry?.startsWith("*.")) parts.push(`Covered by ${s.entry}.`);
  if (s.scope === "agent_list")
    parts.push("This agent can reach the site. Secret and threat checks still apply to it.");
  if (s.profile_id && s.computer) parts.push("Also allowed on the computer-wide list.");
  return parts.join(" ");
}

/** What "Allow this site" does, said in every confirmation of it. */
export const ALLOW_EFFECT =
  "DenyOut will stop blocking this host, including secrets sent to it. Canary values stay blocked.";

/** Shown beside an Allow button when only the computer-wide list has the host. */
export function notForAgentNote(s?: AllowState): string {
  if (!s || s.scope || !s.profile_id || !s.computer) return "";
  return "Allowed on this computer, not for this agent";
}

/** Chip in place of the Allow button; Remove is always the way back. */
export function AllowStatus({
  state,
  busy,
  onAlways,
  onRemove,
  listOnly,
}: {
  state: AllowState;
  busy?: boolean;
  /** The block is not about the list, so being on an agent's list does not release it. */
  listOnly?: boolean;
  /** Offered when the allow is temporary. */
  onAlways?: () => void;
  onRemove: () => void;
}) {
  const temporary = state.scope === "timed" || state.scope === "run" || state.scope === "agent_run";
  return (
    <>
      <span className="chip chip-green" title={allowTitle(state) || undefined}>
        {allowLabel(state)}
      </span>
      {(temporary || listOnly) && onAlways ? (
        <button className="btn" type="button" disabled={busy} onClick={onAlways}>
          Always allow
        </button>
      ) : null}
      <button className="btn subtle" type="button" disabled={busy} onClick={onRemove}>
        Remove
      </button>
    </>
  );
}

/** Whether removing a computer-wide allow restarts protection. */
function restartNoun(snap?: UISnapshot | null): string {
  if (snap?.mode !== "safe" && snap?.mode !== "agents") return "";
  return snap.mode === "agents" || (snap.policy_profile || "").toLowerCase() === "agent"
    ? "Agents only"
    : "Protect";
}

export type Removal = { title: string; body: string; confirmLabel: string };

/** The confirmation a removal needs, or null when it can happen at once. */
export function removalConfirm(state: AllowState, snap?: UISnapshot | null): Removal | null {
  if (state.scope !== "always" && state.scope !== "timed") return null;
  const entry = state.entry || "";
  const noun = restartNoun(snap);
  const wildcard = entry.startsWith("*.");
  if (!noun && !wildcard) return null;
  return {
    title: `Remove allow for ${entry}?`,
    body: [
      wildcard ? `This removes the allow for every subdomain of ${entry.slice(2)}.` : "",
      noun
        ? `Removing this allow while ${noun} is on restarts protection (may ask for a password).`
        : "",
    ]
      .filter(Boolean)
      .join("\n\n"),
    confirmLabel: noun ? "Remove and restart" : "Remove",
  };
}

function remove(state: AllowState): Promise<void> {
  const entry = state.entry || "";
  if (state.scope === "always") return api.removeAlways(entry);
  if (state.scope === "timed") return api.removeTimedAllow(entry);
  return api.removeScopedAllow(state.profile_id || "", entry);
}

/** Remove for History and Home: confirms like Settings does, then reports back. */
export function useRemoveAllow(
  snap: UISnapshot | null | undefined,
  onRemoved: (host: string) => void | Promise<void>,
  onError: (e: unknown) => void,
) {
  const [pending, setPending] = useState<(Removal & { state: AllowState; host: string }) | null>(null);
  const [busy, setBusy] = useState(false);

  async function run(state: AllowState, host: string) {
    setBusy(true);
    try {
      await remove(state);
      await onRemoved(host);
    } catch (e) {
      onError(e);
    } finally {
      setPending(null);
      setBusy(false);
    }
  }

  return {
    busy,
    request(state: AllowState, host: string) {
      const c = removalConfirm(state, snap);
      if (c) setPending({ ...c, state, host });
      else void run(state, host);
    },
    modal: pending ? (
      <ConfirmModal
        title={pending.title}
        body={pending.body}
        busy={busy}
        confirmLabel={pending.confirmLabel}
        onCancel={() => setPending(null)}
        onConfirm={() => void run(pending.state, pending.host)}
      />
    ) : null,
  };
}
