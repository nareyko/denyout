/**
 * Programs that do not trust DenyOut's certificate yet, and sites that are not
 * inspected. Inspection is only switched off here, by the user.
 */
import { useState } from "react";
import { api, UISnapshot } from "../wails";
import { ConfirmModal } from "./ConfirmModal";

export function CertCard({ snap, onChanged }: { snap: UISnapshot; onChanged?: () => void }) {
  const [skip, setSkip] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const restart = snap.restart_programs || [];
  const trouble = snap.cert_trouble || [];
  const skipped = snap.no_inspect || [];
  if (!restart.length && !trouble.length && !skipped.length) return null;

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setErr("");
    try {
      await action();
      setSkip("");
      onChanged?.();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <h2>Certificate</h2>
      {restart.length ? (
        <p>Restart these so they trust DenyOut: {restart.join(", ")}.</p>
      ) : null}
      {trouble.map((host) => (
        <div key={host} className="row-actions">
          <span>
            A program keeps refusing the certificate for <span className="mono">{host}</span>. Restart
            it, or stop inspecting this site.
          </span>
          <button className="btn" type="button" disabled={busy} onClick={() => setSkip(host)}>
            Do not inspect
          </button>
          <button
            className="btn subtle"
            type="button"
            disabled={busy}
            onClick={() => void run(() => api.dismissCertTrouble(host))}
          >
            Dismiss
          </button>
        </div>
      ))}
      {skipped.map((host) => (
        <div key={host} className="row-actions">
          <span>
            Not inspected: <span className="mono">{host}</span>
          </span>
          <button
            className="btn subtle"
            type="button"
            disabled={busy}
            onClick={() => void run(() => api.inspectAgain(host))}
          >
            Inspect again
          </button>
        </div>
      ))}
      {err ? <p className="warn-box">{err}</p> : null}
      {skip ? (
        <ConfirmModal
          title={`Stop inspecting ${skip}?`}
          body={
            "DenyOut will no longer see what is sent to this site, so a secret or a canary sent there is not caught. " +
            "Do this only for a site you trust. You will be asked for your password."
          }
          busy={busy}
          error={err}
          confirmLabel="Do not inspect"
          onCancel={() => setSkip("")}
          onConfirm={() => void run(() => api.skipInspection(skip))}
        />
      ) : null}
    </div>
  );
}
