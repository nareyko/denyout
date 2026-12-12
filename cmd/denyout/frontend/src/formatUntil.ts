/** Time-only today; include the day when it is another one (matches chrome and tray). */
export function formatUntil(iso: string): string {
  const t = Date.parse(iso || "");
  if (Number.isNaN(t)) return iso || "";
  const d = new Date(t);
  const now = new Date();
  if (d.toDateString() === now.toDateString()) {
    return d.toLocaleTimeString(undefined, {
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    });
  }
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}
