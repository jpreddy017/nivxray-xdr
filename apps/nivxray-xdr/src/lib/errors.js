/**
 * Normalizes FastAPI error payloads into a human-readable string.
 *
 * `detail` is not always a string:
 *   - 401  "Invalid credentials"                  → string
 *   - 429  { error, reason, retry_after_seconds }  → object (login rate limit)
 *   - 422  [ { msg, loc, type }, ... ]             → array (validation)
 * Rendering the non-string shapes via String(detail) produces
 * "[object Object]", which is exactly the defect this prevents.
 */

export function formatRetryAfter(seconds) {
  const s = Number(seconds);
  if (!Number.isFinite(s) || s <= 0) return "a moment";
  if (s < 60) return `${Math.ceil(s)} second${Math.ceil(s) === 1 ? "" : "s"}`;
  const mins = Math.ceil(s / 60);
  return `${mins} minute${mins === 1 ? "" : "s"}`;
}

export function formatRateLimit(detail) {
  const wait = formatRetryAfter(detail?.retry_after_seconds);
  return detail?.reason === "locked"
    ? `Too many failed sign-in attempts — this account is temporarily locked. Try again in ${wait}.`
    : `Too many sign-in attempts. Please wait ${wait} before trying again.`;
}

export function formatApiErrorDetail(detail) {
  if (detail == null) return "";
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail
      .map((d) => (typeof d === "string" ? d : typeof d?.msg === "string" ? d.msg : ""))
      .filter(Boolean)
      .join(" · ");
  }
  if (typeof detail === "object") {
    if (detail.error === "rate_limited") return formatRateLimit(detail);
    if (typeof detail.msg === "string") return detail.msg;
    if (typeof detail.message === "string") return detail.message;
    if (typeof detail.reason === "string") return detail.reason;
    if (typeof detail.error === "string") return detail.error;
  }
  return "";
}

export function formatApiError(err, fallback = "Request failed") {
  const status = err?.response?.status;
  const fromDetail = formatApiErrorDetail(err?.response?.data?.detail);
  if (status === 428) {
    return "This password was reset by an administrator — set a new password to continue.";
  }
  if (fromDetail) return fromDetail;
  if (status === 429) {
    const retry = err?.response?.headers?.["retry-after"];
    return retry
      ? `Too many sign-in attempts. Please wait ${formatRetryAfter(retry)} before trying again.`
      : "Too many sign-in attempts. Please wait before trying again.";
  }
  if (err?.friendlyMessage) return err.friendlyMessage;
  if (typeof err?.message === "string" && err.message) return err.message;
  return fallback;
}
