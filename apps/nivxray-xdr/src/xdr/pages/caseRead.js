import React from "react";
import { activeTenant, TENANT_BOUND_EVENT } from "@/lib/tenant";

function subscribe(notify) {
  window.addEventListener(TENANT_BOUND_EVENT, notify);
  window.addEventListener("storage", notify);
  return () => {
    window.removeEventListener(TENANT_BOUND_EVENT, notify);
    window.removeEventListener("storage", notify);
  };
}

export function useCaseTenant() {
  return React.useSyncExternalStore(subscribe, activeTenant, () => null);
}

// The V2 ingestion router assigns case_golden_<dataset_id>_<suffix> to
// golden-corpus runs. These cases can exist without any incident at all.
export function validationData(record) {
  if (!record) return false;
  const tags = Array.isArray(record.tags) ? record.tags : [];
  return record.synthetic === true || record.is_synthetic === true || record.fixture === true ||
    [record.case_id, record.id, record.data_label, record.source, ...tags].some(value =>
      typeof value === "string" && /^(case_golden_|golden(?:$|[-_: ])|fixture\b|synthetic\b)/i.test(value));
}

export function caseReadError(err, subject) {
  const code = err?.response?.status;
  if ([401, 403, 404].includes(code)) return subject + " unavailable for this account or customer.";
  if (code === 408 || code === 504 || ["ECONNABORTED", "ETIMEDOUT"].includes(err?.code))
    return subject + " request timed out. Retry the read.";
  if (code === 503) return subject + " service unavailable. Check that the service is enabled.";
  if (code === 429) return "Too many requests. Please retry later.";
  if (err?.code === "CASE_BINDING") return subject + " could not be verified for this case.";
  return subject + " could not be loaded" + (Number.isInteger(code) ? " (HTTP " + code + ")." : ".");
}

function requireBinding(ok) {
  if (!ok) throw Object.assign(new Error("Unexpected case response"), { code: "CASE_BINDING" });
}

export function readCase(data, caseId, tenant) {
  requireBinding(data?.ok === true && data.case_id === caseId &&
    (!data.engine_association || data.engine_association.case_id === caseId) &&
    (data.tenant_id == null || data.tenant_id === tenant));
  return data;
}

export function readArtifacts(body, caseId, tenant) {
  const data = readCase(body, caseId, tenant);
  const rows = data.artifacts;
  requireBinding(Array.isArray(rows) && data.count === rows.length && rows.length <= 500);
  for (const row of rows) {
    requireBinding(row && typeof row.artifact_iid === "string" && row.artifact_iid &&
      typeof row.kind === "string" && typeof row.sha256 === "string" && /^[a-f0-9]{64}$/i.test(row.sha256) &&
      Array.isArray(row.related_case_ids) && row.related_case_ids.includes(caseId) &&
      (row.tenant_id == null || row.tenant_id === tenant) &&
      [row.source, row.acquisition_time, row.value].every(value => value == null || typeof value === "string"));
  }
  return rows;
}

export function readInvestigation(body, caseId, tenant) {
  const data = readCase(body, caseId, tenant);
  requireBinding(data.header && data.header.case_id === caseId &&
    (!data.ikg || data.ikg.case_id === caseId));
  // The builder defaults an empty model to benign with a score of zero.
  // Suppress that header when no associated observations support it.
  if (data.engine_association?.state === "NOT_ASSOCIATED" || data.header.event_count === 0)
    return { ...data, header: { case_id: caseId, event_count: 0 }, noObservations: true };
  const story = Array.isArray(data.story)
    ? { steps: data.story.map(step => ({ ...step, stage: step.tactic, summary: step.text })) }
    : data.story;
  return { ...data, story };
}
