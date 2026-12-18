import React from "react";
import { ArrowRight, FileSearch, X } from "lucide-react";
import SandboxEvidence from "@/components/SandboxEvidence";
import { activeTenant, TENANT_BOUND_EVENT } from "@/lib/tenant";
import "./FileAnalysisDialog.css";

export default function FileAnalysisDialog({ selection, onClose, onWorkspace }) {
  const { source, digest, tenant } = selection;
  const modal = React.useRef(null);
  const title = React.useId();
  React.useLayoutEffect(() => {
    const dialog = modal.current;
    const origin = document.activeElement;
    // Native modality also makes the trajectory and its response actions inert.
    if (dialog.showModal) dialog.showModal();
    else dialog.setAttribute("open", "");
    dialog.querySelector("[data-close]").focus({ preventScroll: true });
    const invalidate = event => {
      if (event.type === "storage" && event.key && !["nvx_tenant", "nvx_email", "nvx_token"].includes(event.key)) return;
      onClose();
    };
    const events = ["storage", "pagehide", TENANT_BOUND_EVENT];
    events.forEach(name => window.addEventListener(name, invalidate));
    return () => {
      events.forEach(name => window.removeEventListener(name, invalidate));
      dialog.close?.();
      if (origin?.isConnected) origin.focus?.({ preventScroll: true });
    };
  }, [onClose]);
  function keys(event) {
    event.stopPropagation();
    if (event.key === "Escape") {
      event.preventDefault();
      onClose();
    } else if (event.key === "Tab") {
      const buttons = modal.current.querySelectorAll("button:not(:disabled),a[href]");
      const start = buttons[0], end = buttons[buttons.length - 1];
      if (event.shiftKey ? document.activeElement === start : document.activeElement === end) {
        event.preventDefault();
        (event.shiftKey ? end : start).focus();
      }
    }
  }
  return <dialog ref={modal} className="v3-file-dialog v3-scroll" aria-labelledby={title} aria-modal="true"
    onKeyDown={keys} onCancel={e => { e.preventDefault(); onClose(); }}
    onClick={e => { e.stopPropagation(); if (e.target === e.currentTarget) onClose(); }}>
    <div className="v3-file-dialog__body">
      <header>
        <FileSearch size={24} aria-hidden />
        <div><span>Crucible Sandbox</span><h2 id={title}>Analyze file</h2></div>
        <button type="button" data-close className="v3-btn v3-sq" aria-label="Close file analysis" onClick={onClose}><X size={16} /></button>
      </header>
      <dl className="v3-file-dialog__facts">
        <div><dt>File name</dt><dd dir="auto">{source.filename || "Not reported"}</dd></div>
        <div><dt>File role</dt><dd>{source.role}</dd></div>
        <div><dt>Computer</dt><dd dir="auto">{source.device}</dd></div>
        <div><dt>Observed</dt><dd>{source.observed ? <time dateTime={source.observed}>{source.observed.replace("T", " ").replace("Z", " UTC")}</time> : "Not reported"}</dd></div>
        <div><dt>Customer</dt><dd>{tenant}</dd></div>
        <div><dt>Event</dt><dd><code>{source.eventId}</code></dd></div>
        <div><dt>SHA-256</dt><dd><code>{digest}</code></dd></div>
      </dl>
      <SandboxEvidence sha256={digest} view="analysis" />
      <footer>
        <button type="button" className="v3-btn" onClick={onClose}>Close</button>
        <button type="button" className="v3-btn v3-btn-blue" onClick={() => {
          if (activeTenant() === tenant) onWorkspace();
          else onClose();
        }}>Open File Analysis <ArrowRight size={15} aria-hidden /></button>
      </footer>
    </div>
  </dialog>;
}
