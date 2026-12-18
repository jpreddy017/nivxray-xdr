import React from "react";
import { Link, Navigate, useLocation, useNavigate, useParams } from "react-router-dom";
import { RefreshCw, ShieldCheck } from "lucide-react";
import SandboxEvidence from '@/components/SandboxEvidence';
import NivXForgeConsole from "@/nivxforge/NivXForgeConsole";
import { clearPivot, initialPivot, sandboxEnabled, useSandboxScope } from "../components/SandboxPivot";
import HashLookup from "./HashLookup";
import CrucibleStatus from "./CrucibleStatus";
import "./EdrCruciblePage.css";

const sections = [
  ["analysis", "File Analysis", "Check a file or its SHA-256. You can request static analysis if the private station has approved the file."],
  ["submissions", "Submitted Files", "Follow linked submissions from intake to their latest recorded analysis state."],
  ["reports", "Analysis Reports", "Review report findings alongside their source, coverage and limitations."],
  ["installers", "Application & Installer Analysis", "Review application and package evidence. Static findings cannot establish what an installer changed."],
  ["prevalence", "File Prevalence", "Check the last 14 days of EDR observations. A missing sighting cannot establish that a file is safe or absent."],
  ["retrospective", "Retrospective Detections", "Compare later intelligence matches with the original analysis and its timestamp."],
];

function Review({ scope, section }) {
  const [view, title, hint] = section;
  const { state } = useLocation();
  const navigate = useNavigate();
  const [pivot] = React.useState(() => initialPivot(state?.sandboxPivot, scope));
  const [sha256, setHash] = React.useState(pivot?.sha256 || "");
  const source = pivot?.source;
  const selectedSource = sha256 === pivot?.sha256 && source;
  const [revision, refresh] = React.useReducer(n => n + 1, 0);
  React.useLayoutEffect(() => { clearPivot(); }, []);
  return <section className="nv-sandbox" aria-labelledby="nv-sandbox-title">
    <header>
      <div><h1 id="nv-sandbox-title" className="page-h1">Crucible Sandbox</h1>
        <p>Customer <strong>{scope.tenant}</strong></p>
      </div>
      <span><ShieldCheck size={16} aria-hidden="true" />Audit only</span>
    </header>
    <nav aria-label="Crucible Sandbox views">
      {sections.map(([id, label]) => <Link key={id} to={"/edr/crucible/" + id} replace={!!source}
        aria-current={id === view ? "page" : undefined}>{label}</Link>)}
    </nav>
    {source && <section className="nv-sandbox__source" aria-label="Device Trajectory context">
      <button type="button" className="btn" onClick={() => navigate(-1)}>← Back to Device Trajectory</button>
      {selectedSource && <div>
        <strong>{source.role}{source.filename ? " · " + source.filename : ""}</strong>
        <dl>
          <div><dt>Computer</dt><dd dir="auto">{source.device}</dd></div>
          {source.observed && <div><dt>Observed</dt><dd>{source.observed}</dd></div>}
          {source.eventId && <div><dt>Event</dt><dd><code>{source.eventId}</code></dd></div>}
        </dl>
        <p>Checking this SHA-256 only. No file was uploaded and no endpoint action was sent.</p>
      </div>}
    </section>}
    <div className="nv-sandbox__intro">
      <div><h2>{title}</h2><p>{hint}</p>
        <HashLookup customer={scope.tenant} initialHash={sha256} onDigest={setHash} localFile={view === "analysis"}
                    prevalence={view === "prevalence"} />
        {sha256 && <p className="nv-sandbox__digest">Selected SHA-256 <code>{sha256}</code></p>}
      </div>
      <aside aria-label="Authorized case summary">
        <div><strong>Case evidence</strong>
          <button type="button" className="btn" onClick={refresh}>
            <RefreshCw size={13} aria-hidden="true" /> Refresh
          </button>
        </div>
        <CrucibleStatus key={revision} customer={scope.tenant} />
        {view === "analysis" && <dl className="nv-sandbox__policy" aria-label="Analysis policy">
          <div><dt>Submission</dt><dd>Operator approval</dd></div>
          <div><dt>Endpoint file retrieval</dt><dd>Off</dd></div>
          <div><dt>Automatic submission</dt><dd>Off</dd></div>
          <div><dt>Windows execution</dt><dd>Unavailable</dd></div>
        </dl>}
      </aside>
    </div>
    <SandboxEvidence sha256={sha256} view={view} />
  </section>;
}

function CustomerReview({ section }) {
  const scope = useSandboxScope();
  const [expired, expire] = React.useState(false);
  React.useEffect(() => {
    function revoke(event) {
      if (event.type === "storage" && event.key && !["nvx_email", "nvx_token"].includes(event.key)) return;
      clearPivot();
      expire(true);
    }
    window.addEventListener("storage", revoke);
    window.addEventListener("pagehide", revoke);
    return () => {
      window.removeEventListener("storage", revoke);
      window.removeEventListener("pagehide", revoke);
    };
  }, []);
  if (expired) return <p role="status">Session changed. Reload to verify your access.</p>;
  if (!scope) return <p role="status">Select an authorized customer to review Crucible evidence.</p>;
  return <Review key={JSON.stringify([scope.tenant, scope.actor])} scope={scope} section={section} />;
}

export default function EdrCruciblePage() {
  const { view = "analysis" } = useParams();
  const section = sections.find(([id]) => id === view);
  if (!sandboxEnabled) return <Navigate to="/edr" replace />;
  if (!section) return <Navigate to="/edr/crucible/analysis" replace />;
  return <NivXForgeConsole activeTab="crucible">
    <CustomerReview section={section} />
  </NivXForgeConsole>;
}
