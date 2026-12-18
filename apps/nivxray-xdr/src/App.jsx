/**
 * NivXRay XDR standalone router.
 *
 * Routes are kept at their pathnames as they existed in the base app
 * (e.g. `/xdr`, `/xdr/incidents/:id`, `/edr/detections`) so every
 * data-testid and internal navigate() call in the moved source stays
 * byte-identical.  Vite `base: "/xdr/"` handles asset URL prefixing.
 */
import React, { lazy, Suspense } from "react";
import { Routes, Route, Navigate, useLocation, useParams } from "react-router-dom";
import { HOME_PATH, documentTitleFor } from "@/productScope";
import ProductScopeGuard from "@/components/ProductScopeGuard";

import { useAuth } from "@/lib/auth";
import { useAccess } from "@/xdr/access/AccessProvider";
import LoginPage from "@/pages/LoginPage";
import ForgotPasswordPage from "@/pages/ForgotPasswordPage";
import ResetPasswordPage from "@/pages/ResetPasswordPage";
import AccountsPage from "@/pages/AccountsPage";
import ForcedPasswordChange from "@/components/ForcedPasswordChange";

const XdrDashboardPage        = lazy(() => import("@/xdr/pages/XdrDashboardPage"));
// B2-NAV · `/xdr/control-center` is the canonical landing. The previous
// card-heavy MSS Dashboard stays reachable at `/xdr/mss-dashboard/_legacy`
// so nothing is deleted while the new surface is in review.
const XdrControlCenterPage    = lazy(() => import("@/xdr/pages/XdrControlCenterPage"));
const XdrMssDashboardPage     = lazy(() => import("@/xdr/pages/XdrMssDashboardPage"));
const XdrHuntingPage          = lazy(() => import("@/xdr/pages/XdrHuntingPage"));
const XdrReportsPage          = lazy(() => import("@/xdr/pages/XdrReportsPage"));
const XdrClientManagementPage = lazy(() => import("@/xdr/pages/XdrClientManagementPage"));
// Slice 1 · Data Sources is a first-class XDR destination, not an admin page.
const DataSourcesPage         = lazy(() => import("@/xdr/datasources/DataSourcesPage"));
// Lane G · Data Sources → Windows. Per-channel acquisition, understanding and
// detection truth, with the five dimensions kept independent.
const WindowsPage             = lazy(() => import("@/xdr/datasources/windows/WindowsPage"));
// Lane H · Event Explorer. Source-agnostic canonical event surface.
const XdrEventExplorerPage    = lazy(() => import("@/xdr/pages/XdrEventExplorerPage"));
// E2E-3 · ONE authoritative asset inventory. `/xdr/endpoints` redirects here.
const AssetsPage              = lazy(() => import("@/xdr/assets/AssetsPage"));
// Task 2 · ONE incident queue. The nx surface (dense table → contextual
// pane → investigation) owns `/xdr/incidents`; the earlier ux0-styled
// split view is retired because its capabilities — search, sort, inline
// inspection and per-tab pivots — are all carried here, and a second
// visual system on the same workflow is the thing we are removing.
const XdrIncidentsPage        = lazy(() => import("@/xdr/pages/XdrIncidentsPage"));
const XdrIncidentDetailPage   = lazy(() => import("@/xdr/pages/XdrIncidentDetailPage"));
// E2E-UX0 · non-destructive design prototype at `/xdr/_ux0-preview`.
const Ux0PreviewPage          = lazy(() => import("@/xdr/ux0/Ux0PreviewPage"));
// E2E-UX0 Wave 1 · Cortex-reference incident workspace (additive preview).
const Ux0CortexWorkspace      = lazy(() => import("@/xdr/ux0/Ux0CortexWorkspace"));
const XdrDeviceTrajectoryPage = lazy(() => import("@/xdr/pages/XdrDeviceTrajectoryPage"));
const XdrEntity360Page        = lazy(() => import("@/xdr/pages/XdrEntity360Page"));
const XdrFleetFileTrajectoryPage =
  lazy(() => import("@/xdr/pages/XdrFleetFileTrajectoryPage"));
const XdrIncidentDomainPage   = lazy(() => import("@/xdr/pages/XdrIncidentDomainPage"));
const XdrReservedPage         = lazy(() => import("@/xdr/pages/XdrReservedPage"));
const XdrThreatIntelPage      = lazy(() => import("@/xdr/pages/XdrThreatIntelPage"));
const XdrIocIntelPage         = lazy(() => import("@/xdr/pages/XdrIocIntelPage"));
const XdrCommandIntelPage     = lazy(() => import("@/xdr/pages/XdrCommandIntelPage"));
const XdrMalwareIntelPage     = lazy(() => import("@/xdr/pages/XdrMalwareIntelPage"));
const XdrAdminPage            = lazy(() => import("@/xdr/pages/XdrAdminPage"));
const XdrMitreHeatmap         = lazy(() => import("@/xdr/pages/XdrMitreHeatmap"));
const XdrPlaybooksPage        = lazy(() => import("@/xdr/pages/XdrPlaybooksPage"));
const XdrPlaybookDesigner     = lazy(() => import("@/xdr/pages/XdrPlaybookDesignerPage"));
const XdrAutomationRulesPage  = lazy(() => import("@/xdr/pages/XdrAutomationRulesPage"));
const XdrAutomationRuleEditor = lazy(() => import("@/xdr/pages/XdrAutomationRuleEditorPage"));
const XdrApprovalsPage        = lazy(() => import("@/xdr/pages/XdrApprovalsPage"));
const XdrEvidenceRefPage      = lazy(() => import("@/xdr/pages/XdrEvidenceRefPage"));
const XdrDetectionsPage       = lazy(() => import("@/xdr/pages/XdrDetectionsPage"));
const XdrDetectionRuleEditor  = lazy(() => import("@/xdr/pages/XdrDetectionRuleEditorPage"));
const XdrRuleTuningPage       = lazy(() => import("@/xdr/pages/XdrRuleTuningPage"));
const XdrKbPage               = lazy(() => import("@/xdr/pages/XdrKbPage"));
const XdrDocsPage             = lazy(() => import("@/xdr/pages/XdrDocsPage"));
const XdrExposurePage         = lazy(() => import("@/xdr/pages/XdrExposurePage"));
const XdrRuleStudioPage       = lazy(() => import("@/xdr/pages/XdrRuleStudioPage"));
const XdrInvestigationsListPage   = lazy(() => import("@/xdr/pages/XdrInvestigationsListPage"));
const XdrInvestigationWorkspacePage = lazy(() => import("@/xdr/pages/XdrInvestigationWorkspacePage"));
const XdrEvidenceExplorerPage     = lazy(() => import("@/xdr/pages/XdrEvidenceExplorerPage"));
const EdrTrajectoryResolver       = lazy(() => import("@/nivxforge/pages/EdrTrajectoryResolver"));
const XdrEndpointsPage            = lazy(() => import("@/xdr/pages/XdrEndpointsPage"));   // retained · superseded by AssetsPage, kept for rollback
const XdrSearchPage               = lazy(() => import("@/xdr/pages/XdrSearchPage"));
const EdrTrajectoryRedirect       = lazy(() => import("@/nivxforge/EdrTrajectoryRedirect"));
const XdrNotImplementedPage       = lazy(() => import("@/xdr/pages/XdrNotImplementedPage"));

const EdrOverviewPage        = lazy(() => import("@/nivxforge/pages/EdrOverviewPage"));
const EdrDetectionsPage      = lazy(() => import("@/nivxforge/pages/EdrDetectionsPage"));
const EdrProcessTreePage     = lazy(() => import("@/nivxforge/pages/EdrProcessTreePage"));
const EdrCampaignStoryPage   = lazy(() => import("@/nivxforge/pages/EdrCampaignStoryPage"));
// /edr/device-trajectory: flag VITE_E3_DT_CONTRACT_PREVIEW (default OFF) → renders EdrDeviceTrajectoryPage unchanged.
const DeviceTrajectoryEntry = lazy(() => import("@/nivxforge/trajectory_amp/DeviceTrajectoryEntry"));

const EdrReserved = lazy(() =>
  import("@/nivxforge/pages/EdrReservedPages").then((m) => ({ default: m })),
);

// Reserved endpoint-console tabs — each is a tiny stub in the source.
const EdrCruciblePage = lazy(() => import("@/nivxforge/pages/EdrCruciblePage"));
const EdrFilesPage      = lazy(() => import("@/nivxforge/pages/EdrFilesPage"));
const EdrNetworkPage    = lazy(() => import("@/nivxforge/pages/EdrReservedPages").then(m => ({ default: m.EdrNetworkPage })));
const EdrHuntingPage    = lazy(() => import("@/nivxforge/pages/EdrReservedPages").then(m => ({ default: m.EdrHuntingPage })));
const EdrForensicsPage  = lazy(() => import("@/nivxforge/pages/EdrReservedPages").then(m => ({ default: m.EdrForensicsPage })));
const EdrLiveQueryPage  = lazy(() => import("@/nivxforge/pages/EdrLiveQueryPage"));
// P0-2A · `/edr/response` is now a native EDR operational surface,
// projecting the authoritative response lifecycle. It is no longer a
// reserved stub.
const EdrResponsePage   = lazy(() => import("@/nivxforge/pages/EdrResponsePage"));

// NivXForge EDR · Fleet Operations wave. Each surface is its own lazy
// chunk inside the /edr/* product bundle, so the EDR console can move to
// its own hostname without a rewrite.
const EdrComputersPage  = lazy(() => import("@/nivxforge/pages/EdrComputersPage"));
const EdrAddDevicePage  = lazy(() => import("@/nivxforge/pages/EdrAddDevicePage"));
const EdrDownloadsPage  = lazy(() => import("@/nivxforge/pages/EdrDownloadsPage"));
// GATE 11 / GATE 5 / GATE 7 · Events, Policies and Exclusions are now
// implemented EDR-native surfaces, not placeholders.
const EdrEventsPage     = lazy(() => import("@/nivxforge/pages/EdrEventsPage"));
const EdrPoliciesPage   = lazy(() => import("@/nivxforge/pages/EdrPoliciesPage"));
const EdrExclusionsPage = lazy(() => import("@/nivxforge/pages/EdrExclusionsPage"));
const EdrAuditPage      = lazy(() => import("@/nivxforge/pages/EdrAuditPage"));
const EdrDevicePage     = lazy(() => import("@/nivxforge/device/EdrDevicePage"));
const EdrNotImplementedPage =
  lazy(() => import("@/nivxforge/pages/EdrNotImplementedPage"));

function Protected({ children }) {
  const { user, loading } = useAuth();
  const location = useLocation();
  if (loading) return <RouteFallback />;
  if (!user) {
    // Preserve the requested URL so login can bounce back.
    const returnTo = encodeURIComponent(location.pathname + location.search);
    // EDR INDEPENDENCE (Gate 16): an expired session on an EDR route must land on the EDR
    // sign-in, not the NivXRay XDR one. Sending an EDR analyst to the XDR login is the same
    // product-boundary leak as rendering an EDR surface inside the XDR shell — it just happens
    // at the moment the session dies, which is exactly when nobody is looking.
    const loginPath = location.pathname.startsWith("/edr") ? "/edr/login" : "/login";
    return <Navigate to={`${loginPath}?returnTo=${returnTo}`} replace />;
  }
  return children;
}

/**
 * Route authorization (owner directive §24).
 *
 * Hiding a rail item is UX; this is the route layer. The BACKEND remains the
 * security boundary — every admin API already answers 403 — but an analyst
 * who types an admin URL should not get to enumerate the administration
 * surface tree. Three-valued `canAny`: `false` denies, `true`/`null` allows
 * (a transient authorization read must never lock an authorized operator out
 * of their own console).
 */
function RequirePermission({ anyOf, label, children }) {
  const access = useAccess();
  if (access.loading) return <RouteFallback />;
  if (access.canAny(anyOf) !== false) return children;
  return (
    <XdrShellGuardShell>
      <div className="nx-page" data-testid="route-not-authorized">
        <div className="nx-empty nx-empty--noicon" role="alert">
          <div className="nx-empty__title">
            You are not authorized for {label}
          </div>
          <div className="nx-empty__hint">
            Your effective permissions do not include any of{" "}
            <code>{(anyOf || []).join(", ")}</code>.
            {access.basis
              ? ` Authorization basis: ${access.basis}.`
              : ""}{" "}
            This is an authorization decision, not a missing feature and not an
            empty dataset — the server enforces the same answer on every API
            call behind this page.
          </div>
        </div>
      </div>
    </XdrShellGuardShell>
  );
}

/** Compatibility redirect that PRESERVES the query string — a deep link
 *  with `?q=` must keep working after a route consolidation. */
function KeepQuery({ to }) {
  const { search } = useLocation();
  return <Navigate to={`${to}${search || ""}`} replace />;
}

/** `/xdr/investigations/:caseId?tab=<engine tab>` → the analyst tab that
 *  owns that question in the unified workspace. Capability preserved,
 *  navigation simplified. */
const ENGINE_TAB_TO_ANALYST_TAB = {
  story: "story", process: "story",
  trajectory: "timeline",
  graph: "entities",
  evidence: "evidence",
  verdict: "overview", security_state: "overview",
  attack: "mitre",
};
function InvestigationRedirect() {
  const { caseId } = useParams();
  const { search } = useLocation();
  const engineTab = new URLSearchParams(search).get("tab") || "story";
  const tab = ENGINE_TAB_TO_ANALYST_TAB[engineTab] || "story";
  return <Navigate to={`/xdr/incidents/${encodeURIComponent(caseId)}?tab=${tab}`}
                   replace />;
}

function RouteFallback() {
  return (
    <div
      data-testid="xdr-route-suspense-fallback"
      style={{
        display: "flex", justifyContent: "center", alignItems: "center",
        minHeight: "60vh", color: "#94a3b8",
        fontFamily: "'IBM Plex Mono', monospace", fontSize: 12,
        letterSpacing: "0.08em",
      }}
    >
      <span style={{ opacity: 0.7 }}>loading …</span>
    </div>
  );
}

export default function App() {
  const { user, mustChangePassword, resolveSession } = useAuth();
  const { pathname } = useLocation();
  React.useEffect(() => { document.title = documentTitleFor(pathname); }, [pathname]);
  // An administrator reset gates every authenticated route behind 428 until
  // the password is replaced, so this blocks the whole app, not one page.
  if (mustChangePassword) {
    return (
      <ForcedPasswordChange
        email={user?.email || localStorage.getItem("nvx_email") || "your account"}
        onChanged={() => resolveSession().catch(() => {})}
      />
    );
  }
  return (
    <Suspense fallback={<RouteFallback />}>
      <ProductScopeGuard>
      <Routes>
        {/* Landing. On a scoped deployment `/` lands on THAT product, so
            xdr.nivxforge.com/ → /xdr and edr.nivxforge.com/ → /edr. On an
            unscoped/combined deployment (preview) HOME_PATH is /xdr, which
            is exactly the previous behaviour. */}
        <Route path="/" element={<Navigate to={HOME_PATH} replace />} />
        {/* Standalone login — reuses POST /api/auth/login. */}
        <Route path="/login" element={<LoginPage />} />
        {/* Y1 · D-3 · second product entry point, same auth engine. */}
        <Route path="/edr/login"
               element={<LoginPage product="NIVXFORGE_EDR" />} />

        {/* Password recovery by emailed single-use link. Unauthenticated by
            necessity — the whole point is that the password is unknown. Both
            product entry points share the same screens. */}
        <Route path="/forgot-password" element={<ForgotPasswordPage />} />
        <Route path="/edr/forgot-password" element={<ForgotPasswordPage />} />
        <Route path="/reset-password" element={<ResetPasswordPage />} />
        <Route path="/edr/reset-password" element={<ResetPasswordPage />} />

        {/* Admin account visibility + password reset. */}
        <Route path="/xdr/accounts" element={<Protected><AccountsPage /></Protected>} />
        <Route path="/edr/accounts" element={<Protected><AccountsPage /></Protected>} />

        {/* Root of the standalone app.  `/xdr` collapses onto
            Incidents — Dashboard is no longer a separate destination
            (Slice 7 · owner-locked information architecture). */}
        {/* Layer-1 IA lock (owner directive · Phase 3+ mandate):
            Incident Queue is the primary analyst work surface.  Both
            /xdr and /xdr/dashboard redirect to /xdr/incidents.  The
            MSS Dashboard remains a separate destination under the
            Command Center sidebar section. */}
        {/* Cisco XDR lands on Control Center; Incidents is a peer
            destination, not the root. Owner decision O-2. */}
        {/* Cisco XDR places Activities under Investigate. The surface itself
            is the telemetry studio, so the canonical route redirects rather
            than duplicating the page. Typing /xdr/activities now resolves. */}
        <Route path="/xdr/activities"      element={<Navigate to="/xdr/hunting" replace />} />
        <Route path="/xdr"                 element={<Navigate to="/xdr/control-center" replace />} />
        <Route path="/xdr/dashboard"       element={<Navigate to="/xdr/control-center" replace />} />
        {/* B2-NAV · navigation label, page identity and route now agree. */}
        <Route path="/xdr/control-center"  element={<Protected><XdrControlCenterPage /></Protected>} />
        <Route path="/xdr/mss-dashboard"   element={<Navigate to="/xdr/control-center" replace />} />
        <Route path="/xdr/mss-dashboard/_legacy"
                                            element={<Protected><XdrMssDashboardPage /></Protected>} />
        {/* Hunting is the single analyst-initiated interrogation surface;
            `/xdr/search` redirects into it and keeps `?q=`. */}
        <Route path="/xdr/hunting"         element={<Protected><XdrHuntingPage /></Protected>} />
        <Route path="/xdr/reports"         element={<Protected><XdrReportsPage /></Protected>} />
        <Route path="/xdr/clients"         element={<Protected><XdrClientManagementPage /></Protected>} />
        <Route path="/xdr/client-management" element={<Navigate to="/xdr/clients" replace />} />
        <Route path="/xdr/incidents"       element={<Protected><XdrIncidentsPage /></Protected>} />
        <Route path="/xdr/incidents/_table" element={<Navigate to="/xdr/incidents" replace />} />
        {/* E2E-UX0 · additive visual acceptance environment. Replaces no
            production route; awaiting owner visual approval. */}
        <Route path="/xdr/_ux0-preview"    element={<Protected><Ux0PreviewPage /></Protected>} />
        <Route path="/xdr/_ux0-preview/workspace"
                                            element={<Protected><Ux0CortexWorkspace /></Protected>} />
        <Route path="/xdr/incidents/:id"   element={<Protected><XdrIncidentDetailPage /></Protected>} />
        <Route path="/xdr/incidents/:id/domain/:domainKey"
                                            element={<Protected><XdrIncidentDomainPage /></Protected>} />

        {/* P0 · Flagship Causal Investigation Workspace & Evidence Explorer */}
        <Route path="/xdr/investigations"          element={<Protected><XdrInvestigationsListPage /></Protected>} />
        {/* B2-INV · ONE investigation workspace. The engine-centric tab set
            resolves into the analyst tab that owns the same question, so
            every existing deep link keeps landing on the right surface. */}
        <Route path="/xdr/investigations/:caseId"  element={<InvestigationRedirect />} />
        {/* Retained for rollback and for engineering inspection of the raw
            causal pipeline. Not a rail destination. */}
        <Route path="/xdr/investigations/:caseId/_engine"
                                            element={<Protected><XdrInvestigationWorkspacePage /></Protected>} />
        <Route path="/xdr/evidence-explorer"       element={<Protected><XdrEvidenceExplorerPage /></Protected>} />

        {/* Slice 6 canvas remains reachable at the incident-scoped
            path.  The old global `/xdr/endpoints` route is retired
            per §5 of the implementation prompt — Endpoints is a
            domain reached from Incident Overview, not a global peer. */}
        {/* P0 · 2026-09-05 — the inventory now resolves real endpoint
            entities from v2_shadow_observations, so it is a real page
            again instead of a redirect to the incident queue. */}
        <Route path="/xdr/search"          element={<KeepQuery to="/xdr/hunting" />} />
        {/* Retained for rollback — the hunt surface supersedes it. */}
        <Route path="/xdr/search/_legacy"  element={<Protected><XdrSearchPage /></Protected>} />
        {/* Slice 1 · Data Sources. Deep links to the old admin telemetry
            surfaces are untouched; this is an additional destination. */}
        <Route path="/xdr/data-sources"      element={<Protected><DataSourcesPage /></Protected>} />
        {/* Lane G · the Windows console is a NAMED destination under Data
            Sources, matched before the generic `:tab` route so it is never
            swallowed by it. */}
        <Route path="/xdr/data-sources/windows"      element={<Protected><WindowsPage /></Protected>} />
        <Route path="/xdr/data-sources/windows/:tab" element={<Protected><WindowsPage /></Protected>} />
        {/* Lane H · Event Explorer. Filters ride on the query string so a
            pivot from any surface is a shareable deep link. */}
        <Route path="/xdr/events"            element={<Protected><XdrEventExplorerPage /></Protected>} />
        <Route path="/xdr/data-sources/:tab" element={<Protected><DataSourcesPage /></Protected>} />
        <Route path="/xdr/endpoints"       element={<Navigate to="/xdr/assets" replace />} />
        {/* E2E-3 · Assets is the single inventory destination. Tabs are query
            params (`?tab=`) so every pre-existing `/xdr/assets/*` route keeps
            resolving exactly as before — nothing was removed. */}
        <Route path="/xdr/assets"          element={<Protected><AssetsPage /></Protected>} />
        {/* X1 · the information architecture stays complete; unsupported
            capabilities render an explicit NOT_IMPLEMENTED page. */}
        <Route path="/xdr/assets/identity"     element={<Protected><XdrNotImplementedPage node="assets-identity" /></Protected>} />
        <Route path="/xdr/assets/network"      element={<Protected><XdrNotImplementedPage node="assets-network" /></Protected>} />
        <Route path="/xdr/assets/attack-paths" element={<Protected><XdrNotImplementedPage node="attack-paths" /></Protected>} />
        <Route path="/xdr/assets/critical"     element={<Protected><XdrNotImplementedPage node="critical-assets" /></Protected>} />
        {/* P1.4 · Endpoint Entity 360 workspace (master-detail). */}
        <Route path="/xdr/endpoints/:device"
                                            element={<Protected><XdrEntity360Page /></Protected>} />
        <Route path="/xdr/endpoints/:device/trajectory"
                                            element={<Protected><XdrDeviceTrajectoryPage /></Protected>} />
        {/* P1.8 · Fleet File Trajectory (multi-endpoint artifact spread). */}
        <Route path="/xdr/intelligence/files/:key"
                                            element={<Protected><XdrFleetFileTrajectoryPage /></Protected>} />

        {/* Reserved native XDR capabilities — transitional placeholders
            for surfaces that WILL be built native in later slices.
            Never a deep-link back into the base NivXRay UI. */}
        <Route path="/xdr/intelligence/threat"  element={<Protected><XdrThreatIntelPage /></Protected>} />
        <Route path="/xdr/intelligence/iocs"    element={<Protected><XdrIocIntelPage /></Protected>} />
        <Route path="/xdr/intelligence/command" element={<Protected><XdrCommandIntelPage /></Protected>} />
        <Route path="/xdr/intelligence/malware" element={<Protected><XdrMalwareIntelPage /></Protected>} />
        <Route path="/xdr/intelligence/mitre"   element={<Protected><XdrMitreHeatmap /></Protected>} />
        <Route path="/xdr/respond/playbooks"          element={<Protected><XdrPlaybooksPage /></Protected>} />
        <Route path="/xdr/respond/playbooks/:id"      element={<Protected><XdrPlaybookDesigner /></Protected>} />
        <Route path="/xdr/respond/automation-rules"        element={<Protected><XdrAutomationRulesPage /></Protected>} />
        <Route path="/xdr/respond/automation-rules/:id"    element={<Protected><XdrAutomationRuleEditor /></Protected>} />
        <Route path="/xdr/respond/approvals"           element={<Protected><XdrApprovalsPage /></Protected>} />
        <Route path="/xdr/evidence/:executionId"       element={<Protected><XdrEvidenceRefPage /></Protected>} />
        <Route path="/xdr/detections"          element={<Protected><XdrDetectionsPage /></Protected>} />
        <Route path="/xdr/detections/:id"      element={<Protected><XdrDetectionRuleEditor /></Protected>} />
        <Route path="/xdr/detect/tuning/:ruleId" element={<Protected><XdrRuleTuningPage /></Protected>} />
        <Route path="/xdr/intelligence/kb"      element={<Protected><XdrKbPage /></Protected>} />
        <Route path="/xdr/kb"                   element={<Protected><XdrKbPage /></Protected>} />
        <Route path="/xdr/docs"                 element={<Protected><XdrDocsPage /></Protected>} />
        <Route path="/xdr/exposure"             element={<Protected><XdrExposurePage /></Protected>} />
        <Route path="/xdr/cve"                  element={<Navigate to="/xdr/exposure" replace />} />
        <Route path="/xdr/rule-studio"          element={<Protected><XdrRuleStudioPage /></Protected>} />
        <Route path="/xdr/detect/studio"        element={<Navigate to="/xdr/rule-studio" replace />} />
        <Route path="/kb"                       element={<Navigate to="/xdr/kb" replace />} />
        <Route path="/docs"                     element={<Navigate to="/xdr/docs" replace />} />

        {/* Slice 10 · Native XDR Admin Console.  All 14 admin
            surfaces render natively; each consumes an authoritative
            NivXRay backend API where available and surfaces four
            distinct honest states otherwise. */}
        <Route path="/xdr/admin"          element={<Protected><XdrAdminPage /></Protected>} />
        {/* Retired rail target. `detection-rules` was never an admin section
            key, so the row rendered "Unknown admin section". Old deep links
            resolve to the registry that actually owns detection content. */}
        <Route path="/xdr/admin/detection-rules"
               element={<Navigate to="/xdr/admin/detection-registry" replace />} />

        <Route path="/xdr/admin/:section" element={<Protected><XdrAdminPage /></Protected>} />

        {/* NivXForge EDR Console — pivots to /edr/trajectory in the
            ORIGINAL NivXRay app via a new browser tab (never
            duplicated inside this bundle). */}
        <Route path="/edr"               element={<Protected><EdrOverviewPage /></Protected>} />
        {/* P0 · 2026-09-05 — `/edr/trajectory` was linked from 7 call
            sites but never registered, so every click fell through
            `<Route path="*">` to the Incident Queue.  It is now a
            resolver into the single authoritative canvas. */}
        <Route path="/edr/trajectory"    element={<Protected><EdrTrajectoryResolver /></Protected>} />
        <Route path="/edr/detections"    element={<Protected><EdrDetectionsPage /></Protected>} />
        <Route path="/edr/process-tree"  element={<Protected><EdrProcessTreePage /></Protected>} />
        <Route path="/edr/campaign-story" element={<Protected><EdrCampaignStoryPage /></Protected>} />
        {/* Y1 · D-2 · permanent context-preserving compatibility route. */}
        <Route path="/xdr/edr/device-trajectory" element={<EdrTrajectoryRedirect />} />
        <Route path="/edr/device-trajectory" element={<Protected><DeviceTrajectoryEntry /></Protected>} />
        <Route path="/edr/crucible/:view?" element={<Protected><EdrCruciblePage /></Protected>} />
        <Route path="/edr/files"         element={<Protected><EdrFilesPage /></Protected>} />
        <Route path="/edr/network"       element={<Protected><EdrNetworkPage /></Protected>} />
        <Route path="/edr/hunting"       element={<Protected><EdrHuntingPage /></Protected>} />
        <Route path="/edr/forensics"     element={<Protected><EdrForensicsPage /></Protected>} />
        <Route path="/edr/live-query"    element={<Protected><EdrLiveQueryPage /></Protected>} />
        <Route path="/edr/response"      element={<Protected><EdrResponsePage /></Protected>} />

        {/* Fleet operations · the Computers plane and the device workspace.
            `add` is matched before `:endpointId` so the workflow route is
            never swallowed by an endpoint identifier. */}
        <Route path="/edr/computers"     element={<Protected><EdrComputersPage /></Protected>} />
        <Route path="/edr/computers/add" element={<Protected><EdrAddDevicePage /></Protected>} />
        <Route path="/edr/computers/:endpointId"      element={<Protected><EdrDevicePage /></Protected>} />
        <Route path="/edr/computers/:endpointId/:tab" element={<Protected><EdrDevicePage /></Protected>} />
        <Route path="/edr/management/downloads" element={<Protected><EdrDownloadsPage /></Protected>} />
        <Route path="/edr/management"    element={<Navigate to="/edr/management/downloads" replace />} />

        {/* GATE 11 · estate-wide Events explorer (implemented). */}
        <Route path="/edr/events" element={<Protected><EdrEventsPage /></Protected>} />
        {/* GATE 5 · policy authority + GATE 7 exclusion sets (implemented). */}
        <Route path="/edr/policies" element={<Protected><EdrPoliciesPage /></Protected>} />
        <Route path="/edr/exclusions" element={<Protected><EdrExclusionsPage /></Protected>} />
        {/* EDR-native audit, aggregated from the authoritative stores. */}
        <Route path="/edr/audit" element={<Protected><EdrAuditPage /></Protected>} />

        {/* Permanent information architecture. These destinations exist in
            the product and are NOT implemented in this wave: each states the
            capability and why it is unavailable, and the navigation renders
            them disabled rather than as an enabled link. */}


        {/* Scope-aware catch-all. Previously this was a hard
            `Navigate to="/xdr"`, which meant an unknown path on the EDR
            hostname client-side navigated straight into XDR. It now lands
            on the product this deployment actually serves. */}
        <Route path="*" element={<Navigate to={HOME_PATH} replace />} />
      </Routes>
      </ProductScopeGuard>
    </Suspense>
  );
}

