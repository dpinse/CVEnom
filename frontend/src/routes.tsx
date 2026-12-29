import { lazy, Suspense } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { DeleteAccount } from "./components/DeleteAccount";
import { PublicOrUser, RequireAdmin, RequireUser } from "./components/guards";
import { isIso3166Alpha2 } from "./lib/iso3166";
import { POLICIES } from "./lib/policies";
import { CVE_ID_RE } from "./lib/selection";
import { safeHref } from "./lib/text";
import { Shell } from "./components/Shell";
import AcceptInvite from "./pages/AcceptInvite";
import AdminAlerts from "./pages/AdminAlerts";
import AdminInvites from "./pages/AdminInvites";
import AdminUsers from "./pages/AdminUsers";
import Brief from "./pages/Brief";
import ChangePassword from "./pages/ChangePassword";
import Dashboard from "./pages/Dashboard";
import Login from "./pages/Login";
import NotFound from "./pages/NotFound";
import StoryPage from "./pages/StoryPage";
import Sessions from "./pages/Sessions";
import Settings from "./pages/Settings";
import Threats from "./pages/Threats";
import TwoFactor from "./pages/TwoFactor";
import Watchlist from "./pages/Watchlist";

// The threat page (and the CWE name map it pulls in) stay out of the initial bundle.
const ThreatPage = lazy(() => import("./pages/ThreatPage"));
const Policy = lazy(() => import("./pages/Policy"));

const sevForMinCvss = (n: number) => (n >= 9 ? "crit" : n >= 7 ? "high,crit" : null);

/** Maps legacy /history and /search params onto Threats: q kept, kev -> status, min_cvss -> sev, tab; rest dropped. */
export function legacyThreatsSearch(search: string): string {
  const sp = new URLSearchParams(search);
  const out = new URLSearchParams();
  const q = sp.get("q");
  if (q !== null) out.set("q", q);
  if (sp.get("kev") === "true") out.set("status", "exploited");
  const raw = sp.get("min_cvss");
  const sev = raw !== null && raw.trim() !== "" && Number.isFinite(Number(raw)) ? sevForMinCvss(Number(raw)) : null;
  if (sev) out.set("sev", sev);
  if (sp.get("tab") === "stories") out.set("tab", "news");
  // drawer selection survives, each param only when valid (same gates as parseSelection)
  const cve = sp.get("cve");
  if (cve !== null && CVE_ID_RE.test(cve)) out.set("cve", cve);
  const story = sp.get("story");
  if (story !== null && safeHref(story) !== null) out.set("story", story);
  const country = sp.get("country");
  if (country !== null && isIso3166Alpha2(country)) out.set("country", country);
  const s = out.toString();
  return s ? `?${s}` : "";
}

function LegacyThreatsRedirect() {
  const loc = useLocation();
  return <Navigate to={{ pathname: "/threats", search: legacyThreatsSearch(loc.search) }} replace />;
}

/** Declarative route table; the caller supplies the router (BrowserRouter in the app, MemoryRouter in tests). */
export function AppRoutes() {
  return (
    <Routes>
      <Route element={<Shell />}>
        <Route element={<PublicOrUser />}>
          <Route index element={<Dashboard />} />
          <Route path="brief" element={<Brief />} />
          <Route path="story" element={<StoryPage />} />
          <Route path="threats" element={<Threats />} />
          <Route
            path="threats/:cveId"
            element={
              <Suspense fallback={<div className="shell-loading gutter" role="status" aria-busy="true" />}>
                <ThreatPage />
              </Suspense>
            }
          />
          <Route path="history" element={<LegacyThreatsRedirect />} />
          <Route path="search" element={<LegacyThreatsRedirect />} />
        </Route>
        {/* Outside the guards: readable without an account even when the radar is private. */}
        {POLICIES.map(({ key }) => (
          <Route
            key={key}
            path={key}
            element={
              <Suspense fallback={<div className="shell-loading gutter" role="status" aria-busy="true" />}>
                <Policy key={key} page={key} />
              </Suspense>
            }
          />
        ))}
        <Route path="login" element={<Login />} />
        {/* The secret is in the fragment (#<token>), never the path: see AcceptInvite. */}
        <Route path="invite" element={<AcceptInvite mode="invite" />} />
        <Route path="reset" element={<AcceptInvite mode="reset" />} />
        <Route element={<RequireUser />}>
          <Route path="watchlist" element={<Watchlist />} />
          <Route path="account" element={<Settings />}>
            <Route path="settings" element={<Navigate to="/account/sessions" replace />} />
            <Route path="sessions" element={<Sessions />} />
            <Route path="password" element={<ChangePassword />} />
            <Route path="two-factor" element={<TwoFactor />} />
            <Route path="delete" element={<DeleteAccount />} />
          </Route>
        </Route>
        <Route element={<RequireAdmin />}>
          <Route path="admin/alerts" element={<AdminAlerts />} />
          <Route path="admin/invites" element={<AdminInvites />} />
          <Route path="admin/users" element={<AdminUsers />} />
        </Route>
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}
