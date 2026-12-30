import { lazy, Suspense, useEffect, useState } from "react";
import {
  Link,
  Navigate,
  Outlet,
  Route,
  Routes,
  useLocation,
  useNavigate,
  useParams,
} from "react-router-dom";
import Home from "./shell/Home";
import VeneryShell from "./shell/VeneryShell";
import { GlyphTarget } from "./shell/glyphs";
import PageLoader from "./components/PageLoader";
import { AuthProvider, RequireCapability, RequireModule, useAuth } from "./auth/AuthContext";
import Login from "./auth/Login";
import { setToken } from "./auth/token";
import { completeLogin } from "./auth/oidc";
import "./App.css";
import "./auth/auth.css";

// Shell + landing load eagerly (always needed). Every product module and the penthound
// pages are code-split with React.lazy so each ships as its own chunk loaded on demand,
// keeping the initial bundle small (vendor framework is split in vite.config).
const VenerySettings = lazy(() => import("./shell/VenerySettings"));
const AccessSettings = lazy(() => import("./auth/AccessSettings"));
const Lymer = lazy(() => import("./lymer/Lymer"));
const Reports = lazy(() => import("./reports/Reports"));
const Dashboard = lazy(() => import("./penthound/Dashboard"));
const NewScan = lazy(() => import("./penthound/NewScan"));
const ScanPage = lazy(() => import("./penthound/ScanPage"));
const Integrations = lazy(() => import("./penthound/Integrations"));

export default function App() {
  return (
    <AuthProvider>
      <AuthGate />
    </AuthProvider>
  );
}

// Decides what to render based on auth state. When auth is disabled the API resolves
// everyone to a full-access local admin, so `status` is "authed" and this is a no-op.
function AuthGate() {
  const { status, error, reload } = useAuth();
  const { pathname } = useLocation();
  if (pathname === "/auth/callback") return <OidcCallback />;
  if (status === "loading") return <PageLoader />;
  if (status === "error") return <AuthError message={error} onRetry={reload} />;
  if (status === "anon") return <Login />;
  return <Shell />;
}

function Shell() {
  return (
    <VeneryShell>
      <Suspense fallback={<PageLoader />}>
        <Routes>
          <Route path="/" element={<Navigate to="/home" replace />} />
          <Route path="/home" element={<Home />} />
          <Route
            path="/settings"
            element={
              <RequireCapability cap="platform:config_read">
                <main className="main">
                  <VenerySettings />
                </main>
              </RequireCapability>
            }
          />
          <Route
            path="/settings/access"
            element={
              <RequireCapability cap="platform:admin">
                <AccessSettings />
              </RequireCapability>
            }
          />
          <Route
            path="/lymer"
            element={
              <RequireModule module="lymer">
                <Lymer />
              </RequireModule>
            }
          />
          <Route
            path="/reports"
            element={
              <RequireModule module="reports">
                <Reports />
              </RequireModule>
            }
          />
          {/* Penthound module — shares its header across all its pages. */}
          <Route element={<PenthoundLayout />}>
            <Route
              path="/penthound"
              element={
                <RequireModule module="penthound">
                  <Dashboard />
                </RequireModule>
              }
            />
            <Route
              path="/scan/new"
              element={
                <RequireModule module="penthound">
                  <NewScan />
                </RequireModule>
              }
            />
            <Route
              path="/scan/:id"
              element={
                <RequireModule module="penthound">
                  <ScanPageRoute />
                </RequireModule>
              }
            />
            <Route
              path="/integrations"
              element={
                <RequireModule module="penthound">
                  <Integrations />
                </RequireModule>
              }
            />
          </Route>
        </Routes>
      </Suspense>
    </VeneryShell>
  );
}

// Processes the OIDC redirect: exchange the code for a token, store it, refresh auth.
function OidcCallback() {
  const navigate = useNavigate();
  const { reload } = useAuth();
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    completeLogin(window.location.search)
      .then((token) => {
        setToken(token);
        return reload();
      })
      .then(() => navigate("/home", { replace: true }))
      .catch((e) => setErr(e instanceof Error ? e.message : "Sign-in failed."));
  }, [navigate, reload]);
  if (err) {
    return (
      <AuthError
        message={err}
        retryLabel="Back to sign in"
        onRetry={() => navigate("/", { replace: true })}
      />
    );
  }
  return <PageLoader />;
}

function AuthError({
  message,
  onRetry,
  retryLabel = "Retry",
}: {
  message?: string;
  onRetry: () => void | Promise<void>;
  retryLabel?: string;
}) {
  return (
    <div className="auth-screen">
      <div className="auth-card">
        <h1 className="auth-title">Can’t reach the server</h1>
        <p className="auth-sub">{message || "The API is currently unreachable."}</p>
        <button type="button" className="btn auth-sso" onClick={() => void onRetry()}>
          {retryLabel}
        </button>
      </div>
    </div>
  );
}

// Key ScanPage by scan id so navigating between scans (rerun, parent-run link)
// remounts it — resetting all per-scan state/refs and the WebSocket feed instead
// of leaking the previous scan's data across the switch.
function ScanPageRoute() {
  const { id } = useParams<{ id: string }>();
  return <ScanPage key={id} />;
}

function PenthoundLayout() {
  return (
    <div className="app">
      <header className="header">
        <Link to="/penthound" className="header__title">
          <GlyphTarget />
          Penthound
        </Link>
        <nav>
          <Link to="/penthound">Dashboard</Link>
          <Link to="/scan/new">New scan</Link>
          <Link to="/integrations">Integrations</Link>
        </nav>
      </header>
      <main className="main">
        <Outlet />
      </main>
    </div>
  );
}
