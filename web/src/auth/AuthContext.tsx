import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { Navigate } from "react-router-dom";
import { ApiError, api, type AuthMe } from "../api";
import { setToken, setUnauthorizedHandler } from "./token";

type Status = "loading" | "authed" | "anon" | "error";

type AuthValue = {
  me: AuthMe | null;
  status: Status;
  error?: string;
  reload: () => Promise<void>;
  logout: () => void;
  hasCapability: (cap: string) => boolean;
  canSeeModule: (moduleId: string) => boolean;
};

const AuthContext = createContext<AuthValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<AuthMe | null>(null);
  const [status, setStatus] = useState<Status>("loading");
  const [error, setError] = useState<string | undefined>();

  const reload = useCallback(async () => {
    try {
      const next = await api.authMe();
      setMe(next);
      setStatus("authed");
      setError(undefined);
    } catch (e) {
      setMe(null);
      // 401 = auth is on and we're not signed in → show login. Anything else
      // (network, 5xx) is a real error, not a login prompt.
      if (e instanceof ApiError && e.status === 401) {
        setStatus("anon");
      } else {
        setStatus("error");
        setError(e instanceof Error ? e.message : "Failed to reach the server.");
      }
    }
  }, []);

  useEffect(() => {
    // Any 401 from any request flips us to the login screen.
    setUnauthorizedHandler(() => {
      setMe(null);
      setStatus("anon");
    });
    void reload();
    return () => setUnauthorizedHandler(null);
  }, [reload]);

  const logout = useCallback(() => {
    setToken(null);
    setMe(null);
    setStatus("anon");
    // Best-effort IdP logout so the next SSO sign-in re-prompts.
    const endSession = me?.oidc?.end_session_endpoint;
    if (me?.source === "oidc" && endSession) {
      window.location.assign(endSession);
    }
  }, [me]);

  const value = useMemo<AuthValue>(
    () => ({
      me,
      status,
      error,
      reload,
      logout,
      hasCapability: (cap) => !!me && me.capabilities.includes(cap),
      canSeeModule: (moduleId) => !!me && me.visible_modules.includes(moduleId),
    }),
    [me, status, error, reload, logout]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within an AuthProvider");
  return ctx;
}

/** Redirect to /home if the current user can't see a module. */
export function RequireModule({ module, children }: { module: string; children: ReactNode }) {
  const { canSeeModule } = useAuth();
  return canSeeModule(module) ? <>{children}</> : <Navigate to="/home" replace />;
}

/** Redirect to /home unless the user holds a capability. */
export function RequireCapability({ cap, children }: { cap: string; children: ReactNode }) {
  const { hasCapability } = useAuth();
  return hasCapability(cap) ? <>{children}</> : <Navigate to="/home" replace />;
}
