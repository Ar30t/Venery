import { useEffect, useState, type FormEvent } from "react";
import { api, type LoginMeta } from "../api";
import { setToken } from "./token";
import { ssoReady, startLogin } from "./oidc";
import { useAuth } from "./AuthContext";
import "./auth.css";

export default function Login() {
  const { reload } = useAuth();
  const [meta, setMeta] = useState<LoginMeta | null>(null);
  const [token, setTok] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .loginMeta()
      .then(setMeta)
      .catch(() => setMeta({ auth_configured: true, oidc: { enabled: false } }));
  }, []);

  const sso = ssoReady(meta?.oidc);

  async function signInWithSso() {
    if (!meta) return;
    setError(null);
    try {
      await startLogin(meta.oidc);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not start SSO.");
    }
  }

  async function signInWithToken(e: FormEvent) {
    e.preventDefault();
    const value = token.trim();
    if (!value) return;
    setBusy(true);
    setError(null);
    setToken(value);
    try {
      await api.authMe(); // validate the credential before committing
      await reload(); // success → the app gate swaps to the shell
    } catch (err) {
      setToken(null);
      setError(err instanceof Error ? err.message : "That credential was rejected.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-screen">
      <div className="auth-card">
        <div className="auth-brand">
          <span className="auth-brand__mark" aria-hidden>
            V
          </span>
          <span className="auth-brand__text">
            <strong>Venery</strong> <em>Security</em>
          </span>
        </div>
        <h1 className="auth-title">Sign in</h1>
        <p className="auth-sub">Authentication is required to access this environment.</p>

        {error && (
          <div className="auth-error" role="alert">
            {error}
          </div>
        )}

        {sso && (
          <>
            <button type="button" className="btn auth-sso" onClick={signInWithSso}>
              Sign in with SSO
            </button>
            <div className="auth-divider">
              <span>or use an access token</span>
            </div>
          </>
        )}

        <form onSubmit={signInWithToken} className="auth-form">
          <label htmlFor="auth-token">Access token or API key</label>
          <input
            id="auth-token"
            type="password"
            value={token}
            onChange={(e) => setTok(e.target.value)}
            placeholder="Paste an OIDC access token or a pwn_… API key"
            autoComplete="off"
            spellCheck={false}
          />
          <button type="submit" className="btn" disabled={busy || !token.trim()}>
            {busy ? "Signing in…" : "Sign in"}
          </button>
        </form>

        <p className="auth-hint">
          An administrator can issue an API key under <strong>Settings → Access</strong>.
        </p>
      </div>
    </div>
  );
}
