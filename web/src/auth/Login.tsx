import { useEffect, useState, type FormEvent } from "react";
import { api, type LoginMeta } from "../api";
import { setToken } from "./token";
import { ssoReady, startLogin } from "./oidc";
import { useAuth } from "./AuthContext";
import ThemeToggle from "../shell/ThemeToggle";
import { BrandMark, GlyphCheck, GlyphShield } from "../shell/glyphs";
import "../shell/shell.css";
import "./auth.css";

const PRINCIPLES = [
  "Every scan runs in its own sandbox",
  "Proofs are re-run before a finding is marked verified",
  "Predicted threats are linked to what a scan confirms",
];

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
    <div className="login">
      <section className="login__story">
        <div className="vn-brand">
          <BrandMark />
          <span>venery</span>
        </div>
        <span className="eyebrow">Threat modeling and pentesting</span>
        <p className="login__headline">
          Security work.
          <br />
          Evidence first.
        </p>
        <p className="login__lead">
          Predict what could go wrong, test it against the real system, and keep the proof in one
          place.
        </p>
        <div className="login__proof">
          <span className="login__proof-title">
            <GlyphShield />
            How it works
          </span>
          <ul>
            {PRINCIPLES.map((line) => (
              <li key={line}>
                <GlyphCheck />
                {line}
              </li>
            ))}
          </ul>
        </div>
      </section>

      <main className="login__main">
        <div className="login__box">
          <h1 className="auth-title">Welcome to Venery</h1>
          <p className="auth-sub">Sign in to start a scan or pick up where you left off.</p>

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
              placeholder="Paste your token or API key"
              autoComplete="off"
              spellCheck={false}
            />
            <button type="submit" className="btn" disabled={busy || !token.trim()}>
              {busy ? "Signing in…" : "Sign in"}
            </button>
          </form>

          <p className="auth-hint">
            No key? An administrator can issue one under <strong>Settings → Access</strong>.
          </p>
          <ThemeToggle />
        </div>
      </main>
    </div>
  );
}
