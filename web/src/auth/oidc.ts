// OIDC Authorization Code + PKCE for a public SPA client (no client secret).
//
// The SPA redirects to the IdP, the IdP redirects back to /auth/callback with a
// code, and we exchange that code directly at the IdP's token endpoint for an
// access token. The backend then verifies that token as a Bearer JWT.
//
// Note: the access token must be a JWT the backend can verify (issuer/audience/
// JWKS). Some IdPs issue opaque access tokens — configure the IdP to return a JWT
// access token (or set the audience so the id_token works) for verification to pass.

import type { OidcMeta } from "../api";

const REDIRECT_PATH = "/auth/callback";
const VERIFIER_KEY = "vn_pkce_verifier";
const STATE_KEY = "vn_oidc_state";
const TOKEN_ENDPOINT_KEY = "vn_oidc_token_endpoint";
const CLIENT_ID_KEY = "vn_oidc_client_id";

export function redirectUri(): string {
  return window.location.origin + REDIRECT_PATH;
}

function base64UrlEncode(bytes: ArrayBuffer): string {
  const s = btoa(String.fromCharCode(...new Uint8Array(bytes)));
  return s.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
function randomString(length = 64): string {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => CHARS[b % CHARS.length]).join("");
}

async function codeChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return base64UrlEncode(digest);
}

/** Whether SSO can actually be started (verified + has an authorization endpoint). */
export function ssoReady(oidc: OidcMeta | undefined): boolean {
  return Boolean(
    oidc?.enabled &&
      oidc.verification_ready &&
      oidc.authorization_endpoint &&
      oidc.token_endpoint &&
      oidc.client_id
  );
}

/** Kick off the redirect to the IdP. */
export async function startLogin(oidc: OidcMeta): Promise<void> {
  if (!ssoReady(oidc)) throw new Error("SSO is not fully configured.");
  const verifier = randomString();
  const state = randomString(24);
  sessionStorage.setItem(VERIFIER_KEY, verifier);
  sessionStorage.setItem(STATE_KEY, state);
  sessionStorage.setItem(TOKEN_ENDPOINT_KEY, oidc.token_endpoint!);
  sessionStorage.setItem(CLIENT_ID_KEY, oidc.client_id!);

  const params = new URLSearchParams({
    response_type: "code",
    client_id: oidc.client_id!,
    redirect_uri: redirectUri(),
    scope: "openid profile email",
    code_challenge: await codeChallenge(verifier),
    code_challenge_method: "S256",
    state,
  });
  if (oidc.audience) params.set("audience", String(oidc.audience));
  window.location.assign(`${oidc.authorization_endpoint}?${params.toString()}`);
}

/** Handle the /auth/callback redirect: exchange the code, return the access token. */
export async function completeLogin(search: string): Promise<string> {
  const q = new URLSearchParams(search);
  const oidcError = q.get("error");
  if (oidcError) throw new Error(q.get("error_description") || oidcError);

  const code = q.get("code");
  const state = q.get("state");
  const expectedState = sessionStorage.getItem(STATE_KEY);
  const verifier = sessionStorage.getItem(VERIFIER_KEY);
  const tokenEndpoint = sessionStorage.getItem(TOKEN_ENDPOINT_KEY);
  const clientId = sessionStorage.getItem(CLIENT_ID_KEY);

  if (!code || !state || state !== expectedState || !verifier || !tokenEndpoint || !clientId) {
    throw new Error("Invalid or expired sign-in response. Please try signing in again.");
  }

  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri(),
    client_id: clientId,
    code_verifier: verifier,
  });
  const res = await fetch(tokenEndpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`Token exchange failed (${res.status}). ${text.slice(0, 200)}`);
  }
  const data = (await res.json()) as { access_token?: string; id_token?: string };
  // Send the backend a JWT it can verify. Prefer the access token when it IS a JWT
  // (some IdPs put groups there); otherwise fall back to the id_token — IdPs built on
  // ORY/Hydra (e.g. JumpCloud) issue an OPAQUE access token but a JWT id_token.
  const isJwt = (t?: string): t is string => !!t && t.split(".").length === 3;
  const token = isJwt(data.access_token) ? data.access_token : data.id_token;
  if (!token) {
    throw new Error("Sign-in succeeded but no verifiable JWT was returned (no id_token).");
  }
  if (!isJwt(token)) {
    throw new Error(
      "The IdP returned a non-JWT token this server can't verify. Ensure an id_token is issued " +
        "(request the 'openid' scope) or enable JWT access tokens at the IdP."
    );
  }

  for (const k of [VERIFIER_KEY, STATE_KEY, TOKEN_ENDPOINT_KEY, CLIENT_ID_KEY]) {
    sessionStorage.removeItem(k);
  }
  return token;
}
