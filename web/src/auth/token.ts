// Credential storage for the API client. Kept dependency-free so api.ts can import
// it without a cycle (the React auth context imports api.ts, not the other way).
//
// The stored token is sent as `Authorization: Bearer <token>` on every request — it
// may be an OIDC access token (from SSO) or a service API key (pwn_…); the backend
// accepts both on that header.

const KEY = "vn_token";

export function getToken(): string | null {
  try {
    return localStorage.getItem(KEY);
  } catch {
    return null;
  }
}

export function setToken(token: string | null): void {
  try {
    if (token) localStorage.setItem(KEY, token);
    else localStorage.removeItem(KEY);
  } catch {
    /* storage unavailable (private mode) — requests just go unauthenticated */
  }
}

// The auth context registers a handler so a 401 anywhere flips the app to the login
// screen without every caller having to special-case it.
let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(fn: (() => void) | null): void {
  unauthorizedHandler = fn;
}

export function notifyUnauthorized(): void {
  unauthorizedHandler?.();
}
