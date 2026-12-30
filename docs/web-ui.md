# Web UI

The frontend is a React 19 + Vite single-page app (`web/`), built into
`penthound/web/static/` and served by the same FastAPI process. It uses React Router 7;
the whole app is wrapped in a module **shell** with a sidebar. It uses system fonts
and loads nothing from other sites, so the UI also works offline. There is no
charting library — dataviz is hand-rolled SVG.

Build: `make web-build` (`cd web && npm install && npm run build`). Dev: `npm run
dev` proxies `/api` and `/ws` to `http://localhost:8080`.

## The shell

`VeneryShell` renders a sidebar with the brand (→ `/home`) and the module nav, and a
top bar with breadcrumbs, the ⌘K command palette and a theme button that cycles
system → light → dark. The choice is saved in the browser; "system" follows the OS
setting. While no sign-in is configured, the sidebar says so and links to
**Settings → Access**. Below 760px the sidebar becomes a bottom tab bar. Modules:

| Nav item | Route |
|----------|-------|
| Overview | `/home` |
| Lymer | `/lymer` |
| Penthound | `/penthound` (also `/scan/*`, `/integrations`) |
| Reports | `/reports` |
| Settings | `/settings` |

## Routes & pages

| Path | Page | What it does |
|------|------|--------------|
| `/home` | **Overview** | Headline counts, the worst open findings ("Fix first"), posture score with open counts by severity, recent scans, and all findings by status. Before any data exists it shows setup steps instead. Sections follow the user's module permissions. |
| `/penthound` | **Scans** (Penthound) | Lists scans (polls every 15s), status filter, rerun, delete. (`/` redirects to `/home`.) |
| `/scan/new` | **New scan** | Scan form: repo URL (white-box) + deployed URL, branch, instructions, scan mode, diff scope. Can be seeded from Lymer. |
| `/scan/:id` | **Scan** | Live scan view — opens the WebSocket for active scans, renders token-by-token agent output, tool calls, the agent list, findings, and prior-finding validations; supports send-message / stop / rerun. |
| `/integrations` | **Integrations** (Penthound) | DefectDojo config + "Test connection". |
| `/lymer` | **Lymer** | Describe / GitHub repo / PRD link / upload tabs; STRIDE register + trust-boundary diagram; send threats to a scan. |
| `/reports` | **Reports** | Cross-module findings against assets + posture gauge; change finding status (optimistic). |
| `/settings` | **Settings** | Platform-wide: LLM model/key/base, Git PAT, custom models, and clearing the shared store. |
| `/settings/access` | **Access** | Sign-in setup, roles, API keys and the audit log (admins). |

## The API client (`web/src/api.ts`)

- A small `fetch` wrapper; JSON in/out; throws a formatted error from the response
  `detail`.
- When signed in, sends `Authorization: Bearer <token>`. Any `401` returns the user to
  the sign-in page.
- **No configurable base URL** — all calls are relative `/api/...` (same-origin in
  production, proxied in dev). To point the SPA at a remote API you need a reverse
  proxy.
- The WebSocket URL is built from `window.location.host` (`ws:`/`wss:` by page
  protocol), with a single-use ticket when auth is on.

## Known UI limitations

(See the [Roadmap](roadmap.md) for the plan to address these.)

- **No `404` route** — unmatched paths render blank. (A global `ErrorBoundary` does
  wrap the app: it catches render errors and auto-reloads on lazy chunk-load
  failures.)
- **Reports source labels** cover `lymer` / `penthound` / `manual`; findings from
  any other source render with the raw source key.
- **Wide tables scroll sideways** inside their card on small screens.
- **Few frontend tests and no linter** — two Vitest files (`npm test`); the build gate
  is TypeScript (`tsc -b && vite build`).
