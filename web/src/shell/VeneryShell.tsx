import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";
import CommandPalette from "./CommandPalette";
import RouteProgress from "./RouteProgress";
import ErrorBoundary from "../components/ErrorBoundary";
import { ConfirmDialogHost } from "../components/ConfirmDialog";
import { useAuth } from "../auth/AuthContext";
import {
  GlyphGear,
  GlyphDoc,
  GlyphGraph,
  GlyphTarget,
  GlyphTheme,
} from "./glyphs";
import { useTheme } from "./theme";
import "./shell.css";

type Module = {
  id: string;
  name: string;
  tagline: string;
  /** Route the module mounts at. Omit for not-yet-built modules. */
  to?: string;
  /** Path prefixes that should keep this module highlighted as active. */
  match?: string[];
  icon: ReactNode;
};

const MODULES: Module[] = [
  {
    id: "lymer",
    name: "Lymer",
    tagline: "Model. Rank. Mitigate.",
    to: "/lymer",
    match: ["/lymer"],
    icon: <GlyphGraph />,
  },
  {
    id: "penthound",
    name: "Penthound",
    tagline: "Penetrate. Report. Repeat.",
    to: "/penthound",
    match: ["/penthound", "/scan", "/integrations"],
    icon: <GlyphTarget />,
  },
  {
    id: "reports",
    name: "Reports",
    tagline: "Findings & posture",
    to: "/reports",
    match: ["/reports"],
    icon: <GlyphDoc />,
  },
];

function isActiveModule(m: Module, pathname: string): boolean {
  return Boolean(m.match?.some((p) => pathname.startsWith(p)));
}

function ThemeToggle() {
  const { pref, next, cycle } = useTheme();
  const label = `Theme: ${pref}. Switch to ${next}.`;
  return (
    <button type="button" className="vn-theme-toggle" onClick={cycle} title={label} aria-label={label}>
      <GlyphTheme pref={pref} />
    </button>
  );
}

export default function VeneryShell({ children }: { children: ReactNode }) {
  const { pathname } = useLocation();
  const { canSeeModule, hasCapability } = useAuth();

  // Only show modules the signed-in user can see (all of them when auth is off).
  const visibleModules = MODULES.filter((m) => canSeeModule(m.id));

  return (
    <div className="vn-shell">
      <RouteProgress />
      <header className="vn-topbar">
        <Link to="/home" className="vn-brand" aria-label="Venery Security home">
          <span className="vn-brand__mark" aria-hidden>
            V
          </span>
          <span className="vn-brand__text">
            <strong>Venery</strong>
            <em>Security</em>
          </span>
        </Link>

        <nav className="vn-nav" aria-label="Venery modules">
          {visibleModules.map((m) =>
            m.to ? (
              <NavLink
                key={m.id}
                to={m.to}
                className={`vn-nav__item${isActiveModule(m, pathname) ? " vn-nav__item--active" : ""}`}
                title={`${m.name} — ${m.tagline}`}
              >
                <span className="vn-nav__icon">{m.icon}</span>
                <span className="vn-nav__name">{m.name}</span>
              </NavLink>
            ) : (
              <div
                key={m.id}
                className="vn-nav__item vn-nav__item--soon"
                aria-disabled
                title={`${m.name} — coming soon`}
              >
                <span className="vn-nav__icon">{m.icon}</span>
                <span className="vn-nav__name">{m.name}</span>
                <span className="vn-nav__soon">Soon</span>
              </div>
            )
          )}
        </nav>

        <div className="vn-topbar__right">
          <button
            type="button"
            className="vn-cmdk-trigger"
            onClick={() => window.dispatchEvent(new Event("vn:cmdk"))}
            title="Command palette"
            aria-label="Open command palette"
          >
            <span className="vn-cmdk-trigger__icon" aria-hidden>⌕</span>
            <span className="vn-cmdk-trigger__label">Jump to…</span>
            <kbd>⌘K</kbd>
          </button>
          {hasCapability("platform:config_read") && (
            <NavLink
              to="/settings"
              className={({ isActive }) =>
                `vn-nav__item${isActive ? " vn-nav__item--active" : ""}`
              }
              title="Platform settings — LLM & Git token"
            >
              <span className="vn-nav__icon">
                <GlyphGear />
              </span>
              <span className="vn-nav__name">Settings</span>
            </NavLink>
          )}
          <ThemeToggle />
          <UserMenu />
        </div>
      </header>

      {/* Boundary lives inside the shell so a crashing route keeps the topbar/nav;
          keyed on pathname so navigating away clears a per-route crash. */}
      <div className="vn-content">
        <ErrorBoundary resetKey={pathname}>{children}</ErrorBoundary>
      </div>
      <CommandPalette />
      <ConfirmDialogHost />
    </div>
  );
}

// Signed-in identity + sign-out. Hidden entirely when auth is disabled (there is
// no session to manage), so the app looks unchanged until an operator turns auth on.
function UserMenu() {
  const { me, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", onDoc);
    return () => document.removeEventListener("mousedown", onDoc);
  }, [open]);

  if (!me || !me.auth_configured) return null;
  const initial = (me.email || me.display_name || "?").charAt(0).toUpperCase();

  return (
    <div className="vn-user" ref={ref}>
      <button
        type="button"
        className="vn-user__btn"
        onClick={() => setOpen((o) => !o)}
        aria-haspopup="menu"
        aria-expanded={open}
      >
        <span className="vn-user__avatar" aria-hidden>
          {initial}
        </span>
        <span className="vn-user__name">{me.email || me.display_name}</span>
      </button>
      {open && (
        <div className="vn-user__menu" role="menu">
          <div className="vn-user__id">
            <strong>{me.display_name}</strong>
            {me.email && <span>{me.email}</span>}
            <div className="vn-user__role">{me.roles.length ? me.roles.join(", ") : "no roles"}</div>
          </div>
          {me.is_admin && (
            <Link
              to="/settings/access"
              className="vn-user__item"
              role="menuitem"
              onClick={() => setOpen(false)}
            >
              Access (roles &amp; keys)
            </Link>
          )}
          <button
            type="button"
            className="vn-user__item"
            role="menuitem"
            onClick={() => {
              setOpen(false);
              logout();
            }}
          >
            Sign out
          </button>
        </div>
      )}
    </div>
  );
}
