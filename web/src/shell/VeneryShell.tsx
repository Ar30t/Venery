import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, useLocation } from "react-router-dom";
import CommandPalette from "./CommandPalette";
import RouteProgress from "./RouteProgress";
import ThemeToggle from "./ThemeToggle";
import ErrorBoundary from "../components/ErrorBoundary";
import { ConfirmDialogHost } from "../components/ConfirmDialog";
import { useAuth } from "../auth/AuthContext";
import {
  BrandMark,
  GlyphDoc,
  GlyphGear,
  GlyphGraph,
  GlyphGrid,
  GlyphSearch,
  GlyphShield,
  GlyphTarget,
} from "./glyphs";
import "./shell.css";

type NavItem = {
  id: string;
  name: string;
  to: string;
  /** Path prefixes that keep this item highlighted. */
  match: string[];
  icon: ReactNode;
};

const HOME: NavItem = {
  id: "home",
  name: "Overview",
  to: "/home",
  match: ["/home"],
  icon: <GlyphGrid />,
};
const MODULES: NavItem[] = [
  { id: "lymer", name: "Lymer", to: "/lymer", match: ["/lymer"], icon: <GlyphGraph /> },
  {
    id: "penthound",
    name: "Penthound",
    to: "/penthound",
    match: ["/penthound", "/scan", "/integrations"],
    icon: <GlyphTarget />,
  },
  { id: "reports", name: "Reports", to: "/reports", match: ["/reports"], icon: <GlyphDoc /> },
];
const SETTINGS: NavItem = {
  id: "settings",
  name: "Settings",
  to: "/settings",
  match: ["/settings"],
  icon: <GlyphGear />,
};

// First match wins, so longer paths come first.
const CRUMBS: [prefix: string, trail: string[]][] = [
  ["/home", ["Overview"]],
  ["/lymer", ["Lymer"]],
  ["/scan/new", ["Penthound", "New scan"]],
  ["/scan/", ["Penthound", "Scan details"]],
  ["/penthound", ["Penthound", "Scans"]],
  ["/integrations", ["Penthound", "Integrations"]],
  ["/reports", ["Reports"]],
  ["/settings/access", ["Settings", "Access"]],
  ["/settings", ["Settings"]],
];

function Brand({ className = "" }: { className?: string }) {
  return (
    <Link to="/home" className={`vn-brand ${className}`} aria-label="Venery Security home">
      <BrandMark />
      <span aria-hidden>venery</span>
    </Link>
  );
}

export default function VeneryShell({ children }: { children: ReactNode }) {
  const { pathname } = useLocation();
  const { me, canSeeModule, hasCapability } = useAuth();

  // Only show modules the signed-in user can see (all of them when auth is off).
  const items = [
    HOME,
    ...MODULES.filter((m) => canSeeModule(m.id)),
    ...(hasCapability("platform:config_read") ? [SETTINGS] : []),
  ];
  const trail = CRUMBS.find(([prefix]) => pathname.startsWith(prefix))?.[1] ?? [];

  return (
    <div className="vn-shell">
      <a className="vn-skip" href="#main-content">
        Skip to content
      </a>
      <RouteProgress />

      <aside className="vn-sidebar">
        <Brand />
        <span className="eyebrow vn-sidebar__label">Workspace</span>
        <nav className="vn-nav" aria-label="Venery modules">
          {items.map((item) => {
            const active = item.match.some((p) => pathname.startsWith(p));
            return (
              <Link
                key={item.id}
                to={item.to}
                className={`vn-nav__item${active ? " vn-nav__item--active" : ""}`}
                aria-current={active ? "page" : undefined}
              >
                {item.icon}
                <span>{item.name}</span>
              </Link>
            );
          })}
        </nav>
        <div className="vn-sidebar__note">
          <GlyphShield />
          <strong>Scope before everything.</strong>
          Only test systems you own or have permission to assess.
        </div>
        {me && !me.auth_configured && (
          <Link to="/settings/access" className="vn-sidebar__status">
            <span className="vn-sidebar__status-title">Sign-in is off</span>
            Anyone who can reach this server is an admin.
          </Link>
        )}
      </aside>

      <div className="vn-main">
        <header className="vn-topbar">
          <Brand className="vn-brand--mobile" />
          <div className="vn-crumbs">
            <span>Workspace</span>
            {trail.map((name, i) =>
              i === trail.length - 1 ? <strong key={name}>{name}</strong> : <span key={name}>{name}</span>
            )}
          </div>
          <div className="vn-topbar__right">
            <button
              type="button"
              className="vn-cmdk-trigger"
              onClick={() => window.dispatchEvent(new Event("vn:cmdk"))}
              aria-label="Open command palette"
            >
              <GlyphSearch />
              <span className="vn-cmdk-trigger__label">Jump to…</span>
              <kbd>⌘K</kbd>
            </button>
            <ThemeToggle />
            <UserMenu />
          </div>
        </header>

        {/* Boundary lives inside the shell so a crashing route keeps the navigation;
            keyed on pathname so navigating away clears a per-route crash. */}
        <div id="main-content" className="vn-content" tabIndex={-1}>
          <ErrorBoundary resetKey={pathname}>{children}</ErrorBoundary>
        </div>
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
