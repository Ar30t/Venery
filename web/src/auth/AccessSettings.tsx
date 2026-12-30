import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  api,
  type ApiKeyMeta,
  type AuditEvent,
  type CapabilityCatalog,
  type CapabilityDef,
  type Connector,
  type RbacRole,
} from "../api";
import { confirmDialog } from "../components/ConfirmDialog";
import "./auth.css";

// Group the flat capability catalog by module for the role editor.
function groupByModule(caps: CapabilityDef[]): Record<string, CapabilityDef[]> {
  const out: Record<string, CapabilityDef[]> = {};
  for (const c of caps) (out[c.module] ??= []).push(c);
  return out;
}

export default function AccessSettings() {
  const [catalog, setCatalog] = useState<CapabilityCatalog | null>(null);
  const [roles, setRoles] = useState<RbacRole[]>([]);
  const [keys, setKeys] = useState<ApiKeyMeta[]>([]);
  const [connectors, setConnectors] = useState<Connector[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      const [cat, r, k, c] = await Promise.all([
        api.authCapabilities(),
        api.listRoles(),
        api.listKeys(),
        api.listConnectors(),
      ]);
      setCatalog(cat);
      setRoles(r.roles);
      setKeys(k.keys);
      setConnectors(c.connectors);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load access settings.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading) return <main className="main auth-access"><p>Loading…</p></main>;

  return (
    <main className="main auth-access">
      <header className="page-header">
        <div>
          <h1>Access</h1>
          <p>
            Define roles as bundles of capabilities, and issue API keys for automation.
            Module visibility follows the capabilities a role grants.
          </p>
        </div>
        <Link to="/settings" className="btn btn-secondary btn--sm">← Settings</Link>
      </header>

      {error && <p className="page-alert page-alert--error">{error}</p>}

      {catalog && (
        <RolesSection catalog={catalog} roles={roles} onChange={load} onError={setError} />
      )}
      <KeysSection roles={roles} keys={keys} onChange={load} onError={setError} />
      <ConnectorsSection connectors={connectors} onChange={load} onError={setError} />
      <SsoSection roles={roles} />
      <AuditSection />
    </main>
  );
}

// ── Audit log ────────────────────────────────────────────────────────────────

function AuditSection() {
  const [events, setEvents] = useState<AuditEvent[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setEvents((await api.getAudit(200)).events);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load the audit log.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <section className="card auth-section">
      <div className="auth-section__head">
        <h2>Audit log</h2>
        <button
          type="button"
          className="btn btn-secondary btn--sm"
          onClick={() => void load()}
          disabled={loading}
        >
          {loading ? "Refreshing…" : "Refresh"}
        </button>
      </div>
      <p className="auth-caps__hint">
        Recent state-changing actions and access denials, newest first. The full history is on
        stdout (your log aggregator); this shows what's persisted on the server.
      </p>
      {error && <div className="auth-error">{error}</div>}
      {events && events.length === 0 && <p className="findings-list__empty">No audit events yet.</p>}
      {events && events.length > 0 && (
        <table className="auth-key-table auth-audit-table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Outcome</th>
              <th>IP</th>
            </tr>
          </thead>
          <tbody>
            {events.map((e, i) => (
              <tr key={`${e.request_id}-${i}`}>
                <td className="auth-key-table__muted">{new Date(e.ts).toLocaleString()}</td>
                <td>
                  {e.actor.subject ?? "anonymous"}
                  <span className="auth-audit__src"> · {e.actor.source}</span>
                </td>
                <td>
                  <code>
                    {e.method} {e.path}
                  </code>
                  {e.capability && <span className="auth-audit__cap">{e.capability}</span>}
                </td>
                <td>
                  <span className={`auth-audit__outcome auth-audit__outcome--${e.outcome}`}>
                    {e.outcome} · {e.status}
                  </span>
                </td>
                <td className="auth-key-table__muted">{e.ip ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

// ── Single sign-on (OIDC) ────────────────────────────────────────────────────

type SsoFields = {
  issuer: string;
  clientId: string;
  audience: string;
  jwksUrl: string;
  rolesClaim: string;
  groupRoles: string;
  defaultRole: string;
};

const EMPTY_SSO: SsoFields = {
  issuer: "",
  clientId: "",
  audience: "",
  jwksUrl: "",
  rolesClaim: "",
  groupRoles: "",
  defaultRole: "",
};

function SsoSection({ roles }: { roles: RbacRole[] }) {
  const [fields, setFields] = useState<SsoFields>(EMPTY_SSO);
  const [configured, setConfigured] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const redirectUri = `${window.location.origin}/auth/callback`;

  const load = useCallback(async () => {
    try {
      const c = await api.getConfig();
      setFields({
        issuer: c.penthound_oidc_issuer ?? "",
        clientId: c.penthound_oidc_client_id ?? "",
        audience: c.penthound_oidc_audience ?? "",
        jwksUrl: c.penthound_oidc_jwks_url ?? "",
        rolesClaim: c.penthound_oidc_roles_claim ?? "",
        groupRoles: c.penthound_oidc_group_roles ?? "",
        defaultRole: c.penthound_oidc_default_role ?? "",
      });
      setConfigured(c.oidc_configured);
    } catch {
      /* leave the form empty */
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const set = (k: keyof SsoFields, v: string) => setFields((f) => ({ ...f, [k]: v }));

  async function save() {
    if (fields.groupRoles.trim()) {
      try {
        JSON.parse(fields.groupRoles);
      } catch {
        setMsg({ ok: false, text: "Group → role map must be valid JSON." });
        return;
      }
    }
    setSaving(true);
    setMsg(null);
    try {
      // "" clears a value server-side, so we can turn SSO off by blanking the issuer.
      await api.updateConfig({
        penthound_oidc_issuer: fields.issuer.trim(),
        penthound_oidc_client_id: fields.clientId.trim(),
        penthound_oidc_audience: fields.audience.trim(),
        penthound_oidc_jwks_url: fields.jwksUrl.trim(),
        penthound_oidc_roles_claim: fields.rolesClaim.trim(),
        penthound_oidc_group_roles: fields.groupRoles.trim(),
        penthound_oidc_default_role: fields.defaultRole.trim(),
      });
      setMsg({
        ok: true,
        text: "Saved. SSO turns on once an issuer and client ID are set; existing sessions keep working.",
      });
      await load();
    } catch (e) {
      setMsg({ ok: false, text: e instanceof Error ? e.message : "Failed to save SSO settings." });
    } finally {
      setSaving(false);
    }
  }

  if (loading) return null;

  return (
    <section className="card auth-section">
      <div className="auth-section__head">
        <h2>Single sign-on (OIDC)</h2>
        <span className={`auth-sso-status${configured ? " auth-sso-status--on" : ""}`}>
          {configured ? "Configured" : "Off"}
        </span>
      </div>
      <p className="auth-caps__hint">
        Point this at your identity provider for browser SSO. Leave the issuer blank to keep SSO
        off (API keys still work). Register the app at the IdP as a <strong>public SPA client
        (PKCE)</strong> with this redirect URI:
      </p>
      <div className="auth-redirect">
        <code>{redirectUri}</code>
        <button
          type="button"
          className="btn btn-secondary btn--sm"
          onClick={() => void navigator.clipboard?.writeText(redirectUri)}
        >
          Copy
        </button>
      </div>

      {msg && (
        <div className={msg.ok ? "auth-key-created" : "auth-error"} role="status">
          {msg.text}
        </div>
      )}

      <div className="auth-editor__row">
        <div className="form-group">
          <label htmlFor="oidc-issuer">Issuer URL</label>
          <input
            id="oidc-issuer"
            value={fields.issuer}
            onChange={(e) => set("issuer", e.target.value)}
            placeholder="https://idp.example.com"
          />
        </div>
        <div className="form-group">
          <label htmlFor="oidc-client">Client ID</label>
          <input
            id="oidc-client"
            value={fields.clientId}
            onChange={(e) => set("clientId", e.target.value)}
            placeholder="venery-web"
          />
        </div>
      </div>
      <div className="auth-editor__row">
        <div className="form-group">
          <label htmlFor="oidc-aud">Audience</label>
          <input
            id="oidc-aud"
            value={fields.audience}
            onChange={(e) => set("audience", e.target.value)}
            placeholder="venery-web (recommended)"
          />
        </div>
        <div className="form-group">
          <label htmlFor="oidc-claim">Groups claim</label>
          <input
            id="oidc-claim"
            value={fields.rolesClaim}
            onChange={(e) => set("rolesClaim", e.target.value)}
            placeholder="groups"
          />
        </div>
      </div>
      <div className="auth-editor__row">
        <div className="form-group">
          <label htmlFor="oidc-jwks">JWKS URL (optional)</label>
          <input
            id="oidc-jwks"
            value={fields.jwksUrl}
            onChange={(e) => set("jwksUrl", e.target.value)}
            placeholder="auto-discovered from the issuer"
          />
        </div>
        <div className="form-group">
          <label htmlFor="oidc-default">Default role</label>
          <select
            id="oidc-default"
            value={fields.defaultRole}
            onChange={(e) => set("defaultRole", e.target.value)}
          >
            <option value="">none (must match a group)</option>
            {roles.map((r) => (
              <option key={r.name} value={r.name}>
                {r.label}
              </option>
            ))}
          </select>
        </div>
      </div>
      <div className="form-group">
        <label htmlFor="oidc-groupmap">
          Group → role map (JSON) — maps IdP groups from the claim above to roles
        </label>
        <textarea
          id="oidc-groupmap"
          rows={3}
          value={fields.groupRoles}
          onChange={(e) => set("groupRoles", e.target.value)}
          placeholder={'{ "secops-admins": "admin", "developers": "operator" }'}
        />
      </div>

      <div className="auth-editor__actions">
        <button type="button" className="btn" onClick={save} disabled={saving}>
          {saving ? "Saving…" : "Save SSO settings"}
        </button>
      </div>
      <p className="auth-caps__hint">
        Note: the IdP's access token must be a JWT this server can verify (matching issuer and
        audience). If your IdP issues opaque access tokens, configure it to return a JWT access
        token, or SSO verification will fail.
      </p>
    </section>
  );
}

// ── Roles ──────────────────────────────────────────────────────────────────

function RolesSection({
  catalog,
  roles,
  onChange,
  onError,
}: {
  catalog: CapabilityCatalog;
  roles: RbacRole[];
  onChange: () => Promise<void>;
  onError: (m: string | null) => void;
}) {
  const [editing, setEditing] = useState<RbacRole | "new" | null>(null);

  return (
    <section className="card auth-section">
      <div className="auth-section__head">
        <h2>Roles</h2>
        <button type="button" className="btn btn--sm" onClick={() => setEditing("new")}>
          New role
        </button>
      </div>

      <ul className="auth-role-list">
        {roles.map((r) => (
          <li key={r.name} className="auth-role">
            <button
              type="button"
              className="auth-role__main"
              onClick={() => setEditing(r)}
              title={r.builtin ? "Built-in role (read-only)" : "Edit role"}
            >
              <span className="auth-role__name">
                {r.label}
                {r.builtin && <span className="auth-role__tag">built-in</span>}
              </span>
              <span className="auth-role__meta">
                <code>{r.name}</code> · {r.capabilities.includes("*") ? "all" : r.capabilities.length}{" "}
                capabilities
              </span>
            </button>
          </li>
        ))}
      </ul>

      {editing && (
        <RoleEditor
          catalog={catalog}
          role={editing === "new" ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={async () => {
            setEditing(null);
            await onChange();
          }}
          onError={onError}
        />
      )}
    </section>
  );
}

function RoleEditor({
  catalog,
  role,
  onClose,
  onSaved,
  onError,
}: {
  catalog: CapabilityCatalog;
  role: RbacRole | null;
  onClose: () => void;
  onSaved: () => Promise<void>;
  onError: (m: string | null) => void;
}) {
  const readOnly = role?.builtin ?? false;
  const [name, setName] = useState(role?.name ?? "");
  const [label, setLabel] = useState(role?.label ?? "");
  const [description, setDescription] = useState(role?.description ?? "");
  const [caps, setCaps] = useState<Set<string>>(new Set(role?.capabilities ?? []));
  const [busy, setBusy] = useState(false);
  const grouped = useMemo(() => groupByModule(catalog.capabilities), [catalog]);

  // A built-in role may hold wildcards ("*", "penthound:*"); treat those as "checked"
  // for every concrete capability they cover, for display.
  const isChecked = (capId: string): boolean => {
    if (caps.has(capId)) return true;
    if (caps.has("*")) return true;
    const mod = capId.split(":", 1)[0];
    return caps.has(`${mod}:*`);
  };

  function toggle(capId: string) {
    setCaps((prev) => {
      const next = new Set(prev);
      if (next.has(capId)) next.delete(capId);
      else next.add(capId);
      return next;
    });
  }

  async function save() {
    onError(null);
    setBusy(true);
    try {
      const capabilities = [...caps];
      if (role) {
        await api.updateRole(role.name, { label, capabilities, description });
      } else {
        await api.createRole({ name, label, capabilities, description });
      }
      await onSaved();
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to save role.");
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    if (!role || role.builtin) return;
    const ok = await confirmDialog({
      title: `Delete role “${role.label}”?`,
      body: "Keys and users mapped to it lose access.",
      action: "Delete role",
    });
    if (!ok) return;
    onError(null);
    setBusy(true);
    try {
      await api.deleteRole(role.name);
      await onSaved();
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to delete role.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-editor">
      <div className="auth-editor__row">
        <div className="form-group">
          <label htmlFor="role-name">Role id</label>
          <input
            id="role-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="scan-ops"
            disabled={Boolean(role)}
          />
        </div>
        <div className="form-group">
          <label htmlFor="role-label">Label</label>
          <input
            id="role-label"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="Scan Operators"
            disabled={readOnly}
          />
        </div>
      </div>
      <div className="form-group">
        <label htmlFor="role-desc">Description</label>
        <input
          id="role-desc"
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          disabled={readOnly}
        />
      </div>

      <p className="auth-caps__hint">
        {readOnly
          ? "Built-in roles can't be edited — clone the capabilities into a new role to customize."
          : "Select what this role can do. A module becomes visible when the role has any of its capabilities."}
      </p>
      <div className="auth-caps">
        {Object.entries(grouped).map(([mod, list]) => (
          <fieldset key={mod} className="auth-caps__group" disabled={readOnly}>
            <legend>{catalog.modules.find((m) => m.id === mod)?.label ?? mod}</legend>
            {list.map((c) => (
              <label key={c.id} className="auth-cap" title={c.description}>
                <input type="checkbox" checked={isChecked(c.id)} onChange={() => toggle(c.id)} />
                <span>{c.label}</span>
                <code>{c.id}</code>
              </label>
            ))}
          </fieldset>
        ))}
      </div>

      <div className="auth-editor__actions">
        {!readOnly && (
          <button type="button" className="btn" onClick={save} disabled={busy || !name || !label}>
            {busy ? "Saving…" : role ? "Save role" : "Create role"}
          </button>
        )}
        {role && !role.builtin && (
          <button type="button" className="btn btn-danger btn--sm" onClick={remove} disabled={busy}>
            Delete
          </button>
        )}
        <button type="button" className="btn btn-secondary btn--sm" onClick={onClose}>
          {readOnly ? "Close" : "Cancel"}
        </button>
      </div>
    </div>
  );
}

// ── API keys ─────────────────────────────────────────────────────────────────

function KeysSection({
  roles,
  keys,
  onChange,
  onError,
}: {
  roles: RbacRole[];
  keys: ApiKeyMeta[];
  onChange: () => Promise<void>;
  onError: (m: string | null) => void;
}) {
  const [name, setName] = useState("");
  const [roleName, setRoleName] = useState(roles[0]?.name ?? "viewer");
  const [busy, setBusy] = useState(false);
  const [created, setCreated] = useState<{ name: string; secret: string } | null>(null);

  async function create() {
    onError(null);
    setBusy(true);
    try {
      const res = await api.createKey({ name: name.trim(), role: roleName });
      setCreated({ name: res.name, secret: res.secret });
      setName("");
      await onChange();
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to create key.");
    } finally {
      setBusy(false);
    }
  }

  async function revoke(keyName: string) {
    const ok = await confirmDialog({
      title: `Revoke API key “${keyName}”?`,
      body: "It stops working immediately.",
      action: "Revoke key",
    });
    if (!ok) return;
    onError(null);
    try {
      await api.deleteKey(keyName);
      await onChange();
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to revoke key.");
    }
  }

  return (
    <section className="card auth-section">
      <div className="auth-section__head">
        <h2>API keys</h2>
      </div>
      <p className="auth-caps__hint">
        Machine credentials for CI and scripts. Each key carries exactly one role. The secret is
        shown once at creation and can't be retrieved again.
      </p>

      {created && (
        <div className="auth-key-created" role="status">
          <strong>New key “{created.name}” — copy it now:</strong>
          <div className="auth-key-created__row">
            <code>{created.secret}</code>
            <button
              type="button"
              className="btn btn-secondary btn--sm"
              onClick={() => void navigator.clipboard?.writeText(created.secret)}
            >
              Copy
            </button>
            <button type="button" className="btn btn-secondary btn--sm" onClick={() => setCreated(null)}>
              Done
            </button>
          </div>
        </div>
      )}

      <div className="auth-editor__row">
        <div className="form-group">
          <label htmlFor="key-name">Key name</label>
          <input
            id="key-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="ci-scanner"
          />
        </div>
        <div className="form-group">
          <label htmlFor="key-role">Role</label>
          <select id="key-role" value={roleName} onChange={(e) => setRoleName(e.target.value)}>
            {roles.map((r) => (
              <option key={r.name} value={r.name}>
                {r.label}
              </option>
            ))}
          </select>
        </div>
        <button type="button" className="btn" onClick={create} disabled={busy || !name.trim()}>
          {busy ? "Creating…" : "Create key"}
        </button>
      </div>

      {keys.length > 0 ? (
        <table className="auth-key-table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Role</th>
              <th>Created</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {keys.map((k) => (
              <tr key={k.name}>
                <td>{k.name}</td>
                <td>{k.role}</td>
                <td className="auth-key-table__muted">
                  {k.created_at ? new Date(k.created_at).toLocaleString() : "—"}
                </td>
                <td>
                  <button
                    type="button"
                    className="btn btn-danger btn--sm"
                    onClick={() => revoke(k.name)}
                  >
                    Revoke
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p className="findings-list__empty">No API keys yet.</p>
      )}
    </section>
  );
}

// ── Connectors (cross-account egress relays) ─────────────────────────────────
function ConnectorsSection({
  connectors,
  onChange,
  onError,
}: {
  connectors: Connector[];
  onChange: () => Promise<void>;
  onError: (m: string | null) => void;
}) {
  const [name, setName] = useState("");
  const [label, setLabel] = useState("");
  const [cidrs, setCidrs] = useState("");
  const [hosts, setHosts] = useState("");
  const [busy, setBusy] = useState(false);

  const split = (s: string) =>
    s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);

  async function create() {
    onError(null);
    setBusy(true);
    try {
      await api.createConnector({
        name: name.trim(),
        label: label.trim() || name.trim(),
        scope_cidrs: split(cidrs),
        scope_hosts: split(hosts),
      });
      setName("");
      setLabel("");
      setCidrs("");
      setHosts("");
      await onChange();
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to create connector.");
    } finally {
      setBusy(false);
    }
  }

  async function remove(cname: string) {
    const ok = await confirmDialog({
      title: `Delete connector “${cname}”?`,
      body: "This cannot be undone.",
      action: "Delete connector",
    });
    if (!ok) return;
    onError(null);
    try {
      await api.deleteConnector(cname);
      await onChange();
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to delete connector.");
    }
  }

  return (
    <section className="card auth-section">
      <div className="auth-section__head">
        <h2>Connectors</h2>
      </div>
      <p className="auth-caps__hint">
        Cross-account egress relays. Define the connector and its allowlisted scope here (admins own
        the scope), mint a <code>connector</code>-role key above, then deploy the agent
        (<code>deploy/helm/penthound-connector</code>) in the target account. A scan can then relay its
        sandbox egress through it — targets must fall inside the scope.
      </p>

      <div className="auth-editor__row">
        <div className="form-group">
          <label htmlFor="conn-name">Name</label>
          <input
            id="conn-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="acct-b"
          />
        </div>
        <div className="form-group">
          <label htmlFor="conn-label">Label</label>
          <input
            id="conn-label"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="Account B (prod)"
          />
        </div>
      </div>
      <div className="auth-editor__row">
        <div className="form-group">
          <label htmlFor="conn-cidrs">Scope CIDRs</label>
          <input
            id="conn-cidrs"
            value={cidrs}
            onChange={(e) => setCidrs(e.target.value)}
            placeholder="10.20.0.0/16, 10.30.0.0/16"
          />
        </div>
        <div className="form-group">
          <label htmlFor="conn-hosts">Scope hosts (optional)</label>
          <input
            id="conn-hosts"
            value={hosts}
            onChange={(e) => setHosts(e.target.value)}
            placeholder="api.internal, .svc.internal"
          />
        </div>
      </div>
      <div className="auth-editor__actions">
        <button
          type="button"
          className="btn btn-primary btn--sm"
          disabled={busy || !name.trim() || (!cidrs.trim() && !hosts.trim())}
          onClick={() => void create()}
        >
          {busy ? "Creating…" : "Add connector"}
        </button>
      </div>

      {connectors.length > 0 && (
        <table className="auth-key-table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Scope</th>
              <th>Status</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {connectors.map((c) => (
              <tr key={c.name}>
                <td>
                  <strong>{c.name}</strong>
                  <div className="auth-key-table__muted">{c.label}</div>
                </td>
                <td className="auth-key-table__muted">
                  {[...c.scope_cidrs, ...c.scope_hosts].join(", ") || "—"}
                </td>
                <td>
                  {c.last_seen ? (
                    <span className="auth-sso-status auth-sso-status--on">
                      seen {new Date(c.last_seen).toLocaleString()}
                    </span>
                  ) : (
                    <span className="auth-sso-status">{c.wg_pubkey ? "registered" : "provisioned"}</span>
                  )}
                </td>
                <td>
                  <button
                    type="button"
                    className="btn btn-secondary btn--sm"
                    onClick={() => void remove(c.name)}
                  >
                    Delete
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
