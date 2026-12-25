// Sicherheits-/Defense-Seite: bündelt die Defense-Funktionen in der Oberfläche —
// Air-Gap-Profil (D8), Sicherheits-Alarme + SIEM-Export (D7), verschlüsselte Notizen
// (At-rest, D4) und Benutzer-/Rollenverwaltung (D2/RBAC). Nutzt die neuen Backend-
// Kommandos. Admin-Funktionen nur für Rolle „admin".
import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { ShieldAlert, Users, Lock, WifiOff, KeyRound } from "lucide-react";
import type { Session } from "./AuthGate";
import { editionHasPro } from "../core/edition";

type AuditEntry = { seq: number; ts: number; event: string; detail: string };
type UserInfo = { username: string; role: string };
type SsoConfig = { enabled: boolean; issuer: string; client_id: string; allowed_domains: string[]; default_role: string };
const ROLES = ["viewer", "auditor", "operator", "admin"];

export function SecurityPanel({ session }: { session: Session }) {
  const isAdmin = session.role === "admin";
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  // Air-Gap
  const [airGap, setAirGap] = useState<boolean | null>(null);
  // SIEM
  const [alarms, setAlarms] = useState<AuditEntry[]>([]);
  const [cef, setCef] = useState("");
  // Secure notes
  const [notes, setNotes] = useState<string[]>([]);
  const [noteName, setNoteName] = useState("");
  const [noteBody, setNoteBody] = useState("");
  const [openNote, setOpenNote] = useState<{ name: string; body: string } | null>(null);
  // Users
  const [users, setUsers] = useState<UserInfo[]>([]);
  const [newUser, setNewUser] = useState({ username: "", password: "", role: "operator" });
  // SSO (OpenID Connect) – Konfiguration
  const [sso, setSso] = useState<SsoConfig>({ enabled: false, issuer: "", client_id: "", allowed_domains: [], default_role: "viewer" });
  const [ssoDomains, setSsoDomains] = useState("");

  function fail(e: unknown) {
    setError(String(e));
    setNotice("");
  }
  function ok(msg: string) {
    setNotice(msg);
    setError("");
  }

  async function loadAll() {
    try {
      const ag = await invoke<{ enabled: boolean }>("air_gap_get");
      setAirGap(ag.enabled);
    } catch (e) {
      fail(e);
    }
    if (editionHasPro()) {
      try {
        setAlarms(await invoke<AuditEntry[]>("egress_audit_alarms", { limit: 50 }));
      } catch { /* leer lassen */ }
    }
    try {
      setNotes(await invoke<string[]>("secure_list"));
    } catch { /* leer lassen */ }
    if (isAdmin) {
      try {
        setUsers(await invoke<UserInfo[]>("auth_list_users", { token: session.token }));
      } catch { /* leer lassen */ }
      try {
        const c = await invoke<SsoConfig>("sso_config_get");
        setSso(c);
        setSsoDomains((c.allowed_domains ?? []).join("\n"));
      } catch { /* leer lassen */ }
    }
  }

  async function saveSso() {
    const config: SsoConfig = {
      ...sso,
      allowed_domains: ssoDomains.split(/[\n,]/).map((d) => d.trim().replace(/^@/, "")).filter(Boolean),
    };
    try {
      const saved = await invoke<SsoConfig>("sso_config_set", { config });
      setSso(saved);
      setSsoDomains((saved.allowed_domains ?? []).join("\n"));
      ok(saved.enabled ? "SSO gespeichert und aktiv." : "SSO gespeichert (noch nicht aktiv – Issuer, Client-ID und mind. eine Domäne nötig).");
    } catch (e) { fail(e); }
  }
  useEffect(() => {
    loadAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function toggleAirGap() {
    try {
      const r = await invoke<{ enabled: boolean }>("air_gap_set", { enabled: !airGap });
      setAirGap(r.enabled);
      ok(r.enabled ? "Air-Gap-Profil aktiviert — Online-Versand ist gesperrt." : "Air-Gap-Profil deaktiviert.");
    } catch (e) {
      fail(e);
    }
  }

  async function exportCef() {
    try {
      setCef(await invoke<string>("egress_audit_export_siem", { limit: 500 }));
      ok("CEF-Export erstellt (unten). Für ein SIEM als Datei/Datenstrom weiterverwenden.");
    } catch (e) {
      fail(e);
    }
  }

  async function saveNote() {
    if (!noteName.trim() || !noteBody) return;
    try {
      await invoke("secure_put", { name: noteName.trim(), content: noteBody });
      setNoteName("");
      setNoteBody("");
      setNotes(await invoke<string[]>("secure_list"));
      ok("Eintrag verschlüsselt gespeichert (AES-256-GCM).");
    } catch (e) {
      fail(e);
    }
  }
  async function viewNote(name: string) {
    try {
      const body = await invoke<string>("secure_get", { name });
      setOpenNote({ name, body });
    } catch (e) {
      fail(e);
    }
  }
  async function deleteNote(name: string) {
    try {
      await invoke("secure_delete", { name });
      if (openNote?.name === name) setOpenNote(null);
      setNotes(await invoke<string[]>("secure_list"));
      ok("Eintrag gelöscht.");
    } catch (e) {
      fail(e);
    }
  }

  async function createUser() {
    if (!newUser.username.trim() || !newUser.password) return;
    try {
      await invoke("auth_create_user", {
        token: session.token,
        username: newUser.username.trim(),
        password: newUser.password,
        role: newUser.role,
      });
      setNewUser({ username: "", password: "", role: "operator" });
      setUsers(await invoke<UserInfo[]>("auth_list_users", { token: session.token }));
      ok("Benutzer angelegt.");
    } catch (e) {
      fail(e);
    }
  }
  async function changeRole(username: string, role: string) {
    try {
      await invoke("auth_set_role", { token: session.token, username, role });
      setUsers(await invoke<UserInfo[]>("auth_list_users", { token: session.token }));
      ok("Rolle geändert.");
    } catch (e) {
      fail(e);
    }
  }
  async function removeUser(username: string) {
    try {
      await invoke("auth_delete_user", { token: session.token, username });
      setUsers(await invoke<UserInfo[]>("auth_list_users", { token: session.token }));
      ok("Benutzer gelöscht.");
    } catch (e) {
      fail(e);
    }
  }

  return (
    <section className="workspace">
      <p className="eyebrow">DEFENSE · SICHERHEIT</p>
      <h1>Sicherheit</h1>
      <p>Air-Gap, Nachweis/Alarme, verschlüsselte Ablage und Benutzerrollen an einer Stelle.</p>
      {error && <div className="error">{error}</div>}
      {notice && <div className="notice">{notice}</div>}

      {/* Air-Gap */}
      <div className="sec-card">
        <div className="sec-head"><WifiOff /><h2>Air-Gap-Profil</h2></div>
        <p>
          Global erzwungene Online-Sperre für abgeschottete Umgebungen. Ist es aktiv, verlässt
          <strong> nichts</strong> den Rechner — unabhängig von Provider oder Einzelfreigabe.
        </p>
        <div className="sec-row">
          <span className={`sec-pill ${airGap ? "on" : "off"}`}>
            {airGap == null ? "…" : airGap ? "AKTIV · nur lokal" : "inaktiv"}
          </span>
          <button className={airGap ? "danger" : "primary"} onClick={toggleAirGap} disabled={airGap == null}>
            {airGap ? "Air-Gap deaktivieren" : "Air-Gap aktivieren"}
          </button>
        </div>
      </div>

      {/* SIEM / Alarme — Pro (feature=pro): im Kern-Build ausgeblendet */}
      {editionHasPro() && (
      <div className="sec-card">
        <div className="sec-head"><ShieldAlert /><h2>Sicherheits-Alarme (SIEM)</h2></div>
        <p>Gate-Blockaden, Rate-Limit und Integritätsbrüche aus dem manipulationssicheren Audit-Log.</p>
        <div className="sec-row">
          <button onClick={loadAll}>Aktualisieren</button>
          <button className="secondary" onClick={exportCef}>CEF exportieren</button>
        </div>
        {alarms.length === 0 ? (
          <p className="sec-muted">Keine Alarme — keine Gate-Verletzung protokolliert.</p>
        ) : (
          <table className="audit-table">
            <thead><tr><th>#</th><th>Zeit</th><th>Ereignis</th><th>Detail</th></tr></thead>
            <tbody>
              {alarms.map((a) => (
                <tr key={a.seq}>
                  <td>{a.seq}</td>
                  <td>{new Date(a.ts * 1000).toLocaleString("de-CH")}</td>
                  <td className="audit-detail">{a.event}</td>
                  <td>{a.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {cef && <pre className="sec-pre">{cef}</pre>}
      </div>
      )}

      {/* Verschlüsselte Notizen */}
      <div className="sec-card">
        <div className="sec-head"><Lock /><h2>Verschlüsselte Ablage (At-rest)</h2></div>
        <p>Vertrauliche Notizen, lokal mit AES-256-GCM verschlüsselt (Schlüssel im OS-Keyring).</p>
        <div className="sec-note-form">
          <input placeholder="Name (z. B. lagebericht-1)" value={noteName} onChange={(e) => setNoteName(e.target.value)} />
          <textarea placeholder="Vertraulicher Inhalt …" value={noteBody} onChange={(e) => setNoteBody(e.target.value)} />
          <button className="primary" onClick={saveNote} disabled={!noteName.trim() || !noteBody}>Verschlüsselt speichern</button>
        </div>
        {notes.length > 0 && (
          <ul className="sec-list">
            {notes.map((n) => (
              <li key={n}>
                <code>{n}</code>
                <span>
                  <button onClick={() => viewNote(n)}>Anzeigen</button>
                  <button className="danger" onClick={() => deleteNote(n)}>Löschen</button>
                </span>
              </li>
            ))}
          </ul>
        )}
        {openNote && (
          <div className="sec-open">
            <strong>{openNote.name}</strong>
            <pre className="sec-pre">{openNote.body}</pre>
            <button onClick={() => setOpenNote(null)}>Schliessen</button>
          </div>
        )}
      </div>

      {/* Benutzer & Rollen */}
      <div className="sec-card">
        <div className="sec-head"><Users /><h2>Benutzer & Rollen</h2></div>
        {!isAdmin ? (
          <p className="sec-muted">
            Angemeldet als <strong>{session.username}</strong> · Rolle <strong>{session.role}</strong>.
            Benutzerverwaltung ist Administratoren vorbehalten.
          </p>
        ) : (
          <>
            <p>
              Rollen (aufsteigend): <strong>viewer</strong> (nur Nachweis lesen) ·
              <strong> auditor</strong> (Nachweis exportieren) · <strong>operator</strong> (Versand,
              Ablage) · <strong>admin</strong> (alles, Benutzer).
            </p>
            <table className="audit-table">
              <thead><tr><th>Benutzer</th><th>Rolle</th><th>Aktion</th></tr></thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.username}>
                    <td>{u.username}</td>
                    <td>
                      <select value={u.role} onChange={(e) => changeRole(u.username, e.target.value)}>
                        {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
                      </select>
                    </td>
                    <td>
                      {u.username !== session.username && (
                        <button className="danger" onClick={() => removeUser(u.username)}>Löschen</button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="sec-note-form" style={{ marginTop: 12 }}>
              <input placeholder="Benutzername" value={newUser.username} onChange={(e) => setNewUser((v) => ({ ...v, username: e.target.value }))} />
              <input type="password" autoComplete="new-password" placeholder="Passwort (mind. 10 Zeichen)" value={newUser.password} onChange={(e) => setNewUser((v) => ({ ...v, password: e.target.value }))} />
              <select value={newUser.role} onChange={(e) => setNewUser((v) => ({ ...v, role: e.target.value }))}>
                {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
              </select>
              <button className="primary" onClick={createUser} disabled={!newUser.username.trim() || !newUser.password}>Benutzer anlegen</button>
            </div>
          </>
        )}
      </div>

      {/* SSO (OpenID Connect) – nur Admin */}
      {isAdmin && (
        <div className="sec-card">
          <div className="sec-head"><KeyRound /><h2>SSO · OpenID Connect (Microsoft u. a.)</h2></div>
          <p>
            Anmeldung zusätzlich über einen OIDC-Anbieter (z. B. Microsoft Entra ID). Fail-closed:
            nur erlaubte E-Mail-Domänen dürfen herein, mit der gewählten Standardrolle. Dein
            Microsoft-Login/MFA bleibt unangetastet (Anmeldung im System-Browser).
          </p>
          <div className="sec-note-form">
            <label className="sec-radio">
              <input type="checkbox" checked={sso.enabled} onChange={(e) => setSso((v) => ({ ...v, enabled: e.target.checked }))} />
              SSO aktiv
            </label>
            <input
              placeholder="Issuer, z. B. https://login.microsoftonline.com/<tenant>/v2.0"
              value={sso.issuer}
              onChange={(e) => setSso((v) => ({ ...v, issuer: e.target.value }))}
            />
            <input
              placeholder="Client-ID (öffentlicher Client, kein Secret)"
              value={sso.client_id}
              onChange={(e) => setSso((v) => ({ ...v, client_id: e.target.value }))}
            />
            <label className="sec-muted" htmlFor="ssodom">Erlaubte E-Mail-Domänen (eine pro Zeile):</label>
            <textarea
              id="ssodom"
              placeholder={"contoso.com\npartner.example"}
              value={ssoDomains}
              onChange={(e) => setSsoDomains(e.target.value)}
            />
            <label className="sec-muted" htmlFor="ssorole">Standardrolle für neue SSO-Konten:</label>
            <select id="ssorole" value={sso.default_role} onChange={(e) => setSso((v) => ({ ...v, default_role: e.target.value }))}>
              {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
            <button className="primary" onClick={saveSso}>SSO-Konfiguration speichern</button>
          </div>
          <p className="sec-muted">
            Hinweis: Der eigentliche Anmelde-Fluss (Browser-Login, Token-Prüfung) folgt als Schritt 2;
            diese Konfiguration legt fest, wer dann herein darf. Konfiguration liegt in aegis.db.
          </p>
        </div>
      )}
    </section>
  );
}
