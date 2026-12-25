// Login-/Bootstrap-Gate (D2, R-08): Die App ist erst nach Anmeldung nutzbar.
// Beim ersten Start (noch kein Konto) wird der erste Administrator angelegt (Bootstrap),
// danach meldet man sich an. Ruft auth_status / auth_create_user / auth_login / auth_whoami.
import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

export type Session = { token: string; username: string; role: string };

const YELLOW = "#f6c500";
const RED = "#e2574c";

export function AuthGate({ onAuthenticated }: { onAuthenticated: (s: Session) => void }) {
  const [phase, setPhase] = useState<"loading" | "bootstrap" | "login">("loading");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [ssoEnabled, setSsoEnabled] = useState(false);

  useEffect(() => {
    let alive = true;
    invoke<{ bootstrapped: boolean; user_count: number }>("auth_status")
      .then((s) => alive && setPhase(s.bootstrapped ? "login" : "bootstrap"))
      .catch(() => alive && setPhase("login"));
    invoke<{ enabled: boolean; ready: boolean; issuer: string }>("sso_status")
      .then((s) => alive && setSsoEnabled(!!s.enabled))
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);

  async function finishWithToken(token: string) {
    const who = await invoke<{ username: string; role: string }>("auth_whoami", { token });
    onAuthenticated({ token, username: who.username, role: who.role });
  }

  async function finishLogin(user: string, pass: string) {
    const token = await invoke<string>("auth_login", { username: user, password: pass });
    await finishWithToken(token);
  }

  async function loginWithSso() {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const token = await invoke<string>("sso_login_start");
      await finishWithToken(token);
    } catch (e) {
      setError(String(e));
      setBusy(false);
    }
  }

  async function submit() {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      if (phase === "bootstrap") {
        // Erster Nutzer wird im Backend zwingend Admin.
        await invoke("auth_create_user", {
          token: null,
          username: username.trim(),
          password,
          role: "admin",
        });
      }
      await finishLogin(username.trim(), password);
    } catch (e) {
      setError(String(e));
      setBusy(false);
    }
  }

  const title = phase === "bootstrap" ? "Ersten Administrator anlegen" : "Anmeldung";
  const cta = phase === "bootstrap" ? "Administrator anlegen & anmelden" : "Anmelden";

  return (
    <div style={overlay}>
      <div style={panel}>
        <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 6 }}>
          <div style={mark}>
            <i style={bar} />
            <i style={{ ...bar, opacity: 0.8 }} />
            <i style={{ ...bar, opacity: 0.55 }} />
          </div>
          <div>
            <strong style={{ fontSize: 18, letterSpacing: 1 }}>AEGIS</strong>
            <div style={{ fontSize: 10, letterSpacing: 1.5, color: "#8a9099" }}>
              Souveräner KI-Arbeitsplatz
            </div>
          </div>
        </div>

        {phase === "loading" ? (
          <div style={{ padding: "22px 0", color: "#8a9099" }}>Lädt …</div>
        ) : (
          <>
            <h2 style={{ margin: "14px 0 2px", fontSize: 16 }}>{title}</h2>
            <p style={{ fontSize: 12.5, color: "#8a9099", margin: "0 0 14px" }}>
              {phase === "bootstrap"
                ? "Noch kein Konto vorhanden. Lege das erste Administratorkonto an. Das Passwort wird mit Argon2id gehasht; es verlässt den Rechner nicht."
                : "Melde dich mit deinem lokalen Konto an. Rollen steuern, welche Funktionen freigegeben sind."}
            </p>

            <label style={lbl}>
              Benutzername
              <input
                style={inp}
                value={username}
                autoFocus
                onChange={(e) => setUsername(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && submit()}
              />
            </label>
            <label style={lbl}>
              Passwort{phase === "bootstrap" ? " (mind. 10 Zeichen)" : ""}
              <input
                style={inp}
                type="password"
                autoComplete={phase === "bootstrap" ? "new-password" : "current-password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && submit()}
              />
            </label>

            {error && (
              <div style={{ border: `1px solid ${RED}`, color: RED, borderRadius: 8, padding: "8px 12px", fontSize: 13, marginTop: 12 }}>
                {error}
              </div>
            )}

            <button
              style={{ ...btnPrimary, width: "100%", marginTop: 16, opacity: busy ? 0.5 : 1 }}
              disabled={busy || !username.trim() || !password}
              onClick={submit}
            >
              {busy ? "…" : cta}
            </button>

            {ssoEnabled && phase === "login" && (
              <>
                <div style={{ display: "flex", alignItems: "center", gap: 10, margin: "16px 0 4px", color: "#565c63", fontSize: 11 }}>
                  <span style={{ flex: 1, height: 1, background: "#272b30" }} />
                  ODER
                  <span style={{ flex: 1, height: 1, background: "#272b30" }} />
                </div>
                <button
                  style={{ ...btnSso, width: "100%", marginTop: 8, opacity: busy ? 0.5 : 1 }}
                  disabled={busy}
                  onClick={loginWithSso}
                >
                  Mit Microsoft / SSO anmelden
                </button>
                <p style={{ fontSize: 11, color: "#565c63", margin: "8px 0 0" }}>
                  Öffnet den System-Browser. Dein Microsoft-Login und MFA bleiben dort – AEGIS sieht kein Passwort.
                </p>
              </>
            )}
          </>
        )}
      </div>
    </div>
  );
}

const overlay: React.CSSProperties = {
  position: "fixed", inset: 0, background: "radial-gradient(circle at 72% 0,#15181c 0,transparent 42%),#0a0b0c",
  display: "flex", alignItems: "center", justifyContent: "center", zIndex: 2000,
};
const panel: React.CSSProperties = {
  width: "min(420px, 92vw)", background: "#121417", color: "#e7eaee",
  border: "1px solid #272b30", borderRadius: 14, padding: 24,
  boxShadow: "0 24px 70px rgba(0,0,0,0.55)", font: "14px/1.5 'Segoe UI', system-ui, sans-serif",
};
const mark: React.CSSProperties = { display: "flex", alignItems: "center", gap: 3, height: 26 };
const bar: React.CSSProperties = { display: "block", width: 9, height: 20, background: YELLOW, transform: "skewX(-18deg)" };
const lbl: React.CSSProperties = { display: "block", fontSize: 12, color: "#8a9099", marginTop: 12 };
const inp: React.CSSProperties = {
  display: "block", width: "100%", marginTop: 6, background: "#0a0b0c", color: "#e7eaee",
  border: "1px solid #272b30", borderRadius: 8, padding: "9px 11px", fontSize: 14,
};
const btnPrimary: React.CSSProperties = { background: YELLOW, color: "#141414", border: "none", borderRadius: 8, padding: "10px 16px", fontWeight: 700, cursor: "pointer" };
const btnSso: React.CSSProperties = { background: "transparent", color: "#e7eaee", border: "1px solid #3a4046", borderRadius: 8, padding: "10px 16px", fontWeight: 600, cursor: "pointer" };
