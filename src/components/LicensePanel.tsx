// Lizenz-Panel: Lizenzschlüssel einlösen und Status anzeigen. Die Prüfung läuft offline
// im Backend (Ed25519-Signatur gegen den eingebetteten öffentlichen Schlüssel + Ablauf).
// Ohne gültige Lizenz läuft die App als freier Kern – hier wird nichts vorgegaukelt.
import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  purchaseEntryStatus,
  purchaseEntryOpen,
  purchaseRefetchEntitlements,
  type PurchaseEntryStatus,
} from "../core/license";

type LicenseStatus = {
  active: boolean;
  tier: string;
  customer: string;
  expires_at_unix: number | null;
  reason: string;
  features: string[];
};

// DSG-Konto-Aktivierung (Abrufvertrag 0.2.1-local, nur Loopback-Labor).
type DsgView = {
  status: string;
  product_id: string;
  installation_id: string;
  perpetual: boolean;
  expires_at: string | null;
  offline_valid_until: string | null;
  entitled_now: boolean;
  reason: string;
};

const MUTED = "#8a9099";
const GREEN = "#37c75a";
const RED = "#e2574c";
const GOLD = "#f6c500";

export function LicensePanel() {
  const [status, setStatus] = useState<LicenseStatus | null>(null);
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // DSG-Konto-Aktivierung (Loopback-Labor).
  const [dsg, setDsg] = useState<DsgView | null>(null);
  const [labUrl, setLabUrl] = useState("http://127.0.0.1:43338");
  const [labPin, setLabPin] = useState("");
  const [dsgBusy, setDsgBusy] = useState(false);
  const [dsgError, setDsgError] = useState<string | null>(null);
  const [dsgNote, setDsgNote] = useState<string | null>(null);

  // AEGIS-Kaufweg (fail-closed). Nutzt denselben Backend-Ursprung wie die Konto-Aktivierung.
  const [buy, setBuy] = useState<PurchaseEntryStatus | null>(null);
  const [buyBusy, setBuyBusy] = useState(false);
  const [buyError, setBuyError] = useState<string | null>(null);
  const [buyNote, setBuyNote] = useState<string | null>(null);

  async function refresh() {
    try {
      setStatus(await invoke<LicenseStatus>("license_status"));
    } catch (e) {
      setError(String(e));
    }
  }
  async function dsgRefresh() {
    try {
      setDsg(await invoke<DsgView>("dsg_status"));
    } catch (e) {
      setDsgError(String(e));
    }
  }
  async function buyRefresh() {
    setBuyError(null);
    try {
      setBuy(await purchaseEntryStatus(labUrl.trim() || undefined));
    } catch (e) {
      setBuyError(String(e));
    }
  }
  useEffect(() => {
    refresh();
    dsgRefresh();
  }, []);
  // Kaufweg-Verfügbarkeit neu bewerten, wenn sich der Backend-Ursprung ändert.
  useEffect(() => {
    buyRefresh();
  }, [labUrl]);

  // AEGIS-Kaufweg öffnen: NUR der feste Backend-Einstieg; erzeugt lokal keine Freischaltung.
  async function startPurchase() {
    setBuyBusy(true);
    setBuyError(null);
    setBuyNote(null);
    try {
      const s = await purchaseEntryOpen(labUrl.trim());
      setBuy(s);
      setBuyNote("Kaufeinstieg im Browser geöffnet. Nach Abschluss unten erneut abrufen.");
    } catch (e) {
      setBuyError(String(e));
      await buyRefresh();
    } finally {
      setBuyBusy(false);
    }
  }

  // Expliziter erneuter Lizenzabruf: Freischaltung gilt NUR bei gültiger signierter Lizenz.
  async function refetchAfterPurchase() {
    setBuyBusy(true);
    setBuyError(null);
    setBuyNote(null);
    try {
      await purchaseRefetchEntitlements(labUrl.trim());
      await dsgRefresh();
      setBuyNote("Lizenz erneut abgerufen – Freischaltung nur bei gültiger signierter Lizenz.");
    } catch (e) {
      setBuyError(String(e));
    } finally {
      setBuyBusy(false);
    }
  }

  async function dsgCall(cmd: "dsg_pair_and_activate" | "dsg_validate" | "dsg_deactivate") {
    setDsgBusy(true);
    setDsgError(null);
    setDsgNote(null);
    try {
      // Tauri v2: Argumente in camelCase (base_url → baseUrl).
      const v = await invoke<DsgView>(cmd, { baseUrl: labUrl.trim() || null });
      setDsg(v);
    } catch (e) {
      setDsgError(String(e));
    } finally {
      setDsgBusy(false);
    }
  }

  // Öffentlichen Labor-Pin (aus reports/runtime-public.json) hinterlegen. Ohne Pin bleibt die
  // Prüfung fail-closed. Nur der öffentliche synthetische Wert – keine Produktionsidentität.
  async function saveLabPin() {
    setDsgBusy(true);
    setDsgError(null);
    setDsgNote(null);
    try {
      await invoke("setting_set", { key: "dsg.lab_pinned_pubkey", value: labPin.trim() });
      setLabPin("");
      setDsgNote("Labor-Pin gespeichert.");
      await dsgRefresh();
    } catch (e) {
      setDsgError(String(e));
    } finally {
      setDsgBusy(false);
    }
  }

  async function activate() {
    setBusy(true);
    setError(null);
    try {
      const s = await invoke<LicenseStatus>("license_activate", { token });
      setStatus(s);
      if (s.active) setToken("");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function clear() {
    setBusy(true);
    setError(null);
    try {
      await invoke("license_clear");
      setToken("");
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  const expiry =
    status?.expires_at_unix != null
      ? new Date(status.expires_at_unix * 1000).toLocaleDateString("de-CH")
      : null;

  return (
    <section style={card}>
      <div style={{ display: "flex", flexDirection: "column", gap: 2, marginBottom: 12 }}>
        <h2 style={{ margin: 0, fontSize: 16, letterSpacing: 0.4 }}>Lizenz</h2>
        <span style={{ fontSize: 12, color: MUTED }}>
          Offline geprüft · freier Kern ohne Lizenz · Zahlung läuft separat (Stripe)
        </span>
      </div>

      {status && (
        <div style={{ ...banner, borderColor: status.active ? GREEN : "#3a3f45" }}>
          {status.active ? (
            <>
              <div style={{ color: GREEN, fontWeight: 600 }}>
                Aktiv: {status.tier || "—"}
              </div>
              <div style={{ fontSize: 12, color: MUTED, marginTop: 2 }}>
                Kunde: {status.customer || "—"}
                {expiry ? ` · gültig bis ${expiry}` : " · Dauerlizenz"}
              </div>
              {status.features.length > 0 && (
                <div style={{ fontSize: 11, color: MUTED, marginTop: 2 }}>
                  Freigeschaltet: {status.features.join(", ")}
                </div>
              )}
            </>
          ) : (
            <div style={{ color: MUTED }}>
              Freier Kern · <span style={{ color: status.reason === "abgelaufen" ? RED : MUTED }}>{status.reason}</span>
            </div>
          )}
        </div>
      )}

      <label style={{ fontSize: 12, color: MUTED, display: "block", marginBottom: 4 }}>
        Lizenzschlüssel einlösen
      </label>
      <textarea
        value={token}
        onChange={(e) => setToken(e.target.value)}
        placeholder="Lizenzschlüssel hier einfügen …"
        rows={3}
        style={input}
      />
      <div style={{ display: "flex", gap: 8, marginTop: 8, flexWrap: "wrap" }}>
        <button onClick={activate} disabled={busy || !token.trim()} style={btnPrimary}>
          Lizenz einlösen
        </button>
        {status?.active && (
          <button onClick={clear} disabled={busy} style={btnGhost}>
            Lizenz entfernen
          </button>
        )}
      </div>

      {error && <div style={{ ...banner, borderColor: RED, color: RED, marginTop: 10 }}>{error}</div>}

      <p style={{ fontSize: 11, color: MUTED, marginTop: 12, fontStyle: "italic" }}>
        Die Lizenz wird lokal und offline geprüft (signiert mit <span style={{ color: GOLD }}>Ed25519</span>);
        kein Konto, kein Server, keine privaten Zahldaten in der App.
      </p>

      <div style={{ borderTop: "1px solid #272b30", marginTop: 16, paddingTop: 14 }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 2, marginBottom: 10 }}>
          <h3 style={{ margin: 0, fontSize: 14, letterSpacing: 0.3 }}>Konto-Aktivierung (Labor)</h3>
          <span style={{ fontSize: 12, color: MUTED }}>
            DSG-Abrufvertrag 0.2.1-local · nur Loopback · signaturgeprüft (Pin) + Produkt/Installation/Zeitfenster
          </span>
        </div>

        {dsg && (
          <div style={{ ...banner, borderColor: dsg.entitled_now ? GREEN : "#3a3f45" }}>
            {dsg.entitled_now ? (
              <>
                <div style={{ color: GREEN, fontWeight: 600 }}>Konto-Lizenz geprüft: {dsg.product_id || "—"}</div>
                <div style={{ fontSize: 12, color: MUTED, marginTop: 2 }}>
                  Installation: {dsg.installation_id || "—"}
                  {dsg.offline_valid_until ? ` · Offline-Fenster bis ${dsg.offline_valid_until}` : ""}
                  {dsg.perpetual ? " · Dauerlizenz" : ""}
                </div>
              </>
            ) : (
              <div style={{ color: MUTED }}>Keine Konto-Lizenz · {dsg.reason}</div>
            )}
          </div>
        )}

        <label style={{ fontSize: 12, color: MUTED, display: "block", marginBottom: 4 }}>Labor-Ursprung</label>
        <input
          value={labUrl}
          onChange={(e) => setLabUrl(e.target.value)}
          placeholder="http://127.0.0.1:43338"
          style={{ ...input, font: "12px/1.4 ui-monospace, Consolas, monospace" }}
        />

        <label style={{ fontSize: 12, color: MUTED, display: "block", margin: "8px 0 4px" }}>
          Labor-Pin (öffentlicher Schlüssel aus reports/runtime-public.json)
        </label>
        <div style={{ display: "flex", gap: 8 }}>
          <input
            value={labPin}
            onChange={(e) => setLabPin(e.target.value)}
            placeholder="Base64-Public-Key (synthetisch, LOCAL)"
            style={{ ...input, font: "12px/1.4 ui-monospace, Consolas, monospace" }}
          />
          <button onClick={saveLabPin} disabled={dsgBusy || !labPin.trim()} style={btnGhost}>
            Pin speichern
          </button>
        </div>
        {dsgNote && <div style={{ fontSize: 11, color: GREEN, marginTop: 6 }}>{dsgNote}</div>}

        <div style={{ display: "flex", gap: 8, marginTop: 8, flexWrap: "wrap" }}>
          <button onClick={() => dsgCall("dsg_pair_and_activate")} disabled={dsgBusy} style={btnPrimary}>
            Per Konto verbinden (Browser)
          </button>
          <button onClick={() => dsgCall("dsg_validate")} disabled={dsgBusy} style={btnGhost}>
            Prüfen
          </button>
          {dsg?.entitled_now && (
            <button onClick={() => dsgCall("dsg_deactivate")} disabled={dsgBusy} style={btnGhost}>
              Deaktivieren
            </button>
          )}
        </div>

        {dsgError && <div style={{ ...banner, borderColor: RED, color: RED, marginTop: 10 }}>{dsgError}</div>}

        <p style={{ fontSize: 11, color: MUTED, marginTop: 10, fontStyle: "italic" }}>
          Hinweis: Dieser Abschnitt prüft die Konto-Lizenz signaturgebunden und zeigt den Status.
          Die <span style={{ color: GOLD }}>zentrale Feature-Freigabe</span> (Pro-Funktionen) ist an
          diese Konto-Lizenz <b>noch nicht</b> gekoppelt – das ist der nächste Integrationsschritt.
          Ohne hinterlegten Labor-Pin bleibt die Prüfung <b>fail-closed</b> (keine Berechtigung).
          Loopback-Labor, nur öffentlicher synthetischer Pin, kein Kauf, keine Produktion.
        </p>

        <div style={{ borderTop: "1px solid #272b30", marginTop: 14, paddingTop: 12 }}>
          <h4 style={{ margin: "0 0 6px", fontSize: 13, letterSpacing: 0.3 }}>AEGIS Pro</h4>
          {buy && !buy.available && (
            <div style={{ fontSize: 12, color: MUTED, marginBottom: 8 }}>
              Kauf derzeit nicht verfügbar.
            </div>
          )}
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button onClick={startPurchase} disabled={buyBusy || !buy?.available} style={btnPrimary}>
              Kauf starten (Browser)
            </button>
            <button onClick={refetchAfterPurchase} disabled={buyBusy} style={btnGhost}>
              Kauf abgeschlossen? Erneut abrufen
            </button>
          </div>
          {buyNote && <div style={{ fontSize: 11, color: GREEN, marginTop: 6 }}>{buyNote}</div>}
          {buyError && <div style={{ ...banner, borderColor: RED, color: RED, marginTop: 8 }}>{buyError}</div>}
          <p style={{ fontSize: 11, color: MUTED, marginTop: 8, fontStyle: "italic" }}>
            Die App öffnet nur den geschützten Einstieg; Anmeldung und Bezahlung laufen dort. Für die
            <b> erstmalige</b> Freischaltung oben „Per Konto verbinden" nutzen; „Erneut abrufen"
            aktualisiert eine bestehende Aktivierung. Eine Freischaltung gilt nur bei gültiger
            signierter Lizenz.
          </p>
        </div>
      </div>
    </section>
  );
}

const card: React.CSSProperties = {
  background: "#121417",
  border: "1px solid #272b30",
  borderRadius: 12,
  padding: 18,
  color: "#e7eaee",
  font: "14px/1.5 system-ui, sans-serif",
};
const banner: React.CSSProperties = {
  border: "1px solid #3a3f45",
  borderRadius: 8,
  padding: "8px 10px",
  marginBottom: 12,
  fontSize: 13,
};
const input: React.CSSProperties = {
  width: "100%",
  boxSizing: "border-box",
  background: "#0c0e10",
  color: "#e7eaee",
  border: "1px solid #3a3f45",
  borderRadius: 8,
  padding: "8px 10px",
  font: "12px/1.4 ui-monospace, Consolas, monospace",
  resize: "vertical",
};
const btnPrimary: React.CSSProperties = {
  background: GOLD,
  color: "#1a1400",
  border: "none",
  borderRadius: 8,
  padding: "8px 14px",
  fontWeight: 600,
  cursor: "pointer",
};
const btnGhost: React.CSSProperties = {
  background: "transparent",
  color: "#e7eaee",
  border: "1px solid #3a3f45",
  borderRadius: 8,
  padding: "8px 14px",
  cursor: "pointer",
};
