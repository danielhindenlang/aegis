// Budget-Einstellungen: liest das aktuelle Monatsbudget (egress_get_budget) und
// speichert Aenderungen (egress_set_budget). Dieselbe Grenze, die das Egress-Gate
// vor jedem Cloud-Versand prueft. Gegenstueck zu egress_governance.rs::Budget.
import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

export interface Budget {
  requests_per_month: number;
  tokens_per_month: number;
  cost_usd_per_month: number;
}

// Rueckfallwert = Budget::JARVIS_DEFAULT im Rust-Modul.
const DEFAULT_BUDGET: Budget = {
  requests_per_month: 100,
  tokens_per_month: 200_000,
  cost_usd_per_month: 5.0,
};

interface Props {
  onClose: () => void;
  onSaved?: (budget: Budget) => void;
}

const YELLOW = "#f6c500";
const RED = "#e2574c";
const GREEN = "#37c75a";

export function BudgetSettingsDialog({ onClose, onSaved }: Props) {
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);

  // Als Text gehalten, damit das Feld beim Tippen leer sein darf; Pruefung beim Parsen.
  const [req, setReq] = useState("");
  const [tok, setTok] = useState("");
  const [cost, setCost] = useState("");

  useEffect(() => {
    let alive = true;
    invoke<Budget>("egress_get_budget")
      .then((b) => {
        if (!alive) return;
        fill(b);
      })
      .catch((e) => {
        if (!alive) return;
        setLoadError(String(e));
        fill(DEFAULT_BUDGET); // trotzdem bedienbar, mit Default vorbelegt
      })
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, []);

  function fill(b: Budget) {
    setReq(String(b.requests_per_month));
    setTok(String(b.tokens_per_month));
    setCost(String(b.cost_usd_per_month));
  }

  function onChange(setter: (v: string) => void) {
    return (e: React.ChangeEvent<HTMLInputElement>) => {
      setSaved(false);
      setSaveError(null);
      setter(e.target.value);
    };
  }

  const reqN = Number.parseInt(req, 10);
  const tokN = Number.parseInt(tok, 10);
  const costN = Number.parseFloat(cost.replace(",", "."));

  // Spiegelt Budget::check_valid im Backend: alle Werte > 0.
  const errors: string[] = [];
  if (!Number.isFinite(reqN) || reqN < 1) errors.push("Anfragen pro Monat muss mindestens 1 sein.");
  if (!Number.isFinite(tokN) || tokN < 1) errors.push("Tokens pro Monat muss mindestens 1 sein.");
  if (!Number.isFinite(costN) || costN <= 0) errors.push("Kosten pro Monat muss grösser als 0 sein.");
  const valid = errors.length === 0;

  async function save() {
    if (!valid || busy) return;
    setBusy(true);
    setSaveError(null);
    const budget: Budget = {
      requests_per_month: reqN,
      tokens_per_month: tokN,
      cost_usd_per_month: costN,
    };
    try {
      // Rueckgabe = das gespeicherte (validierte) Budget.
      const stored = await invoke<Budget>("egress_set_budget", { budget });
      fill(stored);
      setSaved(true);
      onSaved?.(stored);
    } catch (e) {
      setSaveError(String(e)); // z. B. Backend-Ablehnung (0-Wert)
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={overlay} role="dialog" aria-modal="true" aria-label="Budget-Einstellungen">
      <div style={panel}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
          <h2 style={{ margin: 0, fontSize: 16, letterSpacing: 0.4 }}>Budget · Cloud-Grenze pro Monat</h2>
          <span style={{ fontSize: 12, color: "#8a9099" }}>greift vor jedem Cloud-Versand</span>
        </div>

        <p style={{ fontSize: 13, color: "#8a9099", margin: "10px 0 4px" }}>
          Erreicht der laufende Monat eine dieser Grenzen, wird kein weiterer Online-Versand
          freigegeben. Lokale Modelle (Ollama) zählen nicht mit.
        </p>

        {loading ? (
          <div style={{ padding: "18px 0", color: "#8a9099" }}>Lädt aktuelles Budget …</div>
        ) : (
          <>
            {loadError && (
              <div style={{ ...banner, borderColor: YELLOW, color: YELLOW }}>
                Aktuelles Budget konnte nicht gelesen werden ({loadError}). Standardwerte vorbelegt.
              </div>
            )}

            <div style={grid}>
              <label style={lbl} htmlFor="b-req">Anfragen / Monat</label>
              <input id="b-req" style={inp} type="number" min={1} step={1} inputMode="numeric"
                value={req} onChange={onChange(setReq)} />

              <label style={lbl} htmlFor="b-tok">Tokens / Monat</label>
              <input id="b-tok" style={inp} type="number" min={1} step={1000} inputMode="numeric"
                value={tok} onChange={onChange(setTok)} />

              <label style={lbl} htmlFor="b-cost">Kosten / Monat (USD)</label>
              <input id="b-cost" style={inp} type="number" min={0} step={0.5} inputMode="decimal"
                value={cost} onChange={onChange(setCost)} />
            </div>

            {Number.isFinite(tokN) && tokN >= 1 && (
              <div style={{ fontSize: 11, color: "#8a9099", marginTop: 6 }}>
                = {tokN.toLocaleString("de-CH")} Tokens
              </div>
            )}

            {!valid && (
              <div style={{ ...banner, borderColor: RED, color: RED }}>{errors[0]}</div>
            )}
            {saveError && (
              <div style={{ ...banner, borderColor: RED, color: RED }}>Nicht gespeichert: {saveError}</div>
            )}
            {saved && !saveError && (
              <div style={{ ...banner, borderColor: GREEN, color: GREEN }}>Budget gespeichert.</div>
            )}

            <div style={{ display: "flex", gap: 10, justifyContent: "space-between", alignItems: "center", marginTop: 16 }}>
              <button style={btnGhost} onClick={() => { fill(DEFAULT_BUDGET); setSaved(false); setSaveError(null); }}>
                Auf Standard
              </button>
              <div style={{ display: "flex", gap: 10 }}>
                <button style={btnGhost} onClick={onClose}>Schliessen</button>
                <button
                  style={{ ...btnPrimary, opacity: valid && !busy ? 1 : 0.4, cursor: valid && !busy ? "pointer" : "not-allowed" }}
                  disabled={!valid || busy}
                  onClick={save}
                >
                  {busy ? "Speichert …" : "Speichern"}
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

const overlay: React.CSSProperties = {
  position: "fixed", inset: 0, background: "rgba(5,6,7,0.72)",
  display: "flex", alignItems: "center", justifyContent: "center", zIndex: 1000,
};
const panel: React.CSSProperties = {
  width: "min(460px, 92vw)", maxHeight: "88vh", overflow: "auto",
  background: "#121417", color: "#e7eaee", border: "1px solid #272b30",
  borderRadius: 12, padding: 20, boxShadow: "0 20px 60px rgba(0,0,0,0.5)",
  font: "14px/1.5 system-ui, sans-serif",
};
const grid: React.CSSProperties = {
  display: "grid", gridTemplateColumns: "1fr auto", gap: "10px 14px", alignItems: "center", margin: "14px 0 2px",
};
const lbl: React.CSSProperties = { fontSize: 13, color: "#c7ccd2" };
const inp: React.CSSProperties = {
  width: 140, background: "#0a0b0c", color: "#e7eaee", border: "1px solid #272b30",
  borderRadius: 8, padding: "8px 10px", fontSize: 13, textAlign: "right",
};
const banner: React.CSSProperties = { border: "1px solid", borderRadius: 8, padding: "8px 12px", fontSize: 13, margin: "10px 0 0" };
const btnGhost: React.CSSProperties = { background: "transparent", color: "#e7eaee", border: "1px solid #3a3f45", borderRadius: 8, padding: "8px 14px", cursor: "pointer" };
const btnPrimary: React.CSSProperties = { background: YELLOW, color: "#141414", border: "none", borderRadius: 8, padding: "8px 16px", fontWeight: 600 };
