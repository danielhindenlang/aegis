// Egress-Vorschau-Dialog: zeigt vor jedem Versand genau den ausgehenden Text,
// die gefundenen Kennzeichnungen/Warnungen und den Kostenhinweis. Freigabe nur bewusst.
// Gegenstueck zu egress_governance.rs::EgressPreview.
import { useState } from "react";

export interface EgressPreview {
  provider: string;
  model: string;
  local: boolean;
  testmode: boolean;
  system: string;
  message: string;
  chars_total: number;
  markings: string[];
  pii: boolean;
  cost_hint: string;
  classification: string;
  route_note: string;
  token: string;
  valid_secs: number;
}

interface Props {
  preview: EgressPreview;
  onConfirm: (costOk: boolean) => void;
  onCancel: () => void;
}

const YELLOW = "#f6c500";
const RED = "#e2574c";
const GREEN = "#8be28b";

export function EgressPreviewDialog({ preview, onConfirm, onCancel }: Props) {
  const online = !preview.local;
  const needsCost = online && !preview.testmode;
  const [costOk, setCostOk] = useState(false);

  // Der Klassifikations-Router entscheidet im Backend (egress_preview/egress_send):
  // eine angekommene Vorschau ist für dieses Ziel bereits ZULÄSSIG. Eingestuftes zu
  // sperren passiert dort, nicht hier. „classified" steuert nur die Hervorhebung.
  const classified = preview.classification !== "" && preview.classification !== "Offen";
  const canSend = !needsCost || costOk;

  return (
    <div style={overlay} role="dialog" aria-modal="true" aria-label="Versand-Vorschau">
      <div style={panel}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
          <h2 style={{ margin: 0, fontSize: 16, letterSpacing: 0.4 }}>
            Vorschau · was hinausgeht
          </h2>
          <span style={{ fontSize: 12, color: online ? YELLOW : "#8be28b" }}>
            {online ? "ONLINE-ANBIETER" : "LOKAL · bleibt auf diesem PC"}
          </span>
        </div>

        <dl style={meta}>
          <dt style={dt}>Anbieter</dt><dd style={dd}>{preview.provider} · {preview.model}</dd>
          <dt style={dt}>Umfang</dt><dd style={dd}>{preview.chars_total.toLocaleString("de-CH")} Zeichen</dd>
          <dt style={dt}>Kosten</dt><dd style={dd}>{preview.cost_hint}</dd>
        </dl>

        <div style={{ ...banner, borderColor: classified ? RED : GREEN, color: classified ? RED : GREEN }}>
          Einstufung: {preview.classification || "Offen"}
          {preview.route_note ? ` — ${preview.route_note}` : ""}
          {preview.markings.length > 0 && (
            <div style={{ fontSize: 12, marginTop: 4, opacity: 0.9 }}>
              Kennzeichnung gefunden: {preview.markings.join(", ")}
            </div>
          )}
        </div>
        {preview.pii && (
          <div style={{ ...banner, borderColor: YELLOW, color: YELLOW }}>
            Hinweis: mögliche Geheimnisse/persönliche Daten im Text (z. B. Passwort, IBAN, API-Key).
          </div>
        )}

        {preview.system && (
          <>
            <div style={label}>Systemanweisung</div>
            <pre style={textbox}>{preview.system}</pre>
          </>
        )}
        <div style={label}>Ausgehender Nachrichtentext</div>
        <pre style={{ ...textbox, maxHeight: 280 }}>{preview.message}</pre>

        {needsCost && (
          <label style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 13, marginTop: 10 }}>
            <input type="checkbox" checked={costOk} onChange={(e) => setCostOk(e.target.checked)} />
            Mir ist klar, dass der Anbieter nach Tokens abrechnet (Kosten unbekannt).
          </label>
        )}

        <div style={{ display: "flex", gap: 10, justifyContent: "flex-end", marginTop: 16 }}>
          <button style={btnGhost} onClick={onCancel}>Abbrechen</button>
          <button
            style={{ ...btnPrimary, opacity: canSend ? 1 : 0.4, cursor: canSend ? "pointer" : "not-allowed" }}
            disabled={!canSend}
            onClick={() => onConfirm(costOk)}
          >
            Freigeben &amp; senden
          </button>
        </div>
        <div style={{ fontSize: 11, color: "#8a9099", marginTop: 8 }}>
          Freigabe gilt {preview.valid_secs} s, genau einmal, nur für exakt diesen Inhalt.
        </div>
      </div>
    </div>
  );
}

const overlay: React.CSSProperties = {
  position: "fixed", inset: 0, background: "rgba(5,6,7,0.72)",
  display: "flex", alignItems: "center", justifyContent: "center", zIndex: 1000,
};
const panel: React.CSSProperties = {
  width: "min(680px, 92vw)", maxHeight: "88vh", overflow: "auto",
  background: "#121417", color: "#e7eaee", border: "1px solid #272b30",
  borderRadius: 12, padding: 20, boxShadow: "0 20px 60px rgba(0,0,0,0.5)",
  font: "14px/1.5 system-ui, sans-serif",
};
const meta: React.CSSProperties = { display: "grid", gridTemplateColumns: "auto 1fr", gap: "2px 14px", margin: "14px 0" };
const dt: React.CSSProperties = { color: "#8a9099", fontSize: 12 };
const dd: React.CSSProperties = { margin: 0, fontSize: 13 };
const banner: React.CSSProperties = { border: "1px solid", borderRadius: 8, padding: "8px 12px", fontSize: 13, margin: "8px 0" };
const label: React.CSSProperties = { fontSize: 12, color: "#8a9099", margin: "12px 0 4px", letterSpacing: 0.4 };
const textbox: React.CSSProperties = {
  background: "#0a0b0c", border: "1px solid #272b30", borderRadius: 8, padding: 12,
  whiteSpace: "pre-wrap", wordBreak: "break-word", maxHeight: 140, overflow: "auto", margin: 0, fontSize: 13,
};
const btnGhost: React.CSSProperties = { background: "transparent", color: "#e7eaee", border: "1px solid #3a3f45", borderRadius: 8, padding: "8px 14px", cursor: "pointer" };
const btnPrimary: React.CSSProperties = { background: YELLOW, color: "#141414", border: "none", borderRadius: 8, padding: "8px 16px", fontWeight: 600 };
