// VS-NfD-Baseline: zeigt den technischen Schutzzustand der Installation gegen eine
// VS-NfD-Baseline (Air-Gap, Routing „nur dieser Rechner", Audit-Kette, Kennzeichnungen)
// und die rein organisatorischen Pflichten. Ehrlich: keine VS-Zulassung, nur der
// technische Baustein. Kommando vsnfd_readiness (Backend vsnfd.rs).
import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { ProBadge } from "./ProBadge";

type Check = "pass" | "fail" | "manual";
type Kind = "technical" | "organizational";
type Requirement = {
  id: string;
  title: string;
  kind: Kind;
  check: Check;
  check_label: string;
  note: string;
};
type Readiness = {
  requirements: Requirement[];
  technical_ready: boolean;
  technical_total: number;
  technical_pass: number;
  disclaimer: string;
};

const RED = "#e2574c";
const GREEN = "#37c75a";
const MUTED = "#8a9099";

function checkColor(c: Check): string {
  if (c === "pass") return GREEN;
  if (c === "fail") return RED;
  return MUTED;
}

export function VsNfdPanel() {
  const [data, setData] = useState<Readiness | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function check() {
    setBusy(true);
    setError(null);
    try {
      setData(await invoke<Readiness>("vsnfd_readiness"));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function enableMode() {
    setBusy(true);
    setError(null);
    try {
      // Setzt Air-Gap an + Routing „nur dieser Rechner" (sichere, reversible Richtung).
      setData(await invoke<Readiness>("vsnfd_mode_enable"));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  const tech = data?.requirements.filter((r) => r.kind === "technical") ?? [];
  const org = data?.requirements.filter((r) => r.kind === "organizational") ?? [];

  return (
    <div className="sec-card" style={{ marginTop: 16 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", flexWrap: "wrap", gap: 8 }}>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
          <h2 style={{ margin: 0, fontSize: 16, letterSpacing: 0.4 }}>VS-NfD-Baseline · technischer Schutzzustand</h2>
          <ProBadge feature="vsnfd" />
        </span>
        <span style={{ fontSize: 12, color: MUTED }}>keine VS-Zulassung — nur der technische Baustein</span>
      </div>

      <p style={{ fontSize: 13, color: MUTED, margin: "8px 0 12px" }}>
        Prüft, ob die Schutzschalter jetzt VS-NfD-tauglich stehen (Air-Gap, Routing „nur
        dieser Rechner", unversehrtes Audit-Log) und listet die organisatorischen Pflichten.
        Seit 01.09.2025 gilt Selbstakkreditierungspflicht — die Freigabe bleibt organisatorisch.
      </p>

      <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
        <button className="primary" onClick={check} disabled={busy}>
          {busy ? "…" : "Baseline prüfen"}
        </button>
        <button onClick={enableMode} disabled={busy} style={btnGhost} title="Air-Gap an + Routing auf nur dieser Rechner">
          VS-NfD-Modus aktivieren
        </button>
      </div>

      {error && <div style={{ ...banner, borderColor: RED, color: RED }}>{error}</div>}

      {data && (
        <>
          <div style={{ ...banner, borderColor: data.technical_ready ? GREEN : RED, color: data.technical_ready ? GREEN : RED }}>
            {data.technical_ready
              ? `✓ Technische Baseline erfüllt (${data.technical_pass}/${data.technical_total}). Organisatorische Akkreditierung bleibt offen.`
              : `✗ Technische Baseline nicht erfüllt (${data.technical_pass}/${data.technical_total}) — siehe rote Punkte.`}
          </div>

          <table className="audit-table" style={{ marginTop: 12 }}>
            <thead><tr><th>#</th><th>Technische Anforderung</th><th>Status</th></tr></thead>
            <tbody>
              {tech.map((r) => (
                <tr key={r.id}>
                  <td style={{ color: MUTED }}>{r.id}</td>
                  <td>
                    {r.title}
                    <div style={{ fontSize: 11, color: MUTED, marginTop: 2 }}>{r.note}</div>
                  </td>
                  <td><span style={{ ...pill, borderColor: checkColor(r.check), color: checkColor(r.check) }}>{r.check_label}</span></td>
                </tr>
              ))}
            </tbody>
          </table>

          <div style={{ fontSize: 12, color: MUTED, margin: "14px 0 4px", fontWeight: 600 }}>Organisatorisch (nicht durch Software erfüllbar)</div>
          <table className="audit-table">
            <tbody>
              {org.map((r) => (
                <tr key={r.id}>
                  <td style={{ color: MUTED }}>{r.id}</td>
                  <td>
                    {r.title}
                    <div style={{ fontSize: 11, color: MUTED, marginTop: 2 }}>{r.note}</div>
                  </td>
                  <td><span style={{ ...pill, borderColor: MUTED, color: MUTED }}>{r.check_label}</span></td>
                </tr>
              ))}
            </tbody>
          </table>

          <p style={{ fontSize: 11, color: MUTED, marginTop: 10, fontStyle: "italic" }}>{data.disclaimer}</p>
        </>
      )}
    </div>
  );
}

const banner: React.CSSProperties = { border: "1px solid", borderRadius: 8, padding: "8px 12px", fontSize: 13, margin: "10px 0 0" };
const pill: React.CSSProperties = { border: "1px solid", borderRadius: 999, padding: "2px 9px", fontSize: 11, whiteSpace: "nowrap" };
const btnGhost: React.CSSProperties = { background: "transparent", color: "#e7eaee", border: "1px solid #3a3f45", borderRadius: 8, padding: "8px 14px", cursor: "pointer" };
