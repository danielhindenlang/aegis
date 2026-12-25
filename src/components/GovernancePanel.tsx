// Governance-Report (EU AI Act + ISO 42001): erzeugt aus dem maschinenlesbaren
// Kontrollkatalog (Backend governance.rs) einen prüffähigen, hash-gesicherten Report
// und zeigt ihn an. Ehrlich: belegt die technische Nachweisgrundlage + den Live-Zustand,
// behauptet keine Konformität. Kommandos governance_report / _export / _verify.
import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { ProBadge } from "./ProBadge";

type Obligation = { framework: string; reference: string; title: string };
type Status = "implemented" | "partial" | "organizational" | "unknown";
type Control = {
  id: string;
  title: string;
  status: Status;
  status_label: string;
  evidence: string;
  live_note: string | null;
  obligations: Obligation[];
};
type Summary = {
  total: number;
  implemented: number;
  partial: number;
  organizational: number;
  unknown: number;
  integrity_alert: boolean;
};
type Report = {
  schema: string;
  generated_at_unix: number;
  app_version: string;
  frameworks: string[];
  disclaimer: string;
  controls: Control[];
  summary: Summary;
  content_sha256: string;
};
type Attestation = { algorithm: string; public_key: string; signed_at_unix: number; signature: string };
type SignedReport = { report: Report; attestation: Attestation };
type AnchorInfo = {
  public_key: string;
  audit_count: number;
  audit_last_hash: string;
  anchored_at_unix: number;
  saved_path: string;
};

const RED = "#e2574c";
const GREEN = "#37c75a";
const YELLOW = "#f6c500";
const MUTED = "#8a9099";

function pillColor(s: Status): string {
  if (s === "implemented") return GREEN;
  if (s === "organizational") return MUTED;
  if (s === "unknown") return RED;
  return YELLOW;
}

export function GovernancePanel() {
  const [report, setReport] = useState<Report | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedPath, setSavedPath] = useState<string | null>(null);
  const [signed, setSigned] = useState<SignedReport | null>(null);
  const [verifyNote, setVerifyNote] = useState<string | null>(null);
  const [anchor, setAnchor] = useState<AnchorInfo | null>(null);

  async function generate() {
    setBusy(true);
    setError(null);
    setSavedPath(null);
    try {
      setReport(await invoke<Report>("governance_report"));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function exportReport() {
    setBusy(true);
    setError(null);
    try {
      const path = await invoke<string>("governance_report_export");
      setSavedPath(path);
      // Nach dem Export den angezeigten Report auffrischen (Audit-Log hat sich verändert).
      setReport(await invoke<Report>("governance_report"));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function signReport() {
    setBusy(true);
    setError(null);
    setVerifyNote(null);
    try {
      const sr = await invoke<SignedReport>("governance_report_sign");
      setSigned(sr);
      setReport(sr.report);
      // Sofort gegenprüfen (offline, über den eingebetteten öffentlichen Schlüssel).
      await invoke("governance_proof_verify", { json: JSON.stringify(sr) });
      setVerifyNote("Signatur geprüft ✓ (Hash + Ed25519 gültig)");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  // Druck-/PDF-Export: baut ein eigenständiges, druckfreundliches HTML des Reports (inkl.
  // Signatur, falls vorhanden) und druckt es über ein verstecktes iframe. In der Webview
  // (Windows WebView2) erscheint der Druckdialog mit „Als PDF speichern".
  function exportPdf() {
    if (!report) return;
    const esc = (v: string) =>
      v.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    const r = report;
    const when = new Date(r.generated_at_unix * 1000).toLocaleString("de-CH");
    const rows = r.controls
      .map(
        (c) => `<tr><td>${esc(c.id)}</td><td><b>${esc(c.title)}</b>${
          c.live_note ? `<div class="n">${esc(c.live_note)}</div>` : ""
        }</td><td>${esc(c.status_label)}</td><td>${esc(
          c.obligations.map((o) => `${o.framework} ${o.reference}`).join("; ")
        )}</td></tr>`
      )
      .join("");
    const att = signed
      ? `<h2>Attestierung (Proof-Ledger)</h2>
         <table class="kv">
           <tr><td>Verfahren</td><td>${esc(signed.attestation.algorithm)}</td></tr>
           <tr><td>Öffentl. Schlüssel</td><td class="mono">${esc(signed.attestation.public_key)}</td></tr>
           <tr><td>Signatur</td><td class="mono">${esc(signed.attestation.signature)}</td></tr>
           <tr><td>Signiert am</td><td>${new Date(signed.attestation.signed_at_unix * 1000).toLocaleString("de-CH")}</td></tr>
         </table>
         <p class="note">Die Signatur beweist Integrität und „gleicher Schlüssel", nicht die Identität des Unterzeichners. Prüfer sollten den öffentlichen Schlüssel aus unabhängiger Quelle bestätigen (pinnen).</p>`
      : "";
    const html = `<!doctype html><html lang="de"><head><meta charset="utf-8" />
      <title>AEGIS Governance-Report ${esc(r.generated_at_unix.toString())}</title>
      <style>
        @page { margin: 18mm 16mm; }
        body { font: 12px/1.5 system-ui, sans-serif; color: #111; }
        h1 { font-size: 20px; margin: 0 0 4px; }
        h2 { font-size: 14px; margin: 20px 0 8px; }
        .sub { color: #555; font-size: 11px; margin-bottom: 12px; }
        table { width: 100%; border-collapse: collapse; }
        th, td { border: 1px solid #bbb; padding: 5px 7px; text-align: left; vertical-align: top; }
        th { background: #eee; font-size: 11px; }
        td { font-size: 11px; }
        .n { color: #555; font-size: 10px; margin-top: 2px; }
        .kv td:first-child { width: 150px; color: #555; }
        .mono { font-family: ui-monospace, Consolas, monospace; font-size: 10px; word-break: break-all; }
        .sum span { display: inline-block; margin-right: 14px; font-size: 11px; }
        .alert { color: #b00; font-weight: 700; }
        .note { color: #555; font-size: 10px; font-style: italic; }
        .hash { font-family: ui-monospace, Consolas, monospace; font-size: 10px; word-break: break-all; }
      </style></head><body>
      <h1>AEGIS – Governance-Report</h1>
      <div class="sub">Erstellt: ${esc(when)} · App ${esc(r.app_version)} · Schema ${esc(r.schema)}</div>
      <div class="sum">
        <span><b>${r.summary.total}</b> Kontrollen</span>
        <span>${r.summary.implemented} umgesetzt</span>
        ${r.summary.partial ? `<span>${r.summary.partial} teilweise</span>` : ""}
        <span>${r.summary.organizational} organisatorisch</span>
        ${r.summary.unknown ? `<span>${r.summary.unknown} nicht geprüft</span>` : ""}
        ${r.summary.integrity_alert ? `<span class="alert">Audit-Kette gebrochen – Nachweis nicht belastbar</span>` : ""}
      </div>
      <div class="sub">Rahmenwerke: ${esc(r.frameworks.join(" · "))}</div>
      <table><thead><tr><th>#</th><th>Kontrolle / Live-Befund</th><th>Status</th><th>Pflichten</th></tr></thead><tbody>${rows}</tbody></table>
      ${att}
      <h2>Integrität</h2>
      <div class="hash">SHA-256 (Rumpf): ${esc(r.content_sha256)}</div>
      <p class="note">${esc(r.disclaimer)}</p>
      </body></html>`;

    const frame = document.createElement("iframe");
    frame.style.cssText = "position:fixed;right:0;bottom:0;width:0;height:0;border:0;";
    document.body.appendChild(frame);
    const doc = frame.contentWindow?.document;
    if (!doc || !frame.contentWindow) {
      document.body.removeChild(frame);
      setError("Druckfenster konnte nicht geöffnet werden.");
      return;
    }
    const win = frame.contentWindow;
    doc.open();
    doc.write(html);
    doc.close();
    win.onafterprint = () => setTimeout(() => { try { document.body.removeChild(frame); } catch { /* weg */ } }, 500);
    setTimeout(() => { win.focus(); win.print(); }, 350);
  }

  async function anchorReport() {
    setBusy(true);
    setError(null);
    try {
      const a = await invoke<AnchorInfo>("governance_report_anchor");
      setAnchor(a);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  const s = report?.summary;

  return (
    <div className="sec-card" style={{ marginTop: 16 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", flexWrap: "wrap", gap: 8 }}>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
          <h2 style={{ margin: 0, fontSize: 16, letterSpacing: 0.4 }}>Governance-Report · EU AI Act + ISO 42001</h2>
          <ProBadge feature="governance" />
        </span>
        <span style={{ fontSize: 12, color: MUTED }}>Nachweisgrundlage, keine Konformitätsbescheinigung</span>
      </div>

      <p style={{ fontSize: 13, color: MUTED, margin: "8px 0 12px" }}>
        Ordnet die umgesetzten Kontrollen den Pflichten der EU-KI-Verordnung (VO (EU) 2024/1689)
        und der ISO/IEC 42001 zu und prüft den Live-Zustand (Audit-Kette, Air-Gap, Routing).
        Der Export ist hash-gesichert und unabhängig nachprüfbar.
      </p>

      <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
        <button className="primary" onClick={generate} disabled={busy}>
          {busy ? "…" : "Report erzeugen"}
        </button>
        <button onClick={exportReport} disabled={busy} style={btnGhost}>
          Als prüffähiges JSON exportieren
        </button>
        <button onClick={signReport} disabled={busy} style={btnGhost} title="Ed25519-Signatur (Proof-Ledger)">
          Signieren (Proof-Ledger)
        </button>
        <button onClick={anchorReport} disabled={busy} style={btnGhost} title="Signieren + in der Audit-Kette verankern, Bündel ablegen">
          Extern verankern
        </button>
      </div>

      {error && <div style={{ ...banner, borderColor: RED, color: RED }}>{error}</div>}
      {savedPath && (
        <div style={{ ...banner, borderColor: GREEN, color: GREEN }}>
          Exportiert: <code style={{ fontSize: 12 }}>{savedPath}</code>
        </div>
      )}

      {signed && (
        <div style={{ ...banner, borderColor: GREEN, color: "#c6ccd2" }}>
          <div style={{ color: GREEN, fontWeight: 600 }}>Signiert (Proof-Ledger · {signed.attestation.algorithm})</div>
          {verifyNote && <div style={{ fontSize: 12, color: GREEN }}>{verifyNote}</div>}
          <div style={{ fontSize: 11, color: MUTED, marginTop: 4 }}>
            Öffentl. Schlüssel: <code style={{ fontSize: 11 }}>{signed.attestation.public_key.slice(0, 24)}…</code>
          </div>
          <div style={{ fontSize: 11, color: MUTED }}>
            Signatur: <code style={{ fontSize: 11 }}>{signed.attestation.signature.slice(0, 24)}…</code>
          </div>
          <div style={{ fontSize: 11, color: MUTED, marginTop: 4, fontStyle: "italic" }}>
            Beweist „derselbe Schlüssel, unveränderter Inhalt". Vertrauen in den Schlüssel
            (Herkunft) ist separat — Prüfer sollten den öffentlichen Schlüssel pinnen.
          </div>
        </div>
      )}

      {anchor && (
        <div style={{ ...banner, borderColor: GREEN, color: "#c6ccd2" }}>
          <div style={{ color: GREEN, fontWeight: 600 }}>Verankert in der Audit-Kette</div>
          <div style={{ fontSize: 11, color: MUTED, marginTop: 4 }}>
            Kettenlänge: {anchor.audit_count} · Head: <code style={{ fontSize: 11 }}>{anchor.audit_last_hash.slice(0, 16)}…</code>
          </div>
          <div style={{ fontSize: 11, color: MUTED, wordBreak: "break-all" }}>
            Bündel abgelegt: <code style={{ fontSize: 11 }}>{anchor.saved_path}</code>
          </div>
          <div style={{ fontSize: 11, color: MUTED, marginTop: 4, fontStyle: "italic" }}>
            Diese Datei off-device sichern (Write-Once/externer Speicher). Sie entlarvt späteres
            Zurücksetzen oder Umschreiben der Audit-Kette. Vertrauenswürdige Zeit (RFC 3161) bräuchte
            zusätzlich eine externe Zeitstempel-Instanz.
          </div>
        </div>
      )}

      {report && s && (
        <>
          {s.integrity_alert && (
            <div style={{ ...banner, borderColor: RED, color: RED }}>
              ⚠ Audit-Kette gebrochen — der Nachweis ist derzeit <strong>nicht belastbar</strong>.
            </div>
          )}

          <div style={{ fontSize: 12, color: MUTED, margin: "12px 0 6px", display: "flex", gap: 14, flexWrap: "wrap" }}>
            <span>{s.total} Kontrollen</span>
            <span style={{ color: GREEN }}>{s.implemented} umgesetzt</span>
            {s.partial > 0 && <span style={{ color: YELLOW }}>{s.partial} teilweise</span>}
            <span>{s.organizational} organisatorisch</span>
            {s.unknown > 0 && <span style={{ color: RED }}>{s.unknown} nicht geprüft</span>}
            <button onClick={exportPdf} style={{ ...btnGhost, padding: "4px 10px", fontSize: 12 }}>Als PDF / drucken</button>
          </div>

          <table className="audit-table">
            <thead><tr><th>#</th><th>Kontrolle</th><th>Status</th><th>Pflichten</th></tr></thead>
            <tbody>
              {report.controls.map((c) => (
                <tr key={c.id}>
                  <td style={{ whiteSpace: "nowrap", color: MUTED }}>{c.id}</td>
                  <td>
                    {c.title}
                    {c.live_note && (
                      <div style={{ fontSize: 11, color: MUTED, marginTop: 2 }}>→ {c.live_note}</div>
                    )}
                  </td>
                  <td><span style={{ ...pill, borderColor: pillColor(c.status), color: pillColor(c.status) }}>{c.status_label}</span></td>
                  <td style={{ fontSize: 11, color: MUTED }}>
                    {c.obligations.map((o) => `${o.reference}`).join(", ")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          <div style={{ fontSize: 11, color: MUTED, marginTop: 10 }}>
            Schema {report.schema} · App {report.app_version} · Integritäts-Hash{" "}
            <code style={{ fontSize: 11 }}>{report.content_sha256.slice(0, 16)}…</code>
          </div>
          <p style={{ fontSize: 11, color: MUTED, marginTop: 8, fontStyle: "italic" }}>{report.disclaimer}</p>
        </>
      )}
    </div>
  );
}

const banner: React.CSSProperties = { border: "1px solid", borderRadius: 8, padding: "8px 12px", fontSize: 13, margin: "10px 0 0" };
const btnGhost: React.CSSProperties = { background: "transparent", color: "#e7eaee", border: "1px solid #3a3f45", borderRadius: 8, padding: "8px 14px", cursor: "pointer" };
const pill: React.CSSProperties = { border: "1px solid", borderRadius: 999, padding: "2px 9px", fontSize: 11, whiteSpace: "nowrap" };
