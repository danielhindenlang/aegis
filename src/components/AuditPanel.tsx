// Audit-Ansicht: zeigt das manipulationssichere, hash-verkettete Prüfprotokoll der
// Egress-Governance (Cloud-Versände, Blockaden, Rate-Limit, Budget-Änderungen) und
// das Ergebnis der Ketten-Integritätsprüfung. Nutzt die Backend-Befehle
// `egress_audit_tail` und `egress_audit_verify`.
import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useT } from "../i18n";

type AuditEntry = {
  seq: number;
  ts: number;
  event: string;
  detail: string;
  prev_hash: string;
  hash: string;
};

// Lesbare Ereignis-Namen; unbekannte Ereignisse werden roh gezeigt.
const EVENT_LABEL: Record<string, string> = {
  egress_send: "Cloud-Versand",
  egress_block: "Budget-Blockade",
  egress_rate_limited: "Rate-Limit",
  egress_classification_block: "Einstufung gesperrt",
  egress_classified_node: "Eingestuft → Knoten",
  budget_change: "Budget geändert",
  classification_markings_set: "Kennzeichnungen geändert",
  classification_policy_set: "Routing-Richtlinie geändert",
  governance_report_export: "Governance-Report exportiert",
  governance_report_sign: "Governance-Report signiert",
  governance_proof_anchor: "Governance-Beweis verankert",
  license_activate: "Lizenz aktiviert",
  license_deactivate: "Lizenz entfernt",
  dsg_activate: "Konto-Lizenz aktiviert",
  dsg_validate: "Konto-Lizenz geprüft",
  dsg_deactivate: "Konto-Lizenz deaktiviert",
  purchase_entry_opened: "Kaufeinstieg geöffnet",
  purchase_entry_blocked: "Kaufweg gesperrt",
  vsnfd_mode_enable: "VS-NfD-Modus aktiviert",
  secret_store: "Schlüssel gespeichert",
  secret_delete: "Schlüssel gelöscht",
  project_create: "Projekt angelegt",
  project_update: "Projekt geändert",
  project_delete: "Projekt gelöscht",
  developer_plan: "Entwickler-Plan",
  developer_execute: "Entwickler-Ausführung",
  audit_selfcheck_failed: "Selbstprüfung-Befund",
};

export function AuditPanel() {
  const t = useT();
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [verified, setVerified] = useState<number | null>(null);
  const [verifyErr, setVerifyErr] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [anchorMsg, setAnchorMsg] = useState<string | null>(null);
  const [anchorErr, setAnchorErr] = useState<string | null>(null);
  const [exportMsg, setExportMsg] = useState<string | null>(null);
  const [exportErr, setExportErr] = useState<string | null>(null);
  const [selfMsg, setSelfMsg] = useState<string | null>(null);
  const [selfErr, setSelfErr] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement | null>(null);
  const exportFileRef = useRef<HTMLInputElement | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await invoke<AuditEntry[]>("egress_audit_tail", { limit: 50 });
      setEntries([...list].reverse()); // neueste zuerst
    } catch (e) {
      setEntries([]);
      setError(String(e));
    }
    try {
      const ok = await invoke<number>("egress_audit_verify");
      setVerified(ok);
      setVerifyErr(null);
    } catch (e) {
      setVerified(null);
      setVerifyErr(String(e));
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  // Externen Anker exportieren: aktuellen Stand (Eintragszahl + letzter Hash + Zeit)
  // als JSON herunterladen, damit er ausserhalb des Geräts aufbewahrt werden kann.
  const exportAnchor = useCallback(async () => {
    setAnchorErr(null);
    setAnchorMsg(null);
    try {
      const a = await invoke<{ count: number; last_hash: string; ts: number }>(
        "egress_audit_export_anchor",
      );
      const blob = new Blob([JSON.stringify(a, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `aegis-audit-anker-${a.count}-${a.ts}.json`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      setAnchorMsg(t("audit.anchor.exported", { n: a.count }));
    } catch (e) {
      setAnchorErr(String(e));
    }
  }, [t]);

  // Live-Log gegen einen zuvor extern gesicherten Anker prüfen.
  const onAnchorFile = useCallback(
    async (file: File) => {
      setAnchorErr(null);
      setAnchorMsg(null);
      try {
        const anchor = JSON.parse(await file.text());
        const n = await invoke<number>("egress_audit_verify_external", { anchor });
        setAnchorMsg(t("audit.anchor.ok", { n }));
      } catch (e) {
        setAnchorErr(String(e));
      }
    },
    [t],
  );

  // Vollständiges Beweis-Bündel (alle Einträge + Anker) als JSON herunterladen.
  const exportBundle = useCallback(async () => {
    setExportErr(null);
    setExportMsg(null);
    try {
      const b = await invoke<{ anchor: { count: number }; exported_at: number }>(
        "egress_audit_export",
      );
      const blob = new Blob([JSON.stringify(b, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `aegis-audit-export-${b.anchor.count}-${b.exported_at}.json`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      setExportMsg(t("audit.export.done", { n: b.anchor.count }));
    } catch (e) {
      setExportErr(String(e));
    }
  }, [t]);

  // Ein zuvor exportiertes Bündel eigenständig prüfen (Kette + Anker).
  const onExportFile = useCallback(
    async (file: File) => {
      setExportErr(null);
      setExportMsg(null);
      try {
        const bundle = JSON.parse(await file.text());
        const n = await invoke<number>("egress_audit_verify_export", { export: bundle });
        setExportMsg(t("audit.export.ok", { n }));
      } catch (e) {
        setExportErr(String(e));
      }
    },
    [t],
  );

  // Selbstprüfung (wie beim App-Start): Integrität prüfen; ein Befund wird im Log
  // protokolliert. Danach neu laden, damit Verify-Banner und ein etwaiger Befund
  // sichtbar werden.
  const selfCheck = useCallback(async () => {
    setSelfErr(null);
    setSelfMsg(null);
    try {
      const n = await invoke<number>("egress_audit_self_check");
      setSelfMsg(t("audit.selfcheck.ok", { n }));
    } catch (e) {
      setSelfErr(String(e));
    }
    void load();
  }, [t, load]);

  const fmtTime = (ts: number) => {
    try {
      return new Date(ts * 1000).toLocaleString();
    } catch {
      return String(ts);
    }
  };

  return (
    <div className="audit-panel">
      <div className="audit-head">
        <h3>{t("audit.title")}</h3>
        <button className="secondary" onClick={() => void load()} disabled={loading}>
          {t("audit.reload")}
        </button>
        <button className="secondary" onClick={() => void selfCheck()} disabled={loading}>
          {t("audit.selfcheck.do")}
        </button>
      </div>
      <p className="audit-intro">{t("audit.intro")}</p>
      {verified !== null && (
        <div className="audit-verify ok">✓ {t("audit.verify.ok", { n: verified })}</div>
      )}
      {verifyErr && (
        <div className="audit-verify broken">✗ {t("audit.verify.broken")} — {verifyErr}</div>
      )}
      {selfMsg && <div className="audit-verify ok">✓ {selfMsg}</div>}
      {selfErr && (
        <div className="audit-verify broken">✗ {t("audit.selfcheck.fail")} — {selfErr}</div>
      )}
      <div className="audit-anchor">
        <h4>{t("audit.anchor.title")}</h4>
        <p className="audit-intro">{t("audit.anchor.intro")}</p>
        <div className="audit-anchor-actions">
          <button className="secondary" onClick={() => void exportAnchor()}>
            {t("audit.anchor.export")}
          </button>
          <button className="secondary" onClick={() => fileRef.current?.click()}>
            {t("audit.anchor.verify")}
          </button>
        </div>
        <input
          ref={fileRef}
          type="file"
          accept="application/json,.json"
          style={{ display: "none" }}
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) void onAnchorFile(f);
            e.target.value = "";
          }}
        />
        {anchorMsg && <div className="audit-verify ok">✓ {anchorMsg}</div>}
        {anchorErr && (
          <div className="audit-verify broken">✗ {t("audit.anchor.fail")} — {anchorErr}</div>
        )}
      </div>
      <div className="audit-anchor">
        <h4>{t("audit.export.title")}</h4>
        <p className="audit-intro">{t("audit.export.intro")}</p>
        <div className="audit-anchor-actions">
          <button className="secondary" onClick={() => void exportBundle()}>
            {t("audit.export.do")}
          </button>
          <button className="secondary" onClick={() => exportFileRef.current?.click()}>
            {t("audit.export.verify")}
          </button>
        </div>
        <input
          ref={exportFileRef}
          type="file"
          accept="application/json,.json"
          style={{ display: "none" }}
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) void onExportFile(f);
            e.target.value = "";
          }}
        />
        {exportMsg && <div className="audit-verify ok">✓ {exportMsg}</div>}
        {exportErr && (
          <div className="audit-verify broken">✗ {t("audit.export.fail")} — {exportErr}</div>
        )}
      </div>
      {entries.length === 0 ? (
        <p className="muted">{t("audit.empty")}</p>
      ) : (
        <table className="audit-table">
          <thead>
            <tr>
              <th>{t("audit.col.seq")}</th>
              <th>{t("audit.col.time")}</th>
              <th>{t("audit.col.event")}</th>
              <th>{t("audit.col.detail")}</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((e) => (
              <tr key={e.seq}>
                <td>{e.seq}</td>
                <td>{fmtTime(e.ts)}</td>
                <td>{EVENT_LABEL[e.event] ?? e.event}</td>
                <td className="audit-detail">{e.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {error && <div className="error">{error}</div>}
    </div>
  );
}
