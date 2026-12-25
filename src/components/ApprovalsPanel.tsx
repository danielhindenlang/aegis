// Freigaben-Ansicht: fokussierte, handlungsorientierte Sicht auf die freigabepflichtigen
// Aktionen (Cloud-Versand, Löschungen, Kauf, Entwickler-Ausführung) und ihren Ausgang.
// Liest dieselbe manipulationssichere Egress-Governance-Historie wie das Prüfprotokoll
// (`egress_audit_tail`), filtert aber bewusst auf Freigabe-Entscheidungen und zeigt pro
// Eintrag ein Ausgang-Badge (freigegeben / blockiert / begrenzt). Bewusst KEINE neue
// Vertrauenslogik und kein neuer Backend-Befehl: reine Sichtbarmachung des bestehenden
// fail-closed Egress-Gates ("du siehst, was dein Ja ausgelöst hat"). Das vollständige,
// forensische Gesamt-Log inkl. Integritätsprüfung/Anker/Export bleibt im Prüfprotokoll.
import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useT } from "../i18n";

type AuditEntry = { seq: number; ts: number; event: string; detail: string };
type Outcome = "ok" | "blocked" | "limited" | "info";
type Cat = "send" | "delete" | "purchase" | "dev" | "classify";

// Nur freigabepflichtige Ereignisse; jedes wird einer Kategorie und einem Ausgang
// zugeordnet. Andere (technische) Audit-Ereignisse bleiben dem Prüfprotokoll vorbehalten.
const APPROVAL_EVENTS: Record<string, { cat: Cat; outcome: Outcome }> = {
  egress_send: { cat: "send", outcome: "ok" },
  egress_block: { cat: "send", outcome: "blocked" },
  egress_rate_limited: { cat: "send", outcome: "limited" },
  egress_classification_block: { cat: "classify", outcome: "blocked" },
  egress_classified_node: { cat: "classify", outcome: "info" },
  developer_plan: { cat: "dev", outcome: "info" },
  developer_execute: { cat: "dev", outcome: "ok" },
  project_delete: { cat: "delete", outcome: "ok" },
  secret_delete: { cat: "delete", outcome: "ok" },
  purchase_entry_opened: { cat: "purchase", outcome: "ok" },
  purchase_entry_blocked: { cat: "purchase", outcome: "blocked" },
};

export function ApprovalsPanel({
  pendingSends = 0,
  onReview,
}: {
  pendingSends?: number;
  onReview?: () => void;
}) {
  const t = useT();
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await invoke<AuditEntry[]>("egress_audit_tail", { limit: 100 });
      setEntries([...list].filter((e) => e.event in APPROVAL_EVENTS).reverse()); // neueste zuerst
    } catch (e) {
      setEntries([]);
      setError(String(e));
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const fmtTime = (ts: number) => {
    try {
      return new Date(ts * 1000).toLocaleString();
    } catch {
      return String(ts);
    }
  };

  const okCount = entries.filter((e) => APPROVAL_EVENTS[e.event].outcome === "ok").length;
  const blockedCount = entries.filter((e) => APPROVAL_EVENTS[e.event].outcome === "blocked").length;

  return (
    <div className="audit-panel">
      <div className="audit-head">
        <h3>{t("approvals.title")}</h3>
        <button className="secondary" onClick={() => void load()} disabled={loading}>
          {t("approvals.reload")}
        </button>
      </div>
      <p className="audit-intro">{t("approvals.intro")}</p>

      {pendingSends > 0 ? (
        <div className="audit-verify broken">
          ⏳ {t("approvals.pending", { n: pendingSends })}
          {onReview && (
            <button className="secondary" onClick={onReview} style={{ marginLeft: "0.75rem" }}>
              {t("approvals.review")}
            </button>
          )}
        </div>
      ) : (
        <div className="audit-verify ok">✓ {t("approvals.pending.none")}</div>
      )}

      {entries.length > 0 && (
        <p className="audit-intro">
          {t("approvals.summary", { ok: okCount, blocked: blockedCount })}
        </p>
      )}

      {entries.length === 0 ? (
        <p className="muted">{t("approvals.empty")}</p>
      ) : (
        <table className="audit-table">
          <thead>
            <tr>
              <th>{t("approvals.col.time")}</th>
              <th>{t("approvals.col.cat")}</th>
              <th>{t("approvals.col.action")}</th>
              <th>{t("approvals.col.outcome")}</th>
              <th>{t("approvals.col.detail")}</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((e) => {
              const info = APPROVAL_EVENTS[e.event];
              return (
                <tr key={e.seq}>
                  <td>{fmtTime(e.ts)}</td>
                  <td>{t(`approvals.cat.${info.cat}`)}</td>
                  <td>{t(`approvals.ev.${e.event}`)}</td>
                  <td>
                    <span className={`approval-badge ${info.outcome}`}>
                      {t(`approvals.outcome.${info.outcome}`)}
                    </span>
                  </td>
                  <td className="audit-detail">{e.detail}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      {error && <div className="error">{error}</div>}
    </div>
  );
}
