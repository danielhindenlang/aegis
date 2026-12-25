// Dezentes „Pro"/„optional"-Abzeichen für die kostenpflichtigen Erweiterungen.
// Sperrt nichts (der Kern bleibt frei nutzbar) — Klick öffnet ein ehrliches Info-Panel:
// was die Erweiterung ist, Preis, was enthalten ist, und der klare Hinweis, dass der
// Gebrauch des Kerns kostenlos bleibt. Kein Kauf-Flow, kein Nag.
import { useEffect, useState } from "react";
import { loadEntitlements, featureEntitled, type Entitlement } from "../core/license";

type PaidFeature = {
  label: string;      // Abzeichentext (z. B. „optional" / „Defense")
  title: string;
  blurb: string;
  price: string;
  includes: string[];
};

// Preise aus der Strategie (Open-Core). Bewusst Richtwerte; der Kern bleibt kostenlos.
const FEATURES: Record<string, PaidFeature> = {
  governance: {
    label: "optional",
    title: "Governance & Nachweis",
    blurb:
      "Die nachweisbare Governance-Ebene für kommerzielle oder regulierte Nutzung. " +
      "Der Assistent-Kern bleibt kostenlos.",
    price: "CHF 99 einmalig · oder CHF 7.90/Monat",
    includes: [
      "EU-AI-Act/ISO-42001-Governance-Report + Export",
      "Prüffestes, hash-verkettetes Audit (SIEM-Export)",
      "Proof-Ledger (Ed25519-signierte Reports)",
      "Voller Klassifikations-Egress-Router (Stufen + Admin-Schalter)",
    ],
  },
  vsnfd: {
    label: "Defense",
    title: "VS-NfD-/Akkreditierungs-Paket",
    blurb:
      "Technische Baseline + Vorlagen für die VS-NfD-Selbstakkreditierung. " +
      "Für Behörden/Defense; wertbasiert statt Listenpreis.",
    price: "auf Anfrage (Behörde/Defense)",
    includes: [
      "VS-NfD-Baseline-Selbstprüfung + Ein-Klick-Modus",
      "Checkliste, Kennzeichnungs-Leitfaden, Selbsterklärung",
      "Begleitung Richtung Zulassung/Begutachtung",
    ],
  },
};

const GOLD = "#f6c500";
const GREEN = "#37c75a";
const MUTED = "#8a9099";

export function ProBadge({ feature }: { feature: string }) {
  const [open, setOpen] = useState(false);
  const [ent, setEnt] = useState<Entitlement | null>(null);
  // Zentrale Entitlement-Quelle lesen (signierte DSG-/manuelle Lizenz). Fehler = freier Kern.
  useEffect(() => {
    let alive = true;
    loadEntitlements()
      .then((e) => alive && setEnt(e))
      .catch(() => alive && setEnt(null));
    return () => {
      alive = false;
    };
  }, []);
  const f = FEATURES[feature];
  if (!f) return null;
  const entitled = featureEntitled(ent, feature);
  const label = entitled ? "aktiv" : f.label;
  const badgeStyle = entitled ? { ...badge, color: GREEN, borderColor: GREEN } : badge;
  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        title={entitled ? "Über Lizenz freigeschaltet – Details ansehen" : "Teil der kostenpflichtigen Erweiterung – Details ansehen"}
        style={badgeStyle}
      >
        {label}
      </button>
      {open && (
        <div style={overlay} role="dialog" aria-modal="true" aria-label={f.title} onClick={() => setOpen(false)}>
          <div style={panel} onClick={(e) => e.stopPropagation()}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: 10 }}>
              <h2 style={{ margin: 0, fontSize: 16 }}>{f.title}</h2>
              <span style={{ ...badgeStyle, cursor: "default" }}>{label}</span>
            </div>
            <p style={{ fontSize: 13, color: "#c6ccd2", margin: "10px 0 12px" }}>{f.blurb}</p>
            <div style={{ fontSize: 12, color: MUTED, marginBottom: 6, fontWeight: 600 }}>Enthält</div>
            <ul style={{ margin: "0 0 14px", paddingLeft: 18, color: "#c6ccd2", fontSize: 13 }}>
              {f.includes.map((x) => (
                <li key={x} style={{ margin: "4px 0" }}>{x}</li>
              ))}
            </ul>
            {entitled ? (
              <div style={{ fontSize: 14, color: GREEN, fontWeight: 650 }}>
                Über Ihre Lizenz freigeschaltet{ent?.sources?.length ? ` (${ent.sources.join("+")})` : ""}.
              </div>
            ) : (
              <div style={{ fontSize: 14, color: GOLD, fontWeight: 650 }}>{f.price}</div>
            )}
            <p style={{ fontSize: 11, color: MUTED, margin: "10px 0 0", fontStyle: "italic" }}>
              Der Gebrauch des Kerns bleibt kostenlos. {entitled
                ? "Diese Erweiterung ist signaturgeprüft über die Konto-/Lizenzprüfung aktiv."
                : "Nichts wird hier gekauft — dieses Fenster informiert nur. Ein Kauf zeigt vorher Preis und Leistung."}
            </p>
            <div style={{ display: "flex", justifyContent: "flex-end", marginTop: 16 }}>
              <button style={btnGhost} onClick={() => setOpen(false)}>Schliessen</button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}

const badge: React.CSSProperties = {
  display: "inline-block", background: "transparent", color: GOLD, border: `1px solid ${GOLD}`,
  borderRadius: 999, padding: "1px 9px", fontSize: 11, fontWeight: 600, cursor: "pointer",
  letterSpacing: 0.3, lineHeight: 1.6,
};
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
const btnGhost: React.CSSProperties = {
  background: "transparent", color: "#e7eaee", border: "1px solid #3a3f45",
  borderRadius: 8, padding: "8px 14px", cursor: "pointer",
};
