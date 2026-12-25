// Kennzeichnungs-Editor: pflegt die kundeneigenen Klassifizierungs-Markierungen, die
// zusätzlich zum eingebauten Satz (VS-NfD/GEHEIM/NATO/CUI/ITAR …) jeden Cloud-Versand
// sperren. Liest get_classification_markings, speichert set_classification_markings.
// Gegenstück zu egress_governance.rs::classify_with + lib.rs::custom_markings.
import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

interface Props {
  onClose: () => void;
  onSaved?: (markings: string[]) => void;
}

const YELLOW = "#f6c500";
const RED = "#e2574c";
const GREEN = "#37c75a";

export function ClassificationDialog({ onClose, onSaved }: Props) {
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [items, setItems] = useState<string[]>([]);
  // Routing-Richtlinie für eingestufte Inhalte (VS-NfD-Stufe): „node" = lokaler Knoten
  // erlaubt, „bundled" = nur dieser Rechner. Offen/Vertraulich/Geheim sind fix.
  const [policy, setPolicy] = useState<"node" | "bundled">("node");
  const [policyBusy, setPolicyBusy] = useState(false);
  const [policySaved, setPolicySaved] = useState(false);
  const [policyErr, setPolicyErr] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    invoke<string>("classification_policy_get")
      .then((v) => alive && setPolicy(v === "bundled" ? "bundled" : "node"))
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);

  async function savePolicy(v: "node" | "bundled") {
    setPolicy(v);
    setPolicyBusy(true);
    setPolicySaved(false);
    setPolicyErr(null);
    try {
      const stored = await invoke<string>("classification_policy_set", { value: v });
      setPolicy(stored === "bundled" ? "bundled" : "node");
      setPolicySaved(true);
    } catch (e) {
      setPolicyErr(String(e));
    } finally {
      setPolicyBusy(false);
    }
  }

  useEffect(() => {
    let alive = true;
    invoke<string[]>("get_classification_markings")
      .then((list) => {
        if (!alive) return;
        setItems(list.length ? list : [""]);
      })
      .catch((e) => {
        if (!alive) return;
        setLoadError(String(e));
        setItems([""]);
      })
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, []);

  function touch() {
    setSaved(false);
    setSaveError(null);
  }

  function change(i: number, v: string) {
    touch();
    setItems((xs) => xs.map((x, k) => (k === i ? v : x)));
  }

  function remove(i: number) {
    touch();
    setItems((xs) => {
      const next = xs.filter((_, k) => k !== i);
      return next.length ? next : [""];
    });
  }

  function add() {
    touch();
    setItems((xs) => [...xs, ""]);
  }

  async function save() {
    if (busy) return;
    setBusy(true);
    setSaveError(null);
    const markings = items.map((x) => x.trim()).filter((x) => x.length > 0);
    try {
      // Rückgabe = die bereinigte (getrimmte, entdoppelte) Liste.
      const stored = await invoke<string[]>("set_classification_markings", { markings });
      setItems(stored.length ? stored : [""]);
      setSaved(true);
      onSaved?.(stored);
    } catch (e) {
      setSaveError(String(e)); // z. B. Backend-Ablehnung (zu lang / zu viele)
    } finally {
      setBusy(false);
    }
  }

  const count = items.filter((x) => x.trim().length > 0).length;

  return (
    <div style={overlay} role="dialog" aria-modal="true" aria-label="Kennzeichnungen verwalten">
      <div style={panel}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
          <h2 style={{ margin: 0, fontSize: 16, letterSpacing: 0.4 }}>Kennzeichnungen · kundeneigene Einstufungen</h2>
          <span style={{ fontSize: 12, color: "#8a9099" }}>sperren jeden Cloud-Versand</span>
        </div>

        <p style={{ fontSize: 13, color: "#8a9099", margin: "10px 0 4px" }}>
          Eigene Codewörter oder Einstufungen (z. B. <em>PROJEKT-ASGARD</em>). Taucht ein Begriff im
          ausgehenden Text auf, wird kein Online-Versand freigegeben — der eingebaute Satz
          (VS-NfD, GEHEIM, NATO, CUI, ITAR …) greift ohnehin immer zusätzlich. Vergleich ohne
          Gross-/Kleinschreibung, als Teilstring (kein Muster/Regex).
        </p>

        <div style={{ border: "1px solid #272b30", borderRadius: 10, padding: "12px 14px", margin: "12px 0" }}>
          <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 4 }}>Routing eingestufter Inhalte</div>
          <p style={{ fontSize: 12, color: "#8a9099", margin: "0 0 10px" }}>
            Wohin darf <em>Eingestuftes</em> (VS-NfD-Stufe)? Offen darf immer online,
            Vertraulich/Geheim immer nur auf diesen Rechner — das ist fest. Online wird für
            Eingestuftes nie freigegeben.
          </p>
          <label style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 13 }}>
            <span style={{ color: "#8a9099", minWidth: 130 }}>VS-NfD-Stufe darf auf</span>
            <select
              style={{ ...inp, flex: "unset", minWidth: 220 }}
              value={policy}
              disabled={policyBusy}
              onChange={(e) => savePolicy(e.target.value === "bundled" ? "bundled" : "node")}
            >
              <option value="node">lokaler Knoten (LAN/VPN) + dieser Rechner</option>
              <option value="bundled">nur dieser Rechner (strenger)</option>
            </select>
          </label>
          {policyErr && (
            <div style={{ ...banner, borderColor: RED, color: RED }}>Nicht gespeichert: {policyErr}</div>
          )}
          {policySaved && !policyErr && (
            <div style={{ ...banner, borderColor: GREEN, color: GREEN }}>Richtlinie gespeichert.</div>
          )}
        </div>

        {loading ? (
          <div style={{ padding: "18px 0", color: "#8a9099" }}>Lädt Kennzeichnungen …</div>
        ) : (
          <>
            {loadError && (
              <div style={{ ...banner, borderColor: YELLOW, color: YELLOW }}>
                Konnte nicht gelesen werden ({loadError}). Leere Liste vorbelegt.
              </div>
            )}

            <div style={{ display: "flex", flexDirection: "column", gap: 8, margin: "14px 0 2px" }}>
              {items.map((v, i) => (
                <div key={i} style={{ display: "flex", gap: 8, alignItems: "center" }}>
                  <input
                    style={inp}
                    value={v}
                    maxLength={100}
                    placeholder="z. B. KUNDE-XY-VERTRAULICH"
                    onChange={(e) => change(i, e.target.value)}
                  />
                  <button style={btnGhost} onClick={() => remove(i)} aria-label="Entfernen" title="Entfernen">
                    ✕
                  </button>
                </div>
              ))}
            </div>

            <button style={{ ...btnGhost, marginTop: 8 }} onClick={add}>+ Hinzufügen</button>

            <div style={{ fontSize: 11, color: "#8a9099", marginTop: 8 }}>
              {count} {count === 1 ? "Kennzeichnung" : "Kennzeichnungen"} · gespeichert in classification_markings.json
            </div>

            {saveError && (
              <div style={{ ...banner, borderColor: RED, color: RED }}>Nicht gespeichert: {saveError}</div>
            )}
            {saved && !saveError && (
              <div style={{ ...banner, borderColor: GREEN, color: GREEN }}>Kennzeichnungen gespeichert.</div>
            )}

            <div style={{ display: "flex", gap: 10, justifyContent: "flex-end", alignItems: "center", marginTop: 16 }}>
              <button style={btnGhost} onClick={onClose}>Schliessen</button>
              <button
                style={{ ...btnPrimary, opacity: busy ? 0.4 : 1, cursor: busy ? "not-allowed" : "pointer" }}
                disabled={busy}
                onClick={save}
              >
                {busy ? "Speichert …" : "Speichern"}
              </button>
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
  width: "min(480px, 92vw)", maxHeight: "88vh", overflow: "auto",
  background: "#121417", color: "#e7eaee", border: "1px solid #272b30",
  borderRadius: 12, padding: 20, boxShadow: "0 20px 60px rgba(0,0,0,0.5)",
  font: "14px/1.5 system-ui, sans-serif",
};
const inp: React.CSSProperties = {
  flex: 1, background: "#0a0b0c", color: "#e7eaee", border: "1px solid #272b30",
  borderRadius: 8, padding: "8px 10px", fontSize: 13,
};
const banner: React.CSSProperties = { border: "1px solid", borderRadius: 8, padding: "8px 12px", fontSize: 13, margin: "10px 0 0" };
const btnGhost: React.CSSProperties = { background: "transparent", color: "#e7eaee", border: "1px solid #3a3f45", borderRadius: 8, padding: "8px 14px", cursor: "pointer" };
const btnPrimary: React.CSSProperties = { background: YELLOW, color: "#141414", border: "none", borderRadius: 8, padding: "8px 16px", fontWeight: 600 };
