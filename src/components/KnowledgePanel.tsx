// Seite „Wissen & Pfade": verwaltet die in der zentralen DB (aegis.db) abgelegten
// Pfade zu Wissensbasen/Ablageorten, das Gedächtnis und den Ollama-Endpunkt.
// Alles pro Installation lokal – eine frische Installation startet mit leerer Liste.
import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Database, FolderOpen, Brain, Cpu } from "lucide-react";

type Location = { id: number; kind: string; label: string; path: string; resolved: string; exists: boolean };
type MemoryEntry = { id: number; ts: number; kind: string; label: string; content: string };
type Placeholder = { token: string; dir: string };
type PathsInfo = { placeholders: Placeholder[]; default_storage: string };

const KINDS: { key: string; label: string }[] = [
  { key: "wissensbasis", label: "Wissensbasis" },
  { key: "ablage", label: "Ablageort" },
  { key: "sonstiges", label: "Sonstiges" },
];
const kindLabel = (k: string) => KINDS.find((x) => x.key === k)?.label ?? k;

export function KnowledgePanel() {
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const fail = (e: unknown) => { setError(String(e)); setNotice(""); };
  const ok = (m: string) => { setNotice(m); setError(""); };

  // Pfade
  const [locs, setLocs] = useState<Location[]>([]);
  const [loc, setLoc] = useState({ kind: "wissensbasis", label: "", path: "" });
  const [places, setPlaces] = useState<Placeholder[]>([]);
  // Gedächtnis
  const [mem, setMem] = useState<MemoryEntry[]>([]);
  const [entry, setEntry] = useState({ kind: "notiz", label: "", content: "" });
  // Ollama: App wählt automatisch; hier nur bevorzugte Knoten pflegen + aktiven Endpunkt anzeigen.
  const [endpoints, setEndpoints] = useState("");
  const [active, setActive] = useState<{ base: string; source: string } | null>(null);
  const [checking, setChecking] = useState(false);

  async function loadAll() {
    try { setLocs(await invoke<Location[]>("locations_list")); } catch (e) { fail(e); }
    try {
      const info = await invoke<PathsInfo>("paths_placeholders");
      setPlaces(info.placeholders);
    } catch { /* keine Platzhalter */ }
    try { setMem(await invoke<MemoryEntry[]>("memory_list", { limit: 200 })); } catch { /* leer */ }
    try {
      const v = await invoke<string | null>("setting_get", { key: "ollama.endpoints" });
      setEndpoints(v ?? "");
    } catch { /* Standard */ }
  }
  useEffect(() => { loadAll(); /* eslint-disable-next-line */ }, []);

  async function addLocation() {
    if (!loc.label.trim() || !loc.path.trim()) return;
    try {
      await invoke("location_add", { kind: loc.kind, label: loc.label.trim(), path: loc.path.trim() });
      setLoc({ kind: loc.kind, label: "", path: "" });
      setLocs(await invoke<Location[]>("locations_list"));
      ok("Ort gespeichert.");
    } catch (e) { fail(e); }
  }
  async function delLocation(id: number) {
    try { await invoke("location_delete", { id }); setLocs(await invoke<Location[]>("locations_list")); ok("Ort gelöscht."); }
    catch (e) { fail(e); }
  }

  async function addMemory() {
    if (!entry.content.trim()) return;
    try {
      await invoke("memory_add", { kind: entry.kind || "notiz", label: entry.label.trim(), content: entry.content });
      setEntry({ kind: entry.kind, label: "", content: "" });
      setMem(await invoke<MemoryEntry[]>("memory_list", { limit: 200 }));
      ok("Eintrag gespeichert.");
    } catch (e) { fail(e); }
  }
  async function delMemory(id: number) {
    try { await invoke("memory_delete", { id }); setMem(await invoke<MemoryEntry[]>("memory_list", { limit: 200 })); ok("Eintrag gelöscht."); }
    catch (e) { fail(e); }
  }

  async function saveEndpoints() {
    try {
      await invoke("setting_set", { key: "ollama.endpoints", value: endpoints });
      ok("Bevorzugte Knoten gespeichert. Die App wählt automatisch den ersten erreichbaren.");
      await checkActive();
    } catch (e) { fail(e); }
  }
  async function checkActive() {
    setChecking(true);
    try { setActive(await invoke<{ base: string; source: string }>("ollama_active_endpoint")); }
    catch (e) { fail(e); }
    finally { setChecking(false); }
  }

  return (
    <section className="workspace">
      <p className="eyebrow">DATEN · ZENTRALE DB (aegis.db)</p>
      <h1>Wissen &amp; Pfade</h1>
      <p>Pfade zu Wissensbasen und Ablageorten, Gedächtnis und Ollama-Endpunkt – lokal pro Installation gespeichert.</p>
      {error && <div className="error">{error}</div>}
      {notice && <div className="notice">{notice}</div>}

      {/* Pfade / Ablageorte */}
      <div className="sec-card">
        <div className="sec-head"><FolderOpen /><h2>Pfade &amp; Ablageorte</h2></div>
        <p>
          Wissensbasen und Ablageorte dieser Installation. Nichts wird mitgeliefert – jede Installation
          trägt eigene Pfade ein. Die Anzeige zeigt, ob der Pfad auf diesem Rechner existiert.
        </p>
        {locs.length > 0 && (
          <table className="audit-table">
            <thead><tr><th>Art</th><th>Name</th><th>Pfad</th><th>Status</th><th></th></tr></thead>
            <tbody>
              {locs.map((l) => (
                <tr key={l.id}>
                  <td>{kindLabel(l.kind)}</td>
                  <td>{l.label}</td>
                  <td className="audit-detail">
                    {l.path}
                    {l.resolved !== l.path && (
                      <div style={{ fontSize: 11, opacity: 0.7 }}>→ {l.resolved}</div>
                    )}
                  </td>
                  <td><span className={`sec-pill ${l.exists ? "on" : "off"}`}>{l.exists ? "vorhanden" : "fehlt"}</span></td>
                  <td><button className="danger" onClick={() => delLocation(l.id)}>Löschen</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <div className="sec-note-form" style={{ marginTop: 12 }}>
          <select value={loc.kind} onChange={(e) => setLoc((v) => ({ ...v, kind: e.target.value }))}>
            {KINDS.map((k) => <option key={k.key} value={k.key}>{k.label}</option>)}
          </select>
          <input placeholder="Name (z. B. Normen-Sammlung)" value={loc.label} onChange={(e) => setLoc((v) => ({ ...v, label: e.target.value }))} />
          <input placeholder="Pfad (z. B. {DOCUMENTS}\\AEGIS, C:\\Daten\\Wissen oder \\\\Server\\Freigabe)" value={loc.path} onChange={(e) => setLoc((v) => ({ ...v, path: e.target.value }))} />
          <button className="primary" onClick={addLocation} disabled={!loc.label.trim() || !loc.path.trim()}>Ort hinzufügen</button>
        </div>
        {places.length > 0 && (
          <div style={{ fontSize: 11, color: "#8a9099", marginTop: 8, display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
            <span>Platzhalter (geräteübergreifend):</span>
            {places.map((p) => (
              <button
                key={p.token}
                type="button"
                title={p.dir}
                onClick={() => setLoc((v) => ({ ...v, path: v.path + `{${p.token}}` }))}
                style={{ background: "transparent", color: "#f6c500", border: "1px solid #3a3f45", borderRadius: 6, padding: "2px 7px", cursor: "pointer", fontSize: 11 }}
              >
                {`{${p.token}}`}
              </button>
            ))}
            <span style={{ opacity: 0.7 }}>— ein absoluter Pfad wird beim Speichern automatisch portabel gemacht.</span>
          </div>
        )}
      </div>

      {/* Gedächtnis */}
      <div className="sec-card">
        <div className="sec-head"><Brain /><h2>Gedächtnis</h2></div>
        <p>Datierte Notizen/Fakten in der zentralen DB – Grundlage für das App-Gedächtnis.</p>
        <div className="sec-note-form">
          <input placeholder="Art (z. B. notiz, fakt, auftrag)" value={entry.kind} onChange={(e) => setEntry((v) => ({ ...v, kind: e.target.value }))} />
          <input placeholder="Kurzlabel (optional)" value={entry.label} onChange={(e) => setEntry((v) => ({ ...v, label: e.target.value }))} />
          <textarea placeholder="Inhalt …" value={entry.content} onChange={(e) => setEntry((v) => ({ ...v, content: e.target.value }))} />
          <button className="primary" onClick={addMemory} disabled={!entry.content.trim()}>Merken</button>
        </div>
        {mem.length > 0 && (
          <table className="audit-table" style={{ marginTop: 12 }}>
            <thead><tr><th>Wann</th><th>Art</th><th>Label</th><th>Inhalt</th><th></th></tr></thead>
            <tbody>
              {mem.map((m) => (
                <tr key={m.id}>
                  <td>{new Date(m.ts * 1000).toLocaleString("de-CH")}</td>
                  <td className="audit-detail">{m.kind}</td>
                  <td>{m.label}</td>
                  <td>{m.content}</td>
                  <td><button className="danger" onClick={() => delMemory(m.id)}>Löschen</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Ollama: automatische Auswahl */}
      <div className="sec-card">
        <div className="sec-head"><Cpu /><h2>Ollama – automatische Auswahl</h2></div>
        <p>
          Die App <strong>entscheidet selbst</strong>, welches Ollama sie nimmt: Sie prüft die unten
          hinterlegten Knoten der Reihe nach und nimmt den ersten erreichbaren. Ist keiner erreichbar,
          greift das <strong>eingebaute</strong> Ollama – so arbeitet jedes Gerät weiter (PC, Server,
          Mini, Notebook), auch ganz ohne Knoten.
        </p>
        <div className="sec-row">
          <span className={`sec-pill ${active ? "on" : ""}`}>
            {active ? `aktiv: ${active.source === "knoten" ? "Knoten" : "eingebaut"} · ${active.base}` : "aktiver Endpunkt unbekannt"}
          </span>
          <button className="secondary" onClick={checkActive} disabled={checking}>
            {checking ? "Prüft …" : "Jetzt prüfen"}
          </button>
        </div>
        <div className="sec-note-form" style={{ marginTop: 10 }}>
          <label className="sec-muted" htmlFor="ep">Bevorzugte Ollama-Knoten (optional, einer pro Zeile – z. B. Mini/Server/Notebook):</label>
          <textarea
            id="ep"
            placeholder={"192.168.1.156:11434\nhttp://notebook.local:11434"}
            value={endpoints}
            onChange={(e) => setEndpoints(e.target.value)}
          />
          <button className="primary" onClick={saveEndpoints}>Knoten speichern &amp; prüfen</button>
        </div>
        <p className="sec-muted">
          <Database size={13} style={{ verticalAlign: "-2px", marginRight: 4 }} />
          Gespeichert in aegis.db (<code>settings</code>). Ein ausgefallener Knoten fällt automatisch auf
          das nächste erreichbare bzw. das eingebaute Ollama zurück.
        </p>
      </div>
    </section>
  );
}
