//! Egress-Governance — das Datenschutz-Gate vor jedem Cloud-Versand.
//!
//! Treu portiert aus Jarvis: `app/cloud.py` (`kennzeichnungen`, Nutzungsbuch `pruefen`),
//! `app/weitergabe.py` (Vorschau → Freigabe → Senden mit Prüfsummen-Bindung, Einmalcode, TTL)
//! und `app/erkennen.py` (PII-/Geheim-Muster). Prinzip: Vor jedem Versand wird genau der
//! ausgehende Text gebaut und geprüft, dem Benutzer gezeigt, per Einmal-Token freigegeben
//! (prüfsummen-gebunden) und nur unverändert, genau einmal gesendet. Gilt auch für lokale
//! Modelle (dort ohne Kosten/ohne Klassifikationssperre).
//!
//! Neue Abhängigkeiten (in src-tauri/Cargo.toml ergänzen):
//!   regex     = "1"
//!   sha2      = "0.10"
//!   getrandom = "0.2"
//! (serde, serde_json sind bereits vorhanden.)

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Sekunden, die eine Freigabe gilt (Jarvis: GUELTIG = 300).
pub const EGRESS_TTL_SECS: u64 = 300;
/// Höchstzahl gleichzeitig offener Vorschauen (Jarvis: 100).
const MAX_OPEN_PREVIEWS: usize = 100;

// --- Klassifizierte Inhalte: hart gesperrt für die Cloud (aus cloud.py) ---------------------

/// Kompiliertes Kennzeichnungs-Muster. Großgeschriebene Marken nur als ganzes Großwort,
/// damit „geheim“ im Satz nicht sperrt; eindeutige Begriffe schreibweise-egal.
fn marking_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let gross = r"\b(?:STRENG GEHEIM|GEHEIM|VS-VERTRAULICH|VERTRAULICH|TOP SECRET|SECRET|CONFIDENTIAL|RESTRICTED|NOFORN|CUI)\b";
        let egal = concat!(
            r"VS-NfD|VS\s*-\s*Nur für den Dienstgebrauch|Nur für den Dienstgebrauch|Verschlusssache|Verschlußsache",
            r"|Controlled Unclassified Information|\bITAR\b|Export\s*Controlled|Exportkontrolliert",
            r"|NATO\s+(?:RESTRICTED|CONFIDENTIAL|SECRET)|Klassifizierung\s*:|Classification\s*:|Geheimhaltungsgrad"
        );
        Regex::new(&format!(r"{gross}|(?i:{egal})")).expect("gültiges Kennzeichnungs-Muster")
    })
}

/// Gefundene Kennzeichnungen (z. B. „VS-NfD“, „CUI“), sortiert und ohne Dubletten; sonst leer.
pub fn classify(text: &str) -> Vec<String> {
    classify_with(text, &[])
}

/// Wie [`classify`], zusätzlich mit kundeneigenen Markierungen (`extra`), z. B. interne
/// Codewörter oder nationale Einstufungen. Diese werden als **case-insensitive Teilstring**
/// geprüft – bewusst KEIN Regex, damit Sonderzeichen aus der Konfigurationsdatei nicht als
/// Muster interpretiert werden (keine Regex-Injektion) und das Verhalten konservativ bleibt
/// (im Zweifel sperren). Der eingebaute Satz (VS-NfD/GEHEIM/NATO/CUI/ITAR …) gilt immer.
pub fn classify_with(text: &str, extra: &[String]) -> Vec<String> {
    let mut found: Vec<String> = marking_re()
        .find_iter(text)
        .map(|m| m.as_str().trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !extra.is_empty() {
        let haystack = text.to_lowercase();
        for mark in extra {
            let needle = mark.trim();
            if !needle.is_empty() && haystack.contains(&needle.to_lowercase()) {
                found.push(needle.to_string());
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// PII-/Geheim-Muster aus erkennen.py (Warnhinweis, kein harter Block).
fn pii_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)passwor|kennwor|\bpin\b|\bpuk\b|\biban\b|api.?key|api.?schlüssel|\btoken\b|kreditkart|zugangsdaten|\bahv\b")
            .expect("gültiges PII-Muster")
    })
}

/// true, wenn der Text wahrscheinlich Geheimnisse/PII enthält (Passwort, IBAN, API-Key …).
pub fn has_pii(text: &str) -> bool {
    pii_re().is_match(text)
}

// --- Prüfsummen-Bindung (gegen Vertauschen/Ändern) ------------------------------------------

/// SHA-256 über [provider, model, testmode, system, message] — bindet die Freigabe an genau
/// diesen Inhalt (Jarvis: Weitergabe._summe). Nur intern konsistent zwischen preview()/authorize().
pub fn checksum(provider: &str, model: &str, testmode: bool, system: &str, message: &str) -> String {
    let payload =
        serde_json::to_string(&(provider, model, testmode, system, message)).unwrap_or_default();
    let digest = Sha256::digest(payload.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

// --- Anfrage, Vorschau, Freigabe ------------------------------------------------------------

/// Eine konkrete Versand-Absicht. `message` ist der bereits zusammengebaute, vollständige
/// ausgehende Nachrichtentext (Transkript inkl. System getrennt übergeben).
pub struct EgressRequest {
    pub provider: String,
    pub model: String,
    /// true = lokaler Anbieter (z. B. Ollama); false = Online-Anbieter.
    pub local: bool,
    /// Anbieter im Testmodus (sendet nichts).
    pub testmode: bool,
    /// „Nur lokal“ für diese Anfrage (oder bereits beim Werkzeugaufruf gesetzt).
    pub only_local: bool,
    pub system: String,
    pub message: String,
    /// Zeichenlimit für Online-Anbieter (Jarvis: budget.max_eingabe_zeichen), optional.
    pub max_input_chars: Option<usize>,
    /// Kundeneigene Markierungen zusätzlich zum eingebauten Satz (aus der Konfig geladen).
    pub extra_markings: Vec<String>,
    /// Zielart dieses Versands (eingebaut lokal / lokaler Knoten / Online) für den
    /// klassifikations-bewussten Router. Der Aufrufer bestimmt sie aus Anbieter + Konfig.
    pub dest_tier: crate::classification::Tier,
    /// Routing-Richtlinie (welche Einstufung darf wohin). Wird vom Aufrufer aus der
    /// zentralen DB geladen; Standard = sicher (Eingestuftes nie online).
    pub policy: crate::classification::RoutePolicy,
}

/// Ergebnis der Inhaltsprüfung.
pub struct Outbound {
    pub message: String,
    pub markings: Vec<String>,
    pub pii: bool,
    pub chars_total: usize,
    /// Erkannte Einstufung (Kurzbezeichnung), z. B. „Offen" oder „Eingestuft (VS-NfD-Stufe)".
    pub classification: String,
    /// Routing-Hinweis für die Oberfläche (z. B. „zulässig bis ‚lokaler Knoten'").
    pub route_note: String,
}

/// Baut genau den Text, der hinausginge, und prüft alle harten Sperren. Fail-closed:
/// jeder Fehler verhindert den Versand (Jarvis: Weitergabe._bauen).
pub fn build_outbound(req: &EgressRequest) -> Result<Outbound, String> {
    let is_cloud = !req.local;

    // 1) „Nur lokal“ sperrt jeden Online-Anbieter.
    if is_cloud && req.only_local {
        return Err("Nur lokal: Diese Anfrage darf an keinen Online-Anbieter gehen.".into());
    }

    // 2) Klassifikations-bewusster Router: Einstufung bestimmen und gegen die Zielart
    //    prüfen. Offen darf überall hin, Eingestuftes nie online, Vertraulich/Geheim nur
    //    auf diesen Rechner. Gilt für System + Nachricht; fail-closed über die Richtlinie.
    let markings = classify_with(&format!("{}\n{}", req.system, req.message), &req.extra_markings);
    let level = crate::classification::level_of(&markings);
    let decision = req.policy.evaluate(level, req.dest_tier);
    if !decision.allowed {
        return Err(decision.reason);
    }

    // 3) Zeichenlimit für Online-Anbieter.
    let chars_total = req.message.chars().count();
    if is_cloud {
        if let Some(limit) = req.max_input_chars {
            if chars_total > limit {
                return Err(format!(
                    "Zu lang für Online-Anbieter: {chars_total} von höchstens {limit} Zeichen."
                ));
            }
        }
    }

    Ok(Outbound {
        pii: has_pii(&req.message),
        message: req.message.clone(),
        markings,
        chars_total,
        classification: level.label().to_string(),
        route_note: decision.reason,
    })
}

/// Offene Freigaben: Token -> Freigabe. Als Tauri-State verwaltet.
#[derive(Default)]
pub struct EgressApprovalState(pub Mutex<HashMap<String, EgressApproval>>);

pub struct EgressApproval {
    pub checksum: String,
    pub expires_at: u64,
    pub provider: String,
}

/// Transparente Vorschau für die Oberfläche (zeigt den ausgehenden Text).
#[derive(Serialize)]
pub struct EgressPreview {
    pub provider: String,
    pub model: String,
    pub local: bool,
    pub testmode: bool,
    pub system: String,
    pub message: String,
    pub chars_total: usize,
    pub markings: Vec<String>,
    pub pii: bool,
    pub cost_hint: String,
    /// Erkannte Einstufung (Kurzbezeichnung) aus dem Klassifikations-Router.
    pub classification: String,
    /// Routing-Hinweis: wohin dieser Inhalt laut Einstufung darf.
    pub route_note: String,
    pub token: String,
    pub valid_secs: u64,
}

/// Prüft alle Sperren und stellt bei Erfolg einen Einmal-Token aus, der an die Prüfsumme
/// des ausgehenden Inhalts gebunden ist. Sendet nichts (Jarvis: Weitergabe.vorschau).
pub fn preview(state: &EgressApprovalState, req: &EgressRequest) -> Result<EgressPreview, String> {
    let out = build_outbound(req)?; // harte Sperren hier
    let now = unix_now();
    let token = new_token()?;
    let sum = checksum(&req.provider, &req.model, req.testmode, &req.system, &out.message);
    {
        let mut guard = state.0.lock().map_err(|_| "Freigabespeicher ist nicht verfügbar.")?;
        guard.retain(|_, a| a.expires_at >= now);
        if guard.len() >= MAX_OPEN_PREVIEWS {
            return Err("Zu viele offene Vorschauen.".into());
        }
        guard.insert(
            token.clone(),
            EgressApproval { checksum: sum, expires_at: now + EGRESS_TTL_SECS, provider: req.provider.clone() },
        );
    }
    let cost_hint = if req.local {
        "Lokales Modell: verlässt diesen Rechner nicht, keine Kosten.".to_string()
    } else if req.testmode {
        "Testmodus: es wird nichts gesendet, keine Kosten.".to_string()
    } else {
        "Unbekannt. Der Anbieter rechnet nach Tokens ab.".to_string()
    };
    Ok(EgressPreview {
        provider: req.provider.clone(),
        model: req.model.clone(),
        local: req.local,
        testmode: req.testmode,
        system: req.system.clone(),
        message: out.message,
        chars_total: out.chars_total,
        markings: out.markings,
        pii: out.pii,
        cost_hint,
        classification: out.classification,
        route_note: out.route_note,
        token,
        valid_secs: EGRESS_TTL_SECS,
    })
}

/// Der freigegebene, geprüfte Versand-Auftrag (von authorize zurückgegeben, danach sendet
/// der Aufrufer über die vorhandenen Provider-Funktionen).
pub struct Authorized {
    pub provider: String,
    pub model: String,
    pub message: String,
    pub local: bool,
    pub testmode: bool,
}

/// Verbraucht den Token (genau einmal), prüft TTL, baut den Inhalt neu, prüft alle Sperren
/// erneut und vergleicht die Prüfsumme. Nur bei voller Übereinstimmung wird der Versand
/// freigegeben (Jarvis: Weitergabe.freigeben). `cost_ok` bestätigt die Kosten bei Online.
pub fn authorize(
    state: &EgressApprovalState,
    req: &EgressRequest,
    token: &str,
    cost_ok: bool,
) -> Result<Authorized, String> {
    let now = unix_now();
    let approval = {
        let mut guard = state.0.lock().map_err(|_| "Freigabespeicher ist nicht verfügbar.")?;
        guard.remove(token).ok_or("Freigabe ist ungültig oder wurde bereits verbraucht.")?
    };
    if approval.expires_at < now {
        return Err("Die Freigabe ist abgelaufen. Bitte die Vorschau neu öffnen.".into());
    }
    let out = build_outbound(req)?; // Sperren erneut prüfen
    let sum = checksum(&req.provider, &req.model, req.testmode, &req.system, &out.message);
    if sum != approval.checksum || approval.provider != req.provider {
        return Err("Anbieter oder Inhalt haben sich seit der Vorschau geändert. Bitte neu prüfen.".into());
    }
    if !req.local && !req.testmode && !cost_ok {
        return Err("Bitte in der Vorschau bestätigen, dass die Kosten unbekannt sind.".into());
    }
    Ok(Authorized {
        provider: req.provider.clone(),
        model: req.model.clone(),
        message: out.message,
        local: req.local,
        testmode: req.testmode,
    })
}

// --- Budget / Nutzungsbuch (aus cloud.py: Nutzungsbuch.pruefen) ------------------------------

#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct Budget {
    pub requests_per_month: u64,
    pub tokens_per_month: u64,
    pub cost_usd_per_month: f64,
}

impl Budget {
    /// Jarvis-Standardbudget (cloud.py STANDARD). Rückfall-Wert, wenn keine Einstellung existiert.
    pub const JARVIS_DEFAULT: Budget =
        Budget { requests_per_month: 100, tokens_per_month: 200_000, cost_usd_per_month: 5.0 };

    /// Lädt das Budget aus einer JSON-Datei; fehlt oder bricht sie, gilt JARVIS_DEFAULT.
    /// Eine von Hand editierte Datei wird toleriert (unsinnige Werte werden gesundgezogen).
    pub fn load(path: &Path) -> Budget {
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<Budget>(&s).ok())
            .map(Budget::sane)
            .unwrap_or(Budget::JARVIS_DEFAULT)
    }

    /// Schreibt das Budget atomar als JSON.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
        fs::rename(&tmp, path).map_err(|e| e.to_string())
    }

    /// Weist ein von der App gesetztes Budget zurück, das eine versehentliche Voll-Sperre wäre.
    fn check_valid(&self) -> Result<(), String> {
        if self.requests_per_month < 1 || self.tokens_per_month < 1 || !(self.cost_usd_per_month > 0.0) {
            return Err("Budget muss grösser als 0 sein (Anfragen, Tokens und Kosten).".into());
        }
        Ok(())
    }

    /// Zieht aus einer Datei gelesene Werte auf brauchbare Grenzen (keine 0/NaN-Sperre).
    fn sane(self) -> Budget {
        Budget {
            requests_per_month: self.requests_per_month.max(1),
            tokens_per_month: self.tokens_per_month.max(1),
            cost_usd_per_month: if self.cost_usd_per_month > 0.0 {
                self.cost_usd_per_month
            } else {
                Budget::JARVIS_DEFAULT.cost_usd_per_month
            },
        }
    }
}

/// Budget-Buch: der aktuelle Monats-Budgetwert, persistent als JSON (`egress_budget.json`).
/// Fehlt die Datei, gilt JARVIS_DEFAULT; die App überschreibt das Budget via `set(...)`.
pub struct BudgetBook {
    path: Option<PathBuf>,
    budget: Budget,
}

impl BudgetBook {
    /// Lädt das Budget aus der Datei (oder Default) und merkt sich den Pfad zum Speichern.
    pub fn load(path: PathBuf) -> BudgetBook {
        let budget = Budget::load(&path);
        BudgetBook { path: Some(path), budget }
    }

    /// Nicht-persistentes Buch (Tests, Testmodus).
    pub fn in_memory() -> BudgetBook {
        BudgetBook { path: None, budget: Budget::JARVIS_DEFAULT }
    }

    pub fn get(&self) -> Budget {
        self.budget
    }

    /// Setzt ein neues Budget (validiert) und speichert es, falls persistent.
    pub fn set(&mut self, budget: Budget) -> Result<Budget, String> {
        budget.check_valid()?;
        if let Some(path) = &self.path {
            budget.save(path)?;
        }
        self.budget = budget;
        Ok(self.budget)
    }
}

/// Budget als Tauri-State. In `run()` mit dem App-Datenpfad via `load(...)` ersetzen.
pub struct EgressBudgetState(pub Mutex<BudgetBook>);
impl Default for EgressBudgetState {
    fn default() -> Self {
        EgressBudgetState(Mutex::new(BudgetBook::in_memory()))
    }
}

#[derive(Clone, Copy, Default)]
pub struct Usage {
    pub requests: u64,
    pub tokens: u64,
    pub cost_usd: f64,
}

/// Wirft einen Fehler, wenn eine Monatsgrenze erreicht ist. Dann geht nichts hinaus.
pub fn check_budget(usage: Usage, budget: Budget, new_requests: u64) -> Result<(), String> {
    if usage.requests + new_requests > budget.requests_per_month {
        return Err(format!(
            "Monatsgrenze erreicht: {} von {} Cloud-Anfragen. In den Cloud-Einstellungen anpassen.",
            usage.requests, budget.requests_per_month
        ));
    }
    if usage.tokens >= budget.tokens_per_month {
        return Err(format!(
            "Monatsgrenze erreicht: {} von {} Tokens.",
            usage.tokens, budget.tokens_per_month
        ));
    }
    if usage.cost_usd >= budget.cost_usd_per_month {
        return Err(format!(
            "Monatsgrenze erreicht: vom Anbieter gemeldete Kosten {:.2} USD.",
            usage.cost_usd
        ));
    }
    Ok(())
}

// --- Nutzungsbuch (persistent, aus cloud.py: Nutzungsbuch) ----------------------------------

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
pub struct UsageEntry {
    pub requests: u64,
    pub input: u64,
    pub output: u64,
    pub cost_usd: f64,
    /// Anfragen ohne vom Anbieter gemeldete Kosten (Jarvis: „ohne_angabe").
    pub unreported: u64,
}

/// Monatliches Nutzungsbuch je Anbieter. Persistiert als JSON (atomar), damit die Grenzen
/// einen App-Neustart überleben (wie Jarvis). Für Tests/Testmodus auch rein im Speicher.
pub struct UsageBook {
    path: Option<PathBuf>,
    data: HashMap<String, HashMap<String, UsageEntry>>,
}

impl UsageBook {
    /// Lädt das Buch aus einer JSON-Datei; fehlt oder bricht sie, wird leer begonnen.
    pub fn load(path: PathBuf) -> UsageBook {
        let data = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<HashMap<String, HashMap<String, UsageEntry>>>(&s).ok())
            .unwrap_or_default();
        UsageBook { path: Some(path), data }
    }

    /// Nicht-persistentes Buch (Tests, Testmodus).
    pub fn in_memory() -> UsageBook {
        UsageBook { path: None, data: HashMap::new() }
    }

    fn month_key() -> String {
        let (y, m) = year_month(unix_now());
        format!("{y:04}-{m:02}")
    }

    fn save(&self) {
        let Some(path) = &self.path else { return };
        let Ok(bytes) = serde_json::to_vec_pretty(&self.data) else { return };
        let tmp = path.with_extension("json.tmp");
        if fs::write(&tmp, bytes).is_ok() {
            let _ = fs::rename(&tmp, path);
        }
    }

    /// Summen des laufenden Monats über alle Anbieter: (Anfragen, Tokens, Kosten USD).
    pub fn month_totals(&self) -> (u64, u64, f64) {
        let mut requests = 0u64;
        let mut tokens = 0u64;
        let mut cost = 0.0f64;
        if let Some(month) = self.data.get(&Self::month_key()) {
            for e in month.values() {
                requests += e.requests;
                tokens += e.input + e.output;
                cost += e.cost_usd;
            }
        }
        (requests, tokens, cost)
    }

    /// Wirft einen Fehler, wenn eine Monatsgrenze erreicht ist (Jarvis: Nutzungsbuch.pruefen).
    pub fn check(&self, budget: Budget, new_requests: u64) -> Result<(), String> {
        let (requests, tokens, cost_usd) = self.month_totals();
        check_budget(Usage { requests, tokens, cost_usd }, budget, new_requests)
    }

    /// Zählt eine Anfrage (vor dem Senden; Jarvis: anfrage).
    pub fn record_request(&mut self, provider: &str) {
        let key = Self::month_key();
        self.data.entry(key).or_default().entry(provider.to_string()).or_default().requests += 1;
        self.save();
    }

    /// Trägt die Nutzung nach der Antwort ein (Jarvis: eintragen). Ohne Kostenangabe zählt
    /// stattdessen `unreported` hoch.
    pub fn record_usage(&mut self, provider: &str, input: u64, output: u64, cost: Option<f64>) {
        let key = Self::month_key();
        let entry = self.data.entry(key).or_default().entry(provider.to_string()).or_default();
        entry.input += input;
        entry.output += output;
        match cost {
            Some(c) => entry.cost_usd = ((entry.cost_usd + c) * 1e6).round() / 1e6,
            None => entry.unreported += 1,
        }
        self.save();
    }
}

/// Nutzungsbuch als Tauri-State. In `run()` mit dem App-Datenpfad via `load(...)` ersetzen.
pub struct EgressUsageState(pub Mutex<UsageBook>);
impl Default for EgressUsageState {
    fn default() -> Self {
        EgressUsageState(Mutex::new(UsageBook::in_memory()))
    }
}

/// Zivil-Datum (Jahr, Monat) aus Unix-Sekunden (UTC) ohne Zusatz-Crate
/// (Algorithmus nach Howard Hinnant, Umkehrung von days_from_civil).
fn year_month(secs: u64) -> (i64, u32) {
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m as u32)
}

// --- Helfer ---------------------------------------------------------------------------------

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Krypto-zufälliger Einmal-Token (256 Bit aus dem OS-CSPRNG via `getrandom`).
/// Fail-closed: steht keine Zufallsquelle bereit, wird keine Freigabe ausgestellt.
fn new_token() -> Result<String, String> {
    let mut buf = [0u8; 32];
    getrandom::getrandom(&mut buf)
        .map_err(|_| "Zufallsquelle nicht verfügbar - es wird keine Freigabe ausgestellt.".to_string())?;
    let mut hex = String::with_capacity(64);
    for b in buf {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

// --- Rate Limiting (gegen Kosten-/Missbrauchs-Spitzen bei Online-Anbietern) ------------------

/// Standard: höchstens so viele Online-Versände je Zeitfenster.
pub const RATE_MAX_ONLINE_SENDS: usize = 20;
/// Länge des gleitenden Zeitfensters in Sekunden.
pub const RATE_WINDOW_SECS: u64 = 60;

/// Gleitendes Fenster-Rate-Limit (prozesslokal, nicht persistent). Begrenzt die Zahl der
/// Online-KI-Aufrufe in kurzer Zeit (gegen Kosten-/Missbrauchs-Spitzen), ergänzend zum
/// persistenten Monatsbudget. Fail-closed: ist das Fenster voll, geht nichts hinaus.
pub struct RateLimiter {
    window: Duration,
    max: usize,
    hits: VecDeque<Instant>,
}

impl RateLimiter {
    pub fn new(max: usize, window: Duration) -> Self {
        RateLimiter { window, max: max.max(1), hits: VecDeque::new() }
    }

    /// Standard-Limiter für Online-Anbieter (RATE_MAX_ONLINE_SENDS je RATE_WINDOW_SECS).
    pub fn default_online() -> Self {
        RateLimiter::new(RATE_MAX_ONLINE_SENDS, Duration::from_secs(RATE_WINDOW_SECS))
    }

    /// Verbraucht zum Zeitpunkt `now` einen Platz im Fenster. Fehler, wenn es bereits voll ist.
    pub fn check_at(&mut self, now: Instant) -> Result<(), String> {
        while let Some(&front) = self.hits.front() {
            if now.duration_since(front) >= self.window {
                self.hits.pop_front();
            } else {
                break;
            }
        }
        if self.hits.len() >= self.max {
            return Err(format!(
                "Zu viele Cloud-Anfragen in kurzer Zeit (höchstens {} je {} s). Bitte kurz warten.",
                self.max,
                self.window.as_secs()
            ));
        }
        self.hits.push_back(now);
        Ok(())
    }

    /// Verbraucht jetzt einen Platz im Fenster.
    pub fn check(&mut self) -> Result<(), String> {
        self.check_at(Instant::now())
    }
}

/// Rate-Limit als Tauri-State (prozesslokal, Default = Online-Standard).
pub struct EgressRateLimitState(pub Mutex<RateLimiter>);
impl Default for EgressRateLimitState {
    fn default() -> Self {
        EgressRateLimitState(Mutex::new(RateLimiter::default_online()))
    }
}

// --- Tests (spiegeln die Jarvis-Testmatrix) -------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn req(local: bool, only_local: bool, message: &str) -> EgressRequest {
        EgressRequest {
            provider: if local { "ollama".into() } else { "anthropic".into() },
            model: "m".into(),
            local,
            testmode: false,
            only_local,
            system: "Du bist ein Assistent.".into(),
            message: message.into(),
            max_input_chars: Some(12_000),
            extra_markings: Vec::new(),
            // Lokal = eingebaut (ohne Knoten), Online = Cloud – wie bisher.
            dest_tier: if local {
                crate::classification::Tier::BundledLocal
            } else {
                crate::classification::Tier::Cloud
            },
            policy: crate::classification::RoutePolicy::strict_default(),
        }
    }

    #[test]
    fn classify_matches_whole_word_uppercase_only() {
        assert!(classify("Dieser Bericht ist VS-NfD eingestuft").contains(&"VS-NfD".to_string()));
        assert!(classify("Enthält CUI Daten").contains(&"CUI".to_string()));
        // kleingeschriebenes „geheim“ im Satz sperrt nicht
        assert!(classify("das ist geheim gemeint").is_empty());
        assert!(classify("Klassifizierung: intern").contains(&"Klassifizierung:".to_string()));
    }

    #[test]
    fn custom_markings_block_cloud_case_insensitive_and_injection_safe() {
        let extra = vec!["PROJEKT-ASGARD".to_string()];
        // Teilstring-Treffer, schreibweise-egal.
        assert!(classify_with("Betreff: projekt-asgard intern", &extra).contains(&"PROJEKT-ASGARD".to_string()));
        assert!(classify_with("nichts Besonderes", &extra).is_empty());
        // Wirkt als harte Cloud-Sperre, lokal bleibt erlaubt.
        let mut cloud = req(false, false, "Enthält PROJEKT-ASGARD Material");
        cloud.extra_markings = extra.clone();
        assert!(build_outbound(&cloud).is_err());
        let mut local = req(true, false, "Enthält PROJEKT-ASGARD Material");
        local.extra_markings = extra;
        assert!(build_outbound(&local).is_ok());
        // Regex-Sonderzeichen aus der Konfig werden NICHT als Muster gewertet (kein `.`-Joker).
        assert!(classify_with("axb", &["a.b".to_string()]).is_empty());
        assert!(classify_with("steht a.b drin", &["a.b".to_string()]).contains(&"a.b".to_string()));
    }

    #[test]
    fn marking_blocks_cloud_but_allows_local() {
        assert!(build_outbound(&req(false, false, "Analyse (VS-NfD)")).is_err());
        assert!(build_outbound(&req(true, false, "Analyse (VS-NfD)")).is_ok());
    }

    #[test]
    fn router_pins_higher_levels_to_bundled_but_lets_vs_nfd_use_a_node() {
        // Ollama auf einem lokalen Knoten (LAN/VPN).
        let mut node = req(true, false, "x");
        node.dest_tier = crate::classification::Tier::LocalNode;
        // VS-NfD darf auf den Knoten.
        node.message = "Analyse (VS-NfD)".into();
        assert!(build_outbound(&node).is_ok());
        // GEHEIM darf NICHT auf den Knoten – nur auf diesen Rechner.
        node.message = "Lage GEHEIM".into();
        assert!(build_outbound(&node).is_err());
        // Auf dem eingebauten Ollama (dieser Rechner) ist GEHEIM erlaubt.
        let mut bundled = req(true, false, "Lage GEHEIM");
        bundled.dest_tier = crate::classification::Tier::BundledLocal;
        assert!(build_outbound(&bundled).is_ok());
    }

    #[test]
    fn only_local_blocks_every_online_provider() {
        assert!(build_outbound(&req(false, true, "harmlos")).is_err());
        assert!(build_outbound(&req(true, true, "harmlos")).is_ok());
    }

    #[test]
    fn char_limit_blocks_oversized_cloud_message() {
        let big = "a".repeat(13_000);
        assert!(build_outbound(&req(false, false, &big)).is_err());
    }

    #[test]
    fn token_is_single_use() {
        let state = EgressApprovalState::default();
        let r = req(false, false, "hallo welt");
        let p = preview(&state, &r).expect("preview");
        assert!(authorize(&state, &r, &p.token, true).is_ok());
        assert!(authorize(&state, &r, &p.token, true).is_err()); // bereits verbraucht
    }

    #[test]
    fn changed_content_fails_checksum() {
        let state = EgressApprovalState::default();
        let r1 = req(false, false, "originaltext");
        let p = preview(&state, &r1).expect("preview");
        let mut r2 = req(false, false, "veränderter text");
        r2.model = r1.model.clone();
        assert!(authorize(&state, &r2, &p.token, true).is_err());
    }

    #[test]
    fn expired_token_is_rejected() {
        let state = EgressApprovalState::default();
        let r = req(false, false, "hallo");
        let p = preview(&state, &r).expect("preview");
        if let Ok(mut g) = state.0.lock() {
            if let Some(a) = g.get_mut(&p.token) {
                a.expires_at = 1; // in der Vergangenheit
            }
        }
        assert!(authorize(&state, &r, &p.token, true).is_err());
    }

    #[test]
    fn cloud_requires_cost_confirmation() {
        let state = EgressApprovalState::default();
        let r = req(false, false, "hallo");
        let p = preview(&state, &r).expect("preview");
        assert!(authorize(&state, &r, &p.token, false).is_err());
    }

    #[test]
    fn budget_limits_stop_egress() {
        let b = Budget { requests_per_month: 100, tokens_per_month: 200_000, cost_usd_per_month: 5.0 };
        assert!(check_budget(Usage { requests: 100, ..Default::default() }, b, 1).is_err());
        assert!(check_budget(Usage { tokens: 200_000, ..Default::default() }, b, 1).is_err());
        assert!(check_budget(Usage { cost_usd: 5.0, ..Default::default() }, b, 1).is_err());
        assert!(check_budget(Usage { requests: 10, tokens: 10, cost_usd: 0.1 }, b, 1).is_ok());
    }

    #[test]
    fn usage_book_enforces_request_limit() {
        let mut book = UsageBook::in_memory();
        let b = Budget::JARVIS_DEFAULT;
        assert!(book.check(b, 1).is_ok());
        for _ in 0..100 {
            book.record_request("anthropic");
        }
        assert!(book.check(b, 1).is_err()); // Anfragen-Grenze erreicht
        let (requests, _, _) = book.month_totals();
        assert_eq!(requests, 100);
    }

    #[test]
    fn usage_book_records_tokens_and_cost() {
        let mut book = UsageBook::in_memory();
        book.record_usage("openai", 10, 20, None); // ohne Kostenangabe
        book.record_usage("openai", 5, 5, Some(0.01));
        let (_, tokens, cost) = book.month_totals();
        assert_eq!(tokens, 40);
        assert!((cost - 0.01).abs() < 1e-9);
    }

    #[test]
    fn token_is_random_and_long() {
        let a = new_token().expect("token");
        let b = new_token().expect("token");
        assert_eq!(a.len(), 64); // 32 Byte als Hex
        assert_ne!(a, b);        // zwei Freigaben ergeben nicht denselben Token
    }

    #[test]
    fn budget_load_falls_back_to_default_when_missing() {
        let p = std::env::temp_dir().join("egress_budget_missing_test.json");
        let _ = fs::remove_file(&p);
        let b = Budget::load(&p);
        assert_eq!(b.requests_per_month, Budget::JARVIS_DEFAULT.requests_per_month);
        assert_eq!(b.tokens_per_month, Budget::JARVIS_DEFAULT.tokens_per_month);
    }

    #[test]
    fn budget_round_trips_through_file() {
        let p = std::env::temp_dir().join(format!("egress_budget_rt_{}.json", std::process::id()));
        let _ = fs::remove_file(&p);
        let mut book = BudgetBook::load(p.clone());
        let nb = Budget { requests_per_month: 250, tokens_per_month: 500_000, cost_usd_per_month: 12.5 };
        book.set(nb).expect("set");
        let reloaded = Budget::load(&p);
        assert_eq!(reloaded.requests_per_month, 250);
        assert_eq!(reloaded.tokens_per_month, 500_000);
        assert!((reloaded.cost_usd_per_month - 12.5).abs() < 1e-9);
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn budget_set_rejects_zero() {
        let mut book = BudgetBook::in_memory();
        assert!(book.set(Budget { requests_per_month: 0, tokens_per_month: 1, cost_usd_per_month: 1.0 }).is_err());
        assert!(book.set(Budget { requests_per_month: 1, tokens_per_month: 0, cost_usd_per_month: 1.0 }).is_err());
        assert!(book.set(Budget { requests_per_month: 1, tokens_per_month: 1, cost_usd_per_month: 0.0 }).is_err());
        // gültiges Budget wird angenommen
        assert!(book.set(Budget { requests_per_month: 10, tokens_per_month: 10, cost_usd_per_month: 1.0 }).is_ok());
    }

    #[test]
    fn year_month_matches_known_epochs() {
        assert_eq!(year_month(0), (1970, 1));
        assert_eq!(year_month(946_684_800), (2000, 1)); // 2000-01-01T00:00:00Z
        assert_eq!(year_month(951_868_800), (2000, 3)); // 2000-03-01T00:00:00Z (Schaltjahr)
    }

    #[test]
    fn rate_limiter_allows_up_to_max_then_blocks() {
        let mut rl = RateLimiter::new(3, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(rl.check_at(t0).is_ok());
        assert!(rl.check_at(t0).is_ok());
        assert!(rl.check_at(t0).is_ok());
        assert!(rl.check_at(t0).is_err()); // vierter Versand im Fenster blockiert
    }

    #[test]
    fn rate_limiter_recovers_after_window() {
        let mut rl = RateLimiter::new(2, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(rl.check_at(t0).is_ok());
        assert!(rl.check_at(t0).is_ok());
        assert!(rl.check_at(t0).is_err());
        let later = t0 + Duration::from_secs(61);
        assert!(rl.check_at(later).is_ok()); // Fenster vorbei → wieder frei
    }

    #[test]
    fn rate_limiter_zero_max_is_clamped_to_one() {
        let mut rl = RateLimiter::new(0, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(rl.check_at(t0).is_ok()); // mindestens 1 erlaubt
        assert!(rl.check_at(t0).is_err());
    }
}
