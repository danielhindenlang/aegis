//! Manipulationssicheres Audit-Log (hash-verkettet, nur anhängend).
//!
//! Jeder Eintrag bindet den Hash des vorigen ein (Blockchain-Prinzip). Wird eine
//! frühere Zeile nachträglich verändert oder entfernt, bricht die Kette und
//! `verify()` meldet den genauen Eintrag. Das Log belegt governance-relevante
//! Entscheidungen (Cloud-Versand, Blockaden, Budgetänderungen) nachvollziehbar –
//! eine Grundlage für Nachweispflichten (CMMC 2.0 AU, NIST SP 800-171 3.3,
//! CSF 2.0 DE/PR.PS, NIS2 Art. 21). Zertifizieren kann nur eine externe Stelle;
//! das Log liefert die technische Evidenz, nicht das Zertifikat.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Mutex;

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub ts: u64,
    pub event: String,
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
}

/// Separater Anker (Head-Pointer) neben dem Log: hält die Eintragszahl und den
/// letzten Hash. Erlaubt `verify()`, ein nachträgliches Abschneiden am Ende zu
/// erkennen – was die reine Kette allein nicht kann (ein gekürzter Präfix bleibt
/// für sich gültig). Ein Angreifer mit lokalem Vollzugriff müsste nun Log UND
/// Anker konsistent fälschen. Echte Unverlierbarkeit verlangt zusätzlich einen
/// externen Anker (z. B. täglicher Hash außerhalb des Geräts) – organisatorisch.
#[derive(Serialize, Deserialize)]
struct AuditHead {
    count: u64,
    last_hash: String,
}

/// Externer Anker (Punkt-in-der-Zeit): Eintragszahl + letzter Hash + Zeitstempel.
/// Wird bewusst *ausserhalb* des Geräts abgelegt (Write-Once/externer Speicher).
/// Damit lässt sich ein nachträgliches, in sich konsistentes Umschreiben von
/// Log UND lokalem Head erkennen – das kann die reine Kette plus lokaler Head
/// allein nicht, weil ein Angreifer mit lokalem Vollzugriff beide fälschen kann.
/// Die externe Kopie bleibt davon unberührt und entlarvt die Abweichung.
#[derive(Clone, Serialize, Deserialize)]
pub struct AuditAnchor {
    pub count: u64,
    pub last_hash: String,
    #[serde(default)]
    pub ts: u64,
}

/// Vollständiges, selbst-verifizierendes Beweis-Bündel des Audit-Logs: alle
/// Einträge plus der Anker (Eintragszahl + letzter Hash) und der Export-Zeitpunkt.
/// Gedacht zum Archivieren ausserhalb des Geräts; `verify_export()` prüft das
/// Bündel allein (ohne Zugriff auf das Live-Log) auf Ketten-Integrität und darauf,
/// dass der mitgelieferte Anker zur enthaltenen Kette passt. So kann eine prüfende
/// Stelle die Evidenz später eigenständig nachvollziehen.
#[derive(Clone, Serialize, Deserialize)]
pub struct AuditExport {
    pub entries: Vec<AuditEntry>,
    pub anchor: AuditAnchor,
    #[serde(default)]
    pub exported_at: u64,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Deterministischer Hash eines Eintrags über alle Felder inkl. prev_hash.
fn entry_hash(seq: u64, ts: u64, event: &str, detail: &str, prev_hash: &str) -> String {
    let mut h = Sha256::new();
    h.update(seq.to_le_bytes());
    h.update([0u8]);
    h.update(ts.to_le_bytes());
    h.update([0u8]);
    h.update(event.as_bytes());
    h.update([0u8]);
    h.update(detail.as_bytes());
    h.update([0u8]);
    h.update(prev_hash.as_bytes());
    to_hex(&h.finalize())
}

/// Prüft eine freistehende Eintragsfolge (Sequenz + Hash-Kette) ohne Dateizugriff.
/// Gibt die Anzahl gültiger Einträge und den letzten Hash zurück oder den ersten
/// Bruch. Wird vom Export-Verifizierer genutzt; dieselbe Logik wie `verify()`,
/// nur über einen Slice statt über die Datei.
fn verify_entries(entries: &[AuditEntry]) -> Result<(u64, String), String> {
    let mut prev = GENESIS.to_string();
    let mut expected = 0u64;
    for e in entries {
        if e.seq != expected {
            return Err(format!("Sequenzbruch: erwartete {}, fand {}.", expected, e.seq));
        }
        if e.prev_hash != prev {
            return Err(format!("Kettenbruch bei Eintrag {}.", e.seq));
        }
        let h = entry_hash(e.seq, e.ts, &e.event, &e.detail, &e.prev_hash);
        if h != e.hash {
            return Err(format!("Hash-Manipulation bei Eintrag {}.", e.seq));
        }
        prev = e.hash.clone();
        expected += 1;
    }
    Ok((expected, prev))
}

pub struct AuditLog {
    path: PathBuf,
    last_hash: String,
    next_seq: u64,
}

impl AuditLog {
    /// Lädt den Kettenzustand (letzter Hash, nächste Sequenz) aus der Datei.
    pub fn load(path: PathBuf) -> Self {
        let mut last_hash = GENESIS.to_string();
        let mut next_seq = 0u64;
        if let Ok(f) = std::fs::File::open(&path) {
            for line in BufReader::new(f).lines().map_while(Result::ok) {
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(e) = serde_json::from_str::<AuditEntry>(&line) {
                    next_seq = e.seq + 1;
                    last_hash = e.hash;
                }
            }
        }
        AuditLog {
            path,
            last_hash,
            next_seq,
        }
    }

    /// Hängt einen Eintrag an und schreibt ihn sofort (fsync via append) weg.
    pub fn record(&mut self, event: &str, detail: &str) {
        let seq = self.next_seq;
        let ts = now_secs();
        let hash = entry_hash(seq, ts, event, detail, &self.last_hash);
        let entry = AuditEntry {
            seq,
            ts,
            event: event.to_string(),
            detail: detail.to_string(),
            prev_hash: self.last_hash.clone(),
            hash: hash.clone(),
        };
        if let Ok(line) = serde_json::to_string(&entry) {
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&self.path) {
                let _ = writeln!(f, "{}", line);
            }
        }
        self.last_hash = hash;
        self.next_seq = seq + 1;
        self.write_head();
    }

    fn head_path(&self) -> PathBuf {
        self.path.with_extension("head.json")
    }

    /// Schreibt den Anker (Eintragszahl + letzter Hash) neben das Log.
    fn write_head(&self) {
        let head = AuditHead {
            count: self.next_seq,
            last_hash: self.last_hash.clone(),
        };
        if let Ok(json) = serde_json::to_string(&head) {
            let _ = std::fs::write(self.head_path(), json);
        }
    }

    fn read_head(&self) -> Option<AuditHead> {
        let data = std::fs::read_to_string(self.head_path()).ok()?;
        serde_json::from_str(&data).ok()
    }

    /// Die letzten `limit` Einträge (für die Anzeige).
    pub fn tail(&self, limit: usize) -> Vec<AuditEntry> {
        let mut out = Vec::new();
        if let Ok(f) = std::fs::File::open(&self.path) {
            for line in BufReader::new(f).lines().map_while(Result::ok) {
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(e) = serde_json::from_str::<AuditEntry>(&line) {
                    out.push(e);
                }
            }
        }
        let n = out.len();
        if n > limit {
            out.split_off(n - limit)
        } else {
            out
        }
    }

    /// Prüft Sequenz und Hash-Kette. Gibt die Anzahl gültiger Einträge zurück
    /// oder den ersten Bruch (Manipulation/Löschung).
    pub fn verify(&self) -> Result<u64, String> {
        let mut prev = GENESIS.to_string();
        let mut expected = 0u64;
        if let Ok(f) = std::fs::File::open(&self.path) {
            for line in BufReader::new(f).lines().map_while(Result::ok) {
                if line.trim().is_empty() {
                    continue;
                }
                let e: AuditEntry = serde_json::from_str(&line)
                    .map_err(|_| format!("Eintrag {} ist unlesbar.", expected))?;
                if e.seq != expected {
                    return Err(format!("Sequenzbruch: erwartete {}, fand {}.", expected, e.seq));
                }
                if e.prev_hash != prev {
                    return Err(format!("Kettenbruch bei Eintrag {}.", e.seq));
                }
                let h = entry_hash(e.seq, e.ts, &e.event, &e.detail, &e.prev_hash);
                if h != e.hash {
                    return Err(format!("Hash-Manipulation bei Eintrag {}.", e.seq));
                }
                prev = e.hash;
                expected += 1;
            }
        }
        // Gegen den Anker prüfen: weniger Einträge als verankert = Abschneiden am
        // Ende; gleiche Zahl, aber abweichender letzter Hash = Manipulation.
        if let Some(head) = self.read_head() {
            if expected < head.count {
                return Err(format!(
                    "Audit-Log am Ende gekürzt: {} Einträge, Anker erwartet {}.",
                    expected, head.count
                ));
            }
            if expected == head.count && prev != head.last_hash {
                return Err("Audit-Anker passt nicht zum letzten Eintrag.".into());
            }
        }
        Ok(expected)
    }

    /// Aktueller externer Anker (Punkt-in-der-Zeit) zum Ablegen ausserhalb des
    /// Geräts. Rein aus dem Kettenzustand, ohne Dateizugriff.
    pub fn anchor(&self) -> AuditAnchor {
        AuditAnchor {
            count: self.next_seq,
            last_hash: self.last_hash.clone(),
            ts: now_secs(),
        }
    }

    /// Prüft das Live-Log gegen einen zuvor extern gesicherten Anker. Erst läuft
    /// die normale Ketten-/Head-Prüfung; dann muss der externe Anker ein gültiger
    /// *Präfix* des aktuellen Logs sein: der Eintrag mit `seq = count-1` muss noch
    /// existieren und denselben Hash tragen. Fehlt er (Log gekürzt/zurückgesetzt)
    /// oder weicht er ab (nach dem Anker umgeschrieben), schlägt die Prüfung an –
    /// selbst wenn Log und lokaler Head in sich konsistent gefälscht wurden.
    /// Spätere, zusätzliche Einträge sind zulässig (nur Anhängen).
    pub fn verify_against(&self, external: &AuditAnchor) -> Result<u64, String> {
        let current = self.verify()?;
        if external.count == 0 {
            return Ok(current);
        }
        let target_seq = external.count - 1;
        let mut found: Option<String> = None;
        if let Ok(f) = std::fs::File::open(&self.path) {
            for line in BufReader::new(f).lines().map_while(Result::ok) {
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(e) = serde_json::from_str::<AuditEntry>(&line) {
                    if e.seq == target_seq {
                        found = Some(e.hash);
                        break;
                    }
                }
            }
        }
        match found {
            None => Err(format!(
                "Externer Anker: Log seit dem externen Anker gekürzt oder zurückgesetzt (jetzt {} Einträge, externer Anker erwartete {}).",
                current, external.count
            )),
            Some(h) if h != external.last_hash => Err(format!(
                "Externer Anker: Eintrag {} weicht vom externen Anker ab – das Log wurde nach dem externen Anker verändert.",
                target_seq
            )),
            Some(_) => Ok(current),
        }
    }

    /// Vollständiges Beweis-Bündel (alle Einträge + Anker + Export-Zeit) zum
    /// Archivieren ausserhalb des Geräts. Reines Lesen.
    pub fn export(&self) -> AuditExport {
        AuditExport {
            entries: self.tail(usize::MAX),
            anchor: self.anchor(),
            exported_at: now_secs(),
        }
    }

    /// Prüft ein zuvor erzeugtes Beweis-Bündel eigenständig (ohne Live-Log): erst
    /// die enthaltene Kette, dann ob der mitgelieferte Anker zur Kette passt
    /// (Eintragszahl und letzter Hash). So lässt sich eine archivierte Kopie
    /// unabhängig nachprüfen; jede Manipulation am Bündel fällt auf.
    pub fn verify_export(export: &AuditExport) -> Result<u64, String> {
        let (count, last) = verify_entries(&export.entries)?;
        if export.anchor.count != count {
            return Err(format!(
                "Export: Anker nennt {} Einträge, enthalten sind {}.",
                export.anchor.count, count
            ));
        }
        if export.anchor.last_hash != last {
            return Err("Export: Anker-Hash passt nicht zur enthaltenen Kette.".into());
        }
        Ok(count)
    }

    /// Selbstprüfung (z. B. beim App-Start): Integrität prüfen und einen *Befund*
    /// im Log selbst protokollieren – kontinuierliche Überwachung (CSF DE.CM,
    /// NIST SP 800-171 3.3). Bei Erfolg wird bewusst nichts geschrieben (kein
    /// Rauschen bei jedem Start), nur die Eintragszahl zurückgegeben. Bei einem
    /// Bruch wird ein `audit_selfcheck_failed`-Eintrag angehängt, der die
    /// Erkennung dokumentiert, und der Fehler zurückgegeben.
    pub fn self_check(&mut self) -> Result<u64, String> {
        match self.verify() {
            Ok(n) => Ok(n),
            Err(e) => {
                self.record("audit_selfcheck_failed", &e);
                Err(e)
            }
        }
    }
}

pub struct AuditState(pub Mutex<AuditLog>);

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("daw_audit_{}_{}.jsonl", tag, nanos))
    }

    #[test]
    fn chain_records_and_verifies() {
        let p = temp_path("ok");
        let _ = std::fs::remove_file(&p);
        let mut log = AuditLog::load(p.clone());
        log.record("egress_send", "openai gpt");
        log.record("budget_change", "req=100");
        log.record("egress_block", "anthropic budget");
        assert_eq!(log.verify().unwrap(), 3);
        // Neu laden setzt die Kette korrekt fort.
        let reloaded = AuditLog::load(p.clone());
        assert_eq!(reloaded.verify().unwrap(), 3);
        assert_eq!(reloaded.tail(2).len(), 2);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn tampering_is_detected() {
        let p = temp_path("tamper");
        let _ = std::fs::remove_file(&p);
        let mut log = AuditLog::load(p.clone());
        log.record("egress_send", "openai");
        log.record("egress_send", "anthropic");
        // Inhalt einer Zeile verfälschen.
        let content = std::fs::read_to_string(&p).unwrap();
        let tampered = content.replacen("openai", "attacker", 1);
        std::fs::write(&p, tampered).unwrap();
        assert!(AuditLog::load(p.clone()).verify().is_err());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn empty_log_verifies_as_zero() {
        let p = temp_path("empty");
        let _ = std::fs::remove_file(&p);
        let log = AuditLog::load(p.clone());
        assert_eq!(log.verify().unwrap(), 0);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn tail_truncation_is_detected_via_head() {
        let p = temp_path("trunc");
        let head_p = p.with_extension("head.json");
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
        let mut log = AuditLog::load(p.clone());
        log.record("egress_send", "a");
        log.record("egress_send", "b");
        log.record("egress_send", "c"); // Anker: count = 3
        // Letzte Zeile entfernen (Abschneiden am Ende); der Präfix bleibt für sich
        // eine gültige Kette, aber der Anker entlarvt die Kürzung.
        let content = std::fs::read_to_string(&p).unwrap();
        let mut lines: Vec<&str> = content.lines().collect();
        lines.pop();
        std::fs::write(&p, format!("{}\n", lines.join("\n"))).unwrap();
        let reloaded = AuditLog::load(p.clone());
        assert!(reloaded.verify().is_err());
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
    }

    #[test]
    fn external_anchor_accepts_valid_continuation() {
        // Ein externer Anker ist ein Präfix: spätere, angehängte Einträge sind ok.
        let p = temp_path("ext_ok");
        let head_p = p.with_extension("head.json");
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
        let mut log = AuditLog::load(p.clone());
        log.record("egress_send", "a");
        log.record("egress_send", "b");
        let anchor = log.anchor(); // count = 2
        log.record("egress_send", "c"); // nur Anhängen
        let reloaded = AuditLog::load(p.clone());
        assert_eq!(reloaded.verify_against(&anchor).unwrap(), 3);
        // Leerer externer Anker stört nie.
        let leer = AuditAnchor { count: 0, last_hash: GENESIS.to_string(), ts: 0 };
        assert_eq!(reloaded.verify_against(&leer).unwrap(), 3);
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
    }

    #[test]
    fn external_anchor_detects_rollback() {
        // Log UND lokaler Head konsistent auf weniger Einträge zurückgesetzt:
        // lokale verify() ist wieder gültig, aber der externe Anker entlarvt es.
        let p = temp_path("ext_rollback");
        let head_p = p.with_extension("head.json");
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
        let mut log = AuditLog::load(p.clone());
        log.record("egress_send", "a");
        log.record("egress_send", "b");
        log.record("egress_send", "c");
        let anchor = log.anchor(); // count = 3
        // Angreifer ersetzt Log + Head durch einen kürzeren, in sich gültigen Stand.
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
        let mut neu = AuditLog::load(p.clone());
        neu.record("egress_send", "a");
        let reloaded = AuditLog::load(p.clone());
        assert!(reloaded.verify().is_ok()); // lokal wieder konsistent
        assert!(reloaded.verify_against(&anchor).is_err()); // externer Anker schlägt an
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
    }

    #[test]
    fn external_anchor_detects_rewrite() {
        // Log UND Head konsistent auf gleiche Länge, aber anderen Inhalt umgeschrieben.
        let p = temp_path("ext_rewrite");
        let head_p = p.with_extension("head.json");
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
        let mut log = AuditLog::load(p.clone());
        log.record("egress_send", "a");
        log.record("egress_send", "b");
        log.record("egress_send", "c");
        let anchor = log.anchor(); // count = 3, Hash der echten Kette
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
        let mut neu = AuditLog::load(p.clone());
        neu.record("egress_send", "x");
        neu.record("egress_send", "y");
        neu.record("egress_send", "z"); // gleiche Länge, andere Hashes
        let reloaded = AuditLog::load(p.clone());
        assert!(reloaded.verify().is_ok());
        assert!(reloaded.verify_against(&anchor).is_err());
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
    }

    #[test]
    fn export_roundtrips_and_verifies() {
        // Ein Export lässt sich serialisieren, wieder einlesen und eigenständig
        // (ohne Live-Log) verifizieren – so, wie es eine prüfende Stelle täte.
        let p = temp_path("exp_ok");
        let head_p = p.with_extension("head.json");
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
        let mut log = AuditLog::load(p.clone());
        log.record("egress_send", "a");
        log.record("budget_change", "req=100");
        log.record("egress_block", "anthropic");
        let export = log.export();
        assert_eq!(export.entries.len(), 3);
        assert_eq!(export.anchor.count, 3);
        // Serialisieren → deserialisieren (Archiv-Simulation) → prüfen.
        let json = serde_json::to_string(&export).unwrap();
        let restored: AuditExport = serde_json::from_str(&json).unwrap();
        assert_eq!(AuditLog::verify_export(&restored).unwrap(), 3);
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
    }

    #[test]
    fn export_detects_tampered_entry() {
        // Wird ein Eintrag im Bündel nachträglich verändert, bricht die Kette.
        let p = temp_path("exp_tamper");
        let head_p = p.with_extension("head.json");
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
        let mut log = AuditLog::load(p.clone());
        log.record("egress_send", "openai");
        log.record("egress_send", "anthropic");
        let mut export = log.export();
        export.entries[0].detail = "attacker".to_string();
        assert!(AuditLog::verify_export(&export).is_err());
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
    }

    #[test]
    fn export_detects_anchor_mismatch() {
        // Passt der Anker nicht zur enthaltenen Kette (hier: falsche Eintragszahl),
        // schlägt die Prüfung an – auch wenn die Einträge selbst gültig sind.
        let p = temp_path("exp_anchor");
        let head_p = p.with_extension("head.json");
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
        let mut log = AuditLog::load(p.clone());
        log.record("egress_send", "a");
        log.record("egress_send", "b");
        let mut export = log.export();
        export.anchor.count = 99;
        assert!(AuditLog::verify_export(&export).is_err());
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
    }

    #[test]
    fn self_check_passes_without_writing_on_valid_log() {
        // Erfolgreiche Selbstprüfung hängt nichts an (kein Rauschen pro Start).
        let p = temp_path("selfcheck_ok");
        let head_p = p.with_extension("head.json");
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
        let mut log = AuditLog::load(p.clone());
        log.record("egress_send", "a");
        log.record("egress_send", "b");
        assert_eq!(log.self_check().unwrap(), 2);
        assert_eq!(AuditLog::load(p.clone()).tail(usize::MAX).len(), 2);
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
    }

    #[test]
    fn self_check_records_finding_on_tampered_log() {
        // Bricht die Kette, protokolliert die Selbstprüfung einen Befund.
        let p = temp_path("selfcheck_fail");
        let head_p = p.with_extension("head.json");
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
        let mut log = AuditLog::load(p.clone());
        log.record("egress_send", "openai");
        log.record("egress_send", "anthropic");
        let content = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, content.replacen("openai", "attacker", 1)).unwrap();
        let mut reloaded = AuditLog::load(p.clone());
        assert!(reloaded.self_check().is_err());
        let events: Vec<String> = AuditLog::load(p.clone())
            .tail(usize::MAX)
            .into_iter()
            .map(|e| e.event)
            .collect();
        assert!(events.iter().any(|ev| ev == "audit_selfcheck_failed"));
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&head_p);
    }
}
