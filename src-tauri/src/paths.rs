//! Portable Pfad-Platzhalter, damit gespeicherte Orte geräteunabhängig sind.
//!
//! AEGIS läuft auf mehreren Geräten (PC, Server, Mini, Notebook) mit
//! unterschiedlichen Benutzer- und Laufwerkspfaden. Ein in der zentralen DB
//! gespeicherter Ort wie `{DOCUMENTS}\AEGIS\Wissen` wird auf jedem Gerät zu
//! dessen echtem Dokumente-Ordner **aufgelöst** (`expand`); umgekehrt wird ein
//! absoluter Pfad beim Speichern auf den passenden Platzhalter **zurückgeführt**
//! (`collapse`, längster Treffer gewinnt). So bleibt dieselbe `aegis.db` über
//! alle Geräte hinweg portabel.
//!
//! Bewusst reine Datenstruktur ohne Tauri-Abhängigkeit: die echten Ordner liefert
//! der Aufrufer (in Produktion aus `app.path()`), damit das Modul testbar bleibt.

use std::path::PathBuf;

/// Reihenfolge, in der Platzhalter der UI angeboten werden. Die zugehörigen
/// Ordner liefert der Aufrufer gerätespezifisch über [`Places::with`].
pub const TOKENS: [&str; 5] = ["DATA", "HOME", "DOCUMENTS", "DOWNLOADS", "DESKTOP"];

/// Bekannte Platzhalter mit ihrem echten Zielordner auf diesem Gerät.
#[derive(Default, Clone)]
pub struct Places {
    /// (TOKEN ohne Klammern, echter Ordner) – in Anbiet-Reihenfolge.
    dirs: Vec<(String, PathBuf)>,
}

fn is_sep(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

/// Entfernt abschließende Schrägstriche (beide Richtungen) für den Präfixvergleich.
fn trim_trailing_sep(s: &str) -> &str {
    s.trim_end_matches(|c| c == '/' || c == '\\')
}

impl Places {
    pub fn new() -> Self {
        Self { dirs: Vec::new() }
    }

    /// Fügt einen Platzhalter hinzu, sofern ein nicht-leerer Ordner vorliegt.
    pub fn with(mut self, token: &str, dir: Option<PathBuf>) -> Self {
        if let Some(d) = dir {
            if !d.as_os_str().is_empty() {
                self.dirs.push((token.to_string(), d));
            }
        }
        self
    }

    /// Ersetzt jedes bekannte `{TOKEN}` durch den echten Ordner dieses Geräts.
    /// Unbekannte `{…}` bleiben unverändert (fail-safe, kein Absturz).
    pub fn expand(&self, raw: &str) -> String {
        let mut out = raw.to_string();
        for (token, dir) in &self.dirs {
            let needle = format!("{{{token}}}");
            if out.contains(&needle) {
                out = out.replace(&needle, &dir.to_string_lossy());
            }
        }
        out
    }

    /// Führt einen absoluten Pfad auf den längsten passenden Platzhalter zurück.
    /// Enthält der Pfad bereits einen Platzhalter oder passt keiner, bleibt er wie er ist.
    pub fn collapse(&self, abs: &str) -> String {
        if abs.contains('{') {
            return abs.to_string();
        }
        let mut best: Option<(usize, &str, usize)> = None; // (Ordnerlänge, TOKEN, Präfixlänge)
        for (token, dir) in &self.dirs {
            let base = trim_trailing_sep(&dir.to_string_lossy()).to_string();
            if base.is_empty() || abs.len() < base.len() || !abs.is_char_boundary(base.len()) {
                continue;
            }
            // Case-insensitiver Präfixvergleich (Windows-Dateisystem) an einer
            // Pfadgrenze: nur vollständige Pfadsegmente zählen als Treffer.
            if !abs[..base.len()].eq_ignore_ascii_case(&base) {
                continue;
            }
            let rest = abs.as_bytes().get(base.len());
            let on_boundary = rest.map(|b| is_sep(*b)).unwrap_or(true);
            if !on_boundary {
                continue;
            }
            if best.map(|(len, _, _)| base.len() > len).unwrap_or(true) {
                best = Some((base.len(), token, base.len()));
            }
        }
        match best {
            Some((_, token, prefix_len)) => format!("{{{token}}}{}", &abs[prefix_len..]),
            None => abs.to_string(),
        }
    }

    /// Für die UI: bekannte Platzhalter mit ihrem echten Zielordner (Anbiet-Reihenfolge).
    pub fn known(&self) -> Vec<(String, String)> {
        self.dirs
            .iter()
            .map(|(t, d)| (t.clone(), d.to_string_lossy().to_string()))
            .collect()
    }

    /// Der Ordner eines Tokens als String, falls dieses Gerät ihn kennt.
    pub fn dir_of(&self, token: &str) -> Option<String> {
        self.dirs
            .iter()
            .find(|(t, _)| t == token)
            .map(|(_, d)| d.to_string_lossy().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Places {
        Places::new()
            .with("DATA", Some(PathBuf::from(r"C:\Users\danie\AppData\Roaming\aegis")))
            .with("HOME", Some(PathBuf::from(r"C:\Users\danie")))
            .with("DOCUMENTS", Some(PathBuf::from(r"C:\Users\danie\Documents")))
    }

    #[test]
    fn expand_replaces_known_tokens_and_keeps_unknown() {
        let p = sample();
        assert_eq!(p.expand(r"{DOCUMENTS}\AEGIS\Wissen"), r"C:\Users\danie\Documents\AEGIS\Wissen");
        assert_eq!(p.expand("{DATA}"), r"C:\Users\danie\AppData\Roaming\aegis");
        // Unbekannter Platzhalter bleibt unangetastet.
        assert_eq!(p.expand(r"{NAS}\Freigabe"), r"{NAS}\Freigabe");
        // Pfad ohne Platzhalter unverändert.
        assert_eq!(p.expand(r"\\Server\Freigabe"), r"\\Server\Freigabe");
    }

    #[test]
    fn collapse_picks_longest_matching_placeholder() {
        let p = sample();
        // Unter Documents → DOCUMENTS (länger als HOME), obwohl HOME auch Präfix wäre.
        assert_eq!(p.collapse(r"C:\Users\danie\Documents\AEGIS"), r"{DOCUMENTS}\AEGIS");
        // Direkt im Home, aber nicht in Documents → HOME.
        assert_eq!(p.collapse(r"C:\Users\danie\Bilder"), r"{HOME}\Bilder");
        // Groß-/Kleinschreibung egal (Windows).
        assert_eq!(p.collapse(r"c:\users\danie\documents\x"), r"{DOCUMENTS}\x");
        // Exakter Ordner ohne Rest.
        assert_eq!(p.collapse(r"C:\Users\danie\Documents"), "{DOCUMENTS}");
    }

    #[test]
    fn collapse_leaves_unmatched_and_already_portable_paths() {
        let p = sample();
        assert_eq!(p.collapse(r"D:\Projekte\x"), r"D:\Projekte\x");
        assert_eq!(p.collapse(r"\\Server\Freigabe"), r"\\Server\Freigabe");
        // Schon portabel → nicht erneut anfassen.
        assert_eq!(p.collapse(r"{DOCUMENTS}\AEGIS"), r"{DOCUMENTS}\AEGIS");
    }

    #[test]
    fn collapse_respects_segment_boundary() {
        let p = sample();
        // "Documents-Archiv" darf NICHT als Treffer von "Documents" gelten.
        assert_eq!(
            p.collapse(r"C:\Users\danie\Documents-Archiv\x"),
            r"{HOME}\Documents-Archiv\x"
        );
    }

    #[test]
    fn roundtrip_collapse_then_expand() {
        let p = sample();
        let abs = r"C:\Users\danie\Documents\AEGIS\Wissen";
        assert_eq!(p.expand(&p.collapse(abs)), abs);
    }
}
