//! Klassifikations-bewusster Egress-Router.
//!
//! Das Egress-Gate ([`crate::egress_governance`]) erkennt Kennzeichnungen im Text.
//! Dieses Modul macht daraus eine **Einstufung** ([`Level`]) und entscheidet je
//! **Zielart** ([`Tier`]), ob der Inhalt dorthin darf ([`RoutePolicy::evaluate`]).
//!
//! Leitgedanke (fail-closed, nicht aufweichbar): **Eingestuftes verlässt nie die
//! Cloud-Grenze.** Höhere Stufen werden zusätzlich an den Rechner gebunden:
//! - **Offen** → darf überall hin (auch Online-Anbieter).
//! - **Eingestuft (VS-NfD / RESTRICTED / CUI / Exportkontrolle)** → höchstens ein
//!   **lokaler Knoten** im eigenen Netz (LAN/VPN); nie Online. Per Richtlinie auch
//!   auf „nur dieser Rechner" verschärfbar.
//! - **Vertraulich / Geheim (und alles Unbekannte)** → **nur dieser Rechner**
//!   (eingebautes Ollama); verlässt die Maschine nicht einmal ins eigene Netz.
//!
//! Reine, Tauri-freie Logik (nur `crate::db` zum Lesen einer Einstellung), damit
//! sie vollständig testbar bleibt.

use serde::Serialize;

/// Einstufung des Inhalts. Höherer Rang = restriktiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Level {
    /// Keine Kennzeichnung gefunden.
    Open,
    /// VS-NfD, RESTRICTED, CUI, Exportkontrolle, generische Einstufungsmarker.
    Restricted,
    /// VS-VERTRAULICH, VERTRAULICH, CONFIDENTIAL.
    Confidential,
    /// GEHEIM/STRENG GEHEIM, SECRET/TOP SECRET, NOFORN – und alles Unbekannte.
    Secret,
}

impl Level {
    fn rank(self) -> u8 {
        match self {
            Level::Open => 0,
            Level::Restricted => 1,
            Level::Confidential => 2,
            Level::Secret => 3,
        }
    }

    /// Kurzbezeichnung für Oberfläche und Audit.
    pub fn label(self) -> &'static str {
        match self {
            Level::Open => "Offen",
            Level::Restricted => "Eingestuft (VS-NfD-Stufe)",
            Level::Confidential => "Vertraulich",
            Level::Secret => "Geheim",
        }
    }
}

/// Zielart eines Versands, nach Datenabfluss geordnet. Höherer Rang = weiter weg.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Tier {
    /// Eingebautes Ollama (127.0.0.1) – verlässt den Rechner nicht.
    BundledLocal,
    /// Lokaler Knoten im eigenen Netz (LAN/VPN) – bleibt on-prem, geht aber über Netz.
    LocalNode,
    /// Online-Anbieter (OpenAI/Anthropic/…) – verlässt das eigene Netz.
    Cloud,
}

impl Tier {
    fn rank(self) -> u8 {
        match self {
            Tier::BundledLocal => 0,
            Tier::LocalNode => 1,
            Tier::Cloud => 2,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Tier::BundledLocal => "nur dieser Rechner",
            Tier::LocalNode => "lokaler Knoten (LAN/VPN)",
            Tier::Cloud => "Online-Anbieter",
        }
    }

    /// Ziel eines Online-Anbieters.
    pub fn for_cloud() -> Tier {
        Tier::Cloud
    }

    /// Ziel bei lokalem Anbieter, konservativ aus der Konfiguration bestimmt: Sind
    /// Knoten hinterlegt, könnte der Versand ins Netz gehen (fail-closed: `LocalNode`).
    pub fn for_local_worstcase(has_remote_nodes: bool) -> Tier {
        if has_remote_nodes {
            Tier::LocalNode
        } else {
            Tier::BundledLocal
        }
    }

    /// Ziel bei lokalem Anbieter, präzise aus dem tatsächlich gewählten Endpunkt.
    pub fn for_local_resolved(is_bundled_loopback: bool) -> Tier {
        if is_bundled_loopback {
            Tier::BundledLocal
        } else {
            Tier::LocalNode
        }
    }
}

/// Höchste erlaubte Zielart je Einstufung. Nur die Stufe „Eingestuft" ist (zwischen
/// „nur dieser Rechner" und „lokaler Knoten") konfigurierbar; Offen darf immer in die
/// Cloud, Vertraulich/Geheim nie über den Rechner hinaus – das ist nicht aufweichbar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutePolicy {
    restricted_max: Tier,
}

impl Default for RoutePolicy {
    fn default() -> Self {
        RoutePolicy { restricted_max: Tier::LocalNode }
    }
}

impl RoutePolicy {
    /// Sicherer Standard: Eingestuftes darf auf einen lokalen Knoten, nie online.
    pub fn strict_default() -> Self {
        RoutePolicy::default()
    }

    /// Aus der Einstellung `classif.restricted_max` ∈ {`bundled`, `node`} (Standard
    /// `node`). Jeder andere/fehlende Wert ergibt den Standard. Die Einstellung kann
    /// „Eingestuft" nur auf „nur dieser Rechner" **verschärfen**, nie online erlauben.
    pub fn from_setting(value: Option<&str>) -> Self {
        let restricted_max = match value.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("bundled") => Tier::BundledLocal,
            _ => Tier::LocalNode,
        };
        RoutePolicy { restricted_max }
    }

    /// Liest die Richtlinie aus der zentralen DB.
    pub fn load(conn: &rusqlite::Connection) -> Self {
        Self::from_setting(crate::db::get_setting(conn, "classif.restricted_max").as_deref())
    }

    /// Höchste erlaubte Zielart für eine Einstufung.
    pub fn max_tier(&self, level: Level) -> Tier {
        match level {
            Level::Open => Tier::Cloud,
            Level::Restricted => self.restricted_max,
            Level::Confidential | Level::Secret => Tier::BundledLocal,
        }
    }

    /// Entscheidet, ob `tier` für `level` erlaubt ist, mit Begründung für UI/Audit.
    pub fn evaluate(&self, level: Level, tier: Tier) -> RouteDecision {
        let max_tier = self.max_tier(level);
        let allowed = tier.rank() <= max_tier.rank();
        let reason = if allowed {
            format!("Einstufung {}: zulässig bis \u{201e}{}\u{201c}.", level.label(), max_tier.label())
        } else {
            format!(
                "Gesperrt: Einstufung {} darf höchstens \u{201e}{}\u{201c} erreichen \u{2013} Ziel wäre \u{201e}{}\u{201c}. Bleibt auf diesem Rechner.",
                level.label(),
                max_tier.label(),
                tier.label()
            )
        };
        RouteDecision { level, tier, max_tier, allowed, reason }
    }
}

/// Ergebnis der Routing-Entscheidung.
#[derive(Debug, Clone, Serialize)]
pub struct RouteDecision {
    pub level: Level,
    pub tier: Tier,
    pub max_tier: Tier,
    pub allowed: bool,
    pub reason: String,
}

/// Normalisiert eine Marke für den Vergleich: Grossschreibung, getrimmt, innere
/// Leerräume zu einem Leerzeichen zusammengezogen.
fn norm(mark: &str) -> String {
    mark.split_whitespace().collect::<Vec<_>>().join(" ").to_uppercase()
}

/// Einstufung einer einzelnen erkannten Kennzeichnung. Unbekanntes ist fail-closed
/// `Secret` (im Zweifel am stärksten einschränken).
fn level_of_one(mark: &str) -> Level {
    match norm(mark).as_str() {
        "STRENG GEHEIM" | "GEHEIM" | "TOP SECRET" | "SECRET" | "NOFORN" | "NATO SECRET" => {
            Level::Secret
        }
        "VS-VERTRAULICH" | "VERTRAULICH" | "CONFIDENTIAL" | "NATO CONFIDENTIAL" => {
            Level::Confidential
        }
        "RESTRICTED" | "NATO RESTRICTED" | "CUI" | "CONTROLLED UNCLASSIFIED INFORMATION"
        | "VS-NFD" | "VS - NUR FÜR DEN DIENSTGEBRAUCH" | "NUR FÜR DEN DIENSTGEBRAUCH"
        | "VERSCHLUSSSACHE" | "VERSCHLUSSSACHE." | "VERSCHLUßSACHE" | "ITAR"
        | "EXPORT CONTROLLED" | "EXPORTKONTROLLIERT" | "KLASSIFIZIERUNG:" | "CLASSIFICATION:"
        | "GEHEIMHALTUNGSGRAD" => Level::Restricted,
        _ => Level::Secret,
    }
}

/// Höchste Einstufung über alle erkannten Kennzeichnungen; leer ⇒ [`Level::Open`].
pub fn level_of(markings: &[String]) -> Level {
    markings
        .iter()
        .map(|m| level_of_one(m))
        .max_by_key(|l| l.rank())
        .unwrap_or(Level::Open)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_is_highest_marking_and_unknown_is_secret() {
        assert_eq!(level_of(&[]), Level::Open);
        assert_eq!(level_of(&["VS-NfD".into()]), Level::Restricted);
        assert_eq!(level_of(&["CUI".into()]), Level::Restricted);
        assert_eq!(level_of(&["VERTRAULICH".into()]), Level::Confidential);
        assert_eq!(level_of(&["GEHEIM".into()]), Level::Secret);
        // Höchste gewinnt.
        assert_eq!(level_of(&["VS-NfD".into(), "GEHEIM".into()]), Level::Secret);
        // Kundeneigene/unbekannte Marke ⇒ fail-closed Secret.
        assert_eq!(level_of(&["PROJEKT-ASGARD".into()]), Level::Secret);
        // Schreibweise/Leerraum egal.
        assert_eq!(level_of(&["  vs-nfd ".into()]), Level::Restricted);
        assert_eq!(level_of(&["Export  Controlled".into()]), Level::Restricted);
    }

    #[test]
    fn open_may_go_anywhere_classified_never_cloud() {
        let p = RoutePolicy::strict_default();
        assert!(p.evaluate(Level::Open, Tier::Cloud).allowed);
        assert!(p.evaluate(Level::Open, Tier::LocalNode).allowed);
        // Jede Einstufung sperrt die Cloud.
        assert!(!p.evaluate(Level::Restricted, Tier::Cloud).allowed);
        assert!(!p.evaluate(Level::Confidential, Tier::Cloud).allowed);
        assert!(!p.evaluate(Level::Secret, Tier::Cloud).allowed);
    }

    #[test]
    fn restricted_allows_node_confidential_and_secret_do_not() {
        let p = RoutePolicy::strict_default();
        // Eingestuft darf auf einen lokalen Knoten und auf den Rechner.
        assert!(p.evaluate(Level::Restricted, Tier::LocalNode).allowed);
        assert!(p.evaluate(Level::Restricted, Tier::BundledLocal).allowed);
        // Vertraulich/Geheim nur auf diesen Rechner, NICHT auf einen Knoten.
        assert!(!p.evaluate(Level::Confidential, Tier::LocalNode).allowed);
        assert!(p.evaluate(Level::Confidential, Tier::BundledLocal).allowed);
        assert!(!p.evaluate(Level::Secret, Tier::LocalNode).allowed);
        assert!(p.evaluate(Level::Secret, Tier::BundledLocal).allowed);
    }

    #[test]
    fn policy_setting_can_tighten_restricted_to_bundled_only() {
        let strict = RoutePolicy::from_setting(Some("bundled"));
        assert!(!strict.evaluate(Level::Restricted, Tier::LocalNode).allowed);
        assert!(strict.evaluate(Level::Restricted, Tier::BundledLocal).allowed);
        // Standard/leer/unbekannt ⇒ node erlaubt.
        assert!(RoutePolicy::from_setting(None).evaluate(Level::Restricted, Tier::LocalNode).allowed);
        assert!(RoutePolicy::from_setting(Some("quatsch")).evaluate(Level::Restricted, Tier::LocalNode).allowed);
    }

    #[test]
    fn tier_helpers_map_as_expected() {
        assert_eq!(Tier::for_cloud(), Tier::Cloud);
        assert_eq!(Tier::for_local_worstcase(true), Tier::LocalNode);
        assert_eq!(Tier::for_local_worstcase(false), Tier::BundledLocal);
        assert_eq!(Tier::for_local_resolved(true), Tier::BundledLocal);
        assert_eq!(Tier::for_local_resolved(false), Tier::LocalNode);
    }
}
