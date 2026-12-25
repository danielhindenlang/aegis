//! Air-Gap-Profil (D8 / R-12) + Integritätsbruch-Reaktion „Sicherheitsmodus" (D10 / R-03).
//!
//! **Air-Gap-Profil:** ein persistenter, global erzwungener Schalter. Ist er an, wird
//! **jeder** Online-Versand hart abgewiesen – unabhängig von Provider-Wahl oder
//! Einzelfreigabe. Strenger als das Pro-Anfrage-`only_local`: ein Deployment-Profil für
//! abgeschottete/VS-Umgebungen, das organisatorisch belegt werden kann.
//!
//! **Sicherheitsmodus (Integritätsbruch-Reaktion):** Erkennt die Audit-Selbstprüfung
//! einen Bruch der Nachweis-Kette, darf nichts mehr unкontrolliert abfliessen. Die
//! Entscheidungsfunktion `egress_decision` sperrt dann jeden Online-Versand fail-closed,
//! bis die Integrität wiederhergestellt/bestätigt ist. CSF 2.0 RS/PR.DS, NIST 800-171 3.3/3.14.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct AirGapConfig {
    pub enabled: bool,
}

pub struct AirGapState {
    path: PathBuf,
    config: AirGapConfig,
}

impl AirGapState {
    pub fn load(path: PathBuf) -> Self {
        let config = std::fs::read_to_string(&path)
            .ok()
            .and_then(|d| serde_json::from_str::<AirGapConfig>(&d).ok())
            .unwrap_or_default();
        AirGapState { path, config }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn set(&mut self, enabled: bool) -> Result<bool, String> {
        self.config.enabled = enabled;
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let data = serde_json::to_vec_pretty(&self.config).map_err(|e| e.to_string())?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, data).map_err(|e| format!("Air-Gap-Profil konnte nicht gespeichert werden: {e}"))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("Air-Gap-Datei konnte nicht ersetzt werden: {e}"))?;
        Ok(self.config.enabled)
    }
}

/// Zentrale, fail-closed Entscheidung, ob ein Versand erlaubt ist.
/// - lokaler Versand ist immer erlaubt (verlässt den Rechner nicht);
/// - bei aktivem Air-Gap-Profil wird jeder Online-Versand gesperrt;
/// - bei gebrochener Audit-Integrität (`integrity_ok == false`) wird jeder
///   Online-Versand gesperrt (Sicherheitsmodus), damit kein Abfluss ohne
///   belastbaren Nachweis stattfindet.
///
/// Rückgabe `Ok(())` = erlaubt; `Err(grund)` = gesperrt (mit Begründung für Audit/UX).
pub fn egress_decision(online: bool, air_gap: bool, integrity_ok: bool) -> Result<(), String> {
    if !online {
        return Ok(());
    }
    if air_gap {
        return Err("Air-Gap-Profil ist aktiv: Online-Versand ist in dieser Umgebung gesperrt.".into());
    }
    if !integrity_ok {
        return Err(
            "Sicherheitsmodus: Die Audit-Integrität ist gebrochen – Online-Versand ist gesperrt, bis der Nachweis wiederhergestellt ist.".into(),
        );
    }
    Ok(())
}

/// Grund-Code für das Audit-Log (welche Sperre griff), für `egress_decision`-Fehler.
pub fn block_event(air_gap: bool, integrity_ok: bool) -> &'static str {
    if air_gap {
        "air_gap_block"
    } else if !integrity_ok {
        "integrity_safe_mode"
    } else {
        "egress_block"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_always_allowed() {
        assert!(egress_decision(false, true, false).is_ok());
        assert!(egress_decision(false, false, false).is_ok());
    }

    #[test]
    fn air_gap_blocks_online() {
        assert!(egress_decision(true, true, true).is_err());
        assert_eq!(block_event(true, true), "air_gap_block");
    }

    #[test]
    fn broken_integrity_blocks_online() {
        let r = egress_decision(true, false, false);
        assert!(r.is_err());
        assert!(r.unwrap_err().contains("Sicherheitsmodus"));
        assert_eq!(block_event(false, false), "integrity_safe_mode");
    }

    #[test]
    fn healthy_online_allowed() {
        assert!(egress_decision(true, false, true).is_ok());
        assert_eq!(block_event(false, true), "egress_block");
    }

    #[test]
    fn config_persists() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = std::env::temp_dir().join(format!("daw_airgap_{}.json", nanos));
        let _ = std::fs::remove_file(&p);
        {
            let mut s = AirGapState::load(p.clone());
            assert!(!s.is_enabled());
            assert_eq!(s.set(true).unwrap(), true);
        }
        let s2 = AirGapState::load(p.clone());
        assert!(s2.is_enabled());
        let _ = std::fs::remove_file(&p);
    }
}
