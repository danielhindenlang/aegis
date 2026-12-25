//! Zentrale Entitlement-Quelle für die bezahlten Gates (Pro/Governance und Defense/VS-NfD).
//!
//! **Eine** Stelle entscheidet, welche kostenpflichtigen Rechte aktiv sind. Gespeist aus zwei
//! bereits signierten Quellen:
//!   * der **DSG-Kontolizenz** ([`dsg_license`](crate::dsg_license)) – signatur-, produkt- und
//!     installationsgebunden; ihre Rechte zählen **nur**, wenn sie *jetzt* berechtigt ist
//!     (`entitled_now`), also nicht bei fehlender, abgelaufener oder widerrufener Lizenz;
//!   * der **manuellen Lizenz** ([`license`](crate::license)) – Ed25519-signiertes Token.
//!
//! Regeln (bewusst konservativ, fail-closed):
//!   * **Core bleibt frei** – dieses Modul vergibt ausschließlich *bezahlte* Flags; ohne gültige
//!     Lizenz ist das Ergebnis `free`. Freies Sicherheitsmonitoring/Schutzfunktionen werden hier
//!     nicht berührt.
//!   * Nur **signierte, genaue** Feature-Flags zählen. Ein gesetztes `governance_report` öffnet
//!     **nicht** automatisch `governance_export`/`governance_pdf`/`audit_siem_export` – jedes Recht
//!     braucht sein eigenes signiertes `true`.
//!   * **Defense/VS-NfD wird nie aus Pro/Governance abgeleitet**; `deployment_server` allein ist
//!     **keine** VS-NfD-Freigabe.
//!   * Die manuellen Lizenzwege werden hier nur *gelesen*, nicht erweitert.
//!
//! WICHTIG – Anzeige ≠ Durchsetzung: Die Booleans [`Entitlement::governance`]/
//! [`Entitlement::defense`] sind grobe **UI-/Badge-Hinweise** (irgendein Flag der Gruppe aktiv).
//! Die **tatsächliche** Freigabe einer kostenpflichtigen Aktion prüft das exakte Flag über
//! [`Entitlement::allows`] bzw. [`Entitlement::require`] (= `features` enthält genau dieses Flag).
//! Die harten Command-Gates in `lib.rs` rufen `require("<flag>")` fail-closed am Anfang der
//! jeweiligen **bezahlten** Aktion auf; freie Verifikations-/Monitoring-/Schutzbefehle bewusst nicht.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::dsg_license::DsgLicenseView;
use crate::license::LicenseStatus;

/// Signierte Flags der **Governance/Pro**-Gruppe (treiben nur den Governance-Badge; die exakte
/// Aktion prüft weiterhin ihr eigenes Flag über [`Entitlement::allows`]).
pub const GOVERNANCE_FLAGS: &[&str] = &[
    "governance_report",
    "governance_export",
    "governance_pdf",
    "proof_ledger",
    "audit_tamper_evident",
    "audit_siem_export",
    "classification_router_full",
];

/// Signierte Flags, die den **VS-NfD/Defense**-Badge öffnen. `deployment_server` ist bewusst NICHT
/// dabei (eigene Infrastruktur, keine VS-NfD-Freigabe).
pub const VSNFD_FLAGS: &[&str] = &["vsnfd_mode", "vsnfd_pack"];

/// Weitere anerkannte bezahlte Flags, die als exakte Rechte zählen, aber **keinen** Badge treiben.
pub const OTHER_PAID_FLAGS: &[&str] = &["deployment_server"];

fn recognized(flag: &str) -> bool {
    GOVERNANCE_FLAGS.contains(&flag) || VSNFD_FLAGS.contains(&flag) || OTHER_PAID_FLAGS.contains(&flag)
}

/// Ergebnis der zentralen Entitlement-Auflösung (fürs UI/die Gates).
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Eq, Debug)]
pub struct Entitlement {
    /// Grobe Stufe fürs UI: "free" | "pro" | "defense". **Anzeige**, nicht Durchsetzung.
    pub plan: String,
    /// UI-Badge: irgendein Governance-Flag aktiv. **Nicht** je Einzelaktion.
    pub governance: bool,
    /// UI-Badge: irgendein VS-NfD-Flag aktiv (nie aus Governance, nie aus `deployment_server`).
    pub defense: bool,
    /// Exakte aktive signierte Paid-Flags (sortiert). Autoritativ für Einzelaktionen.
    pub features: Vec<String>,
    /// Welche Quellen beigetragen haben: "dsg" und/oder "manual".
    pub sources: Vec<String>,
    /// Klartext-Grund fürs UI.
    pub reason: String,
}

impl Entitlement {
    /// Autoritative Einzelprüfung: ist genau dieses signierte Flag aktiv?
    pub fn allows(&self, flag: &str) -> bool {
        self.features.iter().any(|f| f == flag)
    }

    /// Fail-closed Gate für eine **bezahlte** Aktion: `Ok(())` nur, wenn genau dieses signierte
    /// Flag aktiv ist ([`allows`](Self::allows)); sonst ein erklärender Fehler fürs UI. Freie
    /// Verifikations-/Monitoring-/Schutzbefehle rufen dies bewusst NICHT auf und bleiben offen.
    pub fn require(&self, flag: &str) -> Result<(), String> {
        if self.allows(flag) {
            Ok(())
        } else {
            let have = if self.features.is_empty() {
                "keine".to_string()
            } else {
                self.features.join(", ")
            };
            Err(format!(
                "Gesperrt: Diese Funktion erfordert das signierte Recht „{flag}“. \
                 Aktueller Plan: {}; freigeschaltete Rechte: {}.",
                self.plan, have
            ))
        }
    }
}

/// Zentrale Auflösung. `dsg_features` ist die aus dem **signierten** Envelope gelesene Flag-Map;
/// sie wird nur berücksichtigt, wenn `dsg.entitled_now` wahr ist (fehlend/abgelaufen/widerrufen
/// ⇒ keine Rechte). Nur boolesche `true`-Werte anerkannter Flags zählen; Zahlenwerte (z. B.
/// `max_installations`) sind keine Gate-Flags.
pub fn resolve(
    manual: &LicenseStatus,
    dsg: &DsgLicenseView,
    dsg_features: &BTreeMap<String, bool>,
) -> Entitlement {
    let mut feats: BTreeSet<String> = BTreeSet::new();
    let mut sources: Vec<String> = Vec::new();

    // --- DSG-Kontolizenz: nur wenn JETZT berechtigt; nur exakte signierte Flags -----------
    if dsg.entitled_now {
        let mut used = false;
        for (flag, on) in dsg_features {
            if *on && recognized(flag) {
                feats.insert(flag.clone());
                used = true;
            }
        }
        if used {
            sources.push("dsg".into());
        }
    }

    // --- Manuelle Lizenz: nur wenn aktiv; nur exakte signierte Flags (keine stille Erweiterung) ---
    if manual.active {
        let mut used = false;
        for f in &manual.features {
            if recognized(f) {
                feats.insert(f.clone());
                used = true;
            }
        }
        if used {
            sources.push("manual".into());
        }
    }

    // Badges = irgendein Flag der jeweiligen Gruppe. Defense nie aus Governance/deployment_server.
    let governance = feats.iter().any(|f| GOVERNANCE_FLAGS.contains(&f.as_str()));
    let defense = feats.iter().any(|f| VSNFD_FLAGS.contains(&f.as_str()));

    let plan = if defense {
        "defense"
    } else if governance {
        "pro"
    } else {
        "free"
    };
    let reason = if sources.is_empty() {
        "freier Kern – keine gültige bezahlte Lizenz".to_string()
    } else {
        format!("freigeschaltet über {} (nur exakt signierte Flags)", sources.join("+"))
    };

    Entitlement {
        plan: plan.into(),
        governance,
        defense,
        features: feats.into_iter().collect(),
        sources,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_manual() -> LicenseStatus {
        LicenseStatus {
            active: false,
            tier: String::new(),
            customer: String::new(),
            expires_at_unix: None,
            reason: "keine Lizenz".into(),
            features: vec![],
        }
    }
    fn manual(tier: &str, features: &[&str]) -> LicenseStatus {
        LicenseStatus {
            active: true,
            tier: tier.into(),
            customer: "k@example.com".into(),
            expires_at_unix: None,
            reason: "gültig".into(),
            features: features.iter().map(|s| s.to_string()).collect(),
        }
    }
    fn dsg(entitled: bool) -> DsgLicenseView {
        DsgLicenseView {
            status: if entitled { "active".into() } else { "revoked".into() },
            product_id: "aegis-pro".into(),
            installation_id: "inst-lab-0001".into(),
            perpetual: true,
            expires_at: None,
            offline_valid_until: Some("2027-02-01T00:00:00Z".into()),
            entitled_now: entitled,
            reason: "x".into(),
        }
    }
    fn feats(pairs: &[(&str, bool)]) -> BTreeMap<String, bool> {
        pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    #[test]
    fn no_license_is_free_core() {
        let e = resolve(&no_manual(), &dsg(false), &feats(&[]));
        assert_eq!(e.plan, "free");
        assert!(!e.governance && !e.defense);
        assert!(e.sources.is_empty());
        assert!(!e.allows("governance_report"));
    }

    #[test]
    fn dsg_entitled_governance_opens_pro_only() {
        let e = resolve(
            &no_manual(),
            &dsg(true),
            &feats(&[("governance_report", true), ("proof_ledger", true), ("vsnfd_mode", false)]),
        );
        assert!(e.governance);
        assert!(!e.defense, "Defense darf nicht aus Governance entstehen");
        assert_eq!(e.plan, "pro");
        assert_eq!(e.sources, vec!["dsg".to_string()]);
        assert!(e.allows("governance_report") && e.allows("proof_ledger"));
    }

    #[test]
    fn single_flag_does_not_grant_sibling_actions() {
        // Codex-Gegencheck: governance_report=true erlaubt NICHT export/pdf/siem.
        let e = resolve(&no_manual(), &dsg(true), &feats(&[("governance_report", true)]));
        assert!(e.allows("governance_report"));
        assert!(!e.allows("governance_export"));
        assert!(!e.allows("governance_pdf"));
        assert!(!e.allows("audit_siem_export"));
    }

    #[test]
    fn dsg_entitled_vsnfd_opens_defense() {
        let e = resolve(&no_manual(), &dsg(true), &feats(&[("vsnfd_mode", true)]));
        assert!(e.defense);
        assert_eq!(e.plan, "defense");
        assert!(e.allows("vsnfd_mode"));
    }

    #[test]
    fn deployment_server_alone_is_not_vsnfd_release() {
        // Codex-Gegencheck: deployment_server allein ist KEINE VS-NfD-Freigabe.
        let e = resolve(&no_manual(), &dsg(true), &feats(&[("deployment_server", true)]));
        assert!(!e.defense, "deployment_server darf das VS-NfD-Gate nicht öffnen");
        assert!(!e.governance);
        assert!(e.allows("deployment_server"), "exaktes Recht bleibt erhalten");
    }

    #[test]
    fn defense_never_derived_from_governance_flags() {
        let e = resolve(
            &no_manual(),
            &dsg(true),
            &feats(&[("governance_report", true), ("classification_router_full", true)]),
        );
        assert!(e.governance);
        assert!(!e.defense);
    }

    #[test]
    fn expired_dsg_grants_nothing_even_with_signed_flags() {
        // Offline-Fenster abgelaufen ⇒ entitled_now=false ⇒ Flags zählen nicht.
        let e = resolve(&no_manual(), &dsg(false), &feats(&[("governance_report", true)]));
        assert_eq!(e.plan, "free");
        assert!(!e.governance && !e.defense && !e.allows("governance_report"));
    }

    #[test]
    fn revoked_or_refunded_dsg_grants_nothing() {
        // Nach Widerruf/Refund invalidiert die App den Cache; selbst falls Flags vorlägen:
        let mut v = dsg(false);
        v.status = "revoked".into();
        let e = resolve(&no_manual(), &v, &feats(&[("vsnfd_mode", true), ("governance_report", true)]));
        assert_eq!(e.plan, "free");
        assert!(!e.governance && !e.defense);
    }

    #[test]
    fn manual_license_is_fallback_via_exact_flags_only() {
        // Nur exakte signierte Flags zählen – kein tier-basiertes stilles Erweitern.
        let e = resolve(&manual("governance", &["governance_report"]), &dsg(false), &feats(&[]));
        assert!(e.governance);
        assert!(!e.defense);
        assert!(e.allows("governance_report"));
        assert_eq!(e.sources, vec!["manual".to_string()]);
    }

    #[test]
    fn manual_tier_alone_grants_no_paid_rights() {
        // tier="governance" ohne exakte Flags darf nichts freischalten (keine stille Erweiterung).
        let e = resolve(&manual("governance", &[]), &dsg(false), &feats(&[]));
        assert_eq!(e.plan, "free");
        assert!(!e.governance && !e.defense);
        assert!(e.sources.is_empty());
    }

    #[test]
    fn both_sources_combine() {
        let e = resolve(
            &manual("pro", &["governance_report"]),
            &dsg(true),
            &feats(&[("vsnfd_mode", true)]),
        );
        assert!(e.governance && e.defense);
        assert_eq!(e.plan, "defense");
        assert_eq!(e.sources, vec!["dsg".to_string(), "manual".to_string()]);
    }

    #[test]
    fn numeric_or_false_feature_values_are_not_gates() {
        // max_installations/offline_days sind keine Gate-Flags; false zählt nicht.
        let e = resolve(&no_manual(), &dsg(true), &feats(&[("governance_report", false)]));
        assert_eq!(e.plan, "free");
        assert!(!e.allows("governance_report"));
    }

    // --- Gate-Durchsetzung (require): Anzeige ≠ Durchsetzung ---------------------------------

    #[test]
    fn require_allows_exact_signed_flag() {
        let e = resolve(&no_manual(), &dsg(true), &feats(&[("governance_export", true)]));
        assert!(e.require("governance_export").is_ok());
    }

    #[test]
    fn require_denies_sibling_flag_fail_closed() {
        // governance_report=true erlaubt NICHT export/proof_ledger (Durchsetzung je exaktem Flag).
        let e = resolve(&no_manual(), &dsg(true), &feats(&[("governance_report", true)]));
        assert!(e.require("governance_export").is_err());
        assert!(e.require("proof_ledger").is_err());
    }

    #[test]
    fn require_denies_everything_on_free_core() {
        let e = resolve(&no_manual(), &dsg(false), &feats(&[]));
        for f in ["governance_export", "proof_ledger", "vsnfd_mode"] {
            assert!(e.require(f).is_err(), "freier Kern darf {f} nicht erlauben");
        }
    }

    #[test]
    fn require_vsnfd_mode_only_with_signed_vsnfd() {
        let gov = resolve(&no_manual(), &dsg(true), &feats(&[("governance_report", true)]));
        assert!(gov.require("vsnfd_mode").is_err(), "Governance ist keine VS-NfD-Freigabe");
        let def = resolve(&no_manual(), &dsg(true), &feats(&[("vsnfd_mode", true)]));
        assert!(def.require("vsnfd_mode").is_ok());
    }

    #[test]
    fn require_proof_ledger_needs_its_own_flag() {
        let e = resolve(&no_manual(), &dsg(true), &feats(&[("proof_ledger", true)]));
        assert!(e.require("proof_ledger").is_ok());
        assert!(e.require("governance_export").is_err());
    }

    #[test]
    fn require_expired_dsg_denies_even_with_signed_flag() {
        // Offline-Fenster abgelaufen ⇒ entitled_now=false ⇒ require muss sperren.
        let e = resolve(&no_manual(), &dsg(false), &feats(&[("governance_export", true)]));
        assert!(e.require("governance_export").is_err());
    }
}
