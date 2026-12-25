//! Versionierte, **produktgebundene** Pro-Angebotspolicy (additive Sicherheitshärtung).
//!
//! Zweck (Codex-Folgeabstimmung 24.12.2026, Pro-Fertigstellung): Ein **`aegis-pro`-Profil**
//! darf auch bei **irrtümlich signierten** `vsnfd_*`- oder `deployment_server`-Flags **keine**
//! Defense-/Zusatzrechte erhalten. Diese Policy filtert die aus dem signierten DSG-Envelope
//! gelesene Flag-Map, **bevor** sie an [`crate::entitlements::resolve`] übergeben wird.
//!
//! Eigenschaften (bewusst konservativ, fail-closed, rein **additiv**):
//!   * **Erweitert nie** Rechte und erfindet nie Flags — die Funktion kann ein Flag nur
//!     **weglassen**, niemals hinzufügen.
//!   * **Produktbindung:** nur für `product_id == `[`PRO_PRODUCT_ID`] werden Flags zugelassen;
//!     jedes fremde/leere Produkt ⇒ **leere** Menge (geschlossen).
//!   * **Exakte Angebotsmenge:** nur die [`PRO_OFFER_FLAGS`] des bestätigten Angebots
//!     (Angebot06/ConfirmedOffer: die 7 Pro-Flags). `vsnfd_mode`/`vsnfd_pack` und
//!     `deployment_server` sind für **dieses** Angebot nicht enthalten und werden verworfen,
//!     selbst wenn `=true` signiert.
//!   * Berührt **keine** Transport-/Signer-/Lizenzformatmodule und **keine** zweite Rechtequelle;
//!     der ruhende manuelle Lizenzweg bleibt unangetastet (hier nicht aktiviert).
//!
//! Die eigentliche Einzelaktions-Durchsetzung bleibt bei [`crate::entitlements::Entitlement::require`];
//! diese Policy verengt nur die zulässige Eingangsmenge für `aegis-pro`.

use std::collections::BTreeMap;

/// Versionskennung dieser Pro-Policy (Audit/Nachvollzug; **nicht** Teil einer Signatur).
/// Für künftige Audit-/Referenzzwecke exportiert; noch nicht in ein Gate verdrahtet.
#[allow(dead_code)]
pub const PRO_POLICY_VERSION: &str = "aegis.pro.policy/1";

/// Produkt, für das diese Policy gilt. Deckungsgleich mit [`crate::dsg_client::EXPECTED_PRODUCT_ID`].
pub const PRO_PRODUCT_ID: &str = "aegis-pro";

/// Exakt die Flags des bestätigten Pro-Angebots (Angebot06/ConfirmedOffer, CHF 99 / 3 / 30).
/// `deployment_server` ist für **dieses** Angebot bewusst NICHT enthalten (Angebot06 = false);
/// Defense-Flags (`vsnfd_*`) gehören nie zu Pro.
pub const PRO_OFFER_FLAGS: &[&str] = &[
    "governance_report",
    "governance_export",
    "governance_pdf",
    "proof_ledger",
    "audit_tamper_evident",
    "audit_siem_export",
    "classification_router_full",
];

/// Gehört `flag` zur exakten Pro-Angebotsmenge?
pub fn is_pro_offer_flag(flag: &str) -> bool {
    PRO_OFFER_FLAGS.contains(&flag)
}

/// Produktgebundene Zulassung: gibt **nur** die fürs Pro-Angebot zulässigen, `true`-signierten
/// Flags zurück.
///
/// * `product_id == `[`PRO_PRODUCT_ID`]: nur [`PRO_OFFER_FLAGS`] mit Wert `true`; `vsnfd_*`,
///   `deployment_server` und alles Unbekannte werden verworfen — auch wenn `=true` signiert.
/// * jedes andere/leere `product_id`: **leere** Menge (fail-closed; keine kaufbaren Rechte).
///
/// Reine Filterung: Das Ergebnis ist stets eine **Teilmenge** der `true`-Eingaben; es werden nie
/// Flags hinzugefügt oder Werte verändert.
pub fn admissible_pro_features(
    product_id: &str,
    signed: &BTreeMap<String, bool>,
) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    if product_id != PRO_PRODUCT_ID {
        return out; // fremdes/unbekanntes Produkt ⇒ geschlossen
    }
    for (flag, on) in signed {
        if *on && is_pro_offer_flag(flag) {
            out.insert(flag.clone(), true);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsg_license::DsgLicenseView;
    use crate::entitlements::resolve;
    use crate::license::LicenseStatus;

    fn feats(pairs: &[(&str, bool)]) -> BTreeMap<String, bool> {
        pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }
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
    fn dsg_pro_entitled() -> DsgLicenseView {
        DsgLicenseView {
            status: "active".into(),
            product_id: PRO_PRODUCT_ID.into(),
            installation_id: "inst-lab-0001".into(),
            perpetual: false,
            expires_at: None,
            offline_valid_until: Some("2027-02-01T00:00:00Z".into()),
            entitled_now: true,
            reason: "x".into(),
        }
    }

    // --- Policy-Ebene: Positiv ---------------------------------------------------------------

    #[test]
    fn pro_all_seven_offer_flags_pass() {
        let signed = feats(&[
            ("governance_report", true),
            ("governance_export", true),
            ("governance_pdf", true),
            ("proof_ledger", true),
            ("audit_tamper_evident", true),
            ("audit_siem_export", true),
            ("classification_router_full", true),
        ]);
        let out = admissible_pro_features(PRO_PRODUCT_ID, &signed);
        assert_eq!(out.len(), 7);
        for f in PRO_OFFER_FLAGS {
            assert!(out.get(*f) == Some(&true), "Pro-Flag {f} muss durchgelassen werden");
        }
    }

    #[test]
    fn pro_partial_offer_flags_pass_only_those() {
        let out = admissible_pro_features(
            PRO_PRODUCT_ID,
            &feats(&[("governance_report", true), ("proof_ledger", true)]),
        );
        assert_eq!(out.len(), 2);
        assert!(out.contains_key("governance_report") && out.contains_key("proof_ledger"));
    }

    // --- Policy-Ebene: Negativ ---------------------------------------------------------------

    #[test]
    fn pro_rejects_vsnfd_even_if_signed_true() {
        let out = admissible_pro_features(
            PRO_PRODUCT_ID,
            &feats(&[("vsnfd_mode", true), ("vsnfd_pack", true)]),
        );
        assert!(out.is_empty(), "vsnfd_* darf unter aegis-pro nie zugelassen werden");
    }

    #[test]
    fn pro_rejects_deployment_server_for_this_offer() {
        let out = admissible_pro_features(PRO_PRODUCT_ID, &feats(&[("deployment_server", true)]));
        assert!(out.is_empty(), "deployment_server ist für Angebot06 nicht enthalten");
    }

    #[test]
    fn pro_mixed_keeps_only_offer_flags() {
        let out = admissible_pro_features(
            PRO_PRODUCT_ID,
            &feats(&[("governance_report", true), ("vsnfd_mode", true), ("deployment_server", true)]),
        );
        assert_eq!(out.len(), 1);
        assert!(out.contains_key("governance_report"));
        assert!(!out.contains_key("vsnfd_mode") && !out.contains_key("deployment_server"));
    }

    #[test]
    fn false_values_are_dropped() {
        let out = admissible_pro_features(
            PRO_PRODUCT_ID,
            &feats(&[("governance_report", false), ("proof_ledger", true)]),
        );
        assert_eq!(out.len(), 1);
        assert!(out.contains_key("proof_ledger"));
    }

    #[test]
    fn unknown_flag_is_dropped() {
        let out = admissible_pro_features(PRO_PRODUCT_ID, &feats(&[("something_else", true)]));
        assert!(out.is_empty());
    }

    // --- Produktbindung: fremdes/leeres Produkt geschlossen ----------------------------------

    #[test]
    fn foreign_product_grants_nothing() {
        // Selbst mit gültigen Pro-Flag-Namen: anderes Produkt ⇒ leer (fail-closed).
        for pid in ["aegis-defense", "aegis-governance", "dsg-isms-manager-professional", "fremd"] {
            let out = admissible_pro_features(pid, &feats(&[("governance_report", true)]));
            assert!(out.is_empty(), "Produkt {pid} darf keine Pro-Rechte erhalten");
        }
    }

    #[test]
    fn empty_product_grants_nothing() {
        let out = admissible_pro_features("", &feats(&[("governance_report", true)]));
        assert!(out.is_empty());
    }

    // --- Ende-zu-Ende über die zentrale Auflösung (Kernziel) ---------------------------------

    #[test]
    fn pro_profile_rejects_mistakenly_signed_vsnfd_end_to_end() {
        // Kernziel der Abstimmung: aegis-pro + irrtümlich vsnfd_* signiert ⇒ KEINE Defense-Rechte,
        // Pro bleibt exakt erhalten.
        let signed = feats(&[
            ("governance_report", true),
            ("proof_ledger", true),
            ("vsnfd_mode", true),
            ("vsnfd_pack", true),
            ("deployment_server", true),
        ]);
        let admissible = admissible_pro_features(PRO_PRODUCT_ID, &signed);
        let ent = resolve(&no_manual(), &dsg_pro_entitled(), &admissible);
        assert!(!ent.defense, "Pro-Profil darf kein Defense öffnen");
        assert_eq!(ent.plan, "pro");
        assert!(ent.governance);
        assert!(ent.allows("governance_report") && ent.allows("proof_ledger"));
        assert!(!ent.allows("vsnfd_mode") && !ent.allows("vsnfd_pack"));
        assert!(!ent.allows("deployment_server"));
        assert!(ent.require("vsnfd_mode").is_err(), "VS-NfD muss gesperrt bleiben");
        assert!(ent.require("vsnfd_pack").is_err());
    }

    #[test]
    fn pro_all_seven_require_pass_end_to_end() {
        // §4.1 Pro-Positivabnahme je Gate (volle Kette): aegis-pro mit allen 7 Angebotsflags
        // signiert ⇒ nach admissible_pro_features→resolve ist require(flag) für JEDES Pro-Flag
        // Ok; Defense (vsnfd_*) und deployment_server bleiben trotzdem gesperrt.
        let signed = feats(&[
            ("governance_report", true),
            ("governance_export", true),
            ("governance_pdf", true),
            ("proof_ledger", true),
            ("audit_tamper_evident", true),
            ("audit_siem_export", true),
            ("classification_router_full", true),
        ]);
        let admissible = admissible_pro_features(PRO_PRODUCT_ID, &signed);
        let ent = resolve(&no_manual(), &dsg_pro_entitled(), &admissible);
        assert_eq!(ent.plan, "pro");
        assert!(ent.governance && !ent.defense);
        for f in PRO_OFFER_FLAGS {
            assert!(ent.allows(f), "Pro-Flag {f} muss erlaubt sein");
            assert!(ent.require(f).is_ok(), "Pro-Gate {f} muss nach voller Kette ausführbar sein");
        }
        assert!(ent.require("vsnfd_mode").is_err());
        assert!(ent.require("vsnfd_pack").is_err());
        assert!(ent.require("deployment_server").is_err());
    }

    #[test]
    fn each_pro_flag_alone_opens_only_itself() {
        // Genaueste §4.1-Abnahme je Gate über die volle Pro-Kette: genau ein Pro-Flag signiert ⇒
        // nur dessen require Ok, alle anderen Pro-Gates gesperrt (kein Geschwisterrecht), nie Defense.
        for granted in PRO_OFFER_FLAGS {
            let admissible = admissible_pro_features(PRO_PRODUCT_ID, &feats(&[(granted, true)]));
            let ent = resolve(&no_manual(), &dsg_pro_entitled(), &admissible);
            assert!(ent.require(granted).is_ok(), "{granted} allein muss sich öffnen");
            for other in PRO_OFFER_FLAGS {
                if other != granted {
                    assert!(
                        ent.require(other).is_err(),
                        "{granted} darf Geschwisterrecht {other} nicht mitöffnen"
                    );
                }
            }
            assert!(!ent.defense, "{granted} darf nie Defense öffnen");
            assert!(ent.require("deployment_server").is_err());
        }
    }

    #[test]
    fn foreign_product_end_to_end_is_free_core() {
        // Fremdprodukt mit signierten Flags ⇒ nach Policy leer ⇒ free (Core bleibt frei).
        let admissible = admissible_pro_features("aegis-defense", &feats(&[("vsnfd_mode", true)]));
        let ent = resolve(&no_manual(), &dsg_pro_entitled(), &admissible);
        assert_eq!(ent.plan, "free");
        assert!(!ent.governance && !ent.defense);
    }
}
