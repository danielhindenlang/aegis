//! Client-Adapter für den bestehenden **DSG-Lizenz-Envelope** (ISMS-Vertrag 1.0.2 /
//! Revision 1.1.0 des Backends `dsg-suisse-licensing`).
//!
//! Zweck: AEGIS kann eine vom DSG-Backend **signierte** `signed_license` **offline** prüfen –
//! Ed25519-Signatur über das **kanonische JSON** der `signed_license`, geprüft gegen einen
//! **gepinnten** öffentlichen Schlüssel (nicht bei jeder Antwort einen frisch gelieferten
//! Schlüssel ungeprüft übernehmen).
//!
//! Kanonisierung spiegelt die Serverseite (`class-crypto.php::canonical_json`):
//! rekursiv sortierte Objektschlüssel, kompakt (keine bedeutungslosen Leerzeichen),
//! Slashes und Unicode **unescaped**. `serde_json` escaped Slashes/Unicode ohnehin nicht und
//! schreibt kompakt; wir ergänzen nur die rekursive Schlüsselsortierung.
//!
//! WICHTIG: Dies ist ein **separater** Adapter. Er verändert weder den ISMS-Vertrag noch das
//! bestehende `aegis.license/v1`-Format (siehe `license.rs`) und erfindet keinen eigenen
//! Krypto-Algorithmus. Reines Rust (ed25519-dalek), keine native Krypto-Buildkette.

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::{Map, Value};

/// Bekannter **Feature-Vertrag**, den eine signierte Lizenz optional mittragen darf
/// (`signed_license.feature_contract`). Ist das Feld vorhanden, muss es exakt dieser String sein;
/// fehlt es, gilt der explizite Legacy-0.2.1-Pfad (keine stille Annahme einer neuen Version).
pub const FEATURE_CONTRACT: &str = "aegis.features/1";

/// Erzeugt das kanonische JSON einer `signed_license` exakt wie die Serverseite:
/// rekursiv sortierte Objektschlüssel, kompakt, Slashes/Unicode unescaped.
pub fn canonical_json(value: &Value) -> String {
    fn sort(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort(); // entspricht ksort auf String-Schlüsseln
                let mut out = Map::new();
                for k in keys {
                    out.insert(k.clone(), sort(&m[k]));
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(sort).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string(&sort(value)).unwrap_or_default()
}

/// Prüft die Ed25519-Signatur (Base64) über dem kanonischen JSON der `signed_license`
/// gegen den **Base64**-kodierten öffentlichen Schlüssel. Fail-closed.
pub fn verify_signed_license(
    signed_license: &Value,
    signature_b64: &str,
    public_key_b64: &str,
) -> Result<(), String> {
    let pk_raw = STANDARD
        .decode(public_key_b64.trim())
        .map_err(|_| "Öffentlicher Schlüssel (Base64) nicht lesbar.".to_string())?;
    let pk: [u8; 32] = pk_raw
        .try_into()
        .map_err(|_| "Öffentlicher Schlüssel hat nicht 32 Byte.".to_string())?;
    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| "Öffentlicher Schlüssel ungültig.".to_string())?;
    let sig_raw = STANDARD
        .decode(signature_b64.trim())
        .map_err(|_| "Signatur (Base64) nicht lesbar.".to_string())?;
    let sig: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| "Signatur hat nicht 64 Byte.".to_string())?;
    let sig = Signature::from_bytes(&sig);
    let msg = canonical_json(signed_license);
    vk.verify(msg.as_bytes(), &sig)
        .map_err(|_| "Signatur ungültig – Lizenz nicht belegt.".to_string())
}

/// Lokale Bewertung einer bereits **signatur-geprüften** `signed_license`.
///
/// Härtung nach Codex-Abgleich (23.12.2026):
/// 1. **`perpetual` übergeht das Offline-Fenster NICHT.** `offline_valid_until` ist immer
///    erforderlich und maßgeblich – auch für Dauerlizenzen. Es ist das Fenster, bis zu dem der
///    Client der Lizenz **ohne** erneute Server-Prüfung traut (damit ein Widerruf spätestens
///    nach Fensterablauf greift). Dauerlizenz = kein `expires_at`, **nicht** unbegrenzt offline.
/// 2. **Produkt-/Installationsbindung** gegen die erwarteten Werte ist erforderlich.
/// 3. **Gültige Zeitwerte** sind erforderlich; fehlende/ungültige Werte werden fail-closed
///    abgewiesen (keine stillschweigende Gültigkeit).
#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct DsgLicenseView {
    pub status: String,
    pub product_id: String,
    pub installation_id: String,
    pub perpetual: bool,
    pub expires_at: Option<String>,
    pub offline_valid_until: Option<String>,
    /// Offline aktuell durchsetzbar? (Alle Bindungen/Zeitprüfungen erfüllt.)
    pub entitled_now: bool,
    pub reason: String,
}

fn as_str(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(|x| x.as_str()).map(|s| s.to_string())
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Instant in Server-Form `YYYY-MM-DDTHH:MM:SSZ` (UTC). Prüft Format **und echte
/// Kalender-/Uhrzeitwerte** (Monat 1–12, gültige Tageszahl inkl. Schaltjahr, Stunde 0–23,
/// Minute/Sekunde 0–59). Nur dieses feste, nullgepolsterte Format ist zugleich lexikografisch
/// monoton vergleichbar; alles andere gilt als ungültig (fail-closed).
fn valid_instant(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 20 {
        return false;
    }
    if !(b[4] == b'-' && b[7] == b'-' && b[10] == b'T' && b[13] == b':' && b[16] == b':' && b[19] == b'Z') {
        return false;
    }
    for &i in &[0usize, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18] {
        if !b[i].is_ascii_digit() {
            return false;
        }
    }
    // ASCII-Ziffern garantiert → parse ist sicher.
    let n = |a: usize, z: usize| -> u32 { s[a..z].parse().unwrap() };
    let (year, month, day) = (n(0, 4), n(5, 7), n(8, 10));
    let (hour, min, sec) = (n(11, 13), n(14, 16), n(17, 19));
    if !(1..=12).contains(&month) {
        return false;
    }
    if day < 1 || day > days_in_month(year, month) {
        return false;
    }
    hour <= 23 && min <= 59 && sec <= 59
}

/// Low-level-Bewertung **nur für Tests/Diagnose**. `None` überspringt die jeweilige
/// Gegenprüfung (der Wert muss in der Lizenz dennoch vorhanden sein). Der **aktivierungsfähige
/// Pfad der App ruft ausschließlich [`evaluate_bound`]** auf, damit Produkt- und
/// Installationsbindung nie per `None` entfallen können.
pub fn evaluate(
    signed_license: &Value,
    now_rfc3339: &str,
    expected_product_id: Option<&str>,
    expected_installation_id: Option<&str>,
) -> DsgLicenseView {
    let status = as_str(signed_license, "status").unwrap_or_else(|| "unknown".into());
    let product_id = as_str(signed_license, "product_id").unwrap_or_default();
    let installation_id = as_str(signed_license, "installation_id").unwrap_or_default();
    let perpetual = signed_license.get("perpetual").and_then(|v| v.as_bool()).unwrap_or(false);
    let expires_at = as_str(signed_license, "expires_at");
    let offline_valid_until = as_str(signed_license, "offline_valid_until");

    let mk = |entitled: bool, reason: &str| DsgLicenseView {
        status: status.clone(),
        product_id: product_id.clone(),
        installation_id: installation_id.clone(),
        perpetual,
        expires_at: expires_at.clone(),
        offline_valid_until: offline_valid_until.clone(),
        entitled_now: entitled,
        reason: reason.into(),
    };

    // 1) gültige Jetzt-Zeit
    if !valid_instant(now_rfc3339) {
        return mk(false, "ungültige Prüfzeit");
    }
    // 1b) Feature-Vertrag (optional): vorhanden ⇒ muss exakt der bekannte String sein; falscher
    //     Typ oder unbekannte Version ⇒ fail-closed. Fehlt das Feld ⇒ expliziter Legacy-0.2.1-Pfad.
    match signed_license.get("feature_contract") {
        None => {}
        Some(Value::String(s)) if s.as_str() == FEATURE_CONTRACT => {}
        _ => return mk(false, "unbekannte feature_contract-Version"),
    }
    // 2) brauchbarer Status
    if !matches!(status.as_str(), "active" | "trial" | "grace_period") {
        return mk(false, &format!("Status: {status}"));
    }
    // 3) Produktbindung
    if product_id.is_empty() {
        return mk(false, "kein Produkt in der Lizenz");
    }
    if let Some(exp) = expected_product_id {
        if exp != product_id {
            return mk(false, "Produkt-Bindung passt nicht");
        }
    }
    // 4) Installationsbindung
    if installation_id.is_empty() {
        return mk(false, "keine Installation in der Lizenz");
    }
    if let Some(exp) = expected_installation_id {
        if exp != installation_id {
            return mk(false, "Installations-Bindung passt nicht");
        }
    }
    // 5) Offline-Fenster IMMER erforderlich und maßgeblich – auch bei perpetual.
    let window = match &offline_valid_until {
        Some(w) if valid_instant(w) => w,
        _ => return mk(false, "kein gültiges Offline-Fenster"),
    };
    if now_rfc3339 > window.as_str() {
        return mk(false, "Offline-Fenster abgelaufen – Neuprüfung nötig");
    }
    // 6) Ablauf nur bei nicht-perpetual; dann ist ein gültiges expires_at Pflicht.
    if !perpetual {
        match &expires_at {
            Some(e) if valid_instant(e) => {
                if now_rfc3339 > e.as_str() {
                    return mk(false, "abgelaufen");
                }
            }
            Some(_) => return mk(false, "ungültiger Ablaufwert"),
            None => return mk(false, "kein Ablauf und nicht perpetual"),
        }
    }
    mk(true, if perpetual { "gültig (Dauerlizenz, Offline-Fenster aktiv)" } else { "gültig" })
}

/// **Zwingend gebundene** Bewertung für den aktivierungsfähigen App-Pfad: erwartetes Produkt und
/// erwartete Installation sind Pflicht und werden immer gegengeprüft. Leere Bindungswerte werden
/// fail-closed abgewiesen (keine Aktivierung ohne verbindliche erwartete Werte).
pub fn evaluate_bound(
    signed_license: &Value,
    now_rfc3339: &str,
    expected_product_id: &str,
    expected_installation_id: &str,
) -> DsgLicenseView {
    let mut v = evaluate(
        signed_license,
        now_rfc3339,
        Some(expected_product_id),
        Some(expected_installation_id),
    );
    if expected_product_id.trim().is_empty() || expected_installation_id.trim().is_empty() {
        v.entitled_now = false;
        v.reason = "Bindungswerte (Produkt/Installation) fehlen".into();
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    fn sign(sl: &Value, seed: &[u8; 32]) -> (String, String) {
        let sk = SigningKey::from_bytes(seed);
        let sig = sk.sign(canonical_json(sl).as_bytes());
        (STANDARD.encode(sig.to_bytes()), STANDARD.encode(sk.verifying_key().to_bytes()))
    }

    fn sample() -> Value {
        json!({
            "license_id": "lic_1",
            "license_type": "paid",
            "status": "active",
            "perpetual": false,
            "product_id": "aegis-governance",
            "installation_id": "inst-abcdef123456",
            "features": {"report": true, "proof_ledger": true, "max_installations": 3},
            "expires_at": "2027-12-31T00:00:00Z",
            "offline_valid_until": "2027-02-01T00:00:00Z"
        })
    }

    #[test]
    fn canonical_json_sorts_recursively_and_is_compact() {
        let v = json!({"b": 1, "a": {"y": 2, "x": 3}});
        assert_eq!(canonical_json(&v), "{\"a\":{\"x\":3,\"y\":2},\"b\":1}");
    }

    #[test]
    fn canonical_json_does_not_escape_slashes_or_unicode() {
        let v = json!({"url": "https://a/b", "t": "grün"});
        // Slash und Umlaut bleiben unescaped.
        assert_eq!(canonical_json(&v), "{\"t\":\"grün\",\"url\":\"https://a/b\"}");
    }

    #[test]
    fn verifies_valid_signature() {
        let sl = sample();
        let (sig, pk) = sign(&sl, &[11u8; 32]);
        assert!(verify_signed_license(&sl, &sig, &pk).is_ok());
    }

    #[test]
    fn tampered_license_fails() {
        let sl = sample();
        let (sig, pk) = sign(&sl, &[12u8; 32]);
        let mut forged = sl.clone();
        forged["features"]["max_installations"] = json!(99);
        assert!(verify_signed_license(&forged, &sig, &pk).is_err());
    }

    #[test]
    fn wrong_key_fails() {
        let sl = sample();
        let (sig, _) = sign(&sl, &[13u8; 32]);
        let (_, other_pk) = sign(&sl, &[14u8; 32]);
        assert!(verify_signed_license(&sl, &sig, &other_pk).is_err());
    }

    #[test]
    fn evaluate_active_within_window() {
        let v = evaluate(&sample(), "2027-01-15T00:00:00Z", Some("aegis-governance"), Some("inst-abcdef123456"));
        assert!(v.entitled_now);
        assert_eq!(v.product_id, "aegis-governance");
    }

    #[test]
    fn evaluate_offline_window_expired() {
        let v = evaluate(&sample(), "2027-03-01T00:00:00Z", Some("aegis-governance"), Some("inst-abcdef123456"));
        assert!(!v.entitled_now);
        assert!(v.reason.contains("Offline-Fenster"));
    }

    #[test]
    fn evaluate_revoked_status_blocks() {
        let mut sl = sample();
        sl["status"] = json!("revoked");
        let v = evaluate(&sl, "2027-01-15T00:00:00Z", None, None);
        assert!(!v.entitled_now);
    }

    #[test]
    fn evaluate_perpetual_still_bounded_by_offline_window() {
        // Codex-Befund: perpetual darf das Offline-Fenster NICHT übergehen.
        let mut sl = sample();
        sl["perpetual"] = json!(true);
        sl["expires_at"] = Value::Null; // Dauerlizenz: kein Ablauf …
        // … offline_valid_until (2027-02-01) bleibt dennoch maßgeblich.
        let after = evaluate(&sl, "2027-03-01T00:00:00Z", None, None);
        assert!(!after.entitled_now);
        assert!(after.reason.contains("Offline-Fenster"));
        let before = evaluate(&sl, "2027-01-15T00:00:00Z", None, None);
        assert!(before.entitled_now);
    }

    #[test]
    fn evaluate_requires_valid_offline_window() {
        let mut sl = sample();
        sl["perpetual"] = json!(true);
        sl["expires_at"] = Value::Null;
        sl["offline_valid_until"] = Value::Null;
        let v = evaluate(&sl, "2027-01-15T00:00:00Z", None, None);
        assert!(!v.entitled_now);
        assert!(v.reason.contains("Offline-Fenster"));
    }

    #[test]
    fn evaluate_rejects_binding_mismatch() {
        assert!(!evaluate(&sample(), "2027-01-15T00:00:00Z", Some("aegis-pro"), None).entitled_now);
        assert!(!evaluate(&sample(), "2027-01-15T00:00:00Z", None, Some("other-install")).entitled_now);
    }

    #[test]
    fn evaluate_rejects_invalid_now() {
        assert!(!evaluate(&sample(), "kein-datum", None, None).entitled_now);
    }

    #[test]
    fn valid_instant_rejects_impossible_calendar_values() {
        assert!(valid_instant("2027-01-15T12:00:00Z"));
        assert!(valid_instant("2028-02-29T00:00:00Z")); // Schaltjahr
        assert!(!valid_instant("2027-02-29T00:00:00Z")); // kein Schaltjahr
        assert!(!valid_instant("2027-99-01T00:00:00Z")); // Monat 99
        assert!(!valid_instant("2027-02-30T00:00:00Z")); // 30. Februar
        assert!(!valid_instant("2027-00-10T00:00:00Z")); // Monat 0
        assert!(!valid_instant("2027-13-10T00:00:00Z")); // Monat 13
        assert!(!valid_instant("2027-04-31T00:00:00Z")); // April hat 30
        assert!(!valid_instant("2027-01-15T24:00:00Z")); // Stunde 24
        assert!(!valid_instant("2027-01-15T12:60:00Z")); // Minute 60
        assert!(!valid_instant("2027-01-15 12:00:00Z")); // falsches Trennzeichen
    }

    #[test]
    fn evaluate_rejects_license_with_invalid_calendar_window() {
        let mut sl = sample();
        sl["offline_valid_until"] = json!("2027-02-30T00:00:00Z");
        let v = evaluate(&sl, "2027-01-15T00:00:00Z", None, None);
        assert!(!v.entitled_now);
        assert!(v.reason.contains("Offline-Fenster"));
    }

    #[test]
    fn evaluate_bound_requires_non_empty_expectations() {
        let before = "2027-01-15T00:00:00Z";
        // leere Bindungswerte → fail-closed, keine Aktivierung
        assert!(!evaluate_bound(&sample(), before, "", "inst-abcdef123456").entitled_now);
        assert!(!evaluate_bound(&sample(), before, "aegis-governance", "   ").entitled_now);
    }

    #[test]
    fn evaluate_bound_enforces_both_bindings() {
        let before = "2027-01-15T00:00:00Z";
        assert!(evaluate_bound(&sample(), before, "aegis-governance", "inst-abcdef123456").entitled_now);
        assert!(!evaluate_bound(&sample(), before, "aegis-pro", "inst-abcdef123456").entitled_now);
        assert!(!evaluate_bound(&sample(), before, "aegis-governance", "falsch").entitled_now);
    }

    // --- feature_contract (optional, fail-closed): bekannt erlaubt, fehlend=Legacy, sonst sperren ---

    #[test]
    fn evaluate_accepts_known_feature_contract() {
        let mut sl = sample();
        sl["feature_contract"] = json!("aegis.features/1");
        assert!(evaluate(&sl, "2027-01-15T00:00:00Z", Some("aegis-governance"), Some("inst-abcdef123456")).entitled_now);
    }

    #[test]
    fn evaluate_missing_feature_contract_is_legacy_ok() {
        // sample() trägt kein feature_contract → expliziter Legacy-0.2.1-Pfad, bleibt gültig.
        assert!(evaluate(&sample(), "2027-01-15T00:00:00Z", Some("aegis-governance"), Some("inst-abcdef123456")).entitled_now);
    }

    #[test]
    fn evaluate_rejects_unknown_feature_contract_version() {
        let mut sl = sample();
        sl["feature_contract"] = json!("aegis.features/2");
        let v = evaluate(&sl, "2027-01-15T00:00:00Z", Some("aegis-governance"), Some("inst-abcdef123456"));
        assert!(!v.entitled_now);
        assert!(v.reason.contains("feature_contract"));
    }

    #[test]
    fn evaluate_rejects_wrong_typed_feature_contract() {
        // Nicht-String (inkl. vorhandenem null) ist KEIN fehlender Wert → fail-closed sperren.
        for bad in [json!(1), json!(true), json!(null), json!({"v": 1}), json!(["aegis.features/1"])] {
            let mut sl = sample();
            sl["feature_contract"] = bad;
            assert!(!evaluate(&sl, "2027-01-15T00:00:00Z", Some("aegis-governance"), Some("inst-abcdef123456")).entitled_now);
        }
    }

    // --- Interop mit der ECHTEN PHP/libsodium-Probe von Codex (LOCAL-SYNTHETIC) ---
    const PHP_SIGNED_LICENSE: &str = r#"{
        "license_id": "LOCAL_SYNTHETIC_ONLY",
        "license_type": "paid",
        "product_id": "aegis-pro",
        "installation_id": "synthetic-installation-0001",
        "status": "active",
        "perpetual": true,
        "expires_at": null,
        "offline_valid_until": "2027-01-22T12:00:00Z",
        "issued_at": "2026-12-23T12:00:00Z",
        "features": {
            "assistant": true,
            "governance_report": true,
            "vsnfd_mode": false,
            "max_installations": 3,
            "offline_days": 30
        },
        "test_note": "Prüfprobe Zürich / AEGIS",
        "test_array": ["beta", "alpha", 3, true, null]
    }"#;
    const PHP_SIGNATURE: &str = "oxYa3blrC/hHvNaIOEUBp+7MhAg3Z4T7wbgrw0Wnlv5PJerTUHE7IavKrYOZzewDnfrYXF8h1XhtC3BRUlH0Aw==";
    const PHP_PUBLIC_KEY: &str = "CABkedayEI/0U2rghjOzD86Qjjla7J3xKffpCEZzcqg=";
    const PHP_CANONICAL: &str = r#"{"expires_at":null,"features":{"assistant":true,"governance_report":true,"max_installations":3,"offline_days":30,"vsnfd_mode":false},"installation_id":"synthetic-installation-0001","issued_at":"2026-12-23T12:00:00Z","license_id":"LOCAL_SYNTHETIC_ONLY","license_type":"paid","offline_valid_until":"2027-01-22T12:00:00Z","perpetual":true,"product_id":"aegis-pro","status":"active","test_array":["beta","alpha",3,true,null],"test_note":"Prüfprobe Zürich / AEGIS"}"#;

    #[test]
    fn interop_canonical_matches_php() {
        let sl: Value = serde_json::from_str(PHP_SIGNED_LICENSE).unwrap();
        assert_eq!(canonical_json(&sl), PHP_CANONICAL);
    }

    #[test]
    fn interop_signature_verifies() {
        let sl: Value = serde_json::from_str(PHP_SIGNED_LICENSE).unwrap();
        assert!(verify_signed_license(&sl, PHP_SIGNATURE, PHP_PUBLIC_KEY).is_ok());
    }

    #[test]
    fn interop_policy_matches_expected() {
        let sl: Value = serde_json::from_str(PHP_SIGNED_LICENSE).unwrap();
        // before_offline_limit = true
        assert!(evaluate(&sl, "2027-01-15T12:00:00Z", Some("aegis-pro"), Some("synthetic-installation-0001")).entitled_now);
        // after_offline_limit = false (perpetual übergeht das Fenster nicht)
        assert!(!evaluate(&sl, "2027-02-01T12:00:00Z", Some("aegis-pro"), Some("synthetic-installation-0001")).entitled_now);
    }
}
