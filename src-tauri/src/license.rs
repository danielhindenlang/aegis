//! Lizenz-Freischaltung: offline prüfbare, Ed25519-signierte Lizenz.
//!
//! Der **App liegt nur der öffentliche Schlüssel** bei (`LICENSE_PUBLIC_KEY`); der private
//! Signierschlüssel bleibt beim Herausgeber (Daniel, im `license_tool`). Die App kann damit
//! eine Lizenz **offline** prüfen – ohne Server, ohne Geheimnis im Code, auch im Air-Gap.
//! Die Zahlungsabwicklung (Stripe o. a.) ist davon unabhängig: sie bringt nur das Geld ein;
//! die Lizenz stellt der Herausgeber aus.
//!
//! Reines Rust (ed25519-dalek + base64), konsistent mit der No-native-Krypto-Linie.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

/// Öffentlicher Lizenz-Schlüssel (hex, 32 Byte), vom Herausgeber eingetragen (aus dem
/// `license_tool keygen`). **Leer = keine Lizenzprüfung konfiguriert** → die App läuft als
/// freier Kern, Bezahl-Funktionen bleiben einfach zu (nichts wird fälschlich freigeschaltet).
pub const LICENSE_PUBLIC_KEY: &str = "";

pub const SCHEMA: &str = "aegis.license/v1";

/// Inhalt einer Lizenz. Kanonisch als kompaktes JSON signiert.
#[derive(Serialize, Deserialize, Clone)]
pub struct LicenseClaims {
    pub schema: String,
    pub product: String,
    /// Freigeschaltete Stufe, z. B. "governance" oder "defense".
    pub tier: String,
    /// Kunde: E-Mail, Name oder Bestell-/Stripe-Referenz (zum Zuordnen, kein Geheimnis).
    pub customer: String,
    pub issued_at_unix: u64,
    /// `None` = Dauerlizenz; `Some` = Abo/zeitlich befristet (Ablauf-Zeitpunkt).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub expires_at_unix: Option<u64>,
    #[serde(default)]
    pub features: Vec<String>,
}

/// Prüf-Ergebnis fürs UI/Backend.
#[derive(Serialize, Deserialize, Clone)]
pub struct LicenseStatus {
    pub active: bool,
    pub tier: String,
    pub customer: String,
    pub expires_at_unix: Option<u64>,
    /// Klartext-Grund: "gültig", "abgelaufen", "Signatur ungültig", "keine Lizenz", …
    pub reason: String,
    pub features: Vec<String>,
}

fn inactive(reason: &str) -> LicenseStatus {
    LicenseStatus {
        active: false,
        tier: String::new(),
        customer: String::new(),
        expires_at_unix: None,
        reason: reason.into(),
        features: vec![],
    }
}

fn hex_to_bytes(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("Hex-Länge ungerade".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "ungültiges Hex".to_string()))
        .collect()
}

/// Kanonische Signatur-Nachricht: kompaktes JSON der Claims (serde_json ist für diese
/// einfache Struktur stabil in der Feldreihenfolge).
fn canonical(claims: &LicenseClaims) -> Result<Vec<u8>, String> {
    serde_json::to_vec(claims).map_err(|e| e.to_string())
}

/// Signiert Claims zu einem Token `b64url(claims).b64url(signatur)`. Nur im Herausgeber-
/// Werkzeug mit dem **privaten** Seed genutzt – nie in der ausgelieferten App.
pub fn sign_claims(claims: &LicenseClaims, seed: &[u8; 32]) -> Result<String, String> {
    let msg = canonical(claims)?;
    let sk = SigningKey::from_bytes(seed);
    let sig = sk.sign(&msg);
    Ok(format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(&msg),
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    ))
}

/// Öffentlicher Schlüssel (hex) aus einem privaten Seed – fürs Werkzeug/Tests.
pub fn public_key_hex(seed: &[u8; 32]) -> String {
    SigningKey::from_bytes(seed)
        .verifying_key()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Prüft ein Token gegen den eingebetteten öffentlichen Schlüssel + optionalen Ablauf.
pub fn verify_token(token: &str, now_unix: u64) -> LicenseStatus {
    verify_token_with(token, LICENSE_PUBLIC_KEY, now_unix)
}

/// Wie `verify_token`, aber mit explizitem öffentlichem Schlüssel (fürs Werkzeug/Tests).
/// Fail-closed: jeder Dekodier-/Prüffehler → `active: false` mit Klartext-Grund.
pub fn verify_token_with(token: &str, public_key_hex: &str, now_unix: u64) -> LicenseStatus {
    if public_key_hex.trim().is_empty() {
        return inactive("keine Lizenzprüfung konfiguriert");
    }
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 2 {
        return inactive("Token-Format ungültig");
    }
    let msg = match URL_SAFE_NO_PAD.decode(parts[0]) {
        Ok(m) => m,
        Err(_) => return inactive("Token nicht lesbar"),
    };
    let sig_bytes = match URL_SAFE_NO_PAD.decode(parts[1]) {
        Ok(s) => s,
        Err(_) => return inactive("Signatur nicht lesbar"),
    };
    let pk = match hex_to_bytes(public_key_hex).and_then(|b| {
        <[u8; 32]>::try_from(b).map_err(|_| "öffentl. Schlüssel falsch lang".to_string())
    }) {
        Ok(p) => p,
        Err(_) => return inactive("öffentl. Schlüssel ungültig"),
    };
    let vk = match VerifyingKey::from_bytes(&pk) {
        Ok(v) => v,
        Err(_) => return inactive("öffentl. Schlüssel ungültig"),
    };
    let sig = match <[u8; 64]>::try_from(sig_bytes) {
        Ok(s) => Signature::from_bytes(&s),
        Err(_) => return inactive("Signatur falsch lang"),
    };
    if vk.verify(&msg, &sig).is_err() {
        return inactive("Signatur ungültig");
    }
    let claims: LicenseClaims = match serde_json::from_slice(&msg) {
        Ok(c) => c,
        Err(_) => return inactive("Claims nicht lesbar"),
    };
    if claims.schema != SCHEMA {
        return inactive("Schema unbekannt");
    }
    if let Some(exp) = claims.expires_at_unix {
        if now_unix > exp {
            return LicenseStatus {
                active: false,
                tier: claims.tier,
                customer: claims.customer,
                expires_at_unix: Some(exp),
                reason: "abgelaufen".into(),
                features: claims.features,
            };
        }
    }
    LicenseStatus {
        active: true,
        tier: claims.tier,
        customer: claims.customer,
        expires_at_unix: claims.expires_at_unix,
        reason: "gültig".into(),
        features: claims.features,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(exp: Option<u64>) -> LicenseClaims {
        LicenseClaims {
            schema: SCHEMA.into(),
            product: "AEGIS".into(),
            tier: "governance".into(),
            customer: "kunde@example.com".into(),
            issued_at_unix: 1_700_000_000,
            expires_at_unix: exp,
            features: vec!["report".into(), "proof-ledger".into()],
        }
    }

    #[test]
    fn perpetual_license_verifies() {
        let seed = [3u8; 32];
        let token = sign_claims(&claims(None), &seed).unwrap();
        let st = verify_token_with(&token, &public_key_hex(&seed), 1_900_000_000);
        assert!(st.active);
        assert_eq!(st.tier, "governance");
        assert_eq!(st.reason, "gültig");
    }

    #[test]
    fn subscription_expires() {
        let seed = [4u8; 32];
        let token = sign_claims(&claims(Some(1_800_000_000)), &seed).unwrap();
        let pk = public_key_hex(&seed);
        assert!(verify_token_with(&token, &pk, 1_799_999_999).active);
        let late = verify_token_with(&token, &pk, 1_800_000_001);
        assert!(!late.active);
        assert_eq!(late.reason, "abgelaufen");
    }

    #[test]
    fn tampered_claims_fail() {
        let seed = [5u8; 32];
        let token = sign_claims(&claims(None), &seed).unwrap();
        let pk = public_key_hex(&seed);
        // Nutzlast-Teil verfälschen → Signatur passt nicht.
        let mut parts: Vec<&str> = token.split('.').collect();
        let forged = URL_SAFE_NO_PAD.encode(b"{\"schema\":\"aegis.license/v1\",\"product\":\"AEGIS\",\"tier\":\"defense\",\"customer\":\"x\",\"issued_at_unix\":1}");
        parts[0] = &forged;
        let bad = format!("{}.{}", parts[0], parts[1]);
        assert!(!verify_token_with(&bad, &pk, 1_900_000_000).active);
    }

    #[test]
    fn wrong_key_fails() {
        let token = sign_claims(&claims(None), &[6u8; 32]).unwrap();
        let st = verify_token_with(&token, &public_key_hex(&[7u8; 32]), 1_900_000_000);
        assert!(!st.active);
        assert_eq!(st.reason, "Signatur ungültig");
    }

    #[test]
    fn empty_public_key_means_unconfigured() {
        let token = sign_claims(&claims(None), &[8u8; 32]).unwrap();
        let st = verify_token_with(&token, "", 1_900_000_000);
        assert!(!st.active);
        assert_eq!(st.reason, "keine Lizenzprüfung konfiguriert");
    }
}
