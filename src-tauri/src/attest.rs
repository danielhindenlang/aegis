//! Proof-Ledger: Ed25519-Signatur als Attestierung für Governance-Reports.
//!
//! Reines Rust (ed25519-dalek + curve25519-dalek), keine native Krypto-Buildkette –
//! konsistent mit der bewussten `rsa`-Entscheidung (siehe Cargo.toml).
//!
//! Zweck: Ein signierter Report ist nicht nur **manipulationsevident** (SHA-256-Hash des
//! Rumpfes), sondern **authentisch** – die Signatur beweist, dass der Inhaber des privaten
//! Schlüssels genau diesen Rumpf attestiert hat.
//!
//! EHRLICHE GRENZE: Das Vertrauen in den **öffentlichen Schlüssel** (Herkunft/Identität) ist
//! eine separate, organisatorische Frage – der Prüfer muss den öffentlichen Schlüssel aus
//! einer unabhängigen Quelle bestätigen (pinnen). Die Signatur allein beweist „derselbe
//! Schlüssel, unveränderter Inhalt", nicht „von Person X".

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

pub const ALGORITHM: &str = "ed25519";
const DOMAIN: &str = "aegis-proof-ledger/v1";

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("Hex-Länge ungerade.".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "Ungültiges Hex.".to_string()))
        .collect()
}

/// Erzeugt einen zufälligen 32-Byte-Seed (privater Schlüssel) über `getrandom`.
pub fn generate_seed() -> Result<[u8; 32], String> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|_| "Zufall für Schlüssel nicht verfügbar.".to_string())?;
    Ok(seed)
}

/// Die kanonische, signierte Nachricht: Domain-Trennung + Report-Hash + Zeitpunkt.
/// Beim Prüfen exakt so rekonstruierbar (aus Bundle-Feldern + Report-Hash).
pub fn message(content_sha256: &str, signed_at_unix: u64) -> Vec<u8> {
    format!("{DOMAIN}\n{content_sha256}\n{signed_at_unix}").into_bytes()
}

/// Ein Schlüsselpaar aus einem 32-Byte-Seed.
pub struct Keypair {
    signing: SigningKey,
}

impl Keypair {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Keypair { signing: SigningKey::from_bytes(seed) }
    }

    pub fn public_hex(&self) -> String {
        to_hex(self.signing.verifying_key().as_bytes())
    }

    pub fn sign_hex(&self, msg: &[u8]) -> String {
        to_hex(&self.signing.sign(msg).to_bytes())
    }
}

/// Die Attestierung, die einem Report beigelegt wird.
#[derive(Serialize, Deserialize, Clone)]
pub struct Attestation {
    pub algorithm: String,
    /// Öffentlicher Schlüssel (hex, 32 Byte) – zum Prüfen und Pinnen.
    pub public_key: String,
    pub signed_at_unix: u64,
    /// Signatur (hex, 64 Byte) über `message(content_sha256, signed_at_unix)`.
    pub signature: String,
}

/// Prüft eine Signatur über die gegebene Nachricht mit dem eingebetteten öffentlichen
/// Schlüssel. Fail-closed: jeder Dekodier-/Prüffehler ist ein Fehler.
pub fn verify(public_key_hex: &str, msg: &[u8], signature_hex: &str) -> Result<(), String> {
    let pk = from_hex(public_key_hex)?;
    let pk: [u8; 32] = pk.try_into().map_err(|_| "Öffentlicher Schlüssel hat nicht 32 Byte.".to_string())?;
    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| "Öffentlicher Schlüssel ungültig.".to_string())?;
    let sig = from_hex(signature_hex)?;
    let sig: [u8; 64] = sig.try_into().map_err(|_| "Signatur hat nicht 64 Byte.".to_string())?;
    let sig = Signature::from_bytes(&sig);
    vk.verify(msg, &sig).map_err(|_| "Signatur ungültig – Attestierung nicht belegt.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_roundtrip() {
        let seed = [7u8; 32];
        let kp = Keypair::from_seed(&seed);
        let msg = message("abc123", 1_700_000_000);
        let sig = kp.sign_hex(&msg);
        assert!(verify(&kp.public_hex(), &msg, &sig).is_ok());
    }

    #[test]
    fn tampered_message_fails() {
        let kp = Keypair::from_seed(&[9u8; 32]);
        let sig = kp.sign_hex(&message("abc123", 1));
        // Anderer Hash → andere Nachricht → Signatur passt nicht.
        assert!(verify(&kp.public_hex(), &message("def456", 1), &sig).is_err());
    }

    #[test]
    fn wrong_key_fails() {
        let a = Keypair::from_seed(&[1u8; 32]);
        let b = Keypair::from_seed(&[2u8; 32]);
        let msg = message("abc123", 1);
        let sig = a.sign_hex(&msg);
        assert!(verify(&b.public_hex(), &msg, &sig).is_err());
    }

    #[test]
    fn same_seed_gives_same_public_key() {
        assert_eq!(Keypair::from_seed(&[5u8; 32]).public_hex(), Keypair::from_seed(&[5u8; 32]).public_hex());
    }

    #[test]
    fn generated_seeds_differ() {
        assert_ne!(generate_seed().unwrap(), generate_seed().unwrap());
    }
}
