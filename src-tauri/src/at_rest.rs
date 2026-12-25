//! At-rest-Verschlüsselung sensibler lokaler Daten (D4 / Risiko R-09).
//!
//! Schützt lokal gespeicherte vertrauliche Inhalte gegen Lesen bei Geräte-/
//! Datenträgerverlust. Verwendet **AES-256-GCM** (RustCrypto, auditiert) mit einem
//! 256-Bit-Datenschlüssel, der im **OS-Keyring** liegt (nie im Klartext neben den
//! Daten). Jede Versiegelung nutzt eine frische 96-Bit-Nonce; GCM liefert zugleich
//! Integrität: jede Manipulation am Chiffrat lässt die Entschlüsselung fehlschlagen
//! (fail-closed). Ordnet sich ein unter NIST SP 800-171 3.13.16 (Schutz ruhender
//! Daten), CSF 2.0 PR.DS-01, BSI CON.1 (Kryptokonzept).
//!
//! Bewusste Grenze: Liegt der Schlüssel im Keyring des angemeldeten Nutzers, schützt
//! das gegen Offline-/Datenträger-Zugriff, nicht gegen einen bereits als dieser Nutzer
//! laufenden Angreifer. Für höhere Stufen zusätzlich OS-Festplattenverschlüsselung
//! (BitLocker/FileVault/LUKS) und ggf. TPM-Bindung – siehe Governance-Risikoregister.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use std::path::{Path, PathBuf};

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// Ein geladener Datenschlüssel + AES-256-GCM-Chiffre. Der Schlüssel selbst verlässt
/// diese Struktur nicht.
pub struct SecretBox {
    cipher: Aes256Gcm,
}

impl SecretBox {
    /// Baut die Chiffre aus einem 256-Bit-Schlüssel.
    pub fn new(key: &[u8; 32]) -> Self {
        let k = Key::<Aes256Gcm>::from_slice(key);
        SecretBox {
            cipher: Aes256Gcm::new(k),
        }
    }

    /// Versiegelt Klartext: Ausgabe = `nonce(12) || ciphertext+tag`. Frische Zufalls-
    /// Nonce pro Aufruf (nie wiederverwenden – das garantiert `getrandom`).
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce_bytes)
            .map_err(|_| "Zufall für die Verschlüsselung nicht verfügbar.".to_string())?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = self
            .cipher
            .encrypt(nonce, plaintext)
            .map_err(|_| "Verschlüsselung fehlgeschlagen.".to_string())?;
        let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Öffnet ein zuvor versiegeltes Blob. Schlägt fail-closed fehl, wenn der Schlüssel
    /// nicht passt, die Nonce/der Tag fehlt oder irgendein Byte verändert wurde.
    pub fn open(&self, blob: &[u8]) -> Result<Vec<u8>, String> {
        if blob.len() < NONCE_LEN + TAG_LEN {
            return Err("Verschlüsselte Daten sind zu kurz oder beschädigt.".into());
        }
        let (nonce_bytes, ct) = blob.split_at(NONCE_LEN);
        let nonce = Nonce::from_slice(nonce_bytes);
        self.cipher
            .decrypt(nonce, ct)
            .map_err(|_| "Entschlüsselung fehlgeschlagen (falscher Schlüssel oder manipulierte Daten).".into())
    }
}

/// Erzeugt einen frischen 256-Bit-Datenschlüssel (für Keyring-Ablage).
pub fn generate_key() -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key).map_err(|_| "Zufall für den Schlüssel nicht verfügbar.".to_string())?;
    Ok(key)
}

/// Hex-Kodierung (für die Ablage des Schlüssels als Keyring-Passwort).
pub fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Hex zurück zu 32 Bytes; streng (genau 64 Hexzeichen).
pub fn key_from_hex(hex: &str) -> Result<[u8; 32], String> {
    let hex = hex.trim();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Gespeicherter Schlüssel hat ein ungültiges Format.".into());
    }
    let mut key = [0u8; 32];
    for i in 0..32 {
        key[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| "Gespeicherter Schlüssel ist beschädigt.".to_string())?;
    }
    Ok(key)
}

/// Sicherer Dateiname für den verschlüsselten Ablagespeicher: nur unverfängliche
/// Zeichen, keine Pfadtrenner, begrenzte Länge – verhindert Pfad-Ausbruch.
fn safe_name(name: &str) -> Result<String, String> {
    let n = name.trim();
    if n.is_empty() || n.len() > 120 {
        return Err("Ungültiger Name.".into());
    }
    if !n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) || n.contains("..") {
        return Err("Name enthält unzulässige Zeichen.".into());
    }
    Ok(n.to_string())
}

/// Verschlüsselter Dateispeicher für vertrauliche Notizen/Dokumente. Jede Datei liegt
/// als `<dir>/<name>.enc` versiegelt auf der Platte; der Klartext erscheint nie auf dem
/// Datenträger.
pub struct SecureStore {
    dir: PathBuf,
    secret: SecretBox,
}

impl SecureStore {
    pub fn new(dir: PathBuf, key: &[u8; 32]) -> Self {
        SecureStore {
            dir,
            secret: SecretBox::new(key),
        }
    }

    fn entry_path(&self, name: &str) -> Result<PathBuf, String> {
        let n = safe_name(name)?;
        Ok(self.dir.join(format!("{n}.enc")))
    }

    /// Legt (oder ersetzt) einen vertraulichen Eintrag verschlüsselt und atomar ab.
    pub fn put(&self, name: &str, plaintext: &[u8]) -> Result<(), String> {
        let path = self.entry_path(name)?;
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| format!("Speicherordner konnte nicht erstellt werden: {e}"))?;
        let blob = self.secret.seal(plaintext)?;
        let tmp = path.with_extension("enc.tmp");
        std::fs::write(&tmp, &blob).map_err(|e| format!("Konnte nicht speichern: {e}"))?;
        std::fs::rename(&tmp, &path).map_err(|e| format!("Konnte nicht ersetzen: {e}"))?;
        Ok(())
    }

    /// Liest und entschlüsselt einen Eintrag.
    pub fn get(&self, name: &str) -> Result<Vec<u8>, String> {
        let path = self.entry_path(name)?;
        let blob = std::fs::read(&path).map_err(|_| "Eintrag nicht gefunden.".to_string())?;
        self.secret.open(&blob)
    }

    /// Entfernt einen Eintrag (sofern vorhanden).
    pub fn delete(&self, name: &str) -> Result<(), String> {
        let path = self.entry_path(name)?;
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("Konnte nicht löschen: {e}")),
        }
    }

    /// Namen aller abgelegten Einträge (ohne `.enc`-Endung).
    pub fn list(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&self.dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) == Some("enc") {
                    if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                        out.push(stem.to_string());
                    }
                }
            }
        }
        out.sort();
        out
    }
}

/// Prüft, ob ein Verzeichnis beschreibbar ist (für Statusanzeige).
pub fn dir_writable(dir: &Path) -> bool {
    std::fs::create_dir_all(dir).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key(seed: u8) -> [u8; 32] {
        [seed; 32]
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("daw_atrest_{}_{}", tag, nanos))
    }

    #[test]
    fn seal_open_roundtrips() {
        let b = SecretBox::new(&test_key(1));
        let blob = b.seal(b"Verschlusssache VS-NfD: Lageplan").unwrap();
        assert_eq!(b.open(&blob).unwrap(), b"Verschlusssache VS-NfD: Lageplan");
    }

    #[test]
    fn plaintext_is_not_in_blob() {
        let b = SecretBox::new(&test_key(2));
        let blob = b.seal(b"GEHEIM-Kennwort-12345").unwrap();
        // Der Klartext darf im Chiffrat nicht als Teilstring auftauchen.
        let hay = String::from_utf8_lossy(&blob);
        assert!(!hay.contains("GEHEIM-Kennwort"));
    }

    #[test]
    fn wrong_key_fails_closed() {
        let a = SecretBox::new(&test_key(3));
        let blob = a.seal(b"streng vertraulich").unwrap();
        let b = SecretBox::new(&test_key(4));
        assert!(b.open(&blob).is_err());
    }

    #[test]
    fn tampered_ciphertext_fails_closed() {
        let b = SecretBox::new(&test_key(5));
        let mut blob = b.seal(b"nicht veraendern").unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0x01; // ein Bit kippen
        assert!(b.open(&blob).is_err());
    }

    #[test]
    fn short_blob_fails_closed() {
        let b = SecretBox::new(&test_key(6));
        assert!(b.open(&[0u8; 5]).is_err());
        assert!(b.open(&[]).is_err());
    }

    #[test]
    fn fresh_nonce_each_seal() {
        let b = SecretBox::new(&test_key(7));
        let x = b.seal(b"gleicher Klartext").unwrap();
        let y = b.seal(b"gleicher Klartext").unwrap();
        // Gleicher Klartext darf wegen frischer Nonce nie gleiches Chiffrat liefern.
        assert_ne!(x, y);
    }

    #[test]
    fn hex_roundtrip() {
        let k = generate_key().unwrap();
        let hex = to_hex(&k);
        assert_eq!(hex.len(), 64);
        assert_eq!(key_from_hex(&hex).unwrap(), k);
        assert!(key_from_hex("xyz").is_err());
        assert!(key_from_hex(&"a".repeat(63)).is_err());
    }

    #[test]
    fn secure_store_roundtrips_and_lists() {
        let dir = temp_dir("store");
        let store = SecureStore::new(dir.clone(), &test_key(8));
        store.put("notiz-1", b"vertraulicher Inhalt").unwrap();
        store.put("notiz-2", b"zweiter").unwrap();
        assert_eq!(store.get("notiz-1").unwrap(), b"vertraulicher Inhalt");
        let mut names = store.list();
        names.sort();
        assert_eq!(names, vec!["notiz-1".to_string(), "notiz-2".to_string()]);
        // Auf der Platte darf der Klartext nicht stehen.
        let raw = std::fs::read(dir.join("notiz-1.enc")).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("vertraulicher Inhalt"));
        store.delete("notiz-1").unwrap();
        assert!(store.get("notiz-1").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_rejects_path_traversal() {
        let dir = temp_dir("traversal");
        let store = SecureStore::new(dir.clone(), &test_key(9));
        assert!(store.put("../escape", b"x").is_err());
        assert!(store.put("a/b", b"x").is_err());
        assert!(store.put("", b"x").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
