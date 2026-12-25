//! X25519-Installations-Keypair für Content-Plugins (`aegis.plugins/1`).
//!
//! Der **private** 32-Byte-Key lebt ausschließlich im OS-Secret-Store (Keyring, Dienstkennung
//! `aegis.plugin-installation.v1`, Account = Produkt/Installationskontext). **Keine** SQLite-/
//! JSON-/Datei-/LocalStorage-Fallbacks. Niemals in DB/Logs/Audit/Command-Antworten.
//!
//! Regeln (Transport08): bestehenden Key **zuerst wiederverwenden**; bei Storefehler, ungültigem
//! gespeicherten Wert oder **Key-Verlust** nicht automatisch neu erzeugen/überschreiben.
//! Ersterstellung nur über den expliziten „Einrichten"-Pfad (`ensure_secret`), nicht bei
//! Status/Programmstart (`load_secret`). Gleichzeitige Aufrufe werden prozessweit serialisiert.
//!
//! **Key-Verlust-Schutz:** `NoEntry` allein unterscheidet Ersteinrichtung nicht von Verlust eines
//! zuvor gebundenen Keys. Die Command-Schicht reicht einen **nicht geheimen**, produkt-/
//! installationsgebundenen Marker (Public-Key-Fingerprint aus der validierten Registrierungs-
//! quittung) herein: ist er bekannt und der Store-Eintrag fehlt, wird **nicht** neu erzeugt. Der
//! Marker ist nie eine Berechtigung; kein privater Wert in der DB.
//!
//! Für Tests gibt es ausschließlich ein Memory-Double (`MemoryStore`); echte OS-Einträge werden
//! in dieser Phase nicht gelesen/geschrieben (GUI-/CredentialStore-Abnahme bleibt separat offen).

use std::sync::Mutex;

use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Keyring-Dienstkennung für den Plugin-Installations-Key.
pub const SERVICE: &str = "aegis.plugin-installation.v1";
/// Standard-Base64-Länge von genau 32 Byte (mit Padding).
const SECRET_B64_LEN: usize = 44;

/// Serialisiert alle Schlüssel-Operationen prozessweit (kein Wettlauf zweier Schlüssel).
static KEY_LOCK: Mutex<()> = Mutex::new(());

/// Typisierte, **schlüsselfreie** Fehler (nie Schlüsselmaterial im Text).
#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    /// Kein Eintrag vorhanden und kein früherer Marker (echte Ersteinrichtung nötig).
    Missing,
    /// Zuvor gebundener Key fehlt im Store (Verlust) – kein Neu-Erzeugen/Überschreiben.
    Lost,
    /// Gespeicherter Wert unbrauchbar (kein 32-Byte-Base64).
    Invalid,
    /// Store-Zugriff fehlgeschlagen.
    Store,
    /// Zufallsquelle nicht verfügbar.
    Generate,
}

impl KeyError {
    /// Benutzerfreundliche Meldung ohne jedes Schlüsselmaterial.
    pub fn message(&self) -> &'static str {
        match self {
            KeyError::Missing => "Kein Installations-Key vorhanden – bitte Erweiterungen einrichten.",
            KeyError::Lost => {
                "Zuvor gebundener Installations-Key fehlt im Speicher – nicht neu erzeugt; bitte neu verbinden/Reclaim."
            }
            KeyError::Invalid => {
                "Gespeicherter Installations-Key ist unbrauchbar – nicht ersetzt; bitte neu verbinden."
            }
            KeyError::Store => "Sicherer Schlüsselspeicher nicht verfügbar.",
            KeyError::Generate => "Zufallsquelle nicht verfügbar.",
        }
    }
}

/// Abstraktion über den sicheren Speicher. `get` liefert `Ok(None)` nur bei **sauberer**
/// Abwesenheit; ein Zugriffsfehler ist `Err` (dann wird **nichts** neu erzeugt).
pub trait SecretStore {
    fn get(&self) -> Result<Option<String>, String>;
    fn set(&self, value: &str) -> Result<(), String>;
}

/// Keyring-Account aus dem bestehenden Produkt-/Installationskontext.
pub fn account_for(product_id: &str, installation_id: &str) -> String {
    format!("{product_id}:{installation_id}")
}

// --- reine Schlüssel-Logik -----------------------------------------------------

fn sha256_hex(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in d {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Neuer zufälliger X25519-Privatkey (32 Byte) aus dem OS-CSPRNG (`getrandom`).
pub fn generate_secret() -> Result<[u8; 32], KeyError> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|_| KeyError::Generate)?;
    Ok(b)
}

/// Zugehöriger X25519-Public-Key als Standard-Base64 (32 Byte) – für die Registrierung.
pub fn public_b64(secret: &[u8; 32]) -> String {
    STANDARD.encode(crypto_box::SecretKey::from_bytes(*secret).public_key().to_bytes())
}

/// Nicht geheimer, produkt-/installationsunabhängiger Fingerprint des **Public**-Keys
/// (= `sha256(raw32 public)`, lowercase-Hex). Identisch mit `installation_key_sha256` der
/// Quittung; dient nur als Verlust-Marker, nie als Berechtigung.
pub fn public_fingerprint(secret: &[u8; 32]) -> String {
    sha256_hex(&crypto_box::SecretKey::from_bytes(*secret).public_key().to_bytes())
}

/// Privatkey → Standard-Base64 (nur für die Keyring-Ablage). `Zeroizing`, damit die temporäre
/// Kopie nach Gebrauch gelöscht wird.
pub fn secret_to_b64(secret: &[u8; 32]) -> Zeroizing<String> {
    Zeroizing::new(STANDARD.encode(secret))
}

/// Standard-Base64 → Privatkey (32 Byte), fail-closed. Begrenzt **vor** dem Dekodieren auf genau
/// 44 Zeichen und erzwingt kanonische Rückencodierung.
pub fn secret_from_b64(s: &str) -> Result<[u8; 32], KeyError> {
    let s = s.trim();
    if s.len() != SECRET_B64_LEN {
        return Err(KeyError::Invalid);
    }
    let raw = STANDARD.decode(s).map_err(|_| KeyError::Invalid)?;
    if raw.len() != 32 || STANDARD.encode(&raw) != s {
        return Err(KeyError::Invalid);
    }
    raw.try_into().map_err(|_| KeyError::Invalid)
}

// --- Speicher-gebundene Operationen (serialisiert) -----------------------------

/// Lädt **nur** einen bereits vorhandenen Key (für Status/Laden). Erzeugt nie etwas.
/// `Missing` bei sauberer Abwesenheit, `Invalid` bei kaputtem Wert, `Store` bei Zugriffsfehler.
pub fn load_secret<S: SecretStore>(store: &S) -> Result<[u8; 32], KeyError> {
    let _guard = KEY_LOCK.lock().map_err(|_| KeyError::Store)?;
    match store.get() {
        Err(_) => Err(KeyError::Store),
        Ok(None) => Err(KeyError::Missing),
        Ok(Some(b64)) => secret_from_b64(&Zeroizing::new(b64)),
    }
}

/// „Einrichten": vorhandenen Key wiederverwenden, sonst **einmalig** erzeugen und ablegen.
/// `has_known_marker` = es gibt einen früheren, produkt-/installationsgebundenen Public-Key-
/// Marker. Fehlt dann der Store-Eintrag, ist das **Verlust** (`Lost`) – es wird nichts erzeugt.
/// Überschreibt nie einen vorhandenen oder kaputten Wert. Prozessweit serialisiert.
pub fn ensure_secret<S: SecretStore>(store: &S, has_known_marker: bool) -> Result<[u8; 32], KeyError> {
    let _guard = KEY_LOCK.lock().map_err(|_| KeyError::Store)?;
    match store.get() {
        Err(_) => Err(KeyError::Store),
        Ok(Some(b64)) => secret_from_b64(&Zeroizing::new(b64)), // Wiederverwendung; Invalid ⇒ KEIN Ersatz
        Ok(None) if has_known_marker => Err(KeyError::Lost),
        Ok(None) => {
            let secret = generate_secret()?;
            store.set(secret_to_b64(&secret).as_str()).map_err(|_| KeyError::Store)?;
            Ok(secret)
        }
    }
}

// --- echter OS-Keyring-Store (nur Command-Schicht; nicht in Tests benutzt) ------

/// Realer Store über `keyring`. In Tests nicht verwenden (kein echter OS-Zugriff).
pub struct KeyringStore {
    entry: keyring::Entry,
}

impl KeyringStore {
    pub fn new(account: &str) -> Result<Self, String> {
        let entry = keyring::Entry::new(SERVICE, account)
            .map_err(|_| "Schlüsselspeicher nicht initialisierbar.".to_string())?;
        Ok(Self { entry })
    }
}

impl SecretStore for KeyringStore {
    fn get(&self) -> Result<Option<String>, String> {
        match self.entry.get_password() {
            Ok(v) => Ok(Some(v)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err("Schlüsselspeicher-Zugriff fehlgeschlagen.".into()),
        }
    }
    fn set(&self, value: &str) -> Result<(), String> {
        self.entry
            .set_password(value)
            .map_err(|_| "Schlüssel konnte nicht gespeichert werden.".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Memory-Double: simuliert Abwesenheit, Wert, Store-Fehler. Kein OS-Zugriff.
    struct MemoryStore {
        value: Mutex<Option<String>>,
        fail_get: bool,
        fail_set: bool,
    }
    impl MemoryStore {
        fn empty() -> Self {
            Self { value: Mutex::new(None), fail_get: false, fail_set: false }
        }
        fn with(value: &str) -> Self {
            Self { value: Mutex::new(Some(value.to_string())), fail_get: false, fail_set: false }
        }
        fn failing_get() -> Self {
            Self { value: Mutex::new(None), fail_get: true, fail_set: false }
        }
        fn failing_set() -> Self {
            Self { value: Mutex::new(None), fail_get: false, fail_set: true }
        }
        fn snapshot(&self) -> Option<String> {
            self.value.lock().unwrap().clone()
        }
    }
    impl SecretStore for MemoryStore {
        fn get(&self) -> Result<Option<String>, String> {
            if self.fail_get {
                return Err("boom".into());
            }
            Ok(self.value.lock().unwrap().clone())
        }
        fn set(&self, v: &str) -> Result<(), String> {
            if self.fail_set {
                return Err("boom".into());
            }
            *self.value.lock().unwrap() = Some(v.to_string());
            Ok(())
        }
    }

    #[test]
    fn secret_roundtrips_through_base64() {
        let s = generate_secret().unwrap();
        assert_eq!(secret_from_b64(secret_to_b64(&s).as_str()).unwrap(), s);
    }

    #[test]
    fn public_key_and_fingerprint_are_deterministic() {
        let s = [9u8; 32];
        assert_eq!(public_b64(&s), public_b64(&s));
        assert_eq!(STANDARD.decode(public_b64(&s)).unwrap().len(), 32);
        assert_eq!(public_fingerprint(&s), public_fingerprint(&s));
        assert_eq!(public_fingerprint(&s).len(), 64);
    }

    #[test]
    fn ensure_creates_once_then_reuses() {
        let store = MemoryStore::empty();
        let first = ensure_secret(&store, false).unwrap();
        let stored = store.snapshot();
        let second = ensure_secret(&store, false).unwrap();
        assert_eq!(first, second, "zweiter Aufruf erzeugt keinen neuen Key");
        assert_eq!(stored, store.snapshot(), "Wert wurde nicht überschrieben");
    }

    #[test]
    fn load_missing_is_error_without_create() {
        let store = MemoryStore::empty();
        assert_eq!(load_secret(&store), Err(KeyError::Missing));
        assert_eq!(store.snapshot(), None, "load erzeugt nichts");
    }

    #[test]
    fn known_marker_with_missing_store_is_loss_not_recreated() {
        // Zuvor gebundener Key (Marker bekannt) + fehlender Store-Eintrag = Verlust.
        let store = MemoryStore::empty();
        assert_eq!(ensure_secret(&store, true), Err(KeyError::Lost));
        assert_eq!(store.snapshot(), None, "kein Neu-Erzeugen bei bekanntem Marker");
    }

    #[test]
    fn invalid_stored_value_is_not_replaced() {
        let store = MemoryStore::with("kein-32-byte-key");
        assert_eq!(ensure_secret(&store, false), Err(KeyError::Invalid));
        assert_eq!(load_secret(&store), Err(KeyError::Invalid));
        assert_eq!(store.snapshot().as_deref(), Some("kein-32-byte-key"), "kein stiller Ersatz");
    }

    #[test]
    fn store_error_does_not_create() {
        let store = MemoryStore::failing_get();
        assert_eq!(ensure_secret(&store, false), Err(KeyError::Store));
        assert_eq!(load_secret(&store), Err(KeyError::Store));
    }

    #[test]
    fn set_error_surfaces_as_store() {
        let store = MemoryStore::failing_set();
        assert_eq!(ensure_secret(&store, false), Err(KeyError::Store));
        assert_eq!(store.snapshot(), None);
    }

    #[test]
    fn serial_ensure_yields_one_stable_key() {
        let store = MemoryStore::empty();
        let a = ensure_secret(&store, false).unwrap();
        for _ in 0..5 {
            assert_eq!(ensure_secret(&store, false).unwrap(), a);
        }
    }

    #[test]
    fn non_canonical_base64_rejected() {
        // 44 Zeichen, aber nicht kanonisch (Rückencodierung weicht ab) ⇒ Invalid.
        let s = [4u8; 32];
        let mut b64 = STANDARD.encode(s);
        // letztes Zeichen kippen, Länge bleibt 44
        let last = if b64.ends_with('A') { 'B' } else { 'A' };
        b64.pop();
        b64.push(last);
        // Falls zufällig doch kanonisch, überspringen.
        if b64 != STANDARD.encode(STANDARD.decode(&b64).unwrap_or_default()) {
            assert_eq!(secret_from_b64(&b64), Err(KeyError::Invalid));
        }
    }
}
