//! AEGIS Content-Plugin-Verifizierer + Loader-Grundbaustein (`aegis.plugins/1`), fail-closed.
//!
//! Prüft ein Content-Bundle **offline** in der vom Backend-Vertrag (Codex, Plugin07)
//! vorgeschriebenen Reihenfolge und entschlüsselt erst danach:
//!   1. exakte Feldmengen (Wurzel/Lizenz/artifact/manifest/grant), Wurzel-Contract,
//!   2. Lizenz-Envelope (bestehender Verifizierer + `evaluate_bound`),
//!   3. Manifest- und Grant-Signatur gegen den **gepinnten** Ed25519-Key (nie aus dem Netz),
//!   4. alle Bindungen: Produkt/Installation/Lizenz-ID, `required_feature` aus der
//!      **Pro7-Allowlist** und strikt `true` signiert, `installation_key_sha256` an den
//!      **eigenen** Public-Key, `license_sha256`, `manifest_sha256`, geprüfte Zeit-/Offline-Fristen,
//!   5. libsodium-kompatible Sealed-Box öffnen (X25519) → CEK (zeroize nach Gebrauch),
//!   6. XChaCha20-Poly1305-IETF mit **exaktem AAD**, Hash/Größe prüfen,
//!   7. erst dann den reinen Daten-Inhalt (JSON-Objekt) zurückgeben.
//!
//! Jede Bindungs-/Formatabweichung sperrt. KEIN Pfad-/Code-/WASM-Laden, keine produktive
//! Aktivierung. Backend/Signer/Fixtures besitzt Codex; dies ist reine App-Seite. Die
//! Transport-/CredentialStore-Anbindung (Routen, Bearer, native 401/403/429, Key-Store)
//! ist bewusst nicht Teil dieses Moduls und bleibt offen.

use base64::{engine::general_purpose::STANDARD, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::dsg_client::unix_to_rfc3339;
use crate::dsg_license::{canonical_json, evaluate_bound, verify_signed_license};
use crate::entitlements::GOVERNANCE_FLAGS;
use crate::purchase::parse_instant_unix;

/// Plugin-Vertragsversion (Header + Bundle). Fail-closed bei Abweichung.
pub const PLUGIN_CONTRACT: &str = "aegis.plugins/1";
/// Einzig akzeptiertes Inhalts-AEAD.
pub const ENC_ALG: &str = "XChaCha20-Poly1305-IETF";
/// Einzig akzeptiertes CEK-Wrapping (libsodium sealed box über X25519).
pub const WRAP_ALG: &str = "libsodium-sealedbox-x25519-xsalsa20poly1305";
/// Harte Obergrenze Klartext (1 MiB), wie Startumfang.
pub const MAX_PLAINTEXT: i64 = 1024 * 1024;
/// Maximale Offline-Spanne eines Grants (30 Tage). Keine unbegrenzte Air-Gap-Lizenz.
pub const MAX_OFFLINE_SECS: i64 = 30 * 24 * 3600;
/// Erlaubter Zeitrücklauf/-vorlauf beim Grant-Ausstellungszeitpunkt (5 min).
const CLOCK_SKEW_SECS: i64 = 300;
/// Höchstalter einer frischen Registrierungsquittung (15 min).
#[allow(dead_code)] // genutzt von verify_registration_receipt; verdrahtet beim Transport-Wiring
const RECEIPT_MAX_AGE_SECS: i64 = 900;
/// Obere Zeitschranke gegen pathologische Arithmetik (01.01.2100 UTC).
const MAX_UNIX: i64 = 4_102_444_800;

/// Interner, erlaubter Content-Plugin-Katalog (Transport08). Plugin-ID/Version/Feature kommen
/// ausschließlich hieraus — nichts aus einem Manifest wird als Katalogeintrag interpretiert.
pub struct CatalogEntry {
    pub plugin_id: &'static str,
    pub version: &'static str,
    pub required_feature: &'static str,
}

/// Bekannter synthetischer Startinhalt (keine echten ISMS-Kataloge). `required_feature` ist
/// ein Pro7-Flag.
pub const CONTENT_CATALOG: &[CatalogEntry] = &[CatalogEntry {
    plugin_id: "synthetic-governance",
    version: "1.0.0",
    required_feature: "governance_export",
}];

/// Katalogeintrag zu einer Plugin-ID (oder `None` für unbekannte IDs → gesperrt).
pub fn catalog_lookup(plugin_id: &str) -> Option<&'static CatalogEntry> {
    CONTENT_CATALOG.iter().find(|e| e.plugin_id == plugin_id)
}

/// Verifizierter, entschlüsselter Content – reine Daten, nichts Ausführbares.
#[derive(Debug, Clone)]
#[allow(dead_code)] // version/license_id werden beim Command-/UI-Wiring gelesen
pub struct VerifiedContent {
    pub plugin_id: String,
    pub version: String,
    pub required_feature: String,
    pub license_id: String,
    /// Reines JSON-Objekt. Enthält keinen Code/keine Pfade zum Nachladen.
    pub content: Value,
}

/// Vom Kern bereitgestellter, vertrauenswürdiger Kontext – **nichts davon stammt
/// aus dem Bundle**. Der private X25519-Key bleibt ausschließlich im Prozessspeicher.
pub struct LoaderContext<'a> {
    /// Gepinnter Ed25519-Public-Key (Base64). Produktion: fester Pin; Fixture: Testpin.
    pub pinned_ed25519_b64: &'a str,
    /// Eigener X25519-Installations-Privatkey (32 Byte), nur im Speicher.
    pub installation_x25519_secret: &'a [u8; 32],
    pub expected_product_id: &'a str,
    pub expected_installation_id: &'a str,
    /// Aktuelle Zeit in Unix-Sekunden.
    pub now_unix: i64,
}

// ---- fail-closed-Helfer -------------------------------------------------------

fn field<'a>(v: &'a Value, k: &str) -> Result<&'a Value, String> {
    v.get(k).ok_or_else(|| format!("Feld fehlt: {k}"))
}
fn fstr(v: &Value, k: &str) -> Result<String, String> {
    field(v, k)?
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| format!("Feld {k} ist kein String"))
}
fn fint(v: &Value, k: &str) -> Result<i64, String> {
    field(v, k)?
        .as_i64()
        .ok_or_else(|| format!("Feld {k} ist kein Integer"))
}
fn expect(v: &Value, k: &str, want: &str) -> Result<(), String> {
    let got = fstr(v, k)?;
    if got == want {
        Ok(())
    } else {
        Err(format!("Feld {k}: erwartet '{want}', war '{got}'"))
    }
}
/// Exakte Feldmenge: jedes erwartete Feld vorhanden, kein zusätzliches (fail-closed).
fn exact_keys(v: &Value, allowed: &[&str], where_: &str) -> Result<(), String> {
    let obj = v
        .as_object()
        .ok_or_else(|| format!("{where_} ist kein Objekt"))?;
    for k in allowed {
        if !obj.contains_key(*k) {
            return Err(format!("{where_}: Feld fehlt: {k}"));
        }
    }
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("{where_}: unerlaubtes Feld: {k}"));
        }
    }
    Ok(())
}
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}
fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
/// ID/Version: ASCII `[a-z0-9][a-z0-9._-]{0,95}`, keine Pfade.
fn valid_id(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 96 {
        return false;
    }
    let first_ok = b[0].is_ascii_lowercase() || b[0].is_ascii_digit();
    if !first_ok {
        return false;
    }
    b.iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'_' || c == b'-')
}

/// Dekodiert kanonisches **Standard**-Base64 (mit Padding): Längengatter VOR der
/// Allokation, kein `trim`, und exakte Rückencodierung gegen nicht-kanonische Eingaben.
fn decode_std_b64(s: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let max_encoded = max_bytes.div_ceil(3) * 4;
    if s.len() > max_encoded {
        return Err("Base64-Feld überschreitet die erlaubte Länge.".to_string());
    }
    let raw = STANDARD
        .decode(s.as_bytes())
        .map_err(|_| "Kein gültiges Standard-Base64.".to_string())?;
    if raw.len() > max_bytes {
        return Err("Dekodierte Größe über Limit.".to_string());
    }
    if STANDARD.encode(&raw) != s {
        return Err("Nicht-kanonisches Base64 (Rückencodierung weicht ab).".to_string());
    }
    Ok(raw)
}

/// libsodium-kompatible Sealed-Box öffnen (X25519 + XSalsa20-Poly1305). Nur Öffnen,
/// kein selbstgebautes Wrap. Erwartet exakt 80 Byte (`eph_pk32 || box48`).
fn sealed_box_open(secret32: &[u8; 32], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    use crypto_box::SecretKey;
    if sealed.len() != 80 {
        return Err(format!("wrapped_cek: erwartet 80 Byte, war {}", sealed.len()));
    }
    let sk = SecretKey::from_bytes(*secret32);
    let opened = sk
        .unseal(sealed)
        .map_err(|_| "Sealed Box konnte nicht geöffnet werden (falscher Zielschlüssel?).".to_string())?;
    Ok(Zeroizing::new(opened))
}

/// Eigener X25519-Public-Key (32 Byte) aus dem Privatkey.
fn x25519_public(secret32: &[u8; 32]) -> [u8; 32] {
    crypto_box::SecretKey::from_bytes(*secret32)
        .public_key()
        .to_bytes()
}

// ---- Hauptpfad ----------------------------------------------------------------

/// Verifiziert ein Content-Bundle vollständig und gibt bei Erfolg den reinen Inhalt zurück.
/// Reihenfolge exakt nach Vertrag; jede Abweichung ⇒ `Err` (fail-closed).
pub fn verify_and_open(bundle: &Value, ctx: &LoaderContext) -> Result<VerifiedContent, String> {
    // 0. Wurzelstruktur (exakte Feldmenge) + Contract.
    exact_keys(bundle, &["contract", "license", "artifact", "grant"], "Bundle")?;
    expect(bundle, "contract", PLUGIN_CONTRACT)?;
    let license = field(bundle, "license")?;
    let artifact = field(bundle, "artifact")?;
    let grant = field(bundle, "grant")?;

    // 1. Lizenz-Envelope: exakte Feldmenge, Signatur gegen Pin, gebundene Bewertung.
    exact_keys(
        license,
        &[
            "status",
            "key_id",
            "signature_alg",
            "server_time",
            "signed_license",
            "signature",
        ],
        "license",
    )?;
    let signed_license = field(license, "signed_license")?;
    let lic_sig = fstr(license, "signature")?;
    verify_signed_license(signed_license, &lic_sig, ctx.pinned_ed25519_b64)
        .map_err(|e| format!("Lizenzsignatur: {e}"))?;
    let now_rfc = unix_to_rfc3339(ctx.now_unix);
    let view = evaluate_bound(
        signed_license,
        &now_rfc,
        ctx.expected_product_id,
        ctx.expected_installation_id,
    );
    if !view.entitled_now {
        return Err(format!("Lizenz nicht berechtigt: {}", view.reason));
    }
    // Lizenz-ID ist Pflicht und bindet später den Grant.
    let license_id = fstr(signed_license, "license_id")?;
    if license_id.is_empty() {
        return Err("signed_license.license_id ist leer.".to_string());
    }

    // 2. artifact (exakte Feldmenge) + Manifest-Envelope-Signatur gegen Pin.
    exact_keys(artifact, &["manifest", "ciphertext"], "artifact")?;
    let manifest = field(artifact, "manifest")?;
    exact_keys(
        manifest,
        &["payload", "key_id", "signature_alg", "signature"],
        "manifest",
    )?;
    let m_payload = field(manifest, "payload")?;
    expect(manifest, "signature_alg", "Ed25519")?;
    let m_sig = fstr(manifest, "signature")?;
    verify_signed_license(m_payload, &m_sig, ctx.pinned_ed25519_b64)
        .map_err(|e| format!("Manifestsignatur: {e}"))?;

    // 3. Grant-Envelope: exakte Feldmenge + Signatur gegen denselben Pin.
    exact_keys(
        grant,
        &["payload", "key_id", "signature_alg", "signature"],
        "grant",
    )?;
    let g_payload = field(grant, "payload")?;
    expect(grant, "signature_alg", "Ed25519")?;
    let g_sig = fstr(grant, "signature")?;
    verify_signed_license(g_payload, &g_sig, ctx.pinned_ed25519_b64)
        .map_err(|e| format!("Grantsignatur: {e}"))?;

    // 4. Manifest-Felder (exakte Feldmenge + Validierung).
    exact_keys(
        m_payload,
        &[
            "contract",
            "plugin_id",
            "version",
            "kind",
            "required_feature",
            "enc_alg",
            "plaintext_sha256",
            "plaintext_bytes",
            "nonce",
            "ciphertext_sha256",
            "ciphertext_bytes",
        ],
        "manifest.payload",
    )?;
    expect(m_payload, "contract", PLUGIN_CONTRACT)?;
    expect(m_payload, "kind", "content")?;
    expect(m_payload, "enc_alg", ENC_ALG)?;
    let plugin_id = fstr(m_payload, "plugin_id")?;
    let version = fstr(m_payload, "version")?;
    if !valid_id(&plugin_id) || !valid_id(&version) {
        return Err("plugin_id/version verletzt das erlaubte ASCII-Muster.".to_string());
    }
    let required_feature = fstr(m_payload, "required_feature")?;
    // Exakte Pro7-Allowlist (die 7 Governance/Pro-Flags), nicht nur Form + true.
    if !GOVERNANCE_FLAGS.contains(&required_feature.as_str()) {
        return Err(format!(
            "required_feature '{required_feature}' ist nicht in der Pro7-Allowlist."
        ));
    }
    // required_feature muss in der signierten Lizenz strikt boolean true sein.
    let feature_true = signed_license
        .get("features")
        .and_then(|f| f.get(&required_feature))
        .and_then(|v| v.as_bool())
        == Some(true);
    if !feature_true {
        return Err(format!(
            "required_feature '{required_feature}' ist in der signierten Lizenz nicht true."
        ));
    }

    let plaintext_bytes = fint(m_payload, "plaintext_bytes")?;
    let ciphertext_bytes = fint(m_payload, "ciphertext_bytes")?;
    if !(0..=MAX_PLAINTEXT).contains(&plaintext_bytes) {
        return Err("plaintext_bytes außerhalb [0, 1 MiB].".to_string());
    }
    let expected_ct = plaintext_bytes
        .checked_add(16)
        .ok_or_else(|| "Byte-Arithmetik überläuft.".to_string())?;
    if ciphertext_bytes != expected_ct {
        return Err("ciphertext_bytes ≠ plaintext_bytes + 16.".to_string());
    }
    let plaintext_sha256 = fstr(m_payload, "plaintext_sha256")?;
    let ciphertext_sha256 = fstr(m_payload, "ciphertext_sha256")?;
    if !is_lower_hex64(&plaintext_sha256) || !is_lower_hex64(&ciphertext_sha256) {
        return Err("Hash ist kein lowercase-64-Hex.".to_string());
    }
    let nonce = decode_std_b64(&fstr(m_payload, "nonce")?, 24)?;
    if nonce.len() != 24 {
        return Err("nonce hat nicht 24 Byte.".to_string());
    }

    // Ciphertext steht im artifact (nicht im signierten Manifest-Payload).
    let ciphertext = decode_std_b64(&fstr(artifact, "ciphertext")?, ciphertext_bytes as usize)?;
    if ciphertext.len() != ciphertext_bytes as usize {
        return Err("ciphertext-Länge passt nicht zu ciphertext_bytes.".to_string());
    }
    if sha256_hex(&ciphertext) != ciphertext_sha256 {
        return Err("ciphertext_sha256 stimmt nicht.".to_string());
    }

    // 5. Grant-Felder (exakte Feldmenge) + Bindungen.
    exact_keys(
        g_payload,
        &[
            "contract",
            "product_id",
            "license_id",
            "installation_id",
            "installation_key_sha256",
            "license_sha256",
            "manifest_sha256",
            "wrap_alg",
            "wrapped_cek",
            "issued_at",
            "offline_valid_until",
        ],
        "grant.payload",
    )?;
    expect(g_payload, "contract", PLUGIN_CONTRACT)?;
    expect(g_payload, "product_id", ctx.expected_product_id)?;
    expect(g_payload, "installation_id", ctx.expected_installation_id)?;
    expect(g_payload, "license_id", &license_id)?;
    expect(g_payload, "wrap_alg", WRAP_ALG)?;
    let own_pub = x25519_public(ctx.installation_x25519_secret);
    if fstr(g_payload, "installation_key_sha256")? != sha256_hex(&own_pub) {
        return Err("Grant ist an einen anderen Installationsschlüssel gebunden.".to_string());
    }
    if fstr(g_payload, "license_sha256")? != sha256_hex(canonical_json(signed_license).as_bytes()) {
        return Err("license_sha256 des Grants passt nicht zur Lizenz.".to_string());
    }
    if fstr(g_payload, "manifest_sha256")? != sha256_hex(canonical_json(m_payload).as_bytes()) {
        return Err("manifest_sha256 des Grants passt nicht zum Manifest.".to_string());
    }

    // 6. Zeit-/Offline-Fristen: geprüfte Arithmetik; Lizenzfrist muss vorhanden & strikt
    //    geparst sein (kein stilles Überspringen). Ablauf spätestens bei now >= until.
    let issued_at = fint(g_payload, "issued_at")?;
    let offline_valid_until = fint(g_payload, "offline_valid_until")?;
    if !(0..=MAX_UNIX).contains(&issued_at) || !(0..=MAX_UNIX).contains(&offline_valid_until) {
        return Err("Grant-Zeitstempel außerhalb des erlaubten Bereichs.".to_string());
    }
    if offline_valid_until <= issued_at {
        return Err("Grant: offline_valid_until liegt nicht nach issued_at.".to_string());
    }
    if offline_valid_until - issued_at > MAX_OFFLINE_SECS {
        return Err("Grant-Offline-Spanne überschreitet 30 Tage.".to_string());
    }
    let skew_floor = ctx
        .now_unix
        .checked_add(CLOCK_SKEW_SECS)
        .ok_or_else(|| "Zeit-Arithmetik überläuft.".to_string())?;
    if skew_floor < issued_at {
        return Err("Grant liegt in der Zukunft (Zeitrücklauf?).".to_string());
    }
    if ctx.now_unix >= offline_valid_until {
        return Err("Grant ist offline abgelaufen.".to_string());
    }
    // Lizenz-Offline-Frist ist Pflicht und muss strikt kalendergeparst werden.
    let lic_until = signed_license
        .get("offline_valid_until")
        .and_then(|v| v.as_str())
        .and_then(parse_instant_unix)
        .ok_or_else(|| {
            "signed_license.offline_valid_until fehlt oder ist kein striktes UTC-Datum.".to_string()
        })?;
    if offline_valid_until > lic_until {
        return Err("Grant-Offline-Frist überschreitet die Lizenz-Offline-Frist.".to_string());
    }

    // 7. Sealed-Box öffnen → CEK (32 Byte, wird nach Gebrauch zeroized).
    let wrapped = decode_std_b64(&fstr(g_payload, "wrapped_cek")?, 80)?;
    let cek = sealed_box_open(ctx.installation_x25519_secret, &wrapped)?;
    if cek.len() != 32 {
        return Err("Entpackter CEK hat nicht 32 Byte.".to_string());
    }

    // 8. AEAD entschlüsseln mit exaktem AAD = canonical_json(Manifest OHNE
    //    nonce, ciphertext_sha256, ciphertext_bytes).
    let mut aad_value = m_payload.clone();
    if let Some(obj) = aad_value.as_object_mut() {
        obj.remove("nonce");
        obj.remove("ciphertext_sha256");
        obj.remove("ciphertext_bytes");
    }
    let aad = canonical_json(&aad_value);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(cek.as_slice()));
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "AEAD-Entschlüsselung/Authentisierung fehlgeschlagen.".to_string())?;

    // 9. Klartext-Größe/-Hash (Klartext unverändert verhasht, nicht neu formatiert).
    if plaintext.len() != plaintext_bytes as usize {
        return Err("Klartextlänge passt nicht zu plaintext_bytes.".to_string());
    }
    if sha256_hex(&plaintext) != plaintext_sha256 {
        return Err("plaintext_sha256 stimmt nicht.".to_string());
    }

    // 10. Reiner Daten-Inhalt: UTF-8-JSON-Objekt. Kein Code-/Pfad-/WASM-Laden.
    let content: Value =
        serde_json::from_slice(&plaintext).map_err(|_| "Klartext ist kein JSON.".to_string())?;
    if !content.is_object() {
        return Err("Content ist kein JSON-Objekt.".to_string());
    }

    Ok(VerifiedContent {
        plugin_id,
        version,
        required_feature,
        license_id,
        content,
    })
}

/// Prüft die signierte Registrierungsquittung der `/plugins/installation-key`-Antwort:
/// exakte Feldmenge, Signatur gegen Pin, Zweck, Frische (`issued_at`) und Rückbindung an
/// den **eigenen** Public-Key, die aktuelle Lizenz/Installation. Ersetzt niemals den
/// lokalen privaten Key. `expected_license_id` darf nicht leer sein.
#[allow(dead_code)] // Grundbaustein; aufgerufen beim /plugins/installation-key-Wiring
pub fn verify_registration_receipt(
    receipt: &Value,
    ctx: &LoaderContext,
    expected_license_id: &str,
) -> Result<(), String> {
    if expected_license_id.is_empty() {
        return Err("expected_license_id darf nicht leer sein.".to_string());
    }
    exact_keys(
        receipt,
        &["payload", "key_id", "signature_alg", "signature"],
        "receipt",
    )?;
    let payload = field(receipt, "payload")?;
    expect(receipt, "signature_alg", "Ed25519")?;
    let sig = fstr(receipt, "signature")?;
    verify_signed_license(payload, &sig, ctx.pinned_ed25519_b64)
        .map_err(|e| format!("Quittungssignatur: {e}"))?;
    exact_keys(
        payload,
        &[
            "contract",
            "purpose",
            "product_id",
            "license_id",
            "installation_id",
            "installation_key_sha256",
            "issued_at",
        ],
        "receipt.payload",
    )?;
    expect(payload, "contract", PLUGIN_CONTRACT)?;
    expect(payload, "purpose", "installation_key_registered")?;
    expect(payload, "product_id", ctx.expected_product_id)?;
    expect(payload, "installation_id", ctx.expected_installation_id)?;
    expect(payload, "license_id", expected_license_id)?;
    let own_pub = x25519_public(ctx.installation_x25519_secret);
    if fstr(payload, "installation_key_sha256")? != sha256_hex(&own_pub) {
        return Err("Quittung bindet an einen fremden Installationsschlüssel.".to_string());
    }
    // Frische: issued_at im Fenster [now - MAX_AGE, now + skew].
    let issued_at = fint(payload, "issued_at")?;
    if !(0..=MAX_UNIX).contains(&issued_at) {
        return Err("Quittung issued_at außerhalb des erlaubten Bereichs.".to_string());
    }
    let upper = ctx
        .now_unix
        .checked_add(CLOCK_SKEW_SECS)
        .ok_or_else(|| "Zeit-Arithmetik überläuft.".to_string())?;
    let lower = ctx
        .now_unix
        .checked_sub(RECEIPT_MAX_AGE_SECS)
        .ok_or_else(|| "Zeit-Arithmetik überläuft.".to_string())?;
    if issued_at > upper || issued_at < lower {
        return Err("Quittung ist nicht frisch (issued_at außerhalb des Fensters).".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    struct Built {
        bundle: Value,
        pin_b64: String,
        signing_seed: [u8; 32],
        x25519_secret: [u8; 32],
        now: i64,
        product: String,
        installation: String,
    }

    fn sign_envelope(signing: &SigningKey, payload: Value) -> Value {
        let msg = canonical_json(&payload);
        let sig = signing.sign(msg.as_bytes());
        json!({
            "payload": payload,
            "key_id": "test-key",
            "signature_alg": "Ed25519",
            "signature": STANDARD.encode(sig.to_bytes()),
        })
    }

    fn build_bundle() -> Built {
        let signing_seed = [7u8; 32];
        let signing = SigningKey::from_bytes(&signing_seed);
        let pin_b64 = STANDARD.encode(signing.verifying_key().to_bytes());

        let x_secret = crypto_box::SecretKey::from_bytes([9u8; 32]);
        let x_secret_bytes = x_secret.to_bytes();
        let x_public = x_secret.public_key().to_bytes();

        let product = "aegis-pro".to_string();
        let installation = "inst-test-0001".to_string();
        let license_id = "lic-test-1".to_string();
        let now = parse_instant_unix("2027-01-10T00:00:00Z").unwrap();

        let signed_license = json!({
            "status": "active",
            "product_id": product,
            "installation_id": installation,
            "license_id": license_id,
            "perpetual": false,
            "expires_at": "2027-02-01T00:00:00Z",
            "offline_valid_until": "2027-02-01T00:00:00Z",
            "feature_contract": "aegis.features/1",
            "features": { "governance_export": true },
        });
        let signed_env = sign_envelope(&signing, signed_license.clone());
        let license = json!({
            "status": "active",
            "key_id": "test-key",
            "signature_alg": "Ed25519",
            "server_time": "2027-01-10T00:00:00Z",
            "signed_license": signed_env["payload"].clone(),
            "signature": signed_env["signature"].clone(),
        });

        let plaintext = serde_json::to_vec(&json!({
            "catalog": "synthetic-governance",
            "items": [ {"id": "c1", "title": "Beispiel"} ]
        }))
        .unwrap();
        let cek = [3u8; 32];
        let nonce = [5u8; 24];

        let aad_value = json!({
            "contract": PLUGIN_CONTRACT,
            "plugin_id": "synthetic-governance",
            "version": "1.0.0",
            "kind": "content",
            "required_feature": "governance_export",
            "enc_alg": ENC_ALG,
            "plaintext_sha256": sha256_hex(&plaintext),
            "plaintext_bytes": plaintext.len(),
        });
        let aad = canonical_json(&aad_value);
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&cek));
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .unwrap();

        let manifest_payload = json!({
            "contract": PLUGIN_CONTRACT,
            "plugin_id": "synthetic-governance",
            "version": "1.0.0",
            "kind": "content",
            "required_feature": "governance_export",
            "enc_alg": ENC_ALG,
            "plaintext_sha256": sha256_hex(&plaintext),
            "plaintext_bytes": plaintext.len(),
            "nonce": STANDARD.encode(nonce),
            "ciphertext_sha256": sha256_hex(&ciphertext),
            "ciphertext_bytes": ciphertext.len(),
        });
        let manifest = sign_envelope(&signing, manifest_payload.clone());

        let mut rng = rand::rngs::OsRng;
        let wrapped = crypto_box::PublicKey::from(x_public)
            .seal(&mut rng, &cek)
            .unwrap();

        let grant_payload = json!({
            "contract": PLUGIN_CONTRACT,
            "product_id": product,
            "license_id": license_id,
            "installation_id": installation,
            "installation_key_sha256": sha256_hex(&x_public),
            "license_sha256": sha256_hex(canonical_json(&signed_license).as_bytes()),
            "manifest_sha256": sha256_hex(canonical_json(&manifest_payload).as_bytes()),
            "wrap_alg": WRAP_ALG,
            "wrapped_cek": STANDARD.encode(&wrapped),
            "issued_at": now - 10,
            "offline_valid_until": now + 3600,
        });
        let grant = sign_envelope(&signing, grant_payload);

        let bundle = json!({
            "contract": PLUGIN_CONTRACT,
            "license": license,
            "artifact": { "manifest": manifest, "ciphertext": STANDARD.encode(&ciphertext) },
            "grant": grant,
        });

        Built {
            bundle,
            pin_b64,
            signing_seed,
            x25519_secret: x_secret_bytes,
            now,
            product,
            installation,
        }
    }

    fn ctx<'a>(b: &'a Built) -> LoaderContext<'a> {
        LoaderContext {
            pinned_ed25519_b64: &b.pin_b64,
            installation_x25519_secret: &b.x25519_secret,
            expected_product_id: &b.product,
            expected_installation_id: &b.installation,
            now_unix: b.now,
        }
    }

    #[test]
    fn happy_path_opens_content() {
        let b = build_bundle();
        let out = verify_and_open(&b.bundle, &ctx(&b)).expect("sollte sich öffnen");
        assert_eq!(out.plugin_id, "synthetic-governance");
        assert_eq!(out.required_feature, "governance_export");
        assert_eq!(out.license_id, "lic-test-1");
        assert_eq!(out.content["catalog"], json!("synthetic-governance"));
    }

    #[test]
    fn rejects_wrong_installation_key() {
        let b = build_bundle();
        let other = [1u8; 32];
        let c = LoaderContext {
            installation_x25519_secret: &other,
            ..ctx(&b)
        };
        assert!(verify_and_open(&b.bundle, &c).is_err());
    }

    #[test]
    fn rejects_tampered_manifest_signature() {
        let mut b = build_bundle();
        b.bundle["artifact"]["manifest"]["payload"]["version"] = json!("9.9.9");
        assert!(verify_and_open(&b.bundle, &ctx(&b)).is_err());
    }

    #[test]
    fn rejects_extra_field_in_manifest_payload() {
        let mut b = build_bundle();
        let signing = SigningKey::from_bytes(&b.signing_seed);
        // Zusätzliches Feld einfügen und sauber neu signieren → Signatur passt, aber
        // die exakte Feldmenge greift (unknown-field-Gate).
        let mut payload = b.bundle["artifact"]["manifest"]["payload"].clone();
        payload["extra"] = json!(1);
        b.bundle["artifact"]["manifest"] = sign_envelope(&signing, payload);
        let err = verify_and_open(&b.bundle, &ctx(&b)).unwrap_err();
        assert!(err.contains("unerlaubtes Feld"), "war: {err}");
    }

    #[test]
    fn rejects_feature_not_in_pro7() {
        // required_feature außerhalb der Pro7-Allowlist ⇒ gesperrt (vor Entschlüsselung).
        let mut b = build_bundle();
        let signing = SigningKey::from_bytes(&b.signing_seed);
        let mut payload = b.bundle["artifact"]["manifest"]["payload"].clone();
        payload["required_feature"] = json!("deployment_server");
        b.bundle["artifact"]["manifest"] = sign_envelope(&signing, payload);
        let err = verify_and_open(&b.bundle, &ctx(&b)).unwrap_err();
        assert!(err.contains("Pro7-Allowlist"), "war: {err}");
    }

    #[test]
    fn rejects_grant_license_id_mismatch() {
        let mut b = build_bundle();
        let signing = SigningKey::from_bytes(&b.signing_seed);
        let mut payload = b.bundle["grant"]["payload"].clone();
        payload["license_id"] = json!("lic-anderes");
        b.bundle["grant"] = sign_envelope(&signing, payload);
        assert!(verify_and_open(&b.bundle, &ctx(&b)).is_err());
    }

    #[test]
    fn rejects_expired_grant() {
        let b = build_bundle();
        let c = LoaderContext {
            now_unix: b.now + 100_000,
            ..ctx(&b)
        };
        assert!(verify_and_open(&b.bundle, &c).is_err());
    }

    #[test]
    fn rejects_wrong_pin() {
        let b = build_bundle();
        let wrong_pin = STANDARD.encode([2u8; 32]);
        let c = LoaderContext {
            pinned_ed25519_b64: &wrong_pin,
            ..ctx(&b)
        };
        assert!(verify_and_open(&b.bundle, &c).is_err());
    }

    // --- Echter PHP→Rust-Interop gegen Codex' einmalige Fixture -----------------
    // Muss hier tatsächlich laufen (Fixturepfad existiert laut Vertrag). Ein
    // übersprungener Lauf ist KEIN Interop-Erfolg und wird im Bericht nicht gezählt.
    // Der private X25519-Testkey bleibt ausschließlich im Prozessspeicher.
    #[test]
    fn php_fixture_interop() {
        use std::io::Write;
        use std::path::Path;
        use std::process::{Command, Stdio};

        let php = r"I:\DSG-Codex\2026-10-07\new-chat\work\php83-test-runtime\php.exe";
        let ext_dir = r"I:\DSG-Codex\2026-10-07\new-chat\work\php83-test-runtime\ext";
        let fixture =
            r"I:\DSG-Codex\2026-10-07\new-chat\work\AEGIS-Plugin07-20261224\tests\fixture.php";
        if !Path::new(php).exists() || !Path::new(fixture).exists() {
            eprintln!("INTEROP-SKIPPED: Fixture/PHP nicht erreichbar – zählt NICHT als Beleg.");
            return;
        }

        let secret = crypto_box::SecretKey::generate(&mut rand::rngs::OsRng);
        let secret_bytes = secret.to_bytes();
        let public_b64 = STANDARD.encode(secret.public_key().to_bytes());

        let mut child = Command::new(php)
            .args([
                "-d",
                &format!("extension_dir={ext_dir}"),
                "-d",
                "extension=sodium",
                fixture,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("PHP-Fixture startet");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(public_b64.as_bytes())
            .unwrap();
        let out = child.wait_with_output().expect("PHP-Fixture läuft");
        assert!(
            out.status.success(),
            "PHP-Fixture-Fehler: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout).expect("Fixture-JSON");
        assert_eq!(parsed["production"], json!(false));

        let pin = parsed["public_key"].as_str().expect("Testpin").to_string();
        let bundle = &parsed["bundle"];
        let sl = &bundle["license"]["signed_license"];
        let product = sl["product_id"].as_str().unwrap().to_string();
        let installation = sl["installation_id"].as_str().unwrap().to_string();
        let issued_at = bundle["grant"]["payload"]["issued_at"].as_i64().unwrap();

        let c = LoaderContext {
            pinned_ed25519_b64: &pin,
            installation_x25519_secret: &secret_bytes,
            expected_product_id: &product,
            expected_installation_id: &installation,
            now_unix: issued_at + 1,
        };
        let opened = verify_and_open(bundle, &c).expect("Codex-Fixture-Bundle sollte sich öffnen");

        // expected_plaintext ist ein String mit den unveränderten Klartextbytes:
        // zu JSON parsen und gegen den geladenen Content vergleichen, zusätzlich den
        // Hash der unveränderten Bytes gegen das Manifest prüfen.
        let expected_str = parsed["expected_plaintext"]
            .as_str()
            .expect("expected_plaintext als String");
        let expected_json: Value =
            serde_json::from_str(expected_str).expect("expected_plaintext ist JSON");
        assert_eq!(opened.content, expected_json, "Content weicht ab");
        let manifest_hash = bundle["artifact"]["manifest"]["payload"]["plaintext_sha256"]
            .as_str()
            .unwrap();
        assert_eq!(
            sha256_hex(expected_str.as_bytes()),
            manifest_hash,
            "Hash der unveränderten Klartextbytes weicht vom Manifest ab"
        );
        eprintln!("INTEROP-RAN: PHP→Rust-Content-Bundle erfolgreich geöffnet und verglichen.");
    }
}
