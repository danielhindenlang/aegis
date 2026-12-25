//! Readiness-Verifizierer für den geplanten Bereitschaftsvertrag `aegis.plugins.readiness/1`
//! (Hosting10). **Rein lokal, fail-closed.** Kein Produktions-HTTP, keine Commands, keine GUI,
//! kein OS-Keyring, keine Aufhebung der Loopbackgrenze. Ändert weder den Pluginvertrag
//! `aegis.plugins/1` noch den Lizenzvertrag 0.2.1.
//!
//! Der Verifizierer prüft eine signierte Bereitschaftsantwort vollständig gegen einen **explizit
//! erwarteten** Kontext (Pin, key_id, Origin, Namespace, Produkt/Lizenz/Installation, erwartete
//! Deployment-/Kataloghashes, Zeitfenster). Ein lokales Anfrageobjekt hält genau den ausstehenden
//! Nonce und wird **nur nach vollständig erfolgreicher Prüfung einmalig** verbraucht; ein zweiter
//! Verwertungsversuch wird verweigert. Es gibt **keinen** globalen/persistenten Noncecache und
//! (jetzt) **keine** Command-Anbindung.
//!
//! Der Bereitschaftsnachweis ist KEINE Lizenz und ersetzt KEINE Feature-/Konto-/Widerrufsprüfung.
//! Die serverseitigen Bereitstellungs-Gates (native_schema_ready … release_accepted) sind NICHT
//! Teil der signierten Feldmenge; eine gültige Readiness-Signatur bedeutet, dass der Server sie
//! vor Ausstellung erzwungen hat (sonst 503). Erwartete Deployment-/Kataloghashes stammen künftig
//! aus geprüfter Releasebindung; derzeit nur Testkontext.

// Bewusst noch nicht command-/HTTP-verdrahtet (Hosting10-Vertrag: keine Command-Anbindung jetzt).
// Der Verifizierer ist vorbereitet und wird nur durch gezielte Tests genutzt, daher dead_code.
#![allow(dead_code)]

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::dsg_license::verify_signed_license;
use crate::plugin_content::PLUGIN_CONTRACT;

pub const READINESS_CONTRACT: &str = "aegis.plugins.readiness/1";
pub const READINESS_PURPOSE: &str = "plugin_transport_ready";
pub const FEATURE_CONTRACT: &str = "aegis.features/1";
// Feste produktive Bindungen des Bereitschaftsvertrags; der Kontext darf nichts anderes erwarten.
pub const ORIGIN: &str = "https://dsgsuisse.ch";
pub const API_NAMESPACE: &str = "dsg-aegis/v1";
pub const PRODUCT_ID: &str = "aegis-pro";
pub const PATH_INSTALLATION_KEY: &str = "/dsg-aegis/v1/plugins/installation-key";
pub const PATH_BUNDLE: &str = "/dsg-aegis/v1/plugins/bundle";
const MAX_TTL_SECS: i64 = 60;
const MAX_UNIX: i64 = 4_102_444_800; // 2100-01-01, konsistent mit plugin_content

/// Explizit erwarteter Prüfkontext. Alle Werte sind erwartete Bindungen, keine Vorschläge.
pub struct ReadinessContext<'a> {
    pub pinned_ed25519_b64: &'a str,
    pub expected_key_id: &'a str,
    pub expected_origin: &'a str,
    pub expected_api_namespace: &'a str,
    pub expected_product_id: &'a str,
    pub expected_license_id: &'a str,
    pub expected_installation_id: &'a str,
    pub expected_deployment_sha256: &'a str,
    pub expected_catalog_sha256: &'a str,
    /// Vertrauenswürdiger aktueller Zeitpunkt (Caller liefert den Monotonie-Anker; der Verifizierer
    /// hat selbst keine Uhr und keine Toleranz).
    pub now_unix: i64,
}

/// Ergebnis einer bestandenen Prüfung (keine geheimen Werte).
#[derive(Debug, PartialEq, Eq)]
pub struct ReadinessProof {
    pub origin: String,
    pub api_namespace: String,
    pub license_id: String,
    pub installation_id: String,
    pub not_after: i64,
}

/// Einmalig verbrauchbares Anfrageobjekt: hält genau den ausstehenden Nonce.
pub struct ReadinessRequest {
    nonce_hex: String,
    consumed: bool,
}

impl ReadinessRequest {
    /// Frischer Nonce: 32 Zufallsbytes als 64 kleine Hexzeichen.
    pub fn new() -> Result<Self, String> {
        let mut raw = [0u8; 32];
        getrandom::getrandom(&mut raw).map_err(|_| "Nonce-Erzeugung fehlgeschlagen.".to_string())?;
        Ok(Self { nonce_hex: hex_lower(&raw), consumed: false })
    }

    /// Der ausstehende Nonce (für den Request an das Backend; nicht geheim).
    pub fn nonce(&self) -> &str {
        &self.nonce_hex
    }

    /// Prüft die Readiness-Antwort vollständig und verbraucht das Objekt **nur bei vollem Erfolg**.
    /// Eine fehlgeschlagene Prüfung lässt das Objekt ausstehend (kein Verbrauch). Ein zweiter
    /// Versuch nach Erfolg wird verweigert.
    pub fn verify_and_consume(
        &mut self,
        response: &Value,
        ctx: &ReadinessContext,
    ) -> Result<ReadinessProof, String> {
        if self.consumed {
            return Err("Anfrageobjekt bereits verbraucht (Nonce einmalig).".into());
        }
        let proof = verify_readiness_response(response, ctx, &self.nonce_hex)?;
        self.consumed = true;
        Ok(proof)
    }

    #[cfg(test)]
    fn from_hex(nonce_hex: &str) -> Self {
        Self { nonce_hex: nonce_hex.to_string(), consumed: false }
    }
}

/// key_id-Ableitung wie im Original-Crypto: erste 16 kleine Hexzeichen von sha256(pubkey 32 Byte).
fn derive_key_id(pin_b64: &str) -> Result<String, String> {
    let raw = STANDARD
        .decode(pin_b64.trim())
        .map_err(|_| "Pin (Base64) nicht lesbar.".to_string())?;
    let pk: [u8; 32] = raw
        .try_into()
        .map_err(|_| "Pin hat nicht 32 Byte.".to_string())?;
    let digest = Sha256::digest(pk);
    Ok(hex_lower(digest.as_slice())[..16].to_string())
}

/// Validiert den expliziten Kontext selbst (fail-closed), damit ein falsch provisionierter Kontext
/// keine fremde/http-Origin, keinen falschen Namespace/Produkt und keine irreführende key_id
/// zulässt. Die key_id wird aus dem erwarteten Pin abgeleitet, nicht nur per Stringgleichheit.
fn validate_context(ctx: &ReadinessContext) -> Result<(), String> {
    if ctx.expected_origin != ORIGIN {
        return Err("Erwartete Origin ist nicht die feste HTTPS-Origin https://dsgsuisse.ch.".into());
    }
    if ctx.expected_api_namespace != API_NAMESPACE {
        return Err("Erwarteter API-Namespace weicht von dsg-aegis/v1 ab.".into());
    }
    if ctx.expected_product_id != PRODUCT_ID {
        return Err("Erwartetes Produkt weicht von aegis-pro ab.".into());
    }
    let derived = derive_key_id(ctx.pinned_ed25519_b64)?;
    if ctx.expected_key_id.is_empty() || ctx.expected_key_id != derived {
        return Err("Erwartete key_id passt nicht zur sha256-Ableitung des Pins.".into());
    }
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn is_hex64_lower(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn as_object<'a>(v: &'a Value, ctx: &str) -> Result<&'a serde_json::Map<String, Value>, String> {
    v.as_object().ok_or_else(|| format!("{ctx}: kein JSON-Objekt."))
}

/// Exakte Feldmenge: kein fehlendes, kein zusätzliches Feld.
fn exact_keys(v: &Value, keys: &[&str], ctx: &str) -> Result<(), String> {
    let obj = as_object(v, ctx)?;
    if obj.len() != keys.len() || !keys.iter().all(|k| obj.contains_key(*k)) {
        return Err(format!("{ctx}: unerwartete Feldmenge."));
    }
    Ok(())
}

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a Value, String> {
    v.get(key).ok_or_else(|| format!("Feld {key} fehlt."))
}

fn fstr(v: &Value, key: &str) -> Result<String, String> {
    field(v, key)?
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| format!("Feld {key} ist kein String."))
}

fn expect_str(v: &Value, key: &str, expected: &str) -> Result<(), String> {
    if fstr(v, key)? != expected {
        return Err(format!("Feld {key} weicht ab."));
    }
    Ok(())
}

/// Strikter JSON-Integer (kein Float, kein String).
fn int_field(v: &Value, key: &str) -> Result<i64, String> {
    field(v, key)?
        .as_i64()
        .ok_or_else(|| format!("Feld {key} ist kein JSON-Integer."))
}

fn verify_readiness_response(
    resp: &Value,
    ctx: &ReadinessContext,
    nonce: &str,
) -> Result<ReadinessProof, String> {
    // Zuerst den erwarteten Kontext selbst validieren (feste Origin/Namespace/Produkt, key_id aus Pin).
    validate_context(ctx)?;

    // Antwort exakt {contract, readiness}.
    exact_keys(resp, &["contract", "readiness"], "readiness-response")?;
    expect_str(resp, "contract", READINESS_CONTRACT)?;
    let wrapper = field(resp, "readiness")?;

    // Signatur-Envelope exakt {payload, key_id, signature_alg, signature}.
    exact_keys(wrapper, &["payload", "key_id", "signature_alg", "signature"], "readiness")?;
    let payload = field(wrapper, "payload")?;
    expect_str(wrapper, "signature_alg", "Ed25519")?;
    let key_id = fstr(wrapper, "key_id")?;
    if key_id.is_empty() || key_id != ctx.expected_key_id {
        return Err("Readiness key_id weicht ab.".into());
    }
    let signature = fstr(wrapper, "signature")?;
    verify_signed_license(payload, &signature, ctx.pinned_ed25519_b64)
        .map_err(|e| format!("Readiness-Signatur: {e}"))?;

    // Payload exakte 15 Felder.
    exact_keys(
        payload,
        &[
            "contract",
            "purpose",
            "origin",
            "api_namespace",
            "product_id",
            "license_id",
            "installation_id",
            "nonce",
            "issued_at",
            "not_after",
            "deployment_sha256",
            "catalog_sha256",
            "feature_contract",
            "plugin_contract",
            "paths",
        ],
        "readiness.payload",
    )?;
    expect_str(payload, "contract", READINESS_CONTRACT)?;
    expect_str(payload, "purpose", READINESS_PURPOSE)?;
    expect_str(payload, "origin", ctx.expected_origin)?;
    expect_str(payload, "api_namespace", ctx.expected_api_namespace)?;
    expect_str(payload, "product_id", ctx.expected_product_id)?;
    expect_str(payload, "feature_contract", FEATURE_CONTRACT)?;
    expect_str(payload, "plugin_contract", PLUGIN_CONTRACT)?;

    let license_id = fstr(payload, "license_id")?;
    if license_id.is_empty() || license_id != ctx.expected_license_id {
        return Err("Readiness license_id weicht ab.".into());
    }
    let installation_id = fstr(payload, "installation_id")?;
    if installation_id.is_empty() || installation_id != ctx.expected_installation_id {
        return Err("Readiness installation_id weicht ab.".into());
    }

    // Nonce byte-genau zum Anfrageobjekt + Format (64 kleine Hexzeichen).
    let resp_nonce = fstr(payload, "nonce")?;
    if !is_hex64_lower(&resp_nonce) {
        return Err("Readiness nonce ungültig (64 kleine Hexzeichen).".into());
    }
    if resp_nonce != nonce {
        return Err("Readiness nonce passt nicht zum Anfrageobjekt.".into());
    }

    // Deployment-/Kataloghash: Format + Bindung an erwartete Releasewerte.
    let deployment = fstr(payload, "deployment_sha256")?;
    let catalog = fstr(payload, "catalog_sha256")?;
    if !is_hex64_lower(&deployment) || !is_hex64_lower(&catalog) {
        return Err("Readiness Hashfeld ungültig (64 kleine Hexzeichen).".into());
    }
    if deployment != ctx.expected_deployment_sha256 {
        return Err("deployment_sha256 weicht ab.".into());
    }
    if catalog != ctx.expected_catalog_sha256 {
        return Err("catalog_sha256 weicht ab.".into());
    }

    // paths exakt: nur die beiden festen Pfade, keine fremden URLs/zusätzliche Schlüssel.
    let paths = field(payload, "paths")?;
    exact_keys(paths, &["installation_key", "bundle"], "readiness.payload.paths")?;
    expect_str(paths, "installation_key", PATH_INSTALLATION_KEY)?;
    expect_str(paths, "bundle", PATH_BUNDLE)?;

    // Zeitfenster: strikte Integer, 0 < issued_at <= now < not_after <= issued_at+60, keine Toleranz.
    let issued_at = int_field(payload, "issued_at")?;
    let not_after = int_field(payload, "not_after")?;
    let within = 0 < issued_at
        && issued_at <= ctx.now_unix
        && ctx.now_unix < not_after
        && not_after <= issued_at.saturating_add(MAX_TTL_SECS)
        && not_after <= MAX_UNIX;
    if !within {
        return Err("Readiness-Zeitfenster ungültig oder abgelaufen.".into());
    }

    Ok(ReadinessProof {
        origin: ctx.expected_origin.to_string(),
        api_namespace: ctx.expected_api_namespace.to_string(),
        license_id,
        installation_id,
        not_after,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    const NONCE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const DEP: &str = "aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44";
    const CAT: &str = "99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa";

    fn signer() -> (SigningKey, String) {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pin = STANDARD.encode(sk.verifying_key().to_bytes());
        (sk, pin)
    }

    fn sign_payload(sk: &SigningKey, payload: &Value) -> String {
        let msg = crate::dsg_license::canonical_json(payload);
        STANDARD.encode(sk.sign(msg.as_bytes()).to_bytes())
    }

    fn valid_payload(now: i64) -> Value {
        json!({
            "contract": READINESS_CONTRACT,
            "purpose": READINESS_PURPOSE,
            "origin": "https://dsgsuisse.ch",
            "api_namespace": "dsg-aegis/v1",
            "product_id": "aegis-pro",
            "license_id": "lic-native09",
            "installation_id": "native09_test_install",
            "nonce": NONCE,
            "issued_at": now,
            "not_after": now + 30,
            "deployment_sha256": DEP,
            "catalog_sha256": CAT,
            "feature_contract": FEATURE_CONTRACT,
            "plugin_contract": PLUGIN_CONTRACT,
            "paths": { "installation_key": PATH_INSTALLATION_KEY, "bundle": PATH_BUNDLE },
        })
    }

    fn response(sk: &SigningKey, payload: &Value, key_id: &str) -> Value {
        json!({
            "contract": READINESS_CONTRACT,
            "readiness": {
                "payload": payload,
                "key_id": key_id,
                "signature_alg": "Ed25519",
                "signature": sign_payload(sk, payload),
            }
        })
    }

    fn kid(pin: &str) -> String {
        super::derive_key_id(pin).unwrap()
    }

    fn ctx<'a>(pin: &'a str, key_id: &'a str, now: i64) -> ReadinessContext<'a> {
        ReadinessContext {
            pinned_ed25519_b64: pin,
            expected_key_id: key_id,
            expected_origin: "https://dsgsuisse.ch",
            expected_api_namespace: "dsg-aegis/v1",
            expected_product_id: "aegis-pro",
            expected_license_id: "lic-native09",
            expected_installation_id: "native09_test_install",
            expected_deployment_sha256: DEP,
            expected_catalog_sha256: CAT,
            now_unix: now,
        }
    }

    #[test]
    fn valid_readiness_verifies_then_consumes_once() {
        let (sk, pin) = signer();
        let now = 1_800_000_000;
        let key_id = kid(&pin);
        let resp = response(&sk, &valid_payload(now), &key_id);
        let mut req = ReadinessRequest::from_hex(NONCE);
        let proof = req.verify_and_consume(&resp, &ctx(&pin, &key_id, now)).expect("gültig");
        assert_eq!(proof.installation_id, "native09_test_install");
        assert_eq!(proof.not_after, now + 30);
        // Zweiter Verwertungsversuch verweigert.
        assert!(req.verify_and_consume(&resp, &ctx(&pin, &key_id, now)).is_err());
    }

    #[test]
    fn failed_attempt_does_not_consume() {
        let (sk, pin) = signer();
        let now = 1_800_000_000;
        let key_id = kid(&pin);
        let mut req = ReadinessRequest::from_hex(NONCE);
        // Falscher key_id scheitert, verbraucht aber nicht.
        let bad = response(&sk, &valid_payload(now), "wrong-key");
        assert!(req.verify_and_consume(&bad, &ctx(&pin, &key_id, now)).is_err());
        // Danach korrekte Antwort mit demselben Nonce erfolgreich.
        let good = response(&sk, &valid_payload(now), &key_id);
        assert!(req.verify_and_consume(&good, &ctx(&pin, &key_id, now)).is_ok());
    }

    #[test]
    fn wrong_pin_or_tampered_signature_rejected() {
        let (sk, _pin) = signer();
        let now = 1_800_000_000;
        // Kontext ist in sich stimmig (Pin+abgeleitete key_id eines anderen Schlüssels),
        // aber die Antwort ist mit sk signiert => Signatur gegen den fremden Pin schlägt fehl.
        let other_pin = STANDARD.encode(SigningKey::from_bytes(&[9u8; 32]).verifying_key().to_bytes());
        let other_kid = kid(&other_pin);
        let resp = response(&sk, &valid_payload(now), &other_kid);
        let mut req = ReadinessRequest::from_hex(NONCE);
        assert!(req.verify_and_consume(&resp, &ctx(&other_pin, &other_kid, now)).is_err());
    }

    #[test]
    fn extra_or_missing_payload_field_rejected() {
        let (sk, pin) = signer();
        let now = 1_800_000_000;
        let key_id = kid(&pin);
        let mut extra = valid_payload(now);
        extra["unexpected"] = json!(true);
        let r1 = response(&sk, &extra, &key_id);
        assert!(ReadinessRequest::from_hex(NONCE).verify_and_consume(&r1, &ctx(&pin, &key_id, now)).is_err());

        let mut missing = valid_payload(now);
        missing.as_object_mut().unwrap().remove("origin");
        let r2 = response(&sk, &missing, &key_id);
        assert!(ReadinessRequest::from_hex(NONCE).verify_and_consume(&r2, &ctx(&pin, &key_id, now)).is_err());
    }

    #[test]
    fn nonce_mismatch_or_bad_format_rejected() {
        let (sk, pin) = signer();
        let now = 1_800_000_000;
        let key_id = kid(&pin);
        // Antwort trägt richtigen Nonce, aber Anfrageobjekt erwartet anderen.
        let resp = response(&sk, &valid_payload(now), &key_id);
        let other = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        assert!(ReadinessRequest::from_hex(other).verify_and_consume(&resp, &ctx(&pin, &key_id, now)).is_err());

        // Grossbuchstaben-Hex ist ungültig (nur kleine Hexzeichen).
        let mut upper = valid_payload(now);
        upper["nonce"] = json!("0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef");
        let r = response(&sk, &upper, &key_id);
        assert!(ReadinessRequest::from_hex(&upper["nonce"].as_str().unwrap().to_lowercase())
            .verify_and_consume(&r, &ctx(&pin, &key_id, now))
            .is_err());
    }

    #[test]
    fn time_window_enforced_strictly() {
        let (sk, pin) = signer();
        let now = 1_800_000_000;
        let key_id = kid(&pin);

        // not_after in der Vergangenheit => abgelaufen.
        let mut expired = valid_payload(now);
        expired["issued_at"] = json!(now - 120);
        expired["not_after"] = json!(now - 60);
        let r1 = response(&sk, &expired, &key_id);
        assert!(ReadinessRequest::from_hex(NONCE).verify_and_consume(&r1, &ctx(&pin, &key_id, now)).is_err());

        // TTL > 60 s => verweigert.
        let mut longttl = valid_payload(now);
        longttl["not_after"] = json!(now + 61);
        let r2 = response(&sk, &longttl, &key_id);
        assert!(ReadinessRequest::from_hex(NONCE).verify_and_consume(&r2, &ctx(&pin, &key_id, now)).is_err());

        // issued_at als Float => kein strikter Integer.
        let mut floaty = valid_payload(now);
        floaty["issued_at"] = json!(now as f64 + 0.5);
        let r3 = response(&sk, &floaty, &key_id);
        assert!(ReadinessRequest::from_hex(NONCE).verify_and_consume(&r3, &ctx(&pin, &key_id, now)).is_err());
    }

    #[test]
    fn origin_namespace_paths_hashes_bound() {
        let (sk, pin) = signer();
        let now = 1_800_000_000;
        let key_id = kid(&pin);

        // Fremde Origin.
        let mut o = valid_payload(now);
        o["origin"] = json!("https://evil.example");
        let r1 = response(&sk, &o, &key_id);
        assert!(ReadinessRequest::from_hex(NONCE).verify_and_consume(&r1, &ctx(&pin, &key_id, now)).is_err());

        // Zusätzlicher paths-Schlüssel.
        let mut p = valid_payload(now);
        p["paths"] = json!({ "installation_key": PATH_INSTALLATION_KEY, "bundle": PATH_BUNDLE, "extra": "/x" });
        let r2 = response(&sk, &p, &key_id);
        assert!(ReadinessRequest::from_hex(NONCE).verify_and_consume(&r2, &ctx(&pin, &key_id, now)).is_err());

        // Abweichender Deployment-Hash.
        let mut d = valid_payload(now);
        d["deployment_sha256"] = json!("00000000000000000000000000000000000000000000000000000000deadbeef");
        let r3 = response(&sk, &d, &key_id);
        assert!(ReadinessRequest::from_hex(NONCE).verify_and_consume(&r3, &ctx(&pin, &key_id, now)).is_err());
    }

    #[test]
    fn toplevel_shape_enforced() {
        let (sk, pin) = signer();
        let now = 1_800_000_000;
        let key_id = kid(&pin);
        let payload = valid_payload(now);
        let wrapper = json!({
            "payload": payload,
            "key_id": &key_id,
            "signature_alg": "Ed25519",
            "signature": sign_payload(&sk, &payload),
        });
        // Zusätzliches Top-Level-Feld.
        let resp = json!({ "contract": READINESS_CONTRACT, "readiness": wrapper, "extra": 1 });
        assert!(ReadinessRequest::from_hex(NONCE).verify_and_consume(&resp, &ctx(&pin, &key_id, now)).is_err());
    }

    #[test]
    fn mis_provisioned_context_rejected() {
        let (sk, pin) = signer();
        let now = 1_800_000_000;
        let key_id = kid(&pin);
        let resp = response(&sk, &valid_payload(now), &key_id);

        // Fremde/http-Origin im Kontext: muss trotz gültiger Signatur abgelehnt werden.
        let mut http = ctx(&pin, &key_id, now);
        http.expected_origin = "http://dsgsuisse.ch";
        assert!(ReadinessRequest::from_hex(NONCE).verify_and_consume(&resp, &http).is_err());

        // Falscher Namespace im Kontext.
        let mut ns = ctx(&pin, &key_id, now);
        ns.expected_api_namespace = "dsg-aegis/v2";
        assert!(ReadinessRequest::from_hex(NONCE).verify_and_consume(&resp, &ns).is_err());

        // Falsches Produkt im Kontext.
        let mut prod = ctx(&pin, &key_id, now);
        prod.expected_product_id = "aegis-free";
        assert!(ReadinessRequest::from_hex(NONCE).verify_and_consume(&resp, &prod).is_err());

        // key_id passt nicht zur sha256-Ableitung des Pins (irreführender Kontextwert).
        let mut badkid = ctx(&pin, "deadbeefdeadbeef", now);
        badkid.expected_key_id = "deadbeefdeadbeef";
        assert!(ReadinessRequest::from_hex(NONCE).verify_and_consume(&resp, &badkid).is_err());
    }

    // --- Echter PHP↔Rust-Gegentest gegen Codex' Hosting10-One-shot-Fixture --------------------
    // Mein frischer 64-klein-Hex-Nonce geht über stdin; die Fixture erzeugt eine ephemere
    // Ed25519-LABOR-Identität (KEIN Produktionspin), eine positive Readiness-Antwort und 8 gültig
    // signierte, aber unzulässige Negativvektoren. Läuft real, wenn PHP/Fixture erreichbar sind;
    // sonst INTEROP-READINESS-SKIPPED (zählt NICHT als Beleg). Kein Server/DB/OS-Keyring.
    #[test]
    fn php_hosting10_readiness_interop() {
        use std::io::Write as _;
        use std::path::Path;
        use std::process::{Command, Stdio};

        let php = r"I:\DSG-Codex\2026-10-07\new-chat\work\php83-test-runtime\php.exe";
        let ext_dir = r"I:\DSG-Codex\2026-10-07\new-chat\work\php83-test-runtime\ext";
        let fixture = r"I:\DSG-Codex\2026-10-07\new-chat\work\AEGIS-Hosting10-20261224\tests\fixture.php";
        if !Path::new(php).exists() || !Path::new(fixture).exists() {
            eprintln!("INTEROP-READINESS-SKIPPED: PHP/Fixture nicht erreichbar – zählt NICHT als Beleg.");
            return;
        }

        let mut req = ReadinessRequest::new().unwrap();
        let nonce = req.nonce().to_string();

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
            .expect("Hosting10-Fixture startet");
        child.stdin.take().unwrap().write_all(nonce.as_bytes()).unwrap();
        let out = child.wait_with_output().expect("Hosting10-Fixture läuft");
        assert!(out.status.success(), "Fixture-Fehler: {}", String::from_utf8_lossy(&out.stderr));

        let parsed: Value = serde_json::from_slice(&out.stdout).expect("Fixture-JSON");
        assert_eq!(parsed["fixture_only"], serde_json::json!(true));
        assert_eq!(parsed["production"], serde_json::json!(false));

        let pin = parsed["public_key"].as_str().expect("Testpin").to_string();
        let key_id = parsed["key_id"].as_str().expect("key_id").to_string();
        let now = parsed["now"].as_i64().expect("now");
        let exp = &parsed["expected"];
        assert_eq!(exp["nonce"].as_str().unwrap(), nonce, "Fixture muss meinen Nonce echoen");
        let origin = exp["origin"].as_str().unwrap().to_string();
        let api_ns = exp["api_namespace"].as_str().unwrap().to_string();
        let product = exp["product_id"].as_str().unwrap().to_string();
        let license_id = exp["license_id"].as_str().unwrap().to_string();
        let installation_id = exp["installation_id"].as_str().unwrap().to_string();
        let dep = exp["deployment_sha256"].as_str().unwrap().to_string();
        let cat = exp["catalog_sha256"].as_str().unwrap().to_string();

        let ctx = ReadinessContext {
            pinned_ed25519_b64: &pin,
            expected_key_id: &key_id,
            expected_origin: &origin,
            expected_api_namespace: &api_ns,
            expected_product_id: &product,
            expected_license_id: &license_id,
            expected_installation_id: &installation_id,
            expected_deployment_sha256: &dep,
            expected_catalog_sha256: &cat,
            now_unix: now,
        };

        // Positive Antwort: öffnet genau einmal, zweiter Verbrauch verweigert.
        let proof = req
            .verify_and_consume(&parsed["response"], &ctx)
            .expect("positive Readiness sollte gültig sein");
        assert_eq!(proof.installation_id, installation_id);
        assert!(req.verify_and_consume(&parsed["response"], &ctx).is_err());

        // Alle 8 gültig signierten, aber unzulässigen Negativvektoren müssen abgelehnt werden.
        let vectors = parsed["negative_vectors"].as_object().expect("negative_vectors");
        assert_eq!(vectors.len(), 8, "genau 8 Negativvektoren erwartet");
        for (name, vector) in vectors {
            let mut fresh = ReadinessRequest::from_hex(&nonce);
            assert!(
                fresh.verify_and_consume(vector, &ctx).is_err(),
                "Negativvektor {name} hätte abgelehnt werden müssen"
            );
        }

        eprintln!("INTEROP-READINESS-RAN: Hosting10 positive Readiness + 8 Negativvektoren korrekt.");
    }
}
