//! Client für den **AEGIS-Abrufvertrag 0.2.1-local** (Codex-Backend, Namespace
//! `dsg-aegis-local/v1`). Verdrahtet activate/validate/deactivate in der App und **erzwingt**
//! die Durchsetzungskette: Signatur gegen den **gepinnten** Schlüssel → Zeitanker →
//! [`crate::dsg_license::evaluate_bound`]. Fail-closed in jedem Schritt.
//!
//! Grenzen (bewusst): nur Loopback-Labor; `access_token` wird vom Aufrufer ausschließlich im
//! OS-Secret-Store abgelegt (nie hier, nie in Logs/URLs); produktiv gilt allein ein kompile-fest
//! verankerter Pin, nie ein frei aus der Antwort gelesener Schlüssel. Backend bleibt bei Codex.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::dsg_license::{evaluate_bound, verify_signed_license, DsgLicenseView};

/// Gepinnter öffentlicher Ed25519-Schlüssel (Base64), gegen den jede Envelope-Signatur geprüft
/// wird. **Leer = unkonfiguriert → fail-closed** (nichts wird freigeschaltet).
///
/// Produktiver Pin (verankert 24.12.2026): öffentlicher Produktions-Schlüssel des DSG-Backends,
/// gelesen über die öffentliche Route `GET /wp-json/dsg-suisse/v1/licenses/public-key` (key_id
/// `f47d22d57bbd946c`, Ed25519). Original `DsgSignerAdapter` nutzt genau diese Crypto-API. Da der
/// Pin kompile-fest gesetzt ist, wird der frühere Labor-Pin (`dsg.lab_pinned_pubkey`) NICHT mehr
/// herangezogen. Hinweis: Ein echter AEGIS-signierter Pipeline-/Interop-Beleg steht noch aus →
/// **kein Live-Go**; die Verankerung ist der produktive Pin, nicht die Abnahme.
pub const DSG_PINNED_PUBLIC_KEY_B64: &str = "dmsYe6aHQAHZYicHIyohtfidhjQ2tZ7ED2PdbJ64rSY=";

/// Erwartetes AEGIS-Produkt für die Bindungsprüfung (Entwurfswert; final mit Daniel/Codex).
pub const EXPECTED_PRODUCT_ID: &str = "aegis-pro";

/// REST-Routen des Vertrags 0.2.1-local (Suffixe auf die API-Basis).
pub const PATH_ACTIVATE: &str = "/activate";
pub const PATH_VALIDATE: &str = "/validate";
pub const PATH_DEACTIVATE: &str = "/deactivate";

/// Labor-Ursprung (Default). Daniel/Codex bestätigen; nur Loopback.
pub const LAB_ORIGIN: &str = "http://127.0.0.1:43338";
/// WordPress-API-Basis unter dem Ursprung.
pub fn api_base(origin: &str) -> String {
    format!("{}/wp-json/dsg-aegis-local/v1", origin.trim_end_matches('/'))
}
/// Browserseite für den WP-Pairing-Start.
pub fn connect_page(origin: &str) -> String {
    format!("{}/aegis-local-connect", origin.trim_end_matches('/'))
}

// --- Request-/Response-Typen -----------------------------------------------------------------

/// Request-Körper für activate/validate/deactivate (gleicher JSON-Satz).
#[derive(Serialize)]
pub struct LicenseCallBody {
    pub product_id: String,
    pub installation_id: String,
    pub software_version: String,
}

/// Antwort-Umschlag des Backends. `signed_license`/`signature` tragen die geprüfte Lizenz;
/// `access_token` kommt nur bei `/activate`. Unbekannte Felder werden toleriert (Vorwärtslesen),
/// der Server bleibt autoritativ.
#[derive(Deserialize, Default)]
pub struct EnvelopeResponse {
    #[serde(default)]
    pub signed_license: Value,
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub signature_alg: String,
    #[serde(default)]
    pub server_time: Option<String>,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub status: Option<String>,
}

/// Signatur-relevanter Teil einer Antwort für den lokalen Cache. **Enthält bewusst KEINEN
/// access_token** (der liegt nur im OS-Secret-Store). Bei `dsg_status` wird daraus jedes Mal
/// NEU bewertet (Pin + Bindung + Zeitanker) – kein eingefrorener `entitled_now`.
#[derive(Serialize, Deserialize, Default, Clone)]
pub struct CachedEnvelope {
    pub signed_license: Value,
    pub signature: String,
    pub signature_alg: String,
}

impl EnvelopeResponse {
    /// Nur den signaturrelevanten Teil für den Cache (ohne Geheimnisse).
    pub fn to_cache(&self) -> CachedEnvelope {
        CachedEnvelope {
            signed_license: self.signed_license.clone(),
            signature: self.signature.clone(),
            signature_alg: self.signature_alg.clone(),
        }
    }
}

/// Ergebnis der lokalen Durchsetzung einer Antwort.
pub struct Applied {
    /// Bewertung aus `evaluate_bound` (serialisierbar fürs UI).
    pub view: DsgLicenseView,
    /// Neuer, nur-steigender Zeit-Höchststand (RFC-3339-UTC) zum Persistieren.
    pub time_highwater: String,
}

// --- Zeit ------------------------------------------------------------------------------------

/// Unix-Sekunden (UTC) → `YYYY-MM-DDTHH:MM:SSZ` (Howard-Hinnant-Zivildatum, ohne Zusatz-Crate).
pub fn unix_to_rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// RFC-3339-UTC in Server-Form (Format wie `dsg_license::valid_instant`), sonst `false`.
fn looks_instant(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z'
        && [0usize, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&i| b[i].is_ascii_digit())
}

/// Vertrauenswürdige Jetzt-Zeit = Maximum aus Systemuhr, gespeichertem Höchststand und dem
/// **signierten** `issued_at`. Eine rückwärts gestellte lokale Uhr kann die Gültigkeit so
/// **nicht** verlängern. Das äußere `server_time` ist NICHT signaturabgedeckt und geht bewusst
/// nicht ein. Vergleich lexikografisch (Format ist dafür monoton).
pub fn trusted_now(system_now: &str, stored_highwater: &str, signed_issued_at: Option<&str>) -> String {
    let mut best = String::new();
    for c in [Some(system_now), Some(stored_highwater), signed_issued_at] {
        if let Some(v) = c {
            if looks_instant(v) && v > best.as_str() {
                best = v.to_string();
            }
        }
    }
    best
}

// --- Durchsetzung ----------------------------------------------------------------------------

/// Erzwingt die Kette für eine Server-Antwort: Alg-/Signaturprüfung gegen den **gepinnten**
/// Schlüssel, Zeitanker-Fortschreibung, dann `evaluate_bound`. Fail-closed bei jedem Fehler.
/// `pin` leer → sofortige Ablehnung (unkonfiguriert).
pub fn apply_envelope(
    resp: &EnvelopeResponse,
    pin_b64: &str,
    expected_product_id: &str,
    expected_installation_id: &str,
    system_now: &str,
    stored_highwater: &str,
) -> Result<Applied, String> {
    if pin_b64.trim().is_empty() {
        return Err("Kein gepinnter Schlüssel konfiguriert – Freischaltung abgelehnt (fail-closed).".into());
    }
    if !resp.signature_alg.eq_ignore_ascii_case("Ed25519") {
        return Err(format!("Unerwarteter Signatur-Algorithmus: {}", resp.signature_alg));
    }
    // 1) Signatur gegen den gepinnten Schlüssel (nicht aus der Antwort gelesen).
    verify_signed_license(&resp.signed_license, &resp.signature, pin_b64)?;
    // 2) Zeitanker aus dem SIGNIERTEN issued_at fortschreiben. Das äußere `server_time` ist
    //    NICHT signaturabgedeckt und darf den dauerhaften Höchststand nicht verändern.
    let issued_at = resp
        .signed_license
        .get("issued_at")
        .and_then(|v| v.as_str())
        .filter(|s| looks_instant(s));
    let now = trusted_now(system_now, stored_highwater, issued_at);
    if now.is_empty() {
        return Err("Keine gültige Prüfzeit verfügbar.".into());
    }
    // 3) Produkt-/Installations-/Status-/Zeitfensterbindung zwingend.
    let view = evaluate_bound(&resp.signed_license, &now, expected_product_id, expected_installation_id);
    Ok(Applied { view, time_highwater: now })
}

/// Baut eine **nicht berechtigte** Ansicht aus den (ggf. ungeprüften) Lizenzfeldern + Grund.
fn not_entitled_view(signed: &Value, reason: &str) -> DsgLicenseView {
    let s = |k: &str| signed.get(k).and_then(|v| v.as_str()).map(|x| x.to_string());
    DsgLicenseView {
        status: s("status").unwrap_or_else(|| "unknown".into()),
        product_id: s("product_id").unwrap_or_default(),
        installation_id: s("installation_id").unwrap_or_default(),
        perpetual: signed.get("perpetual").and_then(|v| v.as_bool()).unwrap_or(false),
        expires_at: s("expires_at"),
        offline_valid_until: s("offline_valid_until"),
        entitled_now: false,
        reason: reason.into(),
    }
}

/// Bewertet einen zwischengespeicherten Envelope **neu** gegen Pin, feste Bindung und den
/// aktuellen Zeitanker. So wird ein abgelaufenes Offline-Fenster offline korrekt als nicht mehr
/// berechtigt erkannt (kein eingefrorener `entitled_now`). Signaturfehler ⇒ nicht berechtigt.
pub fn evaluate_cached(
    cache: &CachedEnvelope,
    pin_b64: &str,
    expected_product_id: &str,
    expected_installation_id: &str,
    system_now: &str,
    stored_highwater: &str,
) -> DsgLicenseView {
    let resp = EnvelopeResponse {
        signed_license: cache.signed_license.clone(),
        signature: cache.signature.clone(),
        signature_alg: cache.signature_alg.clone(),
        ..Default::default()
    };
    match apply_envelope(&resp, pin_b64, expected_product_id, expected_installation_id, system_now, stored_highwater) {
        Ok(a) => a.view,
        Err(e) => not_entitled_view(&cache.signed_license, &e),
    }
}

/// Prüft die **signierte** Deactivate-Antwort gegen den gepinnten Schlüssel. `true` nur, wenn
/// Signatur stimmt, der signierte Status „deactivated" ist UND Produkt/Installation zum
/// erwarteten Wert passen. Sonst `false` (keine ungeprüfte Antwort als Nachweis). `pin` leer ⇒ `false`.
pub fn verify_deactivation(
    resp: &EnvelopeResponse,
    pin_b64: &str,
    expected_product_id: &str,
    expected_installation_id: &str,
) -> bool {
    if pin_b64.trim().is_empty() || resp.signature.trim().is_empty() {
        return false;
    }
    if verify_signed_license(&resp.signed_license, &resp.signature, pin_b64).is_err() {
        return false;
    }
    let sl = &resp.signed_license;
    let field = |k: &str| sl.get(k).and_then(|v| v.as_str()).unwrap_or("");
    // Nur der SIGNIERTE Status/Produkt/Installation zählt (äußere Felder sind nicht signiert).
    field("status").eq_ignore_ascii_case("deactivated")
        && field("product_id") == expected_product_id
        && field("installation_id") == expected_installation_id
}

// --- Netzwerk (Loopback-Labor) ---------------------------------------------------------------

/// true, wenn der Host die eigene Maschine ist (Antwort verlässt den Rechner nicht).
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "localhost" || h == "127.0.0.1" || h == "::1" || h.ends_with(".localhost")
}

/// Prüft, dass eine URL ins Loopback-Labor zeigt, und gibt sie geparst zurück.
fn loopback_url(full_url: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(full_url).map_err(|e| format!("Ungültige Lab-URL: {e}"))?;
    let host = url.host_str().unwrap_or_default().to_string();
    if !is_loopback_host(&host) {
        return Err("Nur das Loopback-Labor ist erlaubt (kein produktiver Host-Request).".into());
    }
    Ok(url)
}

/// POST eines Lizenz-Aufrufs an die **volle** `url`. Bearer **nur** im `Authorization`-Header.
/// Routet über das Air-Gap-Gate: `online = Host ≠ Loopback`. Ein Nicht-Loopback-Host wird im
/// Labor abgewiesen (keine produktiven Host-Requests). Behandelt 401/409/429 mit klarem Text.
pub async fn post_license_call(
    url: &str,
    bearer: &str,
    body: &LicenseCallBody,
    air_gap: bool,
    integrity_ok: bool,
) -> Result<EnvelopeResponse, String> {
    let url = loopback_url(url)?;
    let online = !is_loopback_host(url.host_str().unwrap_or_default()); // Loopback → online=false
    crate::air_gap::egress_decision(online, air_gap, integrity_ok)?;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none()) // kein Folgeaufruf auf einen anderen Host
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|e| format!("HTTP-Client nicht verfügbar: {e}"))?;

    let resp = client
        .post(url)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(reqwest::header::CACHE_CONTROL, "no-store")
        .json(body)
        .send()
        .await
        .map_err(|e| format!("Lab-Endpunkt nicht erreichbar: {e}"))?;

    let code = resp.status().as_u16();
    if !resp.status().is_success() {
        let retry = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(|s| format!(" (Retry-After: {s})"))
            .unwrap_or_default();
        let reason = match code {
            401 => "Zugang abgelehnt (401) – neues Pairing nötig.".to_string(),
            409 => "Konflikt (409) – andere Installation oder bereits gebunden.".to_string(),
            429 => format!("Zu viele Anfragen (429){retry}."),
            _ => format!("Lab-Endpunkt meldet HTTP {code}."),
        };
        return Err(reason);
    }
    resp.json::<EnvelopeResponse>()
        .await
        .map_err(|e| format!("Antwort unlesbar: {e}"))
}

/// Krypto-zufällige, stabile Installations-ID (Hex aus 16 Byte OS-CSPRNG; 32 Zeichen, im
/// 12–128-Fenster des Vertrags). Öffentlich/pseudonym – **kein** Authentifizierungsnachweis.
pub fn new_installation_id() -> Result<String, String> {
    let mut buf = [0u8; 16];
    getrandom::getrandom(&mut buf).map_err(|_| "Zufallsquelle nicht verfügbar.".to_string())?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

// --- Pairing-Rückkanal (PKCE S256, Loopback-Callback) ----------------------------------------

/// PKCE-Paar: (`code_verifier`, `code_challenge`=BASE64URL(SHA-256(verifier))).
pub fn pkce_pair() -> Result<(String, String), String> {
    let mut v = [0u8; 32];
    getrandom::getrandom(&mut v).map_err(|_| "Zufallsquelle nicht verfügbar.".to_string())?;
    let verifier = URL_SAFE_NO_PAD.encode(v);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    Ok((verifier, challenge))
}

/// Zufälliger `state`-Wert (Hex aus 16 Byte OS-CSPRNG).
pub fn random_state() -> Result<String, String> {
    let mut v = [0u8; 16];
    getrandom::getrandom(&mut v).map_err(|_| "Zufallsquelle nicht verfügbar.".to_string())?;
    Ok(v.iter().map(|b| format!("{b:02x}")).collect())
}

/// Prüft, dass `redirect_uri` ein sauberer Loopback-Callback ist: http, Loopback-Host, Pfad
/// `/callback`, **ohne** userinfo, Query oder Fragment.
fn clean_loopback_callback(redirect_uri: &str) -> Result<(), String> {
    let u = reqwest::Url::parse(redirect_uri).map_err(|e| format!("Callback-URL ungültig: {e}"))?;
    if u.scheme() != "http" {
        return Err("Callback muss http (Loopback) sein.".into());
    }
    if !is_loopback_host(u.host_str().unwrap_or_default()) {
        return Err("Callback muss ein Loopback-Host sein.".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("Callback darf keine userinfo enthalten.".into());
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err("Callback darf keine Query/Fragment enthalten.".into());
    }
    if u.path() != "/callback" {
        return Err("Callback-Pfad muss /callback sein.".into());
    }
    Ok(())
}

/// Browser-URL für den WP-Pairing-Start (`/aegis-local-connect` mit redirect_uri/state/S256).
/// Erzwingt vorher: Origin ist Loopback und `redirect_uri` ist ein sauberer Loopback-Callback.
pub fn build_connect_url(origin: &str, redirect_uri: &str, state: &str, challenge: &str) -> Result<String, String> {
    let origin_host = reqwest::Url::parse(origin.trim_end_matches('/'))
        .map_err(|e| format!("Origin ungültig: {e}"))?
        .host_str()
        .unwrap_or_default()
        .to_string();
    if !is_loopback_host(&origin_host) {
        return Err("Pairing-Origin muss Loopback sein (kein produktiver Host).".into());
    }
    clean_loopback_callback(redirect_uri)?;
    reqwest::Url::parse_with_params(
        &connect_page(origin),
        &[
            ("redirect_uri", redirect_uri),
            ("state", state),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
        ],
    )
    .map(|u| u.to_string())
    .map_err(|e| format!("Connect-URL ungültig: {e}"))
}

#[derive(Serialize)]
struct ExchangeBody<'a> {
    code: &'a str,
    code_verifier: &'a str,
    redirect_uri: &'a str,
}

#[derive(Deserialize, Default)]
struct PairExchangeResponse {
    #[serde(default)]
    pairing_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
}

/// Tauscht den Einmal-`code` am `/pair/exchange` gegen den `pairing_token` (S256-gebunden,
/// Rücksprungbindung). Nur Loopback. Der Token wird nie geloggt.
pub async fn exchange_pairing(
    origin: &str,
    code: &str,
    code_verifier: &str,
    redirect_uri: &str,
    air_gap: bool,
    integrity_ok: bool,
) -> Result<String, String> {
    let url = loopback_url(&format!("{}/pair/exchange", api_base(origin)))?;
    let online = !is_loopback_host(url.host_str().unwrap_or_default());
    crate::air_gap::egress_decision(online, air_gap, integrity_ok)?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none()) // kein Folgeaufruf auf einen anderen Host
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| format!("HTTP-Client nicht verfügbar: {e}"))?;
    let resp = client
        .post(url)
        .header(reqwest::header::CACHE_CONTROL, "no-store")
        .json(&ExchangeBody { code, code_verifier, redirect_uri })
        .send()
        .await
        .map_err(|e| format!("Pairing-Austausch nicht erreichbar: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Pairing-Austausch abgelehnt (HTTP {}).", resp.status().as_u16()));
    }
    let out = resp.json::<PairExchangeResponse>().await.map_err(|e| format!("Austausch-Antwort unlesbar: {e}"))?;
    let _ = out.expires_in;
    if out.pairing_token.trim().is_empty() {
        return Err("Austausch lieferte keinen Pairing-Token.".into());
    }
    Ok(out.pairing_token)
}

/// Bindet einen Loopback-Empfänger auf `127.0.0.1:0` und liefert (Listener, redirect_uri).
pub fn bind_callback_listener() -> Result<(TcpListener, String), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Lokaler Empfänger konnte nicht gestartet werden: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    Ok((listener, format!("http://127.0.0.1:{port}/callback")))
}

fn respond_html(stream: &mut std::net::TcpStream, msg: &str) {
    let body = format!("<!doctype html><meta charset=utf-8><p>{msg}</p>");
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn callback_params(path: &str) -> std::collections::HashMap<String, String> {
    match reqwest::Url::parse(&format!("http://127.0.0.1{path}")) {
        Ok(url) => url.query_pairs().into_owned().collect(),
        Err(_) => std::collections::HashMap::new(),
    }
}

/// Wartet bis `deadline` auf den Browser-Rücksprung und liefert (code, state). Blockierend –
/// im Kommando über `spawn_blocking` aufrufen.
pub fn wait_for_callback(listener: &TcpListener, deadline: Instant) -> Result<(String, String), String> {
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let cloned = stream.try_clone().map_err(|e| e.to_string())?;
                let mut reader = BufReader::new(cloned);
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                let q = callback_params(&path);
                if let Some(err) = q.get("error") {
                    respond_html(&mut stream, "Pairing abgebrochen. Du kannst dieses Fenster schließen.");
                    return Err(format!("Pairing-Fehler vom Server: {err}"));
                }
                if let (Some(code), Some(state)) = (q.get("code"), q.get("state")) {
                    respond_html(&mut stream, "Pairing abgeschlossen. Du kannst dieses Fenster schließen.");
                    return Ok((code.clone(), state.clone()));
                }
                respond_html(&mut stream, "Warte auf das Pairing …");
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() > deadline {
                    return Err("Zeitüberschreitung: kein Pairing innerhalb der Frist.".into());
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsg_license::canonical_json;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    /// Synthetischer Labor-Signierer aus festem Seed (kein echter Schlüssel, nur Test).
    fn synthetic_signer() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn signed_envelope(sl: Value, server_time: Option<&str>) -> (EnvelopeResponse, String) {
        let sk = synthetic_signer();
        let sig = sk.sign(canonical_json(&sl).as_bytes());
        let pin = STANDARD.encode(sk.verifying_key().to_bytes());
        let resp = EnvelopeResponse {
            signed_license: sl,
            signature: STANDARD.encode(sig.to_bytes()),
            signature_alg: "Ed25519".into(),
            server_time: server_time.map(|s| s.to_string()),
            access_token: Some("lab-access-token".into()),
            expires_in: Some(2_592_000),
            status: Some("active".into()),
        };
        (resp, pin)
    }

    fn pro_license() -> Value {
        json!({
            "license_id": "LAB-1",
            "license_type": "paid",
            "product_id": "aegis-pro",
            "installation_id": "inst-lab-0001",
            "status": "active",
            "perpetual": true,
            "expires_at": null,
            "offline_valid_until": "2027-01-22T12:00:00Z",
            "issued_at": "2027-01-15T12:00:00Z"
        })
    }

    #[test]
    fn unix_to_rfc3339_known_epochs() {
        assert_eq!(unix_to_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_to_rfc3339(951_868_800), "2000-03-01T00:00:00Z"); // Schaltjahr
        assert_eq!(unix_to_rfc3339(1_000_000_000), "2001-09-09T01:46:40Z");
    }

    #[test]
    fn trusted_now_takes_maximum_and_ignores_backward_clock() {
        // Rückwärts gestellte Systemuhr darf den Höchststand nicht senken.
        let n = trusted_now("2020-01-01T00:00:00Z", "2027-01-10T00:00:00Z", Some("2027-01-05T00:00:00Z"));
        assert_eq!(n, "2027-01-10T00:00:00Z");
        // server_time höher → gewinnt.
        let n2 = trusted_now("2027-01-01T00:00:00Z", "2027-01-10T00:00:00Z", Some("2027-01-20T00:00:00Z"));
        assert_eq!(n2, "2027-01-20T00:00:00Z");
        // Unsinniger server_time wird ignoriert.
        let n3 = trusted_now("2027-01-15T00:00:00Z", "", Some("kaputt"));
        assert_eq!(n3, "2027-01-15T00:00:00Z");
    }

    #[test]
    fn apply_envelope_accepts_valid_within_window() {
        let (resp, pin) = signed_envelope(pro_license(), Some("2027-01-15T12:00:00Z"));
        let applied = apply_envelope(&resp, &pin, "aegis-pro", "inst-lab-0001", "2027-01-15T12:00:00Z", "")
            .expect("gültig");
        assert!(applied.view.entitled_now);
        assert_eq!(applied.time_highwater, "2027-01-15T12:00:00Z");
    }

    #[test]
    fn apply_envelope_fails_without_pin() {
        let (resp, _pin) = signed_envelope(pro_license(), Some("2027-01-15T12:00:00Z"));
        assert!(apply_envelope(&resp, "", "aegis-pro", "inst-lab-0001", "2027-01-15T12:00:00Z", "").is_err());
    }

    #[test]
    fn apply_envelope_rejects_wrong_pin() {
        let (resp, _pin) = signed_envelope(pro_license(), Some("2027-01-15T12:00:00Z"));
        let other = STANDARD.encode(SigningKey::from_bytes(&[9u8; 32]).verifying_key().to_bytes());
        assert!(apply_envelope(&resp, &other, "aegis-pro", "inst-lab-0001", "2027-01-15T12:00:00Z", "").is_err());
    }

    #[test]
    fn apply_envelope_rejects_tampered_license() {
        let (mut resp, pin) = signed_envelope(pro_license(), Some("2027-01-15T12:00:00Z"));
        resp.signed_license["product_id"] = json!("aegis-defense"); // nach dem Signieren verändert
        assert!(apply_envelope(&resp, &pin, "aegis-pro", "inst-lab-0001", "2027-01-15T12:00:00Z", "").is_err());
    }

    #[test]
    fn apply_envelope_enforces_offline_window_even_perpetual() {
        let (resp, pin) = signed_envelope(pro_license(), None);
        // nach offline_valid_until (2027-01-22) → trotz perpetual nicht berechtigt
        let applied = apply_envelope(&resp, &pin, "aegis-pro", "inst-lab-0001", "2027-02-01T00:00:00Z", "")
            .expect("bewertbar");
        assert!(!applied.view.entitled_now);
    }

    #[test]
    fn apply_envelope_enforces_product_and_installation_binding() {
        let (resp, pin) = signed_envelope(pro_license(), Some("2027-01-15T12:00:00Z"));
        assert!(!apply_envelope(&resp, &pin, "aegis-defense", "inst-lab-0001", "2027-01-15T12:00:00Z", "").unwrap().view.entitled_now);
        assert!(!apply_envelope(&resp, &pin, "aegis-pro", "falsch", "2027-01-15T12:00:00Z", "").unwrap().view.entitled_now);
    }

    #[test]
    fn apply_envelope_rejects_wrong_algorithm() {
        let (mut resp, pin) = signed_envelope(pro_license(), Some("2027-01-15T12:00:00Z"));
        resp.signature_alg = "RS256".into();
        assert!(apply_envelope(&resp, &pin, "aegis-pro", "inst-lab-0001", "2027-01-15T12:00:00Z", "").is_err());
    }

    #[test]
    fn loopback_host_detection() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("app.localhost"));
        assert!(!is_loopback_host("dsgsuisse.ch"));
    }

    #[test]
    fn installation_id_is_stable_length_and_random() {
        let a = new_installation_id().unwrap();
        let b = new_installation_id().unwrap();
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
    }

    #[test]
    fn pkce_challenge_is_s256_of_verifier() {
        let (verifier, challenge) = pkce_pair().unwrap();
        let expect = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert_eq!(challenge, expect);
        assert!(!verifier.is_empty() && !challenge.contains('='));
    }

    #[test]
    fn connect_url_has_contract_shape() {
        let url = build_connect_url(
            "http://127.0.0.1:43338",
            "http://127.0.0.1:50000/callback",
            "abc",
            "chal",
        )
        .unwrap();
        assert!(url.starts_with("http://127.0.0.1:43338/aegis-local-connect?"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A50000%2Fcallback"));
    }

    #[test]
    fn cached_envelope_is_reevaluated_not_frozen() {
        // Gespeicherter Envelope (wie nach Aktivierung) wird bei dsg_status NEU bewertet.
        let (resp, pin) = signed_envelope(pro_license(), None);
        let cache = resp.to_cache();
        // Vor Ablauf des Offline-Fensters (2027-01-22) → berechtigt.
        let before = evaluate_cached(&cache, &pin, "aegis-pro", "inst-lab-0001", "2027-01-20T00:00:00Z", "");
        assert!(before.entitled_now);
        // „Neustart" nach Fensterablauf: derselbe Cache, spätere Zeit → NICHT mehr berechtigt
        // (kein eingefrorener true-Wert).
        let after = evaluate_cached(&cache, &pin, "aegis-pro", "inst-lab-0001", "2027-02-01T00:00:00Z", "");
        assert!(!after.entitled_now);
        // Falscher Pin ⇒ nicht berechtigt.
        let wrong = STANDARD.encode(SigningKey::from_bytes(&[3u8; 32]).verifying_key().to_bytes());
        assert!(!evaluate_cached(&cache, &wrong, "aegis-pro", "inst-lab-0001", "2027-01-20T00:00:00Z", "").entitled_now);
    }

    #[test]
    fn verify_deactivation_requires_signed_status_product_and_installation() {
        let mut sl = pro_license();
        sl["status"] = json!("deactivated");
        let (resp, pin) = signed_envelope(sl, None);
        // Status deactivated + richtiges Produkt/Installation + Pin → true
        assert!(verify_deactivation(&resp, &pin, "aegis-pro", "inst-lab-0001"));
        // Status nicht deactivated → false
        let (resp2, pin2) = signed_envelope(pro_license(), None);
        assert!(!verify_deactivation(&resp2, &pin2, "aegis-pro", "inst-lab-0001"));
        // falsche Installation → false
        assert!(!verify_deactivation(&resp, &pin, "aegis-pro", "falsch"));
        // falsches Produkt → false
        assert!(!verify_deactivation(&resp, &pin, "aegis-defense", "inst-lab-0001"));
        // leerer Pin → false (fail-closed)
        assert!(!verify_deactivation(&resp, "", "aegis-pro", "inst-lab-0001"));
    }

    #[test]
    fn connect_url_rejects_non_loopback_and_dirty_callback() {
        assert!(build_connect_url("https://dsgsuisse.ch", "http://127.0.0.1:5000/callback", "s", "c").is_err());
        assert!(build_connect_url("http://127.0.0.1:43338", "http://127.0.0.1:5000/callback?x=1", "s", "c").is_err());
        assert!(build_connect_url("http://127.0.0.1:43338", "http://u@127.0.0.1:5000/callback", "s", "c").is_err());
        assert!(build_connect_url("http://127.0.0.1:43338", "http://evil.example/callback", "s", "c").is_err());
        assert!(build_connect_url("http://127.0.0.1:43338", "http://127.0.0.1:5000/callback", "s", "c").is_ok());
    }

    #[test]
    fn api_base_and_connect_page_shape() {
        assert_eq!(api_base("http://127.0.0.1:43338/"), "http://127.0.0.1:43338/wp-json/dsg-aegis-local/v1");
        assert_eq!(connect_page("http://127.0.0.1:43338"), "http://127.0.0.1:43338/aegis-local-connect");
    }
}
