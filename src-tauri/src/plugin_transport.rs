//! Lokaler Transport-Client für Content-Plugins (`aegis.plugins/1`), **Loopback-Labor**, fail-closed.
//!
//! Zwei POST-Routen laut Plugin07-Vertrag: `/plugins/installation-key` (immutable Ersteintrag) und
//! `/plugins/bundle`. Spiegelt die Disziplin von `dsg_client`:
//!   * Origin muss eine **saubere** http/https-Loopback-Origin sein (kein user:pass, keine Query/
//!     Fragment, kein Fremdpfad); der Endpunkt kommt **ausschließlich** aus der festen API-Basis
//!     plus festem Pfad — kein vom Frontend wählbarer Zielpfad, keine Response-URLs/Redirects,
//!   * Air-Gap-Egress-Gate **vor** dem Zugriff (die erneute Prüfung **nach** await macht die
//!     Command-Schicht vor der Verwertung),
//!   * Bearer nur im `Authorization`-Header (nie Frontend-Parameter), `Cache-Control: no-store`,
//!     Plugin-Contract-Header, Content-Type JSON, Timeout 12 s,
//!   * Request ≤ 2048 Byte, Antwort ≤ 1 500 000 Byte mit **hartem Streamingdeckel vor `extend`**,
//!   * nur **genau HTTP 200** mit exaktem `application/json`-Medienwert und passendem Vertragsheader,
//!   * **typisierte** Fehlerauswertung (Code-Allowlist): Lizenz-/Kontosperre ≠ plugin_not_entitled;
//!     401/echter Widerruf blockieren; 429/503/Timeout sind **kein** Widerruf. Keine rohen
//!     Error-Bodies/Retry-After-Strings in Audit/UI (Retry-After nur als begrenzte Zahl).
//!
//! Antwortkörper werden nur geparst, nicht interpretiert; die Verifikation macht `plugin_content`.

use serde::Serialize;
use serde_json::Value;

use crate::dsg_client::{api_base, is_loopback_host};
use crate::plugin_content::PLUGIN_CONTRACT;

pub const PATH_INSTALLATION_KEY: &str = "/plugins/installation-key";
pub const PATH_BUNDLE: &str = "/plugins/bundle";
pub const CONTRACT_HEADER: &str = "X-AEGIS-Plugin-Contract";
const MAX_REQUEST_BYTES: usize = 2048;
const MAX_RESPONSE_BYTES: usize = 1_500_000;
const MAX_ERROR_BODY_BYTES: usize = 512;
const TIMEOUT_SECS: u64 = 12;
const RETRY_AFTER_CAP_SECS: u32 = 86_400;

/// Request-Körper `/plugins/installation-key` (exakt laut Vertrag).
#[derive(Serialize)]
pub struct InstallationKeyBody {
    pub product_id: String,
    pub installation_id: String,
    pub software_version: String,
    pub public_key: String,
}

/// Request-Körper `/plugins/bundle` (exakt laut Vertrag).
#[derive(Serialize)]
pub struct BundleBody {
    pub product_id: String,
    pub installation_id: String,
    pub software_version: String,
    pub plugin_id: String,
    pub version: String,
}

/// Typisierter, begrenzter Transportfehler. Trägt **keine** rohen Bodies/Header; Retry-After nur
/// als begrenzte Zahl. `Protocol` nutzt feste Gründe (keine fremden Strings).
#[derive(Debug, PartialEq, Eq)]
pub enum TransportError {
    ContractForm,              // 400
    Unauthorized,              // 401 – Zugang/Konto gesperrt
    NotEntitled,               // 403 plugin_not_entitled
    LicenseInactive,           // 403 license_not_active / account_suspended / license_revoked
    Forbidden,                 // 403 sonstiges
    KeyAlreadyBound,           // 409
    TooLarge,                  // 413
    RateLimited(Option<u32>),  // 429 (+ begrenzte Retry-After-Sekunden)
    Unavailable,               // 503
    Timeout,                   // 12-s-Timeout
    Http(u16),                 // sonstiger Status
    Network,                   // Verbindungsfehler (ohne Detail)
    Protocol(&'static str),    // Client-/Protokollverstoß (fester Grund)
}

impl TransportError {
    /// Benutzerfreundliche Meldung, ohne rohe Server-Daten.
    pub fn message(&self) -> String {
        match self {
            TransportError::ContractForm => "Vertrag/Form abgelehnt (400).".into(),
            TransportError::Unauthorized => "Zugang gesperrt/abgelehnt (401) – bitte neu verbinden.".into(),
            TransportError::NotEntitled => "Dieses Plugin ist nicht freigegeben (403 plugin_not_entitled).".into(),
            TransportError::LicenseInactive => "Lizenz/Konto nicht aktiv (403) – bitte neu verbinden.".into(),
            TransportError::Forbidden => "Kein Recht für diese Anfrage (403).".into(),
            TransportError::KeyAlreadyBound => {
                "Installations-Key bereits gebunden (409) – vorhandenen behalten, ggf. Reclaim/neu verbinden.".into()
            }
            TransportError::TooLarge => "Anfrage/Antwort zu groß (413).".into(),
            TransportError::RateLimited(Some(n)) => format!("Zu viele Anfragen (429) – in {n}s erneut versuchen."),
            TransportError::RateLimited(None) => "Zu viele Anfragen (429).".into(),
            TransportError::Unavailable => "Dienst nicht verfügbar (503).".into(),
            TransportError::Timeout => "Zeitüberschreitung (12 s) – keine neue Online-Lieferung.".into(),
            TransportError::Http(c) => format!("Endpunkt meldet HTTP {c}."),
            TransportError::Network => "Lab-Endpunkt nicht erreichbar.".into(),
            TransportError::Protocol(r) => match *r {
                "non-loopback" => "Nur das Loopback-Labor ist erlaubt (kein produktiver Host).".into(),
                "bad-origin" => "Origin ist keine saubere Loopback-Origin.".into(),
                "request-too-large" => "Anfrage überschreitet 2048 Byte.".into(),
                "no-json-content-type" => "Antwort ohne exakten application/json-Content-Type.".into(),
                "bad-contract-header" => "Antwort ohne gültigen Plugin-Vertragsheader.".into(),
                "response-too-large" => "Antwort überschreitet 1 500 000 Byte.".into(),
                "body-read" => "Antwort unlesbar.".into(),
                "bad-json" => "Antwort-JSON unlesbar.".into(),
                "serialize" => "Anfrage nicht serialisierbar.".into(),
                _ => "Protokollfehler.".into(),
            },
        }
    }

    /// Account-/Lizenzsperre: blockiert jede (auch lokal bekannte) Plugin-Freigabe.
    pub fn is_account_revocation(&self) -> bool {
        matches!(self, TransportError::Unauthorized | TransportError::LicenseInactive)
    }
    /// Nur dieses Plugin gesperrt.
    pub fn is_plugin_denied(&self) -> bool {
        matches!(self, TransportError::NotEntitled | TransportError::Forbidden)
    }
    /// Vorübergehend – **kein** Beleg eines Lizenzwiderrufs (keine neue Online-Lieferung).
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            TransportError::RateLimited(_)
                | TransportError::Unavailable
                | TransportError::Timeout
                | TransportError::Http(_)
                | TransportError::Network
        )
    }
    /// Kurzer, sicherer Audit-Tag (kein roher Body).
    pub fn audit_tag(&self) -> &'static str {
        match self {
            TransportError::ContractForm => "contract_form",
            TransportError::Unauthorized => "unauthorized",
            TransportError::NotEntitled => "plugin_not_entitled",
            TransportError::LicenseInactive => "license_inactive",
            TransportError::Forbidden => "forbidden",
            TransportError::KeyAlreadyBound => "key_already_bound",
            TransportError::TooLarge => "too_large",
            TransportError::RateLimited(_) => "rate_limited",
            TransportError::Unavailable => "unavailable",
            TransportError::Timeout => "timeout",
            TransportError::Http(_) => "http_other",
            TransportError::Network => "network",
            TransportError::Protocol(_) => "protocol",
        }
    }
}

/// Erlaubte, bekannte Fehlercodes im (begrenzt gelesenen) 403-Body. Nichts anderes wird gelesen.
fn classify(code: u16, body_error: Option<&str>, retry: Option<u32>) -> TransportError {
    match code {
        400 => TransportError::ContractForm,
        401 => TransportError::Unauthorized,
        403 => match body_error {
            Some("plugin_not_entitled") => TransportError::NotEntitled,
            Some("license_not_active") | Some("account_suspended") | Some("license_revoked") => {
                TransportError::LicenseInactive
            }
            _ => TransportError::Forbidden,
        },
        409 => TransportError::KeyAlreadyBound,
        413 => TransportError::TooLarge,
        429 => TransportError::RateLimited(retry),
        503 => TransportError::Unavailable,
        other => TransportError::Http(other),
    }
}

/// Retry-After nur als begrenzte Zahl (Sekunden), gedeckelt. Datumsform wird ignoriert.
fn parse_retry_after(raw: Option<&str>) -> Option<u32> {
    let s = raw?.trim();
    if s.is_empty() || s.len() > 7 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok().map(|n| n.min(RETRY_AFTER_CAP_SECS))
}

/// Origin muss eine saubere http/https-Loopback-Origin ohne user:pass/Query/Fragment/Fremdpfad sein.
fn clean_loopback_origin(origin: &str) -> Result<(), TransportError> {
    let u = reqwest::Url::parse(origin.trim_end_matches('/'))
        .map_err(|_| TransportError::Protocol("bad-origin"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(TransportError::Protocol("bad-origin"));
    }
    if !is_loopback_host(u.host_str().unwrap_or_default()) {
        return Err(TransportError::Protocol("non-loopback"));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(TransportError::Protocol("bad-origin"));
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err(TransportError::Protocol("bad-origin"));
    }
    if !(u.path().is_empty() || u.path() == "/") {
        return Err(TransportError::Protocol("bad-origin"));
    }
    Ok(())
}

fn body_json<T: Serialize>(body: &T) -> Result<String, TransportError> {
    let s = serde_json::to_string(body).map_err(|_| TransportError::Protocol("serialize"))?;
    if s.len() > MAX_REQUEST_BYTES {
        return Err(TransportError::Protocol("request-too-large"));
    }
    Ok(s)
}

/// Exakter Medienwert vor dem Semikolon == application/json (kein application/jsonp o. ä.).
fn content_type_is_json(resp: &reqwest::Response) -> bool {
    resp.headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        })
        .unwrap_or(false)
}

/// Liest aus einer Fehlerantwort **begrenzt** (≤512 B) und gibt nur einen Code aus der Allowlist
/// zurück (nie den rohen Body).
async fn read_allowlisted_error(resp: &mut reqwest::Response) -> Option<String> {
    const ALLOW: &[&str] = &[
        "plugin_not_entitled",
        "license_not_active",
        "account_suspended",
        "license_revoked",
    ];
    let mut buf: Vec<u8> = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        if buf.len().saturating_add(chunk.len()) > MAX_ERROR_BODY_BYTES {
            break;
        }
        buf.extend_from_slice(&chunk);
    }
    let v: Value = serde_json::from_slice(&buf).ok()?;
    let code = v.get("error")?.as_str()?;
    ALLOW.contains(&code).then(|| code.to_string())
}

/// Gemeinsamer POST (siehe Modul-Doku). Fehler sind typisiert und schlank.
async fn post_json(
    url: &str,
    bearer: &str,
    body: String,
    air_gap: bool,
    integrity_ok: bool,
) -> Result<Value, TransportError> {
    let parsed = reqwest::Url::parse(url).map_err(|_| TransportError::Protocol("bad-origin"))?;
    if !is_loopback_host(parsed.host_str().unwrap_or_default()) {
        return Err(TransportError::Protocol("non-loopback"));
    }
    let online = !is_loopback_host(parsed.host_str().unwrap_or_default());
    crate::air_gap::egress_decision(online, air_gap, integrity_ok)
        .map_err(|_| TransportError::Protocol("non-loopback"))?;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(TIMEOUT_SECS))
        .build()
        .map_err(|_| TransportError::Network)?;

    let mut resp = client
        .post(parsed)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(reqwest::header::CACHE_CONTROL, "no-store")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(CONTRACT_HEADER, PLUGIN_CONTRACT)
        .body(body)
        .send()
        .await
        .map_err(|e| if e.is_timeout() { TransportError::Timeout } else { TransportError::Network })?;

    let code = resp.status().as_u16();
    if code != 200 {
        let retry = parse_retry_after(
            resp.headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
        );
        let body_err = read_allowlisted_error(&mut resp).await;
        return Err(classify(code, body_err.as_deref(), retry));
    }
    if !content_type_is_json(&resp) {
        return Err(TransportError::Protocol("no-json-content-type"));
    }
    if resp.headers().get(CONTRACT_HEADER).and_then(|v| v.to_str().ok()) != Some(PLUGIN_CONTRACT) {
        return Err(TransportError::Protocol("bad-contract-header"));
    }

    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| TransportError::Protocol("body-read"))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(TransportError::Protocol("response-too-large"));
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).map_err(|_| TransportError::Protocol("bad-json"))
}

/// Registriert den Installations-Public-Key. Rückgabe: signierte Quittungs-Envelope (ungeprüft);
/// die Verifikation macht `plugin_content::verify_registration_receipt`.
pub async fn register_installation_key(
    origin: &str,
    bearer: &str,
    body: &InstallationKeyBody,
    air_gap: bool,
    integrity_ok: bool,
) -> Result<Value, TransportError> {
    clean_loopback_origin(origin)?;
    let url = format!("{}{}", api_base(origin), PATH_INSTALLATION_KEY);
    post_json(&url, bearer, body_json(body)?, air_gap, integrity_ok).await
}

/// Holt ein Content-Bundle. Rückgabe: Bundle-JSON (ungeprüft); Verifikation macht
/// `plugin_content::verify_and_open`.
pub async fn fetch_bundle(
    origin: &str,
    bearer: &str,
    body: &BundleBody,
    air_gap: bool,
    integrity_ok: bool,
) -> Result<Value, TransportError> {
    clean_loopback_origin(origin)?;
    let url = format!("{}{}", api_base(origin), PATH_BUNDLE);
    post_json(&url, bearer, body_json(body)?, air_gap, integrity_ok).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn classify_distinguishes_403_reasons() {
        assert_eq!(classify(403, Some("plugin_not_entitled"), None), TransportError::NotEntitled);
        assert_eq!(classify(403, Some("license_not_active"), None), TransportError::LicenseInactive);
        assert_eq!(classify(403, None, None), TransportError::Forbidden);
        assert_eq!(classify(401, None, None), TransportError::Unauthorized);
        assert_eq!(classify(429, None, Some(30)), TransportError::RateLimited(Some(30)));
        assert_eq!(classify(503, None, None), TransportError::Unavailable);
        assert_eq!(classify(418, None, None), TransportError::Http(418));
    }

    #[test]
    fn revocation_vs_transient_classification() {
        assert!(TransportError::Unauthorized.is_account_revocation());
        assert!(TransportError::LicenseInactive.is_account_revocation());
        assert!(TransportError::NotEntitled.is_plugin_denied());
        assert!(TransportError::Unavailable.is_transient());
        assert!(TransportError::Timeout.is_transient());
        assert!(TransportError::RateLimited(None).is_transient());
        assert!(!TransportError::Unauthorized.is_transient());
    }

    #[test]
    fn retry_after_is_bounded_number_only() {
        assert_eq!(parse_retry_after(Some("30")), Some(30));
        assert_eq!(parse_retry_after(Some("99999999")), None); // zu lang
        assert_eq!(parse_retry_after(Some("Wed, 21 Oct")), None); // Datum ignoriert
        assert_eq!(parse_retry_after(Some("0")), Some(0));
    }

    #[test]
    fn request_size_guard_rejects_oversize() {
        let body = InstallationKeyBody {
            product_id: "aegis-pro".into(),
            installation_id: "x".repeat(4000),
            software_version: "0.2.0".into(),
            public_key: "k".into(),
        };
        assert_eq!(body_json(&body), Err(TransportError::Protocol("request-too-large")));
    }

    #[test]
    fn clean_origin_rejects_dirty_and_non_loopback() {
        assert!(clean_loopback_origin("https://dsgsuisse.ch").is_err());
        assert!(clean_loopback_origin("http://u:p@127.0.0.1:5000").is_err());
        assert!(clean_loopback_origin("http://127.0.0.1:5000/foo").is_err());
        assert!(clean_loopback_origin("http://127.0.0.1:5000?x=1").is_err());
        assert!(clean_loopback_origin("http://127.0.0.1:5000").is_ok());
        assert!(clean_loopback_origin("http://127.0.0.1:5000/").is_ok());
    }

    // --- Gebundener Loopback-HTTP-Mock (kein Dauerserver): eine Verbindung, eine Antwort. ---
    fn serve_once(response: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(&response);
                let _ = stream.flush();
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    fn http_response(status_line: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {status_line}\r\n");
        for (k, v) in headers {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }

    #[tokio::test]
    async fn mock_200_json_contract_parses() {
        let origin = serve_once(http_response(
            "200 OK",
            &[
                ("Content-Type", "application/json; charset=utf-8"),
                (CONTRACT_HEADER, PLUGIN_CONTRACT),
                ("Cache-Control", "private, no-store"),
            ],
            br#"{"ok":true}"#,
        ));
        let url = format!("{}{}", api_base(&origin), PATH_BUNDLE);
        let out = post_json(&url, "tok", "{}".into(), false, true).await.unwrap();
        assert_eq!(out["ok"], serde_json::json!(true));
    }

    #[tokio::test]
    async fn mock_403_license_not_active_is_typed() {
        let origin = serve_once(http_response(
            "403 Forbidden",
            &[("Content-Type", "application/json")],
            br#"{"error":"license_not_active"}"#,
        ));
        let url = format!("{}{}", api_base(&origin), PATH_BUNDLE);
        assert_eq!(
            post_json(&url, "tok", "{}".into(), false, true).await,
            Err(TransportError::LicenseInactive)
        );
    }

    #[tokio::test]
    async fn mock_403_plugin_not_entitled_is_typed() {
        let origin = serve_once(http_response(
            "403 Forbidden",
            &[("Content-Type", "application/json")],
            br#"{"error":"plugin_not_entitled"}"#,
        ));
        let url = format!("{}{}", api_base(&origin), PATH_BUNDLE);
        assert_eq!(
            post_json(&url, "tok", "{}".into(), false, true).await,
            Err(TransportError::NotEntitled)
        );
    }

    #[tokio::test]
    async fn mock_jsonp_content_type_rejected() {
        let origin = serve_once(http_response(
            "200 OK",
            &[
                ("Content-Type", "application/jsonp"),
                (CONTRACT_HEADER, PLUGIN_CONTRACT),
            ],
            br#"{"ok":true}"#,
        ));
        let url = format!("{}{}", api_base(&origin), PATH_BUNDLE);
        assert_eq!(
            post_json(&url, "tok", "{}".into(), false, true).await,
            Err(TransportError::Protocol("no-json-content-type"))
        );
    }

    #[tokio::test]
    async fn mock_missing_contract_header_rejected() {
        let origin = serve_once(http_response(
            "200 OK",
            &[("Content-Type", "application/json")],
            br#"{"ok":true}"#,
        ));
        let url = format!("{}{}", api_base(&origin), PATH_BUNDLE);
        assert_eq!(
            post_json(&url, "tok", "{}".into(), false, true).await,
            Err(TransportError::Protocol("bad-contract-header"))
        );
    }

    #[tokio::test]
    async fn mock_oversize_body_hits_streaming_cap() {
        let big = vec![b'a'; MAX_RESPONSE_BYTES + 1_000];
        let origin = serve_once(http_response(
            "200 OK",
            &[
                ("Content-Type", "application/json"),
                (CONTRACT_HEADER, PLUGIN_CONTRACT),
            ],
            &big,
        ));
        let url = format!("{}{}", api_base(&origin), PATH_BUNDLE);
        assert_eq!(
            post_json(&url, "tok", "{}".into(), false, true).await,
            Err(TransportError::Protocol("response-too-large"))
        );
    }

    #[tokio::test]
    async fn rejects_non_loopback_origin() {
        assert_eq!(
            register_installation_key(
                "https://dsgsuisse.ch",
                "tok",
                &InstallationKeyBody {
                    product_id: "aegis-pro".into(),
                    installation_id: "i".into(),
                    software_version: "0.2.0".into(),
                    public_key: "k".into(),
                },
                false,
                true,
            )
            .await,
            Err(TransportError::Protocol("non-loopback"))
        );
    }

    // --- Echter PHP-Batch-Interop gegen Codex' transport-fixture.php -----------------
    // Registrierung→Bundle→Rust-Verifikation. Läuft real, wenn Fixture/PHP erreichbar sind;
    // sonst INTEROP-SKIPPED (zählt NICHT als Beleg). Privater X25519-Key bleibt im Prozess.
    #[test]
    fn php_transport_batch_interop() {
        use crate::plugin_content::{verify_and_open, verify_registration_receipt, LoaderContext};
        use std::io::Write as _;
        use std::path::Path;
        use std::process::{Command, Stdio};

        let php = r"I:\DSG-Codex\2026-10-07\new-chat\work\php83-test-runtime\php.exe";
        let ext_dir = r"I:\DSG-Codex\2026-10-07\new-chat\work\php83-test-runtime\ext";
        let fixture =
            r"I:\DSG-Codex\2026-10-07\new-chat\work\AEGIS-Transport08-20261224\tests\transport-fixture.php";
        if !Path::new(php).exists() || !Path::new(fixture).exists() {
            eprintln!("INTEROP-SKIPPED: Transport-Fixture/PHP nicht erreichbar – zählt NICHT als Beleg.");
            return;
        }

        let secret = crate::plugin_keystore::generate_secret().unwrap();
        let public_b64 = crate::plugin_keystore::public_b64(&secret);

        // Reihenfolge laut Fixture-Protokoll: register→bundle→deny(Kontroll-Op)→bundle(gesperrt).
        // Authorization bewusst weggelassen – die Fixture setzt dann den gültigen Default-Bearer
        // (64×'a', LocalRoute verlangt 64 lowercase hex). installation_id = plugin07_test_install,
        // gebunden an die signierte Fixturelizenz.
        let reg_body = serde_json::json!({ "product_id": "aegis-pro", "installation_id": "plugin07_test_install",
            "software_version": "0.2.1-test", "public_key": public_b64 });
        let bundle_body = serde_json::json!({ "product_id": "aegis-pro", "installation_id": "plugin07_test_install",
            "software_version": "0.2.1-test", "plugin_id": "synthetic-governance", "version": "1.0.0" });
        let batch = serde_json::json!({
            "public_key": public_b64,
            "requests": [
                { "op": "register", "contract": PLUGIN_CONTRACT, "body": reg_body },
                { "op": "bundle", "contract": PLUGIN_CONTRACT, "body": bundle_body },
                { "op": "deny", "contract": PLUGIN_CONTRACT, "body": bundle_body },
                { "op": "bundle", "contract": PLUGIN_CONTRACT, "body": bundle_body }
            ]
        });

        let mut child = Command::new(php)
            .args([
                "-d",
                &format!("extension_dir={ext_dir}"),
                "-d",
                "extension=sodium",
                "-d",
                "extension=pdo_sqlite",
                fixture,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("Transport-Fixture startet");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(batch.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().expect("Transport-Fixture läuft");
        assert!(out.status.success(), "Fixture-Fehler: {}", String::from_utf8_lossy(&out.stderr));
        let parsed: Value = serde_json::from_slice(&out.stdout).expect("Fixture-JSON");
        assert_eq!(parsed["production"], serde_json::json!(false));
        let pin = parsed["public_key"].as_str().expect("Testpin").to_string();
        let now = parsed["now"].as_i64().expect("now");
        let responses = parsed["responses"].as_array().expect("responses");
        assert_eq!(responses.len(), 4);

        // Erfolgreiches Bundle (Index 1).
        let bundle_resp = &responses[1];
        assert_eq!(bundle_resp["status"], serde_json::json!(200), "bundle sollte 200 sein");
        let bundle = &bundle_resp["body"];
        let sl = &bundle["license"]["signed_license"];
        let product = sl["product_id"].as_str().unwrap().to_string();
        let installation = sl["installation_id"].as_str().unwrap().to_string();
        let license_id = sl["license_id"].as_str().unwrap().to_string();
        let ctx = LoaderContext {
            pinned_ed25519_b64: &pin,
            installation_x25519_secret: &secret,
            expected_product_id: &product,
            expected_installation_id: &installation,
            now_unix: now,
        };
        let opened = verify_and_open(bundle, &ctx).expect("Bundle sollte sich öffnen");
        let expected_str = parsed["expected_plaintext"].as_str().expect("expected_plaintext String");
        let expected_json: Value = serde_json::from_str(expected_str).expect("expected_plaintext ist JSON");
        assert_eq!(opened.content, expected_json);

        // Registrierung (Index 0) + signierte Quittung gegen Pin/Lizenz/Installation.
        let reg_resp = &responses[0];
        assert_eq!(reg_resp["status"], serde_json::json!(200), "register sollte 200 sein");
        verify_registration_receipt(&reg_resp["body"], &ctx, &license_id)
            .expect("Quittung sollte gültig sein");

        // deny (Index 2) = Test-Kontroll-Op: 200 mit {fixture_state:denied}.
        assert_eq!(responses[2]["status"], serde_json::json!(200));
        assert_eq!(responses[2]["body"]["fixture_state"], serde_json::json!("denied"));

        // Bundle NACH deny (Index 3) muss abgelehnt werden (kein 200; kein Re-Open aus altem Zustand).
        let revoked_status = responses[3]["status"].as_u64().unwrap() as u16;
        assert_ne!(revoked_status, 200, "Bundle nach Kontowiderruf darf nicht 200 sein");

        eprintln!("INTEROP-RAN: PHP-Transport-Batch register→bundle→deny→gesperrt erfolgreich.");
    }

    // --- Nativer WP7.2/MariaDB-Interop (Native09) gegen Codex' festen Runner -----------------
    // GENAU EIN neuer nativer Gegentest. Mein X25519-Public-Key geht über stdin; der private Teil
    // bleibt ausschließlich im Rust-Testprozess. Der feste Codex-Runner startet/stoppt seine eigene
    // begrenzte MariaDB-Laborsitzung (Port 43367) selbst — kein HTTP-Listener, kein OS-Keyring,
    // kein Backendschreiben durch diesen Test. Läuft real, wenn Runner/Python vorhanden sind; sonst
    // INTEROP-NATIVE-SKIPPED (zählt NICHT als Beleg). Kein synthetischer Ersatz-Fallback.
    #[test]
    fn php_native09_interop() {
        use crate::plugin_content::{verify_and_open, verify_registration_receipt, LoaderContext};
        use std::io::Write as _;
        use std::path::Path;
        use std::process::{Command, Stdio};

        let runner =
            r"I:\DSG-Codex\2026-10-07\new-chat\work\AEGIS-Plugin-Native09-20261224\lab\run-native.py";
        if !Path::new(runner).exists() {
            eprintln!("INTEROP-NATIVE-SKIPPED: Native09-Runner nicht erreichbar – zählt NICHT als Beleg.");
            return;
        }

        let secret = crate::plugin_keystore::generate_secret().unwrap();
        let public_b64 = crate::plugin_keystore::public_b64(&secret);
        assert_eq!(public_b64.len(), 44, "X25519-Public-Key muss 44 Base64-Zeichen sein");

        let mut child = Command::new("python")
            .args([runner, "--resume-own-native09", "--interop"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("Native09-Runner startet");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(public_b64.as_bytes())
            .unwrap();
        let out = child.wait_with_output().expect("Native09-Runner läuft");
        assert!(
            out.status.success(),
            "Native09-Runner-Fehler (Exit {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );

        let parsed: Value = serde_json::from_slice(&out.stdout).expect("Native09-JSON");
        assert_eq!(parsed["native_pipeline"], serde_json::json!(true));
        assert_eq!(parsed["production"], serde_json::json!(false));
        assert_eq!(parsed["identity"], serde_json::json!("EPHEMERAL_LOCAL_LAB"));
        assert_eq!(parsed["http_listener_started"], serde_json::json!(false));

        // Beide nativen Responseheader binden Vertrag + no-store.
        for which in ["registration", "bundle"] {
            let h = &parsed["headers"][which];
            assert_eq!(h["X-AEGIS-Plugin-Contract"], serde_json::json!(PLUGIN_CONTRACT), "{which}: Vertragsheader");
            assert_eq!(h["Cache-Control"], serde_json::json!("private, no-store"), "{which}: no-store");
        }

        let pin = parsed["public_key"].as_str().expect("ephemerer Laborpin").to_string();
        let now = parsed["now"].as_i64().expect("now");
        let bundle = &parsed["bundle"];
        let sl = &bundle["license"]["signed_license"];
        let product = sl["product_id"].as_str().unwrap().to_string();
        let installation = sl["installation_id"].as_str().unwrap().to_string();
        let license_id = sl["license_id"].as_str().unwrap().to_string();
        assert_eq!(product, "aegis-pro");
        assert_eq!(installation, "native09_test_install");

        let ctx = LoaderContext {
            pinned_ed25519_b64: &pin,
            installation_x25519_secret: &secret,
            expected_product_id: "aegis-pro",
            expected_installation_id: "native09_test_install",
            now_unix: now,
        };

        // Natives Bundle öffnen: Klartext/Hash + Katalogtreue.
        let opened = verify_and_open(bundle, &ctx).expect("natives Bundle sollte sich öffnen");
        let expected_str = parsed["expected_plaintext"].as_str().expect("expected_plaintext String");
        let expected_json: Value = serde_json::from_str(expected_str).expect("expected_plaintext ist JSON");
        assert_eq!(opened.content, expected_json);
        assert_eq!(opened.plugin_id, "synthetic-governance");
        assert_eq!(opened.version, "1.0.0");
        assert_eq!(opened.required_feature, "governance_export");

        // Signierte native Registrierungsquittung gegen Pin/Lizenz/Installation.
        verify_registration_receipt(&parsed["registration"], &ctx, &license_id)
            .expect("native Quittung sollte gültig sein");

        eprintln!("INTEROP-NATIVE-RAN: native WP7.2/MariaDB register→bundle→verify erfolgreich.");
    }
}
