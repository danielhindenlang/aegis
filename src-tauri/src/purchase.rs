//! AEGIS App-Kaufweg: geschützter Einstieg + **serverseitiges Readiness-Signal** (fail-closed).
//!
//! Vertrag (Codex, 24.12.2026, angenommen): Die App öffnet ausschließlich den festen, geschützten
//! Backend-Einstieg für `aegis-pro`
//! (`{origin}/wp-admin/admin-post.php?action=dsgs_aegis_purchase&product=aegis-pro`). Ob der Knopf
//! frei ist, entscheidet **nicht** mehr ein lokal gespeicherter Schalter, sondern ein frisch
//! abgefragtes serverseitiges Signal `GET {origin}/wp-json/dsg-aegis-local/v1/offer`.
//!
//! Harte Regeln:
//! - **Status UND open prüfen frisch** (kein gespeichertes `true`).
//! - Feste Produktions-Origin **ausschließlich `https://dsgsuisse.ch`**; Loopback nur mit explizit
//!   aktivierter Testkonfiguration. Keine Redirects/URLs aus der Antwort.
//! - Fail-closed bei Timeout/404/429/abweichenden Feldern/Vertrag/Zeit; `server_time` höchstens
//!   300 s abweichend. Air-Gap sperrt den externen Kaufweg.
//! - Die App baut keinen Payhip-Link, trägt keine Secrets/WP-Session und leitet aus dem Browser nie
//!   eine Freischaltung ab. Eine Freischaltung entsteht allein über die signierte Lizenz
//!   (`dsg_validate`). Kein Shop-Fallback.

use crate::dsg_client::{api_base, is_loopback_host, unix_to_rfc3339, EXPECTED_PRODUCT_ID};
use crate::dsg_license::FEATURE_CONTRACT;
use serde::{Deserialize, Serialize};

/// admin-post-Aktion des geschützten Einstiegs (GET erzeugt serverseitig nichts).
pub const PURCHASE_ACTION: &str = "dsgs_aegis_purchase";
/// Feste Produktions-Origin. In Produktion ist sie unveränderlich; keine frei übernommene URL.
pub const PRODUCTION_ORIGIN: &str = "https://dsgsuisse.ch";
/// Versionierter Angebots-Vertrag des Readiness-Signals (unbekannte Version ⇒ fail-closed).
pub const OFFER_CONTRACT: &str = "aegis.offer/1";
/// Maximal zulässige Abweichung von `server_time` zur lokalen Zeit (Sekunden).
pub const MAX_SKEW_SECS: i64 = 300;
/// Obergrenze für den Readiness-Antwortkörper (das Dokument hat genau 5 kleine Felder).
pub const OFFER_MAX_BODY: usize = 8 * 1024;

/// Fail-closed Status des Kaufwegs für UI und Audit. Snake_case = TS-Vertrag (`core/license.ts`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PurchaseEntryStatus {
    /// Nur `true`, wenn das frische Readiness-Signal den Kauf freigibt und alle Prüfungen bestehen.
    pub available: bool,
    /// Grund (bereit / konkrete Sperre). Technischer Grund; die UI zeigt kundenfreundlichen Text.
    pub reason: String,
    /// Die feste Einstiegs-URL – nur bei `available`. Sonst `None` (kein Shop-Fallback).
    pub entry_url: Option<String>,
    /// Vom Server gemeldete Kauf-Freigabe (`checkout_ready`); `false`, wenn nicht bereit/erreichbar.
    pub checkout_ready: bool,
    /// Ob Air-Gap aktiv ist (dann kein externer Kaufweg).
    pub air_gap: bool,
}

impl PurchaseEntryStatus {
    pub fn blocked(reason: impl Into<String>, air_gap: bool) -> Self {
        Self { available: false, reason: reason.into(), entry_url: None, checkout_ready: false, air_gap }
    }
    pub fn ready(entry_url: String, air_gap: bool) -> Self {
        Self { available: true, reason: "bereit".into(), entry_url: Some(entry_url), checkout_ready: true, air_gap }
    }
}

/// Antwortdokument des Readiness-Signals. **Strikt**: fehlende oder unbekannte Felder ⇒ fail-closed.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferDoc {
    pub contract: String,
    pub sku: String,
    pub checkout_ready: bool,
    pub feature_contract: String,
    pub server_time: String,
}

// --- Origin-Validierung / Einstiegs-URL ------------------------------------------------------

/// Typisierte Loopback-Erkennung: Klammern lösen (IPv6 `[::1]`), als IpAddr prüfen (127.0.0.0/8,
/// ::1); Namen über den bestehenden Helfer. Verhindert, dass lokale Ziele als Produktion gelten.
fn host_is_loopback(host: &str) -> bool {
    let core = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    match core.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => is_loopback_host(core),
    }
}

fn origin_is_loopback(origin: &str) -> bool {
    reqwest::Url::parse(origin)
        .ok()
        .and_then(|u| u.host_str().map(host_is_loopback))
        .unwrap_or(false)
}

/// Prüft die Basis streng und gibt eine saubere Origin (`scheme://host[:port]`) zurück. Keine
/// Benutzerdaten/Query/Fragment/Pfad; Produktion = HTTPS; Loopback nur mit `allow_loopback`.
pub fn normalize_origin(base: &str, allow_loopback: bool) -> Result<String, String> {
    let base = base.trim();
    if base.is_empty() {
        return Err("Keine Backend-Basis konfiguriert.".into());
    }
    let url = reqwest::Url::parse(base).map_err(|_| "Backend-Basis ist keine gültige URL.".to_string())?;
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err("Backend-Basis muss http(s) sein.".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Backend-Basis darf keine Benutzerdaten enthalten.".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("Backend-Basis darf keine Query/Fragment enthalten.".into());
    }
    let path = url.path();
    if path != "/" && !path.is_empty() {
        return Err("Backend-Basis muss eine reine Origin ohne Pfad sein.".into());
    }
    let host = url.host_str().ok_or_else(|| "Backend-Basis ohne Host.".to_string())?;
    let loopback = host_is_loopback(host);
    if loopback && !allow_loopback {
        return Err("Loopback-Backend nur mit explizit aktivierter Testkonfiguration.".into());
    }
    if !loopback && scheme != "https" {
        return Err("Produktives Backend erfordert HTTPS.".into());
    }
    // `host_str()` ist bereits korrekt (IPv6 geklammert); kein übernommener Pfad/Slash.
    Ok(match url.port() {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    })
}

/// Hängt die feste, gepinnte Einstiegs-URL an eine bereits geprüfte Origin an. Keine Clientfelder.
pub fn build_entry_url_from_origin(origin: &str) -> String {
    format!("{origin}/wp-admin/admin-post.php?action={PURCHASE_ACTION}&product={EXPECTED_PRODUCT_ID}")
}

/// Bequemer Gesamtbau (validiert + hängt an). Für Tests/Call-Sites mit roher Basis.
pub fn build_entry_url(base: &str, allow_loopback: bool) -> Result<String, String> {
    Ok(build_entry_url_from_origin(&normalize_origin(base, allow_loopback)?))
}

/// Bestimmt die zu verwendende Origin: produktiv **fest** `https://dsgsuisse.ch`; mit
/// Testkonfiguration ausschließlich eine Loopback-Basis.
pub fn resolve_origin(allow_loopback: bool, lab_base: &str) -> Result<String, String> {
    if !allow_loopback {
        return Ok(PRODUCTION_ORIGIN.to_string());
    }
    let origin = normalize_origin(lab_base, true)?;
    if !origin_is_loopback(&origin) {
        return Err("Testkonfiguration erfordert eine Loopback-Basis.".into());
    }
    Ok(origin)
}

// --- Readiness-Signal ------------------------------------------------------------------------

/// Reine, fail-closed Auswertung eines Readiness-Dokuments gegen die erwarteten Werte + Zeitfenster.
/// `Ok(())` nur, wenn Vertrag/SKU/Feature-Vertrag exakt stimmen, `checkout_ready` gesetzt ist und
/// `server_time` höchstens 300 s von `now_unix` abweicht.
pub fn evaluate_offer(doc: &OfferDoc, now_unix: i64) -> Result<(), String> {
    if doc.contract != OFFER_CONTRACT {
        return Err(format!("unbekannte Angebots-Vertragsversion: {}", doc.contract));
    }
    if doc.sku != EXPECTED_PRODUCT_ID {
        return Err(format!("falsche SKU: {}", doc.sku));
    }
    if doc.feature_contract != FEATURE_CONTRACT {
        return Err(format!("unbekannte feature_contract-Version: {}", doc.feature_contract));
    }
    let t = parse_instant_unix(&doc.server_time)
        .ok_or_else(|| "server_time nicht lesbar (RFC3339-UTC erwartet).".to_string())?;
    if (now_unix - t).abs() > MAX_SKEW_SECS {
        return Err("server_time weicht zu stark ab (>300 s).".into());
    }
    if !doc.checkout_ready {
        return Err("Kauf noch nicht freigeschaltet.".into());
    }
    Ok(())
}

/// Prüft den HTTP-Status streng: **ausschließlich 200** gilt als gültige Angebotsantwort. Alle
/// anderen Codes (auch 201/202/204 und Umleitungen) sind fail-closed.
pub fn offer_http_ok(code: u16) -> Result<(), String> {
    match code {
        200 => Ok(()),
        404 => Err("Kaufweg (Offer-Route) nicht vorhanden (404).".into()),
        429 => Err("Zu viele Anfragen (429).".into()),
        _ => Err(format!("Offer-Endpunkt meldet HTTP {code} (nur 200 akzeptiert).")),
    }
}

/// Hängt einen Chunk an den Body an, aber **nur**, wenn `OFFER_MAX_BODY` dadurch nicht überschritten
/// wird (Prüfung VOR `extend`, mit `saturating_sub` gegen Underflow). So bleibt der Speicher auch bei
/// fehlender Content-Length / chunked hart begrenzt. Übergröße ⇒ fail-closed.
fn push_bounded(body: &mut Vec<u8>, chunk: &[u8]) -> Result<(), String> {
    if chunk.len() > OFFER_MAX_BODY.saturating_sub(body.len()) {
        return Err("Offer-Antwort zu groß.".into());
    }
    body.extend_from_slice(chunk);
    Ok(())
}

/// Frischer Abruf des Readiness-Signals über das Air-Gap-Gate. Redirect-frei, no-store, kurzer
/// Timeout, **nur HTTP 200**, begrenzter Antwortkörper. Produktion = Nicht-Loopback ⇒ online;
/// Air-Gap sperrt. Es wird keine URL aus der Antwort gelesen.
pub async fn fetch_offer(origin: &str, air_gap: bool) -> Result<OfferDoc, String> {
    let url = format!("{}/offer", api_base(origin));
    let parsed = reqwest::Url::parse(&url).map_err(|e| format!("Ungültige Offer-URL: {e}"))?;
    let online = !host_is_loopback(parsed.host_str().unwrap_or_default());
    crate::air_gap::egress_decision(online, air_gap, true)?;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(12))
        .build()
        .map_err(|e| format!("HTTP-Client nicht verfügbar: {e}"))?;
    let mut resp = client
        .get(parsed)
        .header(reqwest::header::CACHE_CONTROL, "no-store")
        .send()
        .await
        .map_err(|e| format!("Offer-Endpunkt nicht erreichbar: {e}"))?;
    offer_http_ok(resp.status().as_u16())?;

    // Frühe, günstige Ablehnung bei ehrlich deklarierter Übergröße.
    if let Some(len) = resp.content_length() {
        if len as usize > OFFER_MAX_BODY {
            return Err("Offer-Antwort zu groß.".into());
        }
    }
    // Körper streamend und HART begrenzt einlesen: auch ohne Content-Length / bei chunked wird nie
    // mehr als OFFER_MAX_BODY in den Speicher übernommen (Prüfung VOR jedem extend).
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Offer-Antwort unlesbar: {e}"))?
    {
        push_bounded(&mut body, &chunk)?;
    }
    serde_json::from_slice::<OfferDoc>(&body).map_err(|e| format!("Offer-Antwort unlesbar: {e}"))
}

// --- Zeit ------------------------------------------------------------------------------------

/// Tage seit Unix-Epoche aus einem Zivildatum (Howard-Hinnant `days_from_civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let yy = if m <= 2 { y - 1 } else { y };
    let era = (if yy >= 0 { yy } else { yy - 399 }) / 400;
    let yoe = yy - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Liest `n` Ziffern ab Byte-Index `i` **direkt aus den Bytes** (kein String-Slice ⇒ panic-frei,
/// auch bei Nicht-ASCII/UTF-8-Bytes an der Stelle: jede Nicht-Ziffer ⇒ `None`).
fn digits(b: &[u8], i: usize, n: usize) -> Option<i64> {
    let mut v: i64 = 0;
    for k in 0..n {
        let c = b[i + k];
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (c - b'0') as i64;
    }
    Some(v)
}

/// Strenger Parser für die Server-Form `YYYY-MM-DDTHH:MM:SSZ` (gmdate-UTC) → Unix-Sekunden, sonst
/// `None`. Arbeitet ausschließlich auf Bytes (nie String-Slices ⇒ kein Panic bei ungültigem
/// Unicode). Eine kanonische Rückprobe (`unix_to_rfc3339`) erzwingt echte Monatstage/Schaltjahr und
/// verweigert jede Normalisierung (z. B. 2026-02-30 oder Sekunde 60).
pub(crate) fn parse_instant_unix(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let (y, mo, d) = (digits(b, 0, 4)?, digits(b, 5, 2)?, digits(b, 8, 2)?);
    let (h, mi, se) = (digits(b, 11, 2)?, digits(b, 14, 2)?, digits(b, 17, 2)?);
    // Grobgatter gegen pathologische Arithmetik; die Rückprobe erzwingt den echten Kalender.
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    let unix = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se;
    if unix_to_rfc3339(unix) == s {
        Some(unix)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROD: &str = "https://dsgsuisse.ch";
    const LAB: &str = "http://127.0.0.1:43338";

    fn doc(ready: bool, server_time: &str) -> OfferDoc {
        OfferDoc {
            contract: OFFER_CONTRACT.into(),
            sku: EXPECTED_PRODUCT_ID.into(),
            checkout_ready: ready,
            feature_contract: FEATURE_CONTRACT.into(),
            server_time: server_time.into(),
        }
    }

    // --- Einstiegs-URL / Origin ---

    #[test]
    fn production_https_builds_fixed_entry() {
        assert_eq!(
            build_entry_url(PROD, false).unwrap(),
            "https://dsgsuisse.ch/wp-admin/admin-post.php?action=dsgs_aegis_purchase&product=aegis-pro"
        );
    }

    #[test]
    fn entry_pins_product_and_action_only() {
        let url = build_entry_url(PROD, false).unwrap();
        for forbidden in ["owner", "email", "provider_product", "return_to", "metadata", "nonce", "token"] {
            assert!(!url.contains(forbidden), "URL trägt {forbidden}");
        }
        assert_eq!(url.matches('=').count(), 2);
    }

    #[test]
    fn production_rejects_plain_http() {
        assert!(build_entry_url("http://dsgsuisse.ch", false).is_err());
    }

    #[test]
    fn loopback_needs_explicit_test_flag() {
        assert!(build_entry_url(LAB, false).is_err());
        assert!(build_entry_url(LAB, true).is_ok());
    }

    #[test]
    fn ipv6_loopback_detected_and_bracketed() {
        assert!(build_entry_url("https://[::1]:43368", false).is_err());
        assert_eq!(
            build_entry_url("https://[::1]:43368", true).unwrap(),
            "https://[::1]:43368/wp-admin/admin-post.php?action=dsgs_aegis_purchase&product=aegis-pro"
        );
    }

    #[test]
    fn ipv4_loopback_https_still_needs_test_flag() {
        assert!(build_entry_url("https://127.0.0.1:8443", false).is_err());
        assert!(build_entry_url("https://127.0.0.1:8443", true).is_ok());
    }

    #[test]
    fn rejects_path_query_fragment_userinfo_and_scheme() {
        assert!(build_entry_url("https://dsgsuisse.ch/shop", false).is_err());
        assert!(build_entry_url("https://dsgsuisse.ch/?x=1", false).is_err());
        assert!(build_entry_url("https://dsgsuisse.ch/#f", false).is_err());
        assert!(build_entry_url("https://user:pw@dsgsuisse.ch", false).is_err());
        assert!(build_entry_url("ftp://dsgsuisse.ch", false).is_err());
        assert!(build_entry_url("", false).is_err());
        assert!(build_entry_url("dsgsuisse.ch", false).is_err());
    }

    #[test]
    fn trailing_slash_origin_is_accepted() {
        assert!(build_entry_url("https://dsgsuisse.ch/", false)
            .unwrap()
            .starts_with("https://dsgsuisse.ch/wp-admin/admin-post.php?"));
    }

    // --- Origin-Auflösung ---

    #[test]
    fn resolve_origin_production_is_fixed_dsgsuisse() {
        assert_eq!(resolve_origin(false, "").unwrap(), PRODUCTION_ORIGIN);
        // Produktion ignoriert jede übergebene Basis.
        assert_eq!(resolve_origin(false, "https://evil.example").unwrap(), PRODUCTION_ORIGIN);
    }

    #[test]
    fn resolve_origin_test_requires_loopback() {
        assert_eq!(resolve_origin(true, LAB).unwrap(), "http://127.0.0.1:43338");
        // Mit Testflag, aber Nicht-Loopback-Basis ⇒ abgelehnt.
        assert!(resolve_origin(true, "https://dsgsuisse.ch").is_err());
        assert!(resolve_origin(true, "").is_err());
    }

    // --- Readiness-Auswertung ---

    #[test]
    fn evaluate_offer_ok_when_all_match_and_time_fresh() {
        let now = 1_765_000_000;
        assert!(evaluate_offer(&doc(true, &unix_to_rfc3339(now)), now).is_ok());
    }

    #[test]
    fn evaluate_offer_blocks_when_not_ready() {
        let now = 1_765_000_000;
        assert!(evaluate_offer(&doc(false, &unix_to_rfc3339(now)), now).is_err());
    }

    #[test]
    fn evaluate_offer_rejects_wrong_contract_sku_feature() {
        let now = 1_765_000_000;
        let ts = unix_to_rfc3339(now);
        let mut d = doc(true, &ts);
        d.contract = "aegis.offer/2".into();
        assert!(evaluate_offer(&d, now).is_err());
        let mut d = doc(true, &ts);
        d.sku = "aegis-core".into();
        assert!(evaluate_offer(&d, now).is_err());
        let mut d = doc(true, &ts);
        d.feature_contract = "aegis.features/2".into();
        assert!(evaluate_offer(&d, now).is_err());
    }

    #[test]
    fn evaluate_offer_rejects_time_skew_beyond_300s() {
        let now = 1_765_000_000;
        assert!(evaluate_offer(&doc(true, &unix_to_rfc3339(now - 301)), now).is_err());
        assert!(evaluate_offer(&doc(true, &unix_to_rfc3339(now + 301)), now).is_err());
        // Genau an der Grenze noch zulässig.
        assert!(evaluate_offer(&doc(true, &unix_to_rfc3339(now - 300)), now).is_ok());
    }

    #[test]
    fn evaluate_offer_rejects_unreadable_time() {
        let now = 1_765_000_000;
        assert!(evaluate_offer(&doc(true, "2026-13-01T00:00:00Z"), now).is_err());
        assert!(evaluate_offer(&doc(true, "nicht-rfc3339"), now).is_err());
    }

    #[test]
    fn offer_doc_rejects_unknown_fields() {
        let json = r#"{"contract":"aegis.offer/1","sku":"aegis-pro","checkout_ready":true,"feature_contract":"aegis.features/1","server_time":"2026-12-24T10:00:00Z","extra":1}"#;
        assert!(serde_json::from_str::<OfferDoc>(json).is_err());
    }

    #[test]
    fn offer_doc_rejects_missing_fields() {
        let json = r#"{"contract":"aegis.offer/1","sku":"aegis-pro","checkout_ready":true}"#;
        assert!(serde_json::from_str::<OfferDoc>(json).is_err());
    }

    #[test]
    fn parse_instant_roundtrips_with_unix_to_rfc3339() {
        for x in [0_i64, 951_868_800, 1_000_000_000, 1_765_000_000] {
            assert_eq!(parse_instant_unix(&unix_to_rfc3339(x)), Some(x));
        }
    }

    #[test]
    fn parse_instant_rejects_malformed() {
        assert_eq!(parse_instant_unix("2026-12-24 10:00:00Z"), None); // kein T
        assert_eq!(parse_instant_unix("2026-12-24T10:00:00"), None); // kein Z (Länge 19)
        assert_eq!(parse_instant_unix("2026-12-24T10:00:00+01:00"), None); // Offset
        assert_eq!(parse_instant_unix("2026-00-10T00:00:00Z"), None); // Monat 0
        assert_eq!(parse_instant_unix(""), None);
    }

    #[test]
    fn parse_instant_rejects_non_ascii_without_panic() {
        // Genau 20 Bytes, aber Nicht-ASCII an Dat+Zeit-Stellen: darf nur None liefern, nie paniken.
        assert_eq!(parse_instant_unix("2026-12-24T10:00:0é"), None); // 'é' = 2 Bytes → Z fehlt
        assert_eq!(parse_instant_unix("202ä-12-24T10:00:00Z"), None); // Mehrbyte im Jahr
        assert_eq!(parse_instant_unix("2026-12-24T10:00:0ü0"), None); // Mehrbyte in den Sekunden
    }

    #[test]
    fn parse_instant_rejects_impossible_calendar_and_leap_second() {
        assert_eq!(parse_instant_unix("2026-02-30T00:00:00Z"), None); // Februar 30
        assert_eq!(parse_instant_unix("2026-04-31T00:00:00Z"), None); // April 31
        assert_eq!(parse_instant_unix("2025-02-29T00:00:00Z"), None); // kein Schaltjahr
        assert_eq!(parse_instant_unix("2026-12-24T10:00:60Z"), None); // Sekunde 60
        assert_eq!(parse_instant_unix("2026-12-24T24:00:00Z"), None); // Stunde 24
        // Gültiger Schalttag wird akzeptiert (Gegenprobe).
        assert!(parse_instant_unix("2024-02-29T12:00:00Z").is_some());
    }

    #[test]
    fn offer_http_ok_accepts_only_200() {
        assert!(offer_http_ok(200).is_ok());
        for code in [201, 202, 204, 301, 302, 400, 403, 404, 429, 500, 503] {
            assert!(offer_http_ok(code).is_err(), "HTTP {code} darf nicht gelten");
        }
    }

    #[test]
    fn push_bounded_enforces_body_cap_before_extend() {
        // Chunks bis exakt an die Grenze werden angenommen.
        let mut body = Vec::new();
        assert!(push_bounded(&mut body, &vec![b'x'; OFFER_MAX_BODY - 1]).is_ok());
        assert!(push_bounded(&mut body, b"y").is_ok()); // füllt exakt auf OFFER_MAX_BODY
        assert_eq!(body.len(), OFFER_MAX_BODY);
        // Jedes weitere Byte wird VOR dem extend abgewiesen; der Body wächst nicht.
        assert!(push_bounded(&mut body, b"z").is_err());
        assert_eq!(body.len(), OFFER_MAX_BODY);

        // Ein einzelner Übergröße-Chunk auf leerem Body wird sofort abgewiesen.
        let mut empty = Vec::new();
        assert!(push_bounded(&mut empty, &vec![0u8; OFFER_MAX_BODY + 1]).is_err());
        assert!(empty.is_empty());
    }

    #[test]
    fn status_constructors_fail_closed() {
        let b = PurchaseEntryStatus::blocked("x", false);
        assert!(!b.available && b.entry_url.is_none() && !b.checkout_ready);
        let r = PurchaseEntryStatus::ready("u".into(), false);
        assert!(r.available && r.entry_url.is_some() && r.checkout_ready);
    }
}
