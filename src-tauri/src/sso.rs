//! Single Sign-On (generisches OpenID Connect).
//!
//! Dieses Modul hält die SSO-Einstellungen (in `aegis.db`, Tabelle `settings`), die
//! **Defense-kritische Richtlinie** (WER per SSO hereindarf und mit welcher Rolle) und den
//! **Browser-Login** selbst: OIDC-Discovery, Authorization Code + PKCE, Loopback-Redirect und
//! strenge ID-Token-Prüfung (RS256-Signatur via JWKS, iss/aud/exp/nonce). Fail-closed: ohne
//! erlaubte Domäne darf niemand per SSO herein. Reine Rust-Krypto (`rsa`), keine native
//! Build-Kette (kein ring/nasm), damit die App auf allen Geräten baut. Dein Microsoft-Login/MFA
//! bleibt unberührt – die Anmeldung läuft im System-Browser, AEGIS bekommt nur den Code.
//!
//! Microsoft Entra ID ist einfach ein konfigurierter OIDC-Anbieter (issuer =
//! `https://login.microsoftonline.com/<tenant>/v2.0`); dieselbe Mechanik trägt Google Workspace,
//! Keycloak usw.

use crate::auth::Role;
use base64::Engine;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Write};
use std::time::{Duration, Instant};

const B64URL: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// SSO-Konfiguration (öffentlicher Client – es gibt bewusst KEIN Client-Geheimnis).
#[derive(Clone, Serialize, Deserialize)]
pub struct SsoConfig {
    pub enabled: bool,
    /// OIDC-Issuer bzw. Discovery-Basis, z. B. `https://login.microsoftonline.com/<tenant>/v2.0`.
    pub issuer: String,
    pub client_id: String,
    /// Erlaubte E-Mail-Domänen (fail-closed: leer = niemand per SSO).
    pub allowed_domains: Vec<String>,
    /// Standardrolle für neu per SSO angelegte Konten.
    pub default_role: String,
}

impl Default for SsoConfig {
    fn default() -> Self {
        SsoConfig {
            enabled: false,
            issuer: String::new(),
            client_id: String::new(),
            allowed_domains: Vec::new(),
            default_role: "viewer".into(),
        }
    }
}

impl SsoConfig {
    pub fn load(conn: &Connection) -> Self {
        let get = |k: &str| crate::db::get_setting(conn, k);
        let allowed_domains = get("sso.allowed_domains")
            .map(|s| {
                s.lines()
                    .flat_map(|l| l.split(','))
                    .map(|d| d.trim().trim_start_matches('@').to_lowercase())
                    .filter(|d| !d.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        SsoConfig {
            enabled: get("sso.enabled").as_deref() == Some("true"),
            issuer: get("sso.issuer").unwrap_or_default().trim().to_string(),
            client_id: get("sso.client_id").unwrap_or_default().trim().to_string(),
            allowed_domains,
            default_role: get("sso.default_role").unwrap_or_else(|| "viewer".into()),
        }
    }

    pub fn save(&self, conn: &Connection) -> Result<(), String> {
        let role = Role::from_str(&self.default_role).unwrap_or(Role::Viewer);
        // „enabled" nur zulassen, wenn Issuer + Client-ID + mind. eine Domäne gesetzt sind.
        let ready = !self.issuer.trim().is_empty()
            && !self.client_id.trim().is_empty()
            && !self.allowed_domains.is_empty();
        let enabled = self.enabled && ready;
        crate::db::set_setting(conn, "sso.enabled", if enabled { "true" } else { "false" })?;
        crate::db::set_setting(conn, "sso.issuer", self.issuer.trim())?;
        crate::db::set_setting(conn, "sso.client_id", self.client_id.trim())?;
        crate::db::set_setting(conn, "sso.allowed_domains", &self.allowed_domains.join("\n"))?;
        crate::db::set_setting(conn, "sso.default_role", role.as_str())?;
        Ok(())
    }

    /// Ist die Konfiguration vollständig genug, um SSO anzubieten?
    pub fn is_ready(&self) -> bool {
        !self.issuer.trim().is_empty()
            && !self.client_id.trim().is_empty()
            && !self.allowed_domains.is_empty()
    }

    pub fn role(&self) -> Role {
        Role::from_str(&self.default_role).unwrap_or(Role::Viewer)
    }
}

/// E-Mail-Domäne (klein geschrieben) aus einer Adresse.
pub fn email_domain(email: &str) -> Option<String> {
    let e = email.trim().to_lowercase();
    let (local, domain) = e.split_once('@')?;
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return None;
    }
    Some(domain.to_string())
}

/// Darf diese E-Mail per SSO herein? Fail-closed: leere Liste = nein.
pub fn is_allowed(email: &str, allowed_domains: &[String]) -> bool {
    match email_domain(email) {
        Some(d) => allowed_domains.iter().any(|a| a.trim().to_lowercase() == d),
        None => false,
    }
}

/// Deterministischer, gültiger AEGIS-Benutzername aus einer E-Mail (keine `@`, nur a–z0–9._-).
pub fn username_from_email(email: &str) -> String {
    let e = email.trim().to_lowercase();
    let mapped: String = e
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '-' })
        .collect();
    let trimmed = mapped.trim_matches('-');
    let base = if trimmed.is_empty() { "sso-user" } else { trimmed };
    // auf 2–64 Zeichen begrenzen (passt zu auth::valid_username)
    base.chars().take(64).collect()
}

// ===== Browser-Login (Authorization Code + PKCE + OIDC) =====

/// Base64url ohne Padding (für PKCE, JWT-Teile, JWK-Komponenten).
pub fn b64url(data: &[u8]) -> String {
    B64URL.encode(data)
}
pub fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    B64URL.decode(s.trim()).map_err(|e| format!("base64url: {e}"))
}

/// Zufalls-Token (base64url) für state, nonce und den PKCE-Verifier.
pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    if getrandom::getrandom(&mut buf).is_err() {
        // Notnagel: Zeit-basiert (sollte praktisch nie eintreten).
        let n = now_secs().to_le_bytes();
        for (i, b) in buf.iter_mut().enumerate() {
            *b = n[i % n.len()] ^ (i as u8);
        }
    }
    b64url(&buf)
}

/// PKCE S256: code_challenge = base64url(sha256(code_verifier)).
pub fn pkce_challenge(verifier: &str) -> String {
    let mut h = Sha256::new();
    h.update(verifier.as_bytes());
    b64url(&h.finalize())
}

/// Vom Anbieter per OIDC-Discovery gelesene Endpunkte.
#[derive(Deserialize, Clone)]
pub struct OidcMeta {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}
#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct TokenResp {
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

/// Geprüfte Identität aus dem ID-Token.
#[derive(Deserialize, Clone, Debug)]
pub struct IdClaims {
    pub iss: String,
    pub exp: i64,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub oid: Option<String>,
    #[serde(default)]
    pub sub: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub aud: serde_json::Value,
}

/// E-Mail-/Kennungswert für die Freigabeprüfung (email, sonst preferred_username).
pub fn identity_email(claims: &IdClaims) -> Option<String> {
    claims
        .email
        .clone()
        .or_else(|| claims.preferred_username.clone())
        .map(|s| s.trim().to_lowercase())
        .filter(|s| s.contains('@'))
}

fn now_secs() -> i64 {
    crate::db::now_secs()
}

/// RS256-Signatur prüfen (reine Rust-RSA): base64url n/e aus dem JWK, PKCS#1 v1.5 über SHA-256.
pub fn verify_rs256(signing_input: &[u8], sig: &[u8], n_b64: &str, e_b64: &str) -> Result<(), String> {
    use rsa::{BigUint, Pkcs1v15Sign, RsaPublicKey};
    let n = BigUint::from_bytes_be(&b64url_decode(n_b64)?);
    let e = BigUint::from_bytes_be(&b64url_decode(e_b64)?);
    let key = RsaPublicKey::new(n, e).map_err(|e| format!("Öffentlicher Schlüssel ungültig: {e}"))?;
    let digest = Sha256::digest(signing_input);
    key.verify(Pkcs1v15Sign::new::<Sha256>(), digest.as_slice(), sig)
        .map_err(|_| "ID-Token-Signatur ungültig.".to_string())
}

/// ID-Token vollständig prüfen: Signatur (passender JWK via kid) und Ansprüche iss/aud/exp/nonce.
pub fn validate_id_token(
    token: &str,
    jwks_json: &str,
    issuer: &str,
    client_id: &str,
    nonce: &str,
    now: i64,
) -> Result<IdClaims, String> {
    let jwks: Jwks = serde_json::from_str(jwks_json).map_err(|e| format!("JWKS: {e}"))?;
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err("ID-Token hat kein gültiges JWT-Format.".into());
    }
    let header: JwtHeader =
        serde_json::from_slice(&b64url_decode(parts[0])?).map_err(|e| format!("JWT-Header: {e}"))?;
    if header.alg != "RS256" {
        return Err(format!("Nicht unterstützter Signatur-Algorithmus: {}", header.alg));
    }
    let jwk = jwks
        .keys
        .iter()
        .find(|k| k.kty == "RSA" && (header.kid.is_none() || k.kid == header.kid))
        .ok_or("Kein passender Signaturschlüssel (kid) im JWKS.")?;
    let n = jwk.n.as_deref().ok_or("JWK ohne Modulus (n).")?;
    let e = jwk.e.as_deref().ok_or("JWK ohne Exponent (e).")?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    verify_rs256(signing_input.as_bytes(), &b64url_decode(parts[2])?, n, e)?;

    let claims: IdClaims =
        serde_json::from_slice(&b64url_decode(parts[1])?).map_err(|e| format!("JWT-Claims: {e}"))?;
    if claims.iss.trim_end_matches('/') != issuer.trim_end_matches('/') {
        return Err("Falscher Aussteller (iss) im ID-Token.".into());
    }
    let aud_ok = match &claims.aud {
        serde_json::Value::String(s) => s == client_id,
        serde_json::Value::Array(a) => a.iter().any(|v| v.as_str() == Some(client_id)),
        _ => false,
    };
    if !aud_ok {
        return Err("ID-Token ist nicht für diese Anwendung bestimmt (aud).".into());
    }
    if claims.exp <= now {
        return Err("ID-Token ist abgelaufen.".into());
    }
    if claims.nonce.as_deref() != Some(nonce) {
        return Err("Nonce stimmt nicht (Replay-Schutz).".into());
    }
    Ok(claims)
}

fn http() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| e.to_string())
}

async fn discover(issuer: &str) -> Result<OidcMeta, String> {
    let base = issuer.trim().trim_end_matches('/');
    let url = format!("{base}/.well-known/openid-configuration");
    let c = http()?;
    let resp = c.get(&url).send().await.map_err(|e| format!("OIDC-Discovery nicht erreichbar: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("OIDC-Discovery fehlgeschlagen (HTTP {}).", resp.status().as_u16()));
    }
    resp.json::<OidcMeta>().await.map_err(|e| format!("OIDC-Discovery unlesbar: {e}"))
}

fn build_auth_url(
    meta: &OidcMeta,
    client_id: &str,
    redirect: &str,
    state: &str,
    nonce: &str,
    challenge: &str,
) -> Result<String, String> {
    let mut url = reqwest::Url::parse(&meta.authorization_endpoint)
        .map_err(|e| format!("Autorisierungs-URL ungültig: {e}"))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect)
        .append_pair("scope", "openid profile email offline_access")
        .append_pair("state", state)
        .append_pair("nonce", nonce)
        .append_pair("code_challenge", challenge)
        .append_pair("code_challenge_method", "S256");
    Ok(url.to_string())
}

fn respond(stream: &mut std::net::TcpStream, msg: &str) {
    let body = format!(
        "<!doctype html><html lang=\"de\"><meta charset=\"utf-8\"><body style=\"font-family:sans-serif;background:#111;color:#eee;display:flex;align-items:center;justify-content:center;height:100vh\"><div style=\"text-align:center\"><h2>AEGIS</h2><p>{msg}</p></div></body></html>"
    );
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

/// Query-Parameter aus einem Redirect-Pfad lesen (robust über URL-Parser, auch dekodiert).
fn redirect_params(path: &str) -> std::collections::HashMap<String, String> {
    match reqwest::Url::parse(&format!("http://localhost{path}")) {
        Ok(url) => url.query_pairs().into_owned().collect(),
        Err(_) => std::collections::HashMap::new(),
    }
}

/// Wartet auf die eine Weiterleitung des Browsers und liefert (code, state).
fn read_redirect(listener: &std::net::TcpListener, deadline: Instant) -> Result<(String, String), String> {
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let cloned = stream.try_clone().map_err(|e| e.to_string())?;
                let mut reader = BufReader::new(cloned);
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                let q = redirect_params(&path);
                if let Some(err) = q.get("error") {
                    respond(&mut stream, "Anmeldung abgebrochen. Du kannst dieses Fenster schließen.");
                    return Err(format!("SSO-Fehler vom Anbieter: {err}"));
                }
                if let (Some(code), Some(state)) = (q.get("code"), q.get("state")) {
                    respond(&mut stream, "Anmeldung abgeschlossen. Du kannst dieses Fenster schließen.");
                    return Ok((code.clone(), state.clone()));
                }
                respond(&mut stream, "Warte auf die Anmeldung …");
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() > deadline {
                    return Err("Zeitüberschreitung: keine Anmeldung innerhalb der Frist.".into());
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

async fn exchange_code(
    meta: &OidcMeta,
    client_id: &str,
    code: &str,
    redirect: &str,
    verifier: &str,
) -> Result<TokenResp, String> {
    let c = http()?;
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect),
        ("client_id", client_id),
        ("code_verifier", verifier),
    ];
    let resp = c
        .post(&meta.token_endpoint)
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("Token-Endpunkt nicht erreichbar: {e}"))?;
    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("Token-Tausch fehlgeschlagen (HTTP {status}): {body}"));
    }
    resp.json::<TokenResp>().await.map_err(|e| format!("Token-Antwort unlesbar: {e}"))
}

/// Interaktiver OIDC-Login: öffnet den System-Browser, nimmt den Redirect per Loopback entgegen,
/// tauscht den Code (PKCE) und prüft das ID-Token. Gibt (geprüfte Ansprüche, optionaler
/// Refresh-Token) zurück. Hält KEINE Sperre über `await` (tauri-Kommando bleibt Send).
pub async fn interactive_login(cfg: &SsoConfig) -> Result<(IdClaims, Option<String>), String> {
    if !cfg.is_ready() {
        return Err("SSO ist nicht vollständig konfiguriert.".into());
    }
    let meta = discover(&cfg.issuer).await?;

    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Lokaler Empfänger konnte nicht gestartet werden: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let redirect = format!("http://localhost:{port}");

    let state = random_token(24);
    let nonce = random_token(24);
    let verifier = random_token(48);
    let challenge = pkce_challenge(&verifier);
    let auth_url = build_auth_url(&meta, &cfg.client_id, &redirect, &state, &nonce, &challenge)?;

    open::that(&auth_url).map_err(|e| format!("System-Browser konnte nicht geöffnet werden: {e}"))?;

    let expected_state = state.clone();
    let (code, got_state) = tauri::async_runtime::spawn_blocking(move || {
        let deadline = Instant::now() + Duration::from_secs(300);
        read_redirect(&listener, deadline)
    })
    .await
    .map_err(|e| format!("Anmelde-Empfänger abgebrochen: {e}"))??;
    if got_state != expected_state {
        return Err("State stimmt nicht (CSRF-Schutz) – Anmeldung verworfen.".into());
    }

    let tokens = exchange_code(&meta, &cfg.client_id, &code, &redirect, &verifier).await?;
    let id_token = tokens.id_token.ok_or("Der Anbieter hat kein ID-Token geliefert.")?;

    let c = http()?;
    let jwks_json = c
        .get(&meta.jwks_uri)
        .send()
        .await
        .map_err(|e| format!("JWKS nicht erreichbar: {e}"))?
        .text()
        .await
        .map_err(|e| format!("JWKS unlesbar: {e}"))?;

    let claims = validate_id_token(
        &id_token,
        &jwks_json,
        &meta.issuer,
        &cfg.client_id,
        &nonce,
        now_secs(),
    )?;
    Ok((claims, tokens.refresh_token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_and_allowlist_fail_closed() {
        assert_eq!(email_domain("Daniel@Contoso.com").as_deref(), Some("contoso.com"));
        assert_eq!(email_domain("kaputt"), None);
        assert_eq!(email_domain("@contoso.com"), None);
        let allow = vec!["contoso.com".to_string()];
        assert!(is_allowed("daniel@contoso.com", &allow));
        assert!(is_allowed("DANIEL@CONTOSO.COM", &allow));
        assert!(!is_allowed("eve@evil.com", &allow));
        // Fail-closed: ohne erlaubte Domäne niemand.
        assert!(!is_allowed("daniel@contoso.com", &[]));
    }

    #[test]
    fn username_is_valid_and_deterministic() {
        assert_eq!(username_from_email("daniel@contoso.com"), "daniel-contoso.com");
        assert_eq!(username_from_email("a.b_c@x.y"), "a.b_c-x.y");
        assert_eq!(username_from_email("daniel@contoso.com"), username_from_email("Daniel@Contoso.com"));
    }

    #[test]
    fn config_roundtrip_and_enable_guard() {
        let conn = crate::db::open_in_memory();
        // Unvollständig -> enabled wird auf false gezwungen.
        let mut cfg = SsoConfig { enabled: true, ..Default::default() };
        cfg.save(&conn).unwrap();
        assert!(!SsoConfig::load(&conn).enabled);
        // Vollständig -> enabled bleibt.
        let cfg2 = SsoConfig {
            enabled: true,
            issuer: "https://login.microsoftonline.com/tid/v2.0".into(),
            client_id: "abc".into(),
            allowed_domains: vec!["contoso.com".into()],
            default_role: "operator".into(),
        };
        cfg2.save(&conn).unwrap();
        let back = SsoConfig::load(&conn);
        assert!(back.enabled);
        assert!(back.is_ready());
        assert_eq!(back.role(), Role::Operator);
        assert_eq!(back.allowed_domains, vec!["contoso.com".to_string()]);
    }

    #[test]
    fn pkce_matches_rfc7636_vector() {
        // RFC 7636, Anhang B – bekannter Prüfvektor.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(pkce_challenge(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn b64url_roundtrip_no_padding() {
        let data = b"\x00\x01\x02hallo-\xff\xfe";
        let enc = b64url(data);
        assert!(!enc.contains('='));
        assert_eq!(b64url_decode(&enc).unwrap(), data);
    }

    #[test]
    fn redirect_params_are_url_decoded() {
        let q = redirect_params("/?code=abc%2F123&state=xy%3D");
        assert_eq!(q.get("code").map(|s| s.as_str()), Some("abc/123"));
        assert_eq!(q.get("state").map(|s| s.as_str()), Some("xy="));
    }

    #[test]
    fn id_token_validates_signature_and_rejects_tampering() {
        use rsa::traits::PublicKeyParts;
        use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};

        let mut rng = rand::thread_rng();
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pub_key = RsaPublicKey::from(&priv_key);
        let n = b64url(&pub_key.n().to_bytes_be());
        let e = b64url(&pub_key.e().to_bytes_be());
        let jwks = format!(r#"{{"keys":[{{"kty":"RSA","kid":"k1","n":"{n}","e":"{e}"}}]}}"#);

        let iss = "https://issuer.example/v2.0";
        let aud = "client-123";
        let now = now_secs();
        let header = b64url(br#"{"alg":"RS256","kid":"k1","typ":"JWT"}"#);
        let payload_json = format!(
            r#"{{"iss":"{iss}","aud":"{aud}","exp":{},"email":"Daniel@Contoso.com","nonce":"n0"}}"#,
            now + 600
        );
        let payload = b64url(payload_json.as_bytes());
        let signing_input = format!("{header}.{payload}");
        let digest = Sha256::digest(signing_input.as_bytes());
        let sig = priv_key.sign(Pkcs1v15Sign::new::<Sha256>(), digest.as_slice()).unwrap();
        let token = format!("{signing_input}.{}", b64url(&sig));

        // Gültig → Identität korrekt gelesen.
        let claims = validate_id_token(&token, &jwks, iss, aud, "n0", now).unwrap();
        assert_eq!(identity_email(&claims).as_deref(), Some("daniel@contoso.com"));
        // Falsche Nonce, falsches aud, abgelaufen → jeweils Ablehnung.
        assert!(validate_id_token(&token, &jwks, iss, aud, "falsch", now).is_err());
        assert!(validate_id_token(&token, &jwks, iss, "anderer", "n0", now).is_err());
        assert!(validate_id_token(&token, &jwks, iss, aud, "n0", now + 10_000).is_err());
        // Verfälschte Signatur → Ablehnung.
        let bad = format!("{header}.{payload}.{}", b64url(b"keine-signatur"));
        assert!(validate_id_token(&bad, &jwks, iss, aud, "n0", now).is_err());
    }
}
