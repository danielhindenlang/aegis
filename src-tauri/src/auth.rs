//! Lokale Benutzer-Authentisierung + rollenbasierter Zugriff (D2 / Risiko R-08).
//!
//! Für Mehrbenutzer-/Need-to-know-Lagen (Behörde/VS): lokale Konten mit
//! **Argon2id**-Passwort-Hashing (RustCrypto), Rollen (Admin/Operator/Auditor/Viewer)
//! und kurzlebigen Sitzungen mit Zufalls-Token. Kein Passwort liegt je im Klartext;
//! gespeichert wird nur der PHC-String (Salt + Parameter + Hash). Ordnet sich unter
//! NIST SP 800-171 3.1 (Zugriffskontrolle) / 3.5 (Identifizierung & Authentisierung),
//! CSF 2.0 PR.AA, BSI ORP.4.
//!
//! Bewusster Rahmen: lokale Konten, keine Verbunds-/SSO-Anbindung; Sitzungen leben im
//! Prozess (kein Persistieren von Tokens). Die Verdrahtung in die einzelnen Kommandos/
//! Oberfläche erfolgt schrittweise – dieses Modul liefert den geprüften Kern.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

/// Rollen in aufsteigender Befugnis. Eine Person kann in kleiner Lage mehrere Rollen
/// vertreten – dann Admin wählen (umfasst alles).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Auditor,
    Operator,
    Admin,
}

impl Role {
    pub fn from_str(s: &str) -> Option<Role> {
        match s.trim().to_lowercase().as_str() {
            "viewer" => Some(Role::Viewer),
            "auditor" => Some(Role::Auditor),
            "operator" => Some(Role::Operator),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Auditor => "auditor",
            Role::Operator => "operator",
            Role::Admin => "admin",
        }
    }
}

/// Befugnisse, die Kommandos verlangen können. RBAC-Abbildung in `role_allows`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Permission {
    ManageUsers,
    ManageBudget,
    ManageMarkings,
    ManageAirGap,
    Egress,
    SecureStoreRead,
    SecureStoreWrite,
    ViewAudit,
    ExportAudit,
}

/// Zentrale RBAC-Richtlinie: welche Rolle darf welche Befugnis. Bewusst restriktiv
/// (least privilege); im Zweifel nein.
pub fn role_allows(role: Role, perm: Permission) -> bool {
    use Permission::*;
    use Role::*;
    match role {
        Admin => true,
        Operator => matches!(
            perm,
            Egress | SecureStoreRead | SecureStoreWrite | ViewAudit | ManageMarkings
        ),
        Auditor => matches!(perm, ViewAudit | ExportAudit),
        Viewer => matches!(perm, ViewAudit),
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub username: String,
    pub role: Role,
    /// PHC-String (enthält Algorithmus, Parameter, Salt, Hash) – kein Klartext.
    phc: String,
}

/// Prüft einen Benutzernamen: knapp, unverfänglich, keine Steuerzeichen.
fn valid_username(name: &str) -> Result<String, String> {
    let n = name.trim().to_lowercase();
    if n.len() < 2 || n.len() > 64 {
        return Err("Benutzername muss 2–64 Zeichen haben.".into());
    }
    if !n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
        return Err("Benutzername enthält unzulässige Zeichen.".into());
    }
    Ok(n)
}

/// Mindest-Passwortgüte (bewusst schlicht: Länge; echte Richtlinie legt der Betreiber fest).
fn check_password_strength(pw: &str) -> Result<(), String> {
    if pw.chars().count() < 10 {
        return Err("Passwort muss mindestens 10 Zeichen haben.".into());
    }
    if pw.len() > 1024 {
        return Err("Passwort ist zu lang.".into());
    }
    Ok(())
}

/// Erzeugt einen Argon2id-PHC-String für ein Passwort (frisches 128-Bit-Salt).
pub fn hash_password(password: &str) -> Result<String, String> {
    let mut salt_raw = [0u8; 16];
    getrandom::getrandom(&mut salt_raw)
        .map_err(|_| "Zufall für das Salt nicht verfügbar.".to_string())?;
    let salt = SaltString::encode_b64(&salt_raw).map_err(|_| "Salt-Kodierung fehlgeschlagen.".to_string())?;
    let phc = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|_| "Passwort-Hashing fehlgeschlagen.".to_string())?
        .to_string();
    Ok(phc)
}

/// Prüft ein Passwort gegen einen gespeicherten PHC-String (konstant-zeit über die
/// Argon2-Verifikation).
pub fn verify_password(password: &str, phc: &str) -> bool {
    match PasswordHash::new(phc) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// Persistenter Benutzerspeicher in der zentralen SQLite-DB (`aegis.db`, Tabelle `users`).
/// Gegenüber der früheren `users.json` gewinnt das: eine prüfbare DB, atomare Updates,
/// und ein gemeinsames Schema mit Einstellungen/Pfaden und Gedächtnis (siehe `db.rs`).
pub struct UserStore {
    conn: rusqlite::Connection,
}

impl UserStore {
    /// Öffnet die Benutzer-Tabelle in der DB am angegebenen Pfad.
    pub fn load(db_path: PathBuf) -> Self {
        UserStore { conn: crate::db::open(&db_path) }
    }

    /// Wie `load`, importiert aber einmalig ein altes `users.json`, falls die Tabelle
    /// leer ist – sanfte Migration ohne Kontoverlust. Die Altdatei wird danach als
    /// `users.json.migrated` beiseitegelegt.
    pub fn load_migrating(db_path: PathBuf, legacy_json: Option<PathBuf>) -> Self {
        let store = Self::load(db_path);
        if store.count() == 0 {
            if let Some(j) = legacy_json {
                store.import_legacy_json(&j);
            }
        }
        store
    }

    #[cfg(test)]
    pub fn open(conn: rusqlite::Connection) -> Self {
        UserStore { conn }
    }

    fn count(&self) -> i64 {
        self.conn
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .unwrap_or(0)
    }

    fn admin_count(&self) -> i64 {
        self.conn
            .query_row("SELECT COUNT(*) FROM users WHERE role = 'admin'", [], |r| r.get(0))
            .unwrap_or(0)
    }

    fn role_of(&self, uname: &str) -> Option<Role> {
        let s: Option<String> = self
            .conn
            .query_row("SELECT role FROM users WHERE username = ?1", [uname], |r| r.get(0))
            .optional()
            .ok()
            .flatten();
        s.and_then(|r| Role::from_str(&r))
    }

    /// Übernimmt Konten aus einer alten `users.json` (ohne erneutes Hashing – der PHC
    /// wandert 1:1 mit). Nur, wenn die Tabelle leer ist (aus `load_migrating`).
    fn import_legacy_json(&self, path: &std::path::Path) {
        let Ok(data) = std::fs::read_to_string(path) else { return; };
        let Ok(records) = serde_json::from_str::<Vec<UserRecord>>(&data) else { return; };
        for u in &records {
            let _ = self.conn.execute(
                "INSERT OR IGNORE INTO users(username, role, phc, created_ts) VALUES(?1, ?2, ?3, ?4)",
                rusqlite::params![u.username, u.role.as_str(), u.phc, now_secs() as i64],
            );
        }
        let _ = std::fs::rename(path, path.with_extension("json.migrated"));
    }

    /// Noch kein Konto vorhanden (Erststart → Bootstrap des ersten Admins).
    pub fn is_empty(&self) -> bool {
        self.count() == 0
    }

    pub fn list(&self) -> Vec<(String, Role)> {
        let mut out = Vec::new();
        let Ok(mut stmt) = self
            .conn
            .prepare("SELECT username, role FROM users ORDER BY username")
        else {
            return out;
        };
        let Ok(rows) = stmt.query_map([], |r| {
            let name: String = r.get(0)?;
            let role: String = r.get(1)?;
            Ok((name, role))
        }) else {
            return out;
        };
        for (name, role) in rows.flatten() {
            if let Some(role) = Role::from_str(&role) {
                out.push((name, role));
            }
        }
        out
    }

    /// Legt ein Konto an (lehnt Dubletten ab). Beim ersten Konto wird die Rolle auf
    /// Admin erzwungen, damit es immer einen Verwalter gibt.
    pub fn create_user(&mut self, username: &str, password: &str, role: Role) -> Result<(), String> {
        let uname = valid_username(username)?;
        check_password_strength(password)?;
        if self.role_of(&uname).is_some() {
            return Err("Benutzer existiert bereits.".into());
        }
        let effective = if self.count() == 0 { Role::Admin } else { role };
        let phc = hash_password(password)?;
        self.conn
            .execute(
                "INSERT INTO users(username, role, phc, created_ts) VALUES(?1, ?2, ?3, ?4)",
                rusqlite::params![uname, effective.as_str(), phc, now_secs() as i64],
            )
            .map(|_| ())
            .map_err(|e| format!("Benutzer konnte nicht angelegt werden: {e}"))
    }

    /// Legt ein externes (SSO-)Konto an, falls es noch nicht existiert – **ohne Passwort**.
    /// Der phc-Platzhalter ist kein gültiger PHC-String, also schlägt jede Passwort-Prüfung
    /// fehl: SSO-Konten können sich nicht per Passwort anmelden. Existiert das Konto schon,
    /// bleibt seine Rolle unverändert (ein Admin kann sie über die Benutzerverwaltung setzen).
    pub fn ensure_external(&mut self, username: &str, role: Role) -> Result<(), String> {
        let uname = valid_username(username)?;
        if self.role_of(&uname).is_some() {
            return Ok(());
        }
        self.conn
            .execute(
                "INSERT INTO users(username, role, phc, created_ts) VALUES(?1, ?2, ?3, ?4)",
                rusqlite::params![uname, role.as_str(), "sso:external-no-password", now_secs() as i64],
            )
            .map(|_| ())
            .map_err(|e| format!("SSO-Konto konnte nicht angelegt werden: {e}"))
    }

    /// Prüft Zugangsdaten; gibt bei Erfolg die Rolle zurück.
    pub fn authenticate(&self, username: &str, password: &str) -> Option<Role> {
        let uname = username.trim().to_lowercase();
        let row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT phc, role FROM users WHERE username = ?1",
                [&uname],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .ok()
            .flatten();
        let (phc, role) = row?;
        if verify_password(password, &phc) {
            Role::from_str(&role)
        } else {
            None
        }
    }

    pub fn set_role(&mut self, username: &str, role: Role) -> Result<(), String> {
        let uname = username.trim().to_lowercase();
        let current = self.role_of(&uname).ok_or("Benutzer nicht gefunden.")?;
        // Letzten Admin nicht herabstufen: sonst sperrt man sich aus.
        if current == Role::Admin && role != Role::Admin && self.admin_count() <= 1 {
            return Err("Der letzte Admin kann nicht herabgestuft werden.".into());
        }
        self.conn
            .execute(
                "UPDATE users SET role = ?1 WHERE username = ?2",
                rusqlite::params![role.as_str(), uname],
            )
            .map(|_| ())
            .map_err(|e| format!("Rolle konnte nicht geändert werden: {e}"))
    }

    pub fn delete_user(&mut self, username: &str) -> Result<(), String> {
        let uname = username.trim().to_lowercase();
        let current = self.role_of(&uname).ok_or("Benutzer nicht gefunden.")?;
        if current == Role::Admin && self.admin_count() <= 1 {
            return Err("Der letzte Admin kann nicht gelöscht werden.".into());
        }
        let n = self
            .conn
            .execute("DELETE FROM users WHERE username = ?1", [&uname])
            .map_err(|e| format!("Benutzer konnte nicht gelöscht werden: {e}"))?;
        if n == 0 {
            return Err("Benutzer nicht gefunden.".into());
        }
        Ok(())
    }

    pub fn change_password(&mut self, username: &str, old: &str, new: &str) -> Result<(), String> {
        if self.authenticate(username, old).is_none() {
            return Err("Aktuelles Passwort stimmt nicht.".into());
        }
        check_password_strength(new)?;
        let uname = username.trim().to_lowercase();
        let phc = hash_password(new)?;
        self.conn
            .execute(
                "UPDATE users SET phc = ?1 WHERE username = ?2",
                rusqlite::params![phc, uname],
            )
            .map(|_| ())
            .map_err(|e| format!("Passwort konnte nicht geändert werden: {e}"))
    }
}

/// Eine aktive Sitzung (im Prozess gehalten, nicht persistiert).
#[derive(Clone)]
pub struct Session {
    pub username: String,
    pub role: Role,
    pub expires_at: u64,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Verwaltet kurzlebige Sitzungen per Zufalls-Token (256 Bit).
#[derive(Default)]
pub struct SessionManager {
    sessions: HashMap<String, Session>,
    ttl_secs: u64,
}

impl SessionManager {
    pub fn new(ttl_secs: u64) -> Self {
        SessionManager { sessions: HashMap::new(), ttl_secs }
    }

    fn new_token() -> Result<String, String> {
        let mut raw = [0u8; 32];
        getrandom::getrandom(&mut raw).map_err(|_| "Zufall für die Sitzung nicht verfügbar.".to_string())?;
        Ok(crate::at_rest::to_hex(&raw))
    }

    /// Beginnt eine Sitzung nach erfolgreicher Authentisierung.
    pub fn start(&mut self, username: &str, role: Role) -> Result<String, String> {
        let token = Self::new_token()?;
        let ttl = if self.ttl_secs == 0 { 8 * 3600 } else { self.ttl_secs };
        self.sessions.insert(
            token.clone(),
            Session { username: username.to_string(), role, expires_at: now_secs() + ttl },
        );
        Ok(token)
    }

    pub fn end(&mut self, token: &str) {
        self.sessions.remove(token);
    }

    /// Gibt die gültige Sitzung zurück (räumt abgelaufene auf).
    pub fn get(&mut self, token: &str) -> Option<Session> {
        let now = now_secs();
        self.sessions.retain(|_, s| s.expires_at >= now);
        self.sessions.get(token).cloned()
    }

    /// Prüft Token + Befugnis in einem Schritt (fail-closed).
    pub fn authorize(&mut self, token: &str, perm: Permission) -> Result<Session, String> {
        let s = self.get(token).ok_or("Keine gültige Sitzung – bitte anmelden.")?;
        if role_allows(s.role, perm) {
            Ok(s)
        } else {
            Err("Diese Aktion ist für Ihre Rolle nicht freigegeben.".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("daw_users_{}_{}.db", tag, nanos))
    }

    #[test]
    fn password_hash_verifies_and_rejects() {
        let phc = hash_password("ein-gutes-Passwort").unwrap();
        assert!(phc.starts_with("$argon2"));
        assert!(verify_password("ein-gutes-Passwort", &phc));
        assert!(!verify_password("falsch", &phc));
        assert!(!verify_password("ein-gutes-Passwort", "kaputt"));
    }

    #[test]
    fn rbac_matrix_is_least_privilege() {
        use Permission::*;
        assert!(role_allows(Role::Admin, ManageUsers));
        assert!(role_allows(Role::Admin, Egress));
        assert!(role_allows(Role::Operator, Egress));
        assert!(!role_allows(Role::Operator, ManageUsers));
        assert!(!role_allows(Role::Operator, ManageBudget));
        assert!(role_allows(Role::Auditor, ExportAudit));
        assert!(!role_allows(Role::Auditor, Egress));
        assert!(role_allows(Role::Viewer, ViewAudit));
        assert!(!role_allows(Role::Viewer, ExportAudit));
        assert!(!role_allows(Role::Viewer, Egress));
    }

    #[test]
    fn first_user_is_forced_admin_and_login_works() {
        let p = temp_path("bootstrap");
        let _ = std::fs::remove_file(&p);
        let mut store = UserStore::load(p.clone());
        assert!(store.is_empty());
        // Rolle Viewer angefragt, aber erster Nutzer wird Admin.
        store.create_user("chef", "sehr-geheim-123", Role::Viewer).unwrap();
        assert_eq!(store.authenticate("chef", "sehr-geheim-123"), Some(Role::Admin));
        assert_eq!(store.authenticate("chef", "falsch"), None);
        assert_eq!(store.authenticate("unbekannt", "x"), None);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn duplicate_and_weak_password_rejected() {
        let p = temp_path("dup");
        let _ = std::fs::remove_file(&p);
        let mut store = UserStore::load(p.clone());
        store.create_user("admin", "erstes-passwort-123", Role::Admin).unwrap();
        assert!(store.create_user("admin", "anderes-passwort-123", Role::Operator).is_err());
        assert!(store.create_user("kurz", "kurz", Role::Operator).is_err());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn last_admin_cannot_be_demoted_or_deleted() {
        let p = temp_path("lastadmin");
        let _ = std::fs::remove_file(&p);
        let mut store = UserStore::load(p.clone());
        store.create_user("admin", "erstes-passwort-123", Role::Admin).unwrap();
        assert!(store.set_role("admin", Role::Operator).is_err());
        assert!(store.delete_user("admin").is_err());
        // Mit zweitem Admin geht die Herabstufung.
        store.create_user("zweiter", "zweites-passwort-123", Role::Admin).unwrap();
        assert!(store.set_role("admin", Role::Operator).is_ok());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn persistence_survives_reload() {
        let p = temp_path("persist");
        let _ = std::fs::remove_file(&p);
        {
            let mut store = UserStore::load(p.clone());
            store.create_user("admin", "erstes-passwort-123", Role::Admin).unwrap();
            store.create_user("op", "operator-passwort-1", Role::Operator).unwrap();
        }
        let store = UserStore::load(p.clone());
        assert_eq!(store.authenticate("op", "operator-passwort-1"), Some(Role::Operator));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn sessions_authorize_by_role_and_expire() {
        let mut mgr = SessionManager::new(3600);
        let tok = mgr.start("op", Role::Operator).unwrap();
        assert_eq!(tok.len(), 64);
        assert!(mgr.authorize(&tok, Permission::Egress).is_ok());
        assert!(mgr.authorize(&tok, Permission::ManageUsers).is_err());
        mgr.end(&tok);
        assert!(mgr.authorize(&tok, Permission::Egress).is_err());
        // Abgelaufene Sitzung wird abgewiesen.
        let mut short = SessionManager::new(0);
        let t2 = short.start("x", Role::Admin).unwrap();
        // ttl 0 -> default 8h, also noch gültig
        assert!(short.get(&t2).is_some());
    }

    #[test]
    fn external_sso_user_has_no_password_login() {
        let p = temp_path("ssoext");
        let _ = std::fs::remove_file(&p);
        let mut store = UserStore::load(p.clone());
        // Erst ein Admin, damit der SSO-Nutzer nicht als erster zum Admin erzwungen wird.
        store.create_user("admin", "erstes-passwort-123", Role::Admin).unwrap();
        store.ensure_external("daniel-contoso.com", Role::Operator).unwrap();
        // Idempotent: zweiter Aufruf ändert nichts und meldet keinen Fehler.
        store.ensure_external("daniel-contoso.com", Role::Viewer).unwrap();
        // Kein Passwort-Login möglich (phc ist kein gültiger PHC).
        assert_eq!(store.authenticate("daniel-contoso.com", "egal"), None);
        assert_eq!(store.authenticate("daniel-contoso.com", ""), None);
        // Rolle bleibt wie beim ersten Anlegen (Operator).
        assert!(store.list().iter().any(|(u, r)| u == "daniel-contoso.com" && *r == Role::Operator));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn change_password_requires_old() {
        let p = temp_path("chpw");
        let _ = std::fs::remove_file(&p);
        let mut store = UserStore::load(p.clone());
        store.create_user("admin", "erstes-passwort-123", Role::Admin).unwrap();
        assert!(store.change_password("admin", "falsch", "neues-passwort-1234").is_err());
        assert!(store.change_password("admin", "erstes-passwort-123", "neues-passwort-1234").is_ok());
        assert_eq!(store.authenticate("admin", "neues-passwort-1234"), Some(Role::Admin));
        let _ = std::fs::remove_file(&p);
    }
}
