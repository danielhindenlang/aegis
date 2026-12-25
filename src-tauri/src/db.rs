//! Zentrale eingebettete SQLite-Datenbank der App: `<app_data>/aegis.db`.
//!
//! Eine Datei, ein Schema – leicht zu sichern, zu verschlüsseln (künftig) und zu prüfen.
//! Nutzt dieselbe `libsqlite3-sys` 0.30, die `tauri-plugin-sql` (sqlx) ohnehin zieht,
//! also eine einzige gebündelte SQLite-Kopie im Binary.
//!
//! Schema (wächst mit):
//!   * `users`    – lokale Konten + Rollen (Auth/RBAC, D2). Siehe `auth.rs`.
//!   * `settings` – Schlüssel/Wert: Pfade zu Wissensbasen, Ablageorten, App-Optionen.
//!   * `memory`   – Grundgerüst für das Gedächtnis (datierte Einträge nach Art/Label).
//!
//! Die Tabellen `settings`/`memory` sind als Fundament angelegt; ihre Oberflächen-
//! anbindung folgt in eigenen Schritten (dokumentiert als Roadmap).

use rusqlite::Connection;
use serde::Serialize;
use std::path::Path;

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Öffnet (oder erstellt) die Datenbank am Pfad und stellt das Schema sicher.
/// Fällt bei einem Öffnungsfehler auf eine In-Memory-DB zurück, damit die App startet.
pub fn open(db_path: &Path) -> Connection {
    if let Some(parent) = db_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let conn = Connection::open(db_path)
        .unwrap_or_else(|_| Connection::open_in_memory().expect("In-Memory-SQLite"));
    // WAL: robuster gegen Abstürze; FK aktiv für künftige Verknüpfungen.
    let _ = conn.pragma_update(None, "journal_mode", &"WAL");
    let _ = conn.pragma_update(None, "foreign_keys", &"ON");
    init_schema(&conn);
    conn
}

/// Reine In-Memory-DB (Tests).
#[cfg(test)]
pub fn open_in_memory() -> Connection {
    let conn = Connection::open_in_memory().expect("In-Memory-SQLite");
    init_schema(&conn);
    conn
}

fn init_schema(conn: &Connection) {
    let _ = conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS users (
            username   TEXT PRIMARY KEY,
            role       TEXT NOT NULL,
            phc        TEXT NOT NULL,
            created_ts INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS settings (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS memory (
            id      INTEGER PRIMARY KEY AUTOINCREMENT,
            ts      INTEGER NOT NULL,
            kind    TEXT NOT NULL,
            label   TEXT NOT NULL DEFAULT '',
            content TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS locations (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            kind       TEXT NOT NULL,
            label      TEXT NOT NULL,
            path       TEXT NOT NULL,
            created_ts INTEGER NOT NULL DEFAULT 0
        );",
    );
}

/// Ein benannter Ort: Wissensbasis, Ablageort oder Sonstiges, mit Pfad.
#[derive(Serialize)]
pub struct Location {
    pub id: i64,
    pub kind: String,
    pub label: String,
    /// Gespeicherter Pfad – portabel, kann Platzhalter wie `{DOCUMENTS}` enthalten.
    pub path: String,
    /// Auf dieses Gerät aufgelöster, echter Pfad (Platzhalter ersetzt).
    pub resolved: String,
    /// Existiert der aufgelöste Pfad gerade auf diesem Rechner? (Komfortanzeige)
    pub exists: bool,
}

/// Listet die Orte und löst dabei portable Platzhalter (`{DOCUMENTS}` …) über `places`
/// auf das jeweilige Gerät auf; `exists` prüft den aufgelösten Pfad.
pub fn locations_list(conn: &Connection, places: &crate::paths::Places) -> Vec<Location> {
    let mut out = Vec::new();
    let Ok(mut stmt) =
        conn.prepare("SELECT id, kind, label, path FROM locations ORDER BY kind, label")
    else {
        return out;
    };
    let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    }) else {
        return out;
    };
    for (id, kind, label, path) in rows.flatten() {
        let resolved = places.expand(&path);
        let exists = !resolved.is_empty() && Path::new(&resolved).exists();
        out.push(Location { id, kind, label, path, resolved, exists });
    }
    out
}

pub fn location_add(conn: &Connection, kind: &str, label: &str, path: &str) -> Result<i64, String> {
    let label = label.trim();
    let path = path.trim();
    if label.is_empty() || path.is_empty() {
        return Err("Name und Pfad dürfen nicht leer sein.".into());
    }
    let kind = match kind {
        "wissensbasis" | "ablage" | "sonstiges" => kind,
        _ => "sonstiges",
    };
    conn.execute(
        "INSERT INTO locations(kind, label, path, created_ts) VALUES(?1, ?2, ?3, ?4)",
        rusqlite::params![kind, label, path, now_secs()],
    )
    .map_err(|e| format!("Ort konnte nicht gespeichert werden: {e}"))?;
    Ok(conn.last_insert_rowid())
}

pub fn location_delete(conn: &Connection, id: i64) -> Result<(), String> {
    conn.execute("DELETE FROM locations WHERE id = ?1", [id])
        .map(|_| ())
        .map_err(|e| format!("Ort konnte nicht gelöscht werden: {e}"))
}

/// Ein Gedächtnis-Eintrag (datiert, nach Art/Label).
#[derive(Serialize)]
pub struct MemoryEntry {
    pub id: i64,
    pub ts: i64,
    pub kind: String,
    pub label: String,
    pub content: String,
}

pub fn memory_list(conn: &Connection, limit: i64) -> Vec<MemoryEntry> {
    let limit = if limit <= 0 || limit > 1000 { 200 } else { limit };
    let mut out = Vec::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT id, ts, kind, label, content FROM memory ORDER BY ts DESC, id DESC LIMIT ?1",
    ) else {
        return out;
    };
    let Ok(rows) = stmt.query_map([limit], |r| {
        Ok(MemoryEntry {
            id: r.get(0)?,
            ts: r.get(1)?,
            kind: r.get(2)?,
            label: r.get(3)?,
            content: r.get(4)?,
        })
    }) else {
        return out;
    };
    for e in rows.flatten() {
        out.push(e);
    }
    out
}

pub fn memory_add(conn: &Connection, kind: &str, label: &str, content: &str) -> Result<i64, String> {
    let content = content.trim();
    if content.is_empty() {
        return Err("Inhalt darf nicht leer sein.".into());
    }
    let kind = if kind.trim().is_empty() { "notiz" } else { kind.trim() };
    conn.execute(
        "INSERT INTO memory(ts, kind, label, content) VALUES(?1, ?2, ?3, ?4)",
        rusqlite::params![now_secs(), kind, label.trim(), content],
    )
    .map_err(|e| format!("Eintrag konnte nicht gespeichert werden: {e}"))?;
    Ok(conn.last_insert_rowid())
}

pub fn memory_delete(conn: &Connection, id: i64) -> Result<(), String> {
    conn.execute("DELETE FROM memory WHERE id = ?1", [id])
        .map(|_| ())
        .map_err(|e| format!("Eintrag konnte nicht gelöscht werden: {e}"))
}

/// Liest eine Einstellung (z. B. einen Pfad zu einer Wissensbasis).
pub fn get_setting(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| r.get(0))
        .ok()
}

/// Setzt eine Einstellung (Upsert).
pub fn set_setting(conn: &Connection, key: &str, value: &str) -> Result<(), String> {
    conn.execute(
        "INSERT INTO settings(key, value) VALUES(?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        rusqlite::params![key, value],
    )
    .map(|_| ())
    .map_err(|e| format!("Einstellung konnte nicht gespeichert werden: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_and_settings_roundtrip() {
        let conn = open_in_memory();
        assert_eq!(get_setting(&conn, "kb.pfad"), None);
        set_setting(&conn, "kb.pfad", "I:/Wissensbasis").unwrap();
        assert_eq!(get_setting(&conn, "kb.pfad").as_deref(), Some("I:/Wissensbasis"));
        // Upsert überschreibt.
        set_setting(&conn, "kb.pfad", "H:/Ablage").unwrap();
        assert_eq!(get_setting(&conn, "kb.pfad").as_deref(), Some("H:/Ablage"));
    }

    #[test]
    fn locations_resolve_placeholders_against_device() {
        let conn = open_in_memory();
        // Platzhalter-gespeicherter Ort; {DATA} zeigt auf ein real existierendes Verzeichnis.
        location_add(&conn, "ablage", "App-Daten", "{DATA}").unwrap();
        location_add(&conn, "wissensbasis", "Fehlt", "{DATA}/gibtesnicht").unwrap();
        let data_dir = std::env::temp_dir();
        let places = crate::paths::Places::new().with("DATA", Some(data_dir.clone()));
        let locs = locations_list(&conn, &places);
        let app = locs.iter().find(|l| l.label == "App-Daten").unwrap();
        assert_eq!(app.resolved, data_dir.to_string_lossy());
        assert!(app.exists, "aufgelöstes {{DATA}} muss existieren");
        let missing = locs.iter().find(|l| l.label == "Fehlt").unwrap();
        assert!(!missing.exists, "nicht existierender Unterordner");
        // Der gespeicherte, portable Pfad bleibt mit Platzhalter erhalten.
        assert_eq!(app.path, "{DATA}");
    }
}
