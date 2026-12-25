//! Automatische Ollama-Auswahl: die App entscheidet selbst, welches Ollama sie nimmt.
//!
//! Reihenfolge: in den Einstellungen hinterlegte Endpunkte (z. B. Mini-/Server-/Notebook-
//! Knoten im LAN oder über VPN) werden der Reihe nach geprüft; der erste erreichbare wird
//! genommen. Ist keiner erreichbar (oder keiner konfiguriert), greift das **eingebaute**
//! Ollama (`127.0.0.1:11434`) als garantierter Rückfall — so arbeitet jedes Gerät weiter
//! (PC, Server, Mini, Notebook), auch ganz ohne Knoten.
//!
//! Bewusst zustandslos und kurz getaktet: die Auswahl wird bei Bedarf frisch geprüft
//! (kurzer Timeout), damit ein ausgefallener Knoten automatisch auf lokal zurückfällt.

use rusqlite::Connection;
use std::time::Duration;

/// Das eingebaute Ollama (Standard-Port). Immer letzter Rückfall.
pub const LOCAL: &str = "http://127.0.0.1:11434";

/// Normalisiert eine Eingabe zu einer Basis-URL ohne Schrägstrich am Ende.
/// „192.168.1.156:11434" → „http://192.168.1.156:11434". Leeres → None.
pub fn normalize(raw: &str) -> Option<String> {
    let t = raw.trim().trim_end_matches('/');
    if t.is_empty() {
        return None;
    }
    let with_scheme = if t.starts_with("http://") || t.starts_with("https://") {
        t.to_string()
    } else {
        format!("http://{t}")
    };
    Some(with_scheme)
}

/// Kandidaten in Prüf-Reihenfolge: konfigurierte Endpunkte zuerst, lokal als Rückfall.
pub fn candidates(conn: &Connection) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(s) = crate::db::get_setting(conn, "ollama.endpoints") {
        for line in s.lines() {
            if let Some(n) = normalize(line) {
                // Das eingebaute Ollama kommt IMMER ganz am Ende (garantierter Rückfall),
                // egal ob/wo es jemand in die Liste schreibt.
                if n != LOCAL && !out.contains(&n) {
                    out.push(n);
                }
            }
        }
    }
    out.push(LOCAL.to_string());
    out
}

fn probe_client() -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_millis(1500))
        .build()
        .ok()
}

/// Ist dieser Ollama-Endpunkt gerade erreichbar? (`GET /api/version`, kurzer Timeout.)
pub async fn reachable(client: &reqwest::Client, base: &str) -> bool {
    client
        .get(format!("{base}/api/version"))
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

/// Wählt den aktiven Endpunkt: erster erreichbarer der Reihe nach; sonst das eingebaute.
/// Die Kandidatenliste wird vom Aufrufer berechnet (ohne DB-Lock über den await zu halten).
pub async fn resolve(candidate_list: Vec<String>) -> String {
    let Some(client) = probe_client() else {
        return LOCAL.to_string();
    };
    for base in &candidate_list {
        if reachable(&client, base).await {
            return base.clone();
        }
    }
    LOCAL.to_string()
}

/// Installierte Modell-Tags an einem Endpunkt (`GET /api/tags`, kurzer Timeout).
/// Leere Liste, wenn der Endpunkt nicht antwortet oder keine Modelle meldet.
pub async fn installed_models(base: &str) -> Vec<String> {
    let Some(client) = probe_client() else {
        return Vec::new();
    };
    let Ok(resp) = client.get(format!("{base}/api/tags")).send().await else {
        return Vec::new();
    };
    if !resp.status().is_success() {
        return Vec::new();
    }
    let Ok(data) = resp.json::<serde_json::Value>().await else {
        return Vec::new();
    };
    data["models"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m["name"].as_str().map(str::to_owned))
        .collect()
}

/// Wählt ein nutzbares Modell am Endpunkt, bevorzugt `preferred` (z. B. das
/// gebündelte Standardmodell). None, wenn der Endpunkt kein Modell bereithält.
pub async fn pick_model(base: &str, preferred: &str) -> Option<String> {
    let models = installed_models(base).await;
    if models.iter().any(|m| m == preferred) {
        return Some(preferred.to_string());
    }
    models.into_iter().next()
}

/// „knoten" wenn ein konfigurierter Endpunkt genommen wird, sonst „eingebaut".
pub fn source_of(base: &str) -> &'static str {
    if base == LOCAL {
        "eingebaut"
    } else {
        "knoten"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_adds_scheme_and_trims() {
        assert_eq!(normalize("192.168.1.156:11434").as_deref(), Some("http://192.168.1.156:11434"));
        assert_eq!(normalize("http://host:11434/").as_deref(), Some("http://host:11434"));
        assert_eq!(normalize("   "), None);
    }

    #[test]
    fn candidates_put_local_last_and_dedup() {
        let conn = crate::db::open_in_memory();
        // Keine Konfiguration → nur lokal.
        assert_eq!(candidates(&conn), vec![LOCAL.to_string()]);
        crate::db::set_setting(&conn, "ollama.endpoints", "192.168.1.156:11434\n127.0.0.1:11434\nhttp://mini:11434").unwrap();
        let c = candidates(&conn);
        assert_eq!(c.first().unwrap(), "http://192.168.1.156:11434");
        assert!(c.contains(&"http://mini:11434".to_string()));
        // lokal genau einmal, am Ende.
        assert_eq!(c.iter().filter(|x| *x == LOCAL).count(), 1);
        assert_eq!(c.last().unwrap(), LOCAL);
    }

    #[test]
    fn source_label() {
        assert_eq!(source_of(LOCAL), "eingebaut");
        assert_eq!(source_of("http://mini:11434"), "knoten");
    }
}
