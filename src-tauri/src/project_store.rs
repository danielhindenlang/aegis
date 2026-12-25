//! Persistierbare Projekt- und Agentendaten.
//!
//! Das Modul ist absichtlich unabhängig vom konkreten Speichermedium. Die flachen
//! Datensätze können zunächst als versioniertes JSON-Dokument und später ohne
//! Änderung der öffentlichen Modelle in SQLite-Tabellen gespeichert werden.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;

pub const CURRENT_SCHEMA_VERSION: u32 = 1;
pub const MIN_READABLE_SCHEMA_VERSION: u32 = 1;

const MAX_ID_LEN: usize = 128;
const MAX_NAME_LEN: usize = 200;
const MAX_TITLE_LEN: usize = 500;
const MAX_MESSAGE_CHARS: usize = 500_000;
const MAX_ARTIFACT_PATH_LEN: usize = 4_096;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectStatus {
    Active,
    Archived,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatRole {
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRunStatus {
    Planned,
    AwaitingApproval,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    File,
    Patch,
    BuildLog,
    TestReport,
    Review,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredProject {
    pub id: String,
    pub name: String,
    pub workspace_path: Option<String>,
    pub status: ProjectStatus,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredChat {
    pub id: String,
    pub project_id: String,
    pub title: String,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMessage {
    pub id: String,
    pub chat_id: String,
    pub role: ChatRole,
    pub content: String,
    pub sequence: u64,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAgentRun {
    pub id: String,
    pub project_id: String,
    pub chat_id: Option<String>,
    pub task: String,
    pub status: AgentRunStatus,
    pub summary: Option<String>,
    pub error: Option<String>,
    pub started_at_ms: Option<i64>,
    pub finished_at_ms: Option<i64>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredArtifact {
    pub id: String,
    pub project_id: String,
    pub agent_run_id: Option<String>,
    pub kind: ArtifactKind,
    pub name: String,
    /// Relativer Pfad innerhalb des registrierten Workspaces, sofern vorhanden.
    pub relative_path: Option<String>,
    /// Kleine textuelle Ergebnisse dürfen direkt gespeichert werden. Grosse
    /// Binärdateien bleiben ausserhalb der Datenbank und werden referenziert.
    pub content: Option<String>,
    pub media_type: Option<String>,
    pub created_at_ms: i64,
}

/// Transportformat für atomare JSON-Snapshots und Import/Export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectStoreSnapshot {
    pub schema_version: u32,
    #[serde(default)]
    pub projects: Vec<StoredProject>,
    #[serde(default)]
    pub chats: Vec<StoredChat>,
    #[serde(default)]
    pub messages: Vec<StoredMessage>,
    #[serde(default)]
    pub agent_runs: Vec<StoredAgentRun>,
    #[serde(default)]
    pub artifacts: Vec<StoredArtifact>,
}

impl Default for ProjectStoreSnapshot {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            projects: Vec::new(),
            chats: Vec::new(),
            messages: Vec::new(),
            agent_runs: Vec::new(),
            artifacts: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchemaCompatibility {
    Current,
    NeedsMigration { from: u32, to: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ValidationError {
    pub entity: &'static str,
    pub id: Option<String>,
    pub field: &'static str,
    pub message: String,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.id {
            Some(id) => write!(f, "{} {id}, {}: {}", self.entity, self.field, self.message),
            None => write!(f, "{}, {}: {}", self.entity, self.field, self.message),
        }
    }
}

impl std::error::Error for ValidationError {}

impl ProjectStoreSnapshot {
    pub fn schema_compatibility(&self) -> Result<SchemaCompatibility, ValidationError> {
        if self.schema_version < MIN_READABLE_SCHEMA_VERSION {
            return Err(error("snapshot", None, "schema_version", "Schema ist zu alt und kann nicht sicher migriert werden"));
        }
        if self.schema_version > CURRENT_SCHEMA_VERSION {
            return Err(error("snapshot", None, "schema_version", "Schema stammt aus einer neueren Anwendungsversion"));
        }
        if self.schema_version == CURRENT_SCHEMA_VERSION {
            Ok(SchemaCompatibility::Current)
        } else {
            Ok(SchemaCompatibility::NeedsMigration { from: self.schema_version, to: CURRENT_SCHEMA_VERSION })
        }
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        self.schema_compatibility()?;

        let project_ids = unique_ids("project", self.projects.iter().map(|v| v.id.as_str()))?;
        let chat_ids = unique_ids("chat", self.chats.iter().map(|v| v.id.as_str()))?;
        let run_ids = unique_ids("agent_run", self.agent_runs.iter().map(|v| v.id.as_str()))?;
        unique_ids("message", self.messages.iter().map(|v| v.id.as_str()))?;
        unique_ids("artifact", self.artifacts.iter().map(|v| v.id.as_str()))?;

        for project in &self.projects {
            validate_text("project", &project.id, "name", &project.name, MAX_NAME_LEN)?;
            validate_timestamps("project", &project.id, project.created_at_ms, project.updated_at_ms)?;
            if let Some(path) = &project.workspace_path {
                validate_text("project", &project.id, "workspace_path", path, MAX_ARTIFACT_PATH_LEN)?;
            }
        }

        for chat in &self.chats {
            require_reference("chat", &chat.id, "project_id", &chat.project_id, &project_ids)?;
            validate_text("chat", &chat.id, "title", &chat.title, MAX_TITLE_LEN)?;
            validate_timestamps("chat", &chat.id, chat.created_at_ms, chat.updated_at_ms)?;
        }

        let mut message_sequences = HashSet::new();
        for message in &self.messages {
            require_reference("message", &message.id, "chat_id", &message.chat_id, &chat_ids)?;
            validate_text("message", &message.id, "content", &message.content, MAX_MESSAGE_CHARS)?;
            if message.created_at_ms < 0 {
                return Err(error("message", Some(&message.id), "created_at_ms", "Zeitstempel darf nicht negativ sein"));
            }
            if !message_sequences.insert((message.chat_id.as_str(), message.sequence)) {
                return Err(error("message", Some(&message.id), "sequence", "Sequenz muss innerhalb eines Chats eindeutig sein"));
            }
        }

        for run in &self.agent_runs {
            require_reference("agent_run", &run.id, "project_id", &run.project_id, &project_ids)?;
            if let Some(chat_id) = &run.chat_id {
                require_reference("agent_run", &run.id, "chat_id", chat_id, &chat_ids)?;
                let chat = self.chats.iter().find(|chat| chat.id == *chat_id).expect("validated chat reference");
                if chat.project_id != run.project_id {
                    return Err(error("agent_run", Some(&run.id), "chat_id", "Chat und Agentenlauf müssen zum selben Projekt gehören"));
                }
            }
            validate_text("agent_run", &run.id, "task", &run.task, MAX_MESSAGE_CHARS)?;
            validate_timestamps("agent_run", &run.id, run.created_at_ms, run.updated_at_ms)?;
            if let (Some(start), Some(finish)) = (run.started_at_ms, run.finished_at_ms) {
                if finish < start {
                    return Err(error("agent_run", Some(&run.id), "finished_at_ms", "Endzeit liegt vor der Startzeit"));
                }
            }
        }

        for artifact in &self.artifacts {
            require_reference("artifact", &artifact.id, "project_id", &artifact.project_id, &project_ids)?;
            if let Some(run_id) = &artifact.agent_run_id {
                require_reference("artifact", &artifact.id, "agent_run_id", run_id, &run_ids)?;
                let run = self.agent_runs.iter().find(|run| run.id == *run_id).expect("validated run reference");
                if run.project_id != artifact.project_id {
                    return Err(error("artifact", Some(&artifact.id), "agent_run_id", "Artefakt und Agentenlauf müssen zum selben Projekt gehören"));
                }
            }
            validate_text("artifact", &artifact.id, "name", &artifact.name, MAX_NAME_LEN)?;
            if let Some(path) = &artifact.relative_path {
                validate_relative_path(&artifact.id, path)?;
            }
            if artifact.created_at_ms < 0 {
                return Err(error("artifact", Some(&artifact.id), "created_at_ms", "Zeitstempel darf nicht negativ sein"));
            }
        }
        Ok(())
    }
}

fn unique_ids<'a>(entity: &'static str, ids: impl Iterator<Item = &'a str>) -> Result<HashSet<&'a str>, ValidationError> {
    let mut values = HashSet::new();
    for id in ids {
        validate_id(entity, id)?;
        if !values.insert(id) {
            return Err(error(entity, Some(id), "id", "ID ist nicht eindeutig"));
        }
    }
    Ok(values)
}

fn validate_id(entity: &'static str, id: &str) -> Result<(), ValidationError> {
    if id.is_empty() || id.len() > MAX_ID_LEN || !id.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')) {
        return Err(error(entity, Some(id), "id", "ID darf nur Buchstaben, Zahlen, Bindestrich und Unterstrich enthalten"));
    }
    Ok(())
}

fn validate_text(entity: &'static str, id: &str, field: &'static str, value: &str, max: usize) -> Result<(), ValidationError> {
    if value.trim().is_empty() {
        return Err(error(entity, Some(id), field, "Wert darf nicht leer sein"));
    }
    if value.chars().count() > max {
        return Err(error(entity, Some(id), field, &format!("Wert überschreitet {max} Zeichen")));
    }
    Ok(())
}

fn validate_timestamps(entity: &'static str, id: &str, created: i64, updated: i64) -> Result<(), ValidationError> {
    if created < 0 || updated < created {
        return Err(error(entity, Some(id), "updated_at_ms", "Zeitstempel sind ungültig oder nicht chronologisch"));
    }
    Ok(())
}

fn require_reference<'a>(entity: &'static str, id: &str, field: &'static str, value: &str, valid: &HashSet<&'a str>) -> Result<(), ValidationError> {
    if !valid.contains(value) {
        return Err(error(entity, Some(id), field, "Referenz wurde nicht gefunden"));
    }
    Ok(())
}

fn validate_relative_path(id: &str, path: &str) -> Result<(), ValidationError> {
    validate_text("artifact", id, "relative_path", path, MAX_ARTIFACT_PATH_LEN)?;
    let normalized = path.replace('\\', "/");
    if normalized.starts_with('/') || normalized.split('/').any(|part| part == "..") || normalized.contains(':') {
        return Err(error("artifact", Some(id), "relative_path", "Pfad muss relativ sein und innerhalb des Workspaces bleiben"));
    }
    Ok(())
}

fn error(entity: &'static str, id: Option<&str>, field: &'static str, message: &str) -> ValidationError {
    ValidationError { entity, id: id.map(str::to_owned), field, message: message.to_owned() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_snapshot() -> ProjectStoreSnapshot {
        ProjectStoreSnapshot {
            projects: vec![StoredProject { id: "p1".into(), name: "Workshop".into(), workspace_path: Some("C:/workshop".into()), status: ProjectStatus::Active, created_at_ms: 1, updated_at_ms: 1 }],
            chats: vec![StoredChat { id: "c1".into(), project_id: "p1".into(), title: "Aufgabe".into(), provider: Some("ollama".into()), model: Some("qwen".into()), created_at_ms: 2, updated_at_ms: 2 }],
            messages: vec![StoredMessage { id: "m1".into(), chat_id: "c1".into(), role: ChatRole::User, content: "Prüfe den Build".into(), sequence: 0, provider: None, model: None, input_tokens: None, output_tokens: None, created_at_ms: 3 }],
            agent_runs: vec![StoredAgentRun { id: "r1".into(), project_id: "p1".into(), chat_id: Some("c1".into()), task: "Build".into(), status: AgentRunStatus::Succeeded, summary: Some("OK".into()), error: None, started_at_ms: Some(4), finished_at_ms: Some(5), created_at_ms: 4, updated_at_ms: 5 }],
            artifacts: vec![StoredArtifact { id: "a1".into(), project_id: "p1".into(), agent_run_id: Some("r1".into()), kind: ArtifactKind::BuildLog, name: "Build Log".into(), relative_path: Some("logs/build.txt".into()), content: None, media_type: Some("text/plain".into()), created_at_ms: 5 }],
            ..ProjectStoreSnapshot::default()
        }
    }

    #[test]
    fn valid_snapshot_roundtrips_as_json() {
        let snapshot = valid_snapshot();
        snapshot.validate().unwrap();
        let json = serde_json::to_string(&snapshot).unwrap();
        let decoded: ProjectStoreSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, snapshot);
    }

    #[test]
    fn rejects_orphaned_chat() {
        let mut snapshot = valid_snapshot();
        snapshot.chats[0].project_id = "missing".into();
        assert_eq!(snapshot.validate().unwrap_err().field, "project_id");
    }

    #[test]
    fn rejects_duplicate_message_sequence() {
        let mut snapshot = valid_snapshot();
        let mut duplicate = snapshot.messages[0].clone();
        duplicate.id = "m2".into();
        snapshot.messages.push(duplicate);
        assert_eq!(snapshot.validate().unwrap_err().field, "sequence");
    }

    #[test]
    fn rejects_artifact_path_escape() {
        let mut snapshot = valid_snapshot();
        snapshot.artifacts[0].relative_path = Some("../secret.txt".into());
        assert_eq!(snapshot.validate().unwrap_err().field, "relative_path");
    }

    #[test]
    fn rejects_future_schema() {
        let mut snapshot = valid_snapshot();
        snapshot.schema_version = CURRENT_SCHEMA_VERSION + 1;
        assert!(snapshot.schema_compatibility().is_err());
    }
}
