mod agent_orchestrator;
mod agent_loop;
mod agent_service;
mod build_preparation;
mod audit;
mod at_rest;
mod auth;
mod classification;
mod db;
mod ollama_select;
mod sso;
mod air_gap;
#[cfg(feature = "pro")]
mod siem;
mod coding_agent;
mod egress_governance;
#[cfg(feature = "pro")]
mod governance;
#[cfg(feature = "defense")]
mod vsnfd;
mod attest;
pub mod license;
pub mod dsg_license;
pub mod dsg_client;
pub mod entitlements;
mod pro_policy;
mod purchase;
mod plugin_content;
mod plugin_keystore;
mod plugin_transport;
mod plugin_readiness;
#[cfg(test)]
mod vault11_interop;
mod git_lab;
mod model_catalog;
mod ollama_supervisor;
mod opencode_client;
mod paths;
mod opencode_supervisor;
mod process_policy;
mod process_runner;
mod project_store;
mod workspace_files;

use keyring::Entry;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{hash_map::DefaultHasher, HashMap};
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{atomic::{AtomicU64, Ordering}, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::Manager;

use egress_governance::{
    authorize as egress_authorize, preview as egress_preview_core, Budget, BudgetBook,
    EgressApprovalState, EgressBudgetState, EgressPreview, EgressRateLimitState, EgressRequest,
    EgressUsageState, UsageBook,
};
use audit::{AuditAnchor, AuditEntry, AuditExport, AuditLog, AuditState};

const CREDENTIAL_SERVICE: &str = "ch.dsgsuisse.daniels-ai-workshop";
const ALLOWED_PROVIDERS: &[&str] = &["openai", "anthropic"];
const MAX_CHAT_MESSAGES: usize = 100;
const MAX_CHAT_MESSAGE_CHARS: usize = 100_000;
const MAX_CHAT_TOTAL_CHARS: usize = 500_000;
const MAX_MODEL_LEN: usize = 128;
const ACTION_APPROVAL_TTL_SECS: u64 = 10 * 60;
static UNIQUE_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
struct DeveloperApprovalState(Mutex<HashMap<String, DeveloperActionApproval>>);

/// Managed, bundled Ollama runtime (offline local AI). Constructed in `setup`.
pub(crate) struct OllamaState(pub(crate) Mutex<ollama_supervisor::OllamaSupervisor>);

struct DeveloperActionApproval {
    project_id: String,
    action: String,
    workspace: PathBuf,
    expires_at: u64,
}

#[derive(Serialize)]
struct DevStatus {
    git_available: bool,
    node_available: bool,
    rust_available: bool,
    ollama_available: bool,
    version: String,
}

#[derive(Serialize)]
struct ProviderStatus {
    id: &'static str,
    name: &'static str,
    configured: bool,
    local: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct ChatMessage {
    role: String,
    content: String,
}

#[derive(Serialize)]
struct ChatResult {
    provider: String,
    model: String,
    content: String,
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Project {
    id: String,
    name: String,
    workspace_path: String,
    created_at: String,
}

#[derive(Serialize)]
struct WorkspaceStatus {
    project_id: String,
    path: String,
    is_git_repository: bool,
    branch: Option<String>,
    changed_files: Vec<String>,
}

#[derive(Serialize)]
struct DeveloperActionResult {
    action: String,
    success: bool,
    output: String,
}

#[derive(Serialize)]
struct DeveloperActionPlan {
    token: String,
    action: String,
    command: String,
    workspace: String,
    risk: String,
    expires_at: u64,
}

fn unix_time() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn generated_id(prefix: &str) -> String {
    let sequence = UNIQUE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let material = format!("{prefix}:{nanos}:{sequence}:{}:{:?}", std::process::id(), std::thread::current().id());
    let mut hasher = DefaultHasher::new();
    material.hash(&mut hasher);
    format!("{prefix}-{:016x}", hasher.finish())
}

fn command_exists(name: &str, arg: &str) -> bool {
    Command::new(name).arg(arg).output().map(|o| o.status.success()).unwrap_or(false)
}

fn credential(provider: &str) -> Result<Entry, String> {
    if !ALLOWED_PROVIDERS.contains(&provider) {
        return Err("Unbekannter oder nicht freigegebener Provider.".into());
    }
    Entry::new(CREDENTIAL_SERVICE, provider).map_err(|_| "Der sichere Windows-Anmeldeinformationsspeicher ist nicht verfügbar.".into())
}

fn get_key(provider: &str) -> Result<String, String> {
    credential(provider)?.get_password().map_err(|_| format!("Für {provider} ist kein API-Schlüssel hinterlegt."))
}

/// Interner Keyring-Eintrag (nicht an die Provider-Allowlist gebunden) für
/// app-eigene Schlüssel wie den At-rest-Datenschlüssel.
fn internal_credential(user: &str) -> Result<Entry, String> {
    Entry::new(CREDENTIAL_SERVICE, user)
        .map_err(|_| "Der sichere Anmeldeinformationsspeicher ist nicht verfügbar.".to_string())
}

/// Lädt den 256-Bit At-rest-Datenschlüssel aus dem OS-Keyring oder erzeugt ihn
/// beim ersten Mal. Der Schlüssel liegt nie im Klartext neben den Daten.
fn at_rest_key() -> Result<[u8; 32], String> {
    let entry = internal_credential("at-rest-dek")?;
    match entry.get_password() {
        Ok(hex) => at_rest::key_from_hex(&hex),
        Err(keyring::Error::NoEntry) => {
            let key = at_rest::generate_key()?;
            entry
                .set_password(&at_rest::to_hex(&key))
                .map_err(|_| "At-rest-Schlüssel konnte nicht gespeichert werden.".to_string())?;
            Ok(key)
        }
        Err(_) => Err("At-rest-Schlüssel ist nicht lesbar.".into()),
    }
}

/// Lädt den Ed25519-Seed (32 Byte) des Proof-Ledgers aus dem OS-Keyring oder erzeugt ihn
/// beim ersten Mal. Der private Schlüssel liegt nie im Klartext neben den Reports.
#[cfg(feature = "pro")]
fn proof_ledger_seed() -> Result<[u8; 32], String> {
    let entry = internal_credential("proof-ledger-ed25519")?;
    match entry.get_password() {
        Ok(hex) => {
            let raw = (0..hex.trim().len())
                .step_by(2)
                .map(|i| u8::from_str_radix(hex.trim().get(i..i + 2).unwrap_or("zz"), 16))
                .collect::<Result<Vec<u8>, _>>()
                .map_err(|_| "Proof-Ledger-Schlüssel ist beschädigt.".to_string())?;
            raw.try_into().map_err(|_| "Proof-Ledger-Schlüssel hat nicht 32 Byte.".to_string())
        }
        Err(keyring::Error::NoEntry) => {
            let seed = attest::generate_seed()?;
            let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
            entry
                .set_password(&hex)
                .map_err(|_| "Proof-Ledger-Schlüssel konnte nicht gespeichert werden.".to_string())?;
            Ok(seed)
        }
        Err(_) => Err("Proof-Ledger-Schlüssel ist nicht lesbar.".into()),
    }
}

/// Verschlüsselter Ablagespeicher im App-Datenverzeichnis (`<app_data>/secure`).
fn secure_store(app: &tauri::AppHandle) -> Result<at_rest::SecureStore, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?.join("secure");
    let key = at_rest_key()?;
    Ok(at_rest::SecureStore::new(dir, &key))
}

/// Verwalteter Zustand: Air-Gap-Profil (persistent, global erzwungen).
struct AirGapGuard(Mutex<air_gap::AirGapState>);

/// Verwalteter Zustand: lokale Benutzer + Sitzungen (Auth/RBAC).
struct AuthGuard {
    users: Mutex<auth::UserStore>,
    sessions: Mutex<auth::SessionManager>,
}

/// Verwalteter Zustand: Verbindung zur zentralen SQLite-DB (aegis.db) für
/// Einstellungen/Pfade (Wissensbasen, Ablageorte) und Gedächtnis.
struct DbState(Mutex<rusqlite::Connection>);

fn http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder().timeout(Duration::from_secs(180)).build().map_err(|e| e.to_string())
}

fn projects_file(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    fs::create_dir_all(&dir).map_err(|e| format!("Projektordner konnte nicht erstellt werden: {e}"))?;
    Ok(dir.join("projects.json"))
}

fn read_projects(app: &tauri::AppHandle) -> Result<Vec<Project>, String> {
    let path = projects_file(app)?;
    if !path.exists() { return Ok(Vec::new()); }
    let data = fs::read_to_string(path).map_err(|e| format!("Projekte konnten nicht gelesen werden: {e}"))?;
    serde_json::from_str(&data).map_err(|e| format!("Projektdatei ist beschädigt: {e}"))
}

fn write_projects(app: &tauri::AppHandle, projects: &[Project]) -> Result<(), String> {
    let target = projects_file(app)?;
    let temporary = target.with_extension("json.tmp");
    let backup = target.with_extension("json.bak");
    let data = serde_json::to_vec_pretty(projects).map_err(|e| e.to_string())?;
    fs::write(&temporary, data).map_err(|e| format!("Projekte konnten nicht gespeichert werden: {e}"))?;
    if target.exists() {
        let _ = fs::remove_file(&backup);
        fs::rename(&target, &backup).map_err(|e| format!("Projektdatei konnte nicht gesichert werden: {e}"))?;
    }
    if let Err(error) = fs::rename(&temporary, &target) {
        if backup.exists() { let _ = fs::rename(&backup, &target); }
        return Err(format!("Projektdatei konnte nicht ersetzt werden: {error}"));
    }
    let _ = fs::remove_file(backup);
    Ok(())
}

fn canonical_workspace(path: &str) -> Result<PathBuf, String> {
    if path.trim().is_empty() { return Err("Bitte einen Workspace-Ordner auswählen.".into()); }
    let canonical = Path::new(path).canonicalize().map_err(|_| "Der Workspace-Ordner existiert nicht oder ist nicht zugänglich.".to_string())?;
    if !canonical.is_dir() { return Err("Der Workspace muss ein Verzeichnis sein.".into()); }
    if canonical.parent().is_none() { return Err("Ein Dateisystem-Stammverzeichnis darf nicht als Workspace verwendet werden.".into()); }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if matches!(canonical.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::UNC(..) | Prefix::VerbatimUNC(..))) {
            return Err("UNC- und Netzwerkpfade sind als Developer Workspace nicht zugelassen.".into());
        }
        if canonical.parent().is_some_and(|p| p.parent().is_none()) {
            return Err("Ein Laufwerks-Stammverzeichnis darf nicht als Workspace verwendet werden.".into());
        }
    }
    if let Some(home) = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }) {
        if Path::new(&home).canonicalize().ok().as_ref() == Some(&canonical) {
            return Err("Das persönliche Benutzerverzeichnis ist als Workspace zu weit gefasst.".into());
        }
    }
    Ok(canonical)
}

fn git_output(workspace: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git").arg("-C").arg(workspace).args(args).output().map_err(|e| format!("Git konnte nicht gestartet werden: {e}"))?;
    if !output.status.success() { return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned()); }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn project_workspace(app: &tauri::AppHandle, project_id: &str) -> Result<PathBuf, String> {
    let project = read_projects(app)?.into_iter().find(|p| p.id == project_id).ok_or("Projekt wurde nicht gefunden.")?;
    canonical_workspace(&project.workspace_path)
}

async fn response_json(response: reqwest::Response, provider: &str) -> Result<Value, String> {
    let status = response.status();
    let body = response.text().await.map_err(|e| format!("{provider}: Antwort konnte nicht gelesen werden: {e}"))?;
    if !status.is_success() {
        let detail = serde_json::from_str::<Value>(&body).ok()
            .and_then(|v| v.pointer("/error/message").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_else(|| "Der Provider hat die Anfrage abgelehnt.".into());
        return Err(format!("{provider} ({status}): {detail}"));
    }
    serde_json::from_str(&body).map_err(|e| format!("{provider}: Ungültige Antwort: {e}"))
}

#[tauri::command]
fn developer_status() -> DevStatus {
    DevStatus {
        git_available: command_exists("git", "--version"),
        node_available: command_exists("node", "--version"),
        rust_available: command_exists("rustc", "--version"),
        ollama_available: ollama_supervisor::health_ok(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    }
}

#[tauri::command]
fn provider_status() -> Vec<ProviderStatus> {
    vec![
        ProviderStatus { id: "ollama", name: "Local AI (Ollama)", configured: true, local: true },
        ProviderStatus { id: "openai", name: "OpenAI", configured: credential("openai").ok().and_then(|e| e.get_password().ok()).is_some(), local: false },
        ProviderStatus { id: "anthropic", name: "Anthropic / Claude", configured: credential("anthropic").ok().and_then(|e| e.get_password().ok()).is_some(), local: false },
    ]
}

#[tauri::command]
fn save_provider_key(provider: String, api_key: String, audit: tauri::State<'_, AuditState>) -> Result<(), String> {
    let key = api_key.trim();
    if key.len() < 16 { return Err("Der API-Schlüssel erscheint zu kurz.".into()); }
    credential(&provider)?
        .set_password(key)
        .map_err(|_| "Der Schlüssel konnte nicht sicher gespeichert werden.".to_string())?;
    // Secret-Ereignis protokollieren – niemals den Schlüsselwert, nur den Anbieter.
    if let Ok(mut a) = audit.0.lock() {
        a.record("secret_store", &format!("provider={provider}"));
    }
    Ok(())
}

#[tauri::command]
fn delete_provider_key(provider: String, audit: tauri::State<'_, AuditState>) -> Result<(), String> {
    let entry = credential(&provider)?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => {
            if let Ok(mut a) = audit.0.lock() {
                a.record("secret_delete", &format!("provider={provider}"));
            }
            Ok(())
        }
        Err(_) => Err("Der gespeicherte Schlüssel konnte nicht gelöscht werden.".into()),
    }
}

#[tauri::command]
fn pick_workspace() -> Option<String> {
    rfd::FileDialog::new().set_title("Developer Workspace auswählen").pick_folder().map(|p| p.to_string_lossy().into_owned())
}

#[tauri::command]
fn list_projects(app: tauri::AppHandle) -> Result<Vec<Project>, String> { read_projects(&app) }

#[tauri::command]
fn save_project(app: tauri::AppHandle, mut project: Project, audit: tauri::State<'_, AuditState>) -> Result<Project, String> {
    project.name = project.name.trim().to_owned();
    if project.name.is_empty() { return Err("Ein Projektname wird benötigt.".into()); }
    project.workspace_path = canonical_workspace(&project.workspace_path)?.to_string_lossy().into_owned();
    let mut projects = read_projects(&app)?;
    let created;
    if let Some(existing) = projects.iter_mut().find(|p| !project.id.trim().is_empty() && p.id == project.id) {
        project.created_at = existing.created_at.clone();
        *existing = project.clone();
        created = false;
    } else {
        project.id = generated_id("project");
        project.created_at = unix_time().to_string();
        projects.push(project.clone());
        created = true;
    }
    write_projects(&app, &projects)?;
    if let Ok(mut a) = audit.0.lock() {
        a.record(
            if created { "project_create" } else { "project_update" },
            &format!("id={} name={}", project.id, project.name),
        );
    }
    Ok(project)
}

#[tauri::command]
fn delete_project(app: tauri::AppHandle, project_id: String, audit: tauri::State<'_, AuditState>) -> Result<(), String> {
    let mut projects = read_projects(&app)?;
    let before = projects.len();
    projects.retain(|p| p.id != project_id);
    let removed = before != projects.len();
    write_projects(&app, &projects)?;
    if removed {
        if let Ok(mut a) = audit.0.lock() {
            a.record("project_delete", &format!("id={project_id}"));
        }
    }
    Ok(())
}

#[tauri::command]
fn workspace_status(app: tauri::AppHandle, project_id: String) -> Result<WorkspaceStatus, String> {
    let project = read_projects(&app)?.into_iter().find(|p| p.id == project_id).ok_or("Projekt wurde nicht gefunden.")?;
    let workspace = canonical_workspace(&project.workspace_path)?;
    let is_git = workspace.join(".git").exists() || git_output(&workspace, &["rev-parse", "--is-inside-work-tree"]).is_ok();
    let branch = is_git.then(|| git_output(&workspace, &["branch", "--show-current"]).ok()).flatten();
    let changed_files = if is_git { git_output(&workspace, &["status", "--short"]).unwrap_or_default().lines().map(str::to_owned).take(250).collect() } else { Vec::new() };
    Ok(WorkspaceStatus { project_id, path: workspace.to_string_lossy().into_owned(), is_git_repository: is_git, branch, changed_files })
}

#[tauri::command]
fn run_developer_action(app: tauri::AppHandle, project_id: String, action: String) -> Result<DeveloperActionResult, String> {
    if matches!(action.as_str(), "frontend_build" | "rust_test") {
        return Err("Diese Aktion benötigt zuerst einen sichtbaren Freigabeplan.".into());
    }
    execute_action(&app, project_id, action)
}

fn execute_action(app: &tauri::AppHandle, project_id: String, action: String) -> Result<DeveloperActionResult, String> {
    let workspace = project_workspace(&app, &project_id)?;
    use process_policy::AllowlistedAction;
    let (operation, directory) = match action.as_str() {
        "git_status" => (AllowlistedAction::GitStatus, workspace.clone()),
        "git_diff" => (AllowlistedAction::GitDiff, workspace.clone()),
        "frontend_build" => (AllowlistedAction::NpmBuild, workspace.clone()),
        "rust_test" => (AllowlistedAction::CargoTestLocked, workspace.join("src-tauri")),
        _ => return Err("Diese Developer-Aktion ist nicht freigegeben.".into()),
    };
    let registry = process_policy::CommandRegistry::for_workspace(&workspace)
        .map_err(|_| "Der Build-Workspace ist nicht verfügbar.".to_string())?;
    let prepared = registry.prepare(operation, &directory)
        .map_err(|_| "Die Aktion liegt ausserhalb des freigegebenen Workspace.".to_string())?;
    let result = process_runner::run_prepared(&prepared, &process_runner::CancellationToken::new())
        .map_err(|e| e.to_string())?;
    let mut output = result.stdout.text;
    if !result.stderr.text.is_empty() { output.push('\n'); output.push_str(&result.stderr.text); }
    if result.stdout.truncated || result.stderr.truncated { output.push_str("\n… [Ausgabe gekürzt]"); }
    if !result.success { output.push_str(&format!("\nProzessstatus: {:?}", result.completion)); }
    Ok(DeveloperActionResult { action, success: result.success, output })
}

#[tauri::command]
fn plan_developer_action(app: tauri::AppHandle, approvals: tauri::State<DeveloperApprovalState>, audit: tauri::State<'_, AuditState>, project_id: String, action: String) -> Result<DeveloperActionPlan, String> {
    if !matches!(action.as_str(), "git_diff" | "frontend_build" | "rust_test") { return Err("Diese Developer-Aktion ist nicht freigegeben.".into()); }
    let workspace = project_workspace(&app, &project_id)?;
    let now = unix_time();
    let expires_at = now + ACTION_APPROVAL_TTL_SECS;
    let token = generated_id("approval");
    let (command, risk) = match action.as_str() {
        "git_diff" => ("git diff --no-ext-diff --no-textconv", "Niedrig"),
        "frontend_build" => (if cfg!(windows) { "npm.cmd run build" } else { "npm run build" }, "Mittel"),
        "rust_test" => ("cargo test --locked (in src-tauri)", "Mittel"),
        _ => unreachable!(),
    };
    let mut guard = approvals.0.lock().map_err(|_| "Freigabespeicher ist nicht verfügbar.")?;
    guard.retain(|_, approval| approval.expires_at >= now);
    guard.insert(token.clone(), DeveloperActionApproval { project_id: project_id.clone(), action: action.clone(), workspace: workspace.clone(), expires_at });
    drop(guard);
    if let Ok(mut a) = audit.0.lock() {
        a.record("developer_plan", &format!("project={project_id} action={action}"));
    }
    Ok(DeveloperActionPlan { token, action, command: command.to_owned(), workspace: workspace.to_string_lossy().into_owned(), risk: risk.to_owned(), expires_at: expires_at * 1000 })
}

#[tauri::command]
fn execute_developer_action(app: tauri::AppHandle, approvals: tauri::State<DeveloperApprovalState>, audit: tauri::State<'_, AuditState>, token: String) -> Result<DeveloperActionResult, String> {
    let approval = approvals.0.lock().map_err(|_| "Freigabespeicher ist nicht verfügbar.")?
        .remove(&token).ok_or("Die Freigabe ist ungültig oder wurde bereits verwendet.")?;
    if approval.expires_at < unix_time() { return Err("Die Freigabe ist abgelaufen.".into()); }
    if project_workspace(&app, &approval.project_id)? != approval.workspace {
        return Err("Der Projekt-Workspace wurde seit der Freigabe verändert. Bitte die Aktion neu planen.".into());
    }
    if let Ok(mut a) = audit.0.lock() {
        a.record("developer_execute", &format!("project={} action={}", approval.project_id, approval.action));
    }
    execute_action(&app, approval.project_id, approval.action)
}

/// Der aktive Ollama-Endpunkt (von der App automatisch gewählt), für die Anzeige.
#[derive(serde::Serialize)]
struct ActiveEndpoint {
    base: String,
    /// „knoten" (konfigurierter Endpunkt) oder „eingebaut" (lokales Ollama).
    source: String,
}

/// Berechnet die Kandidatenliste aus der DB (ohne den Lock über ein await zu halten).
fn ollama_candidates(db: &tauri::State<'_, DbState>) -> Vec<String> {
    match db.0.lock() {
        Ok(conn) => ollama_select::candidates(&conn),
        Err(_) => vec![ollama_select::LOCAL.to_string()],
    }
}

/// Zeigt, welches Ollama die App gerade nehmen würde (für „Wissen & Pfade").
#[tauri::command]
async fn ollama_active_endpoint(db: tauri::State<'_, DbState>) -> Result<ActiveEndpoint, String> {
    let cands = ollama_candidates(&db);
    let base = ollama_select::resolve(cands).await;
    let source = ollama_select::source_of(&base).to_string();
    Ok(ActiveEndpoint { base, source })
}

#[tauri::command]
async fn ollama_models(db: tauri::State<'_, DbState>) -> Result<Vec<String>, String> {
    let base = ollama_select::resolve(ollama_candidates(&db)).await;
    let response = http_client()?.get(format!("{base}/api/tags")).send().await.map_err(|e| format!("Ollama ist nicht erreichbar: {e}"))?;
    let data = response_json(response, "Ollama").await?;
    Ok(data["models"].as_array().into_iter().flatten().filter_map(|m| m["name"].as_str().map(str::to_owned)).collect())
}

async fn ollama_chat(base: &str, model: String, messages: &[ChatMessage]) -> Result<ChatResult, String> {
    let response = http_client()?.post(format!("{base}/api/chat"))
        .json(&json!({"model": model, "messages": messages, "stream": false})).send().await
        .map_err(|e| format!("Ollama ist nicht erreichbar: {e}"))?;
    let data = response_json(response, "Ollama").await?;
    Ok(ChatResult { provider: "ollama".into(), model: data["model"].as_str().unwrap_or("local").into(), content: data.pointer("/message/content").and_then(Value::as_str).unwrap_or_default().into(), input_tokens: data["prompt_eval_count"].as_u64(), output_tokens: data["eval_count"].as_u64() })
}

async fn openai_chat(model: String, messages: &[ChatMessage]) -> Result<ChatResult, String> {
    let key = get_key("openai")?;
    let transcript = messages.iter().map(|m| format!("{}: {}", m.role, m.content)).collect::<Vec<_>>().join("\n\n");
    let response = http_client()?.post("https://api.openai.com/v1/responses").bearer_auth(key)
        .json(&json!({"model": model, "input": transcript})).send().await.map_err(|e| format!("OpenAI ist nicht erreichbar: {e}"))?;
    let data = response_json(response, "OpenAI").await?;
    let content = data["output_text"].as_str().map(str::to_owned).unwrap_or_else(|| data["output"].as_array().into_iter().flatten()
        .flat_map(|o| o["content"].as_array().into_iter().flatten()).filter_map(|c| c["text"].as_str()).collect::<Vec<_>>().join("\n"));
    Ok(ChatResult { provider: "openai".into(), model: data["model"].as_str().unwrap_or(&model).into(), content, input_tokens: data.pointer("/usage/input_tokens").and_then(Value::as_u64), output_tokens: data.pointer("/usage/output_tokens").and_then(Value::as_u64) })
}

async fn anthropic_chat(model: String, messages: &[ChatMessage]) -> Result<ChatResult, String> {
    let key = get_key("anthropic")?;
    let response = http_client()?.post("https://api.anthropic.com/v1/messages")
        .header("x-api-key", key).header("anthropic-version", "2023-06-01")
        .json(&json!({"model": model, "max_tokens": 8192, "messages": messages})).send().await.map_err(|e| format!("Anthropic ist nicht erreichbar: {e}"))?;
    let data = response_json(response, "Anthropic").await?;
    let content = data["content"].as_array().into_iter().flatten().filter(|c| c["type"] == "text").filter_map(|c| c["text"].as_str()).collect::<Vec<_>>().join("\n");
    Ok(ChatResult { provider: "anthropic".into(), model: data["model"].as_str().unwrap_or(&model).into(), content, input_tokens: data.pointer("/usage/input_tokens").and_then(Value::as_u64), output_tokens: data.pointer("/usage/output_tokens").and_then(Value::as_u64) })
}

// Hinweis: Es gibt bewusst KEIN ungeprüftes Chat-Kommando mehr. Jeder Modellaufruf – lokal
// wie Cloud – läuft über das Egress-Gate (egress_preview -> egress_send). Die Provider-
// Funktionen oben (ollama_chat/openai_chat/anthropic_chat) sind privat und werden nur von
// egress_send NACH den harten Sperren (Klassifizierung, Nur-lokal, Budget, Rate-Limit, Audit)
// aufgerufen. So kann klassifizierter Inhalt den Rechner nicht am Gate vorbei verlassen.

// ===== Egress-Governance: Gate vor jedem Cloud-Versand (Vorschau -> Freigabe -> Versand) =====

#[derive(Deserialize, Clone)]
struct EgressChatRequest {
    provider: String,
    model: Option<String>,
    messages: Vec<ChatMessage>,
    #[serde(default)]
    only_local: bool,
    #[serde(default)]
    testmode: bool,
    #[serde(default)]
    cost_ok: bool,
}

/// Harte Eingabe-Grenzen für jeden Chat (Nachrichtenzahl, Rollen, Zeichenlimits).
fn validate_chat(messages: &[ChatMessage]) -> Result<(), String> {
    if messages.is_empty() || messages.last().is_some_and(|m| m.content.trim().is_empty()) {
        return Err("Eine Nachricht wird benötigt.".into());
    }
    if messages.len() > MAX_CHAT_MESSAGES {
        return Err("Der Chat enthält zu viele Nachrichten.".into());
    }
    let mut total_chars = 0usize;
    for message in messages {
        if !matches!(message.role.as_str(), "system" | "user" | "assistant") {
            return Err("Der Chat enthält eine ungültige Nachrichtenrolle.".into());
        }
        let chars = message.content.chars().count();
        if chars > MAX_CHAT_MESSAGE_CHARS {
            return Err("Eine Chat-Nachricht überschreitet das erlaubte Grössenlimit.".into());
        }
        total_chars = total_chars.saturating_add(chars);
    }
    if total_chars > MAX_CHAT_TOTAL_CHARS {
        return Err("Der Chat überschreitet das erlaubte Gesamtlimit.".into());
    }
    Ok(())
}

fn split_system_and_transcript(messages: &[ChatMessage]) -> (String, String) {
    let system = messages
        .iter()
        .filter(|m| m.role == "system")
        .map(|m| m.content.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let transcript = messages
        .iter()
        .filter(|m| m.role != "system")
        .map(|m| format!("{}: {}", m.role, m.content))
        .collect::<Vec<_>>()
        .join("\n\n");
    (system, transcript)
}

/// Kundeneigene Klassifizierungs-Markierungen aus `<app_data>/classification_markings.json`
/// (JSON-Array von Zeichenketten). Fehlt die Datei oder ist sie unlesbar, gilt nur der
/// eingebaute Markierungssatz – der ohnehin greift, daher ist das hier unkritisch.
/// Admin/Deployment pflegt die Datei; sie wird bei jeder Prüfung frisch gelesen.
fn custom_markings(app: &tauri::AppHandle) -> Vec<String> {
    let Ok(dir) = app.path().app_data_dir() else { return Vec::new(); };
    let Ok(data) = fs::read_to_string(dir.join("classification_markings.json")) else { return Vec::new(); };
    match serde_json::from_str::<Vec<String>>(&data) {
        Ok(list) => list.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        Err(_) => Vec::new(),
    }
}

/// Kundeneigene Markierungen für die Oberfläche lesen.
#[tauri::command]
fn get_classification_markings(app: tauri::AppHandle) -> Vec<String> {
    custom_markings(&app)
}

/// Kundeneigene Markierungen speichern: bereinigt (trimmen, leere raus, Dubletten raus,
/// Längen-/Anzahlgrenze) und atomar schreiben. Audit protokolliert **nur die Anzahl**,
/// nicht die Begriffe. Gibt die bereinigte Liste zurück.
#[tauri::command]
fn set_classification_markings(
    app: tauri::AppHandle,
    audit: tauri::State<'_, AuditState>,
    markings: Vec<String>,
) -> Result<Vec<String>, String> {
    const MAX_ITEMS: usize = 200;
    const MAX_LEN: usize = 100;
    let mut clean: Vec<String> = Vec::new();
    for m in markings {
        let t = m.trim();
        if t.is_empty() {
            continue;
        }
        if t.chars().count() > MAX_LEN {
            return Err(format!("Markierung zu lang (höchstens {MAX_LEN} Zeichen)."));
        }
        let t = t.to_string();
        if !clean.contains(&t) {
            clean.push(t);
        }
        if clean.len() > MAX_ITEMS {
            return Err(format!("Zu viele Markierungen (höchstens {MAX_ITEMS})."));
        }
    }
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    fs::create_dir_all(&dir).map_err(|e| format!("Ordner konnte nicht erstellt werden: {e}"))?;
    let target = dir.join("classification_markings.json");
    let temporary = target.with_extension("json.tmp");
    let data = serde_json::to_vec_pretty(&clean).map_err(|e| e.to_string())?;
    fs::write(&temporary, data).map_err(|e| format!("Markierungen konnten nicht gespeichert werden: {e}"))?;
    fs::rename(&temporary, &target).map_err(|e| format!("Markierungsdatei konnte nicht ersetzt werden: {e}"))?;
    if let Ok(mut a) = audit.0.lock() {
        a.record("classification_markings_set", &format!("count={}", clean.len()));
    }
    Ok(clean)
}

/// Routing-Richtlinie für eingestufte Inhalte lesen: `node` (Standard – Eingestuftes darf
/// auf einen lokalen Knoten im eigenen Netz) oder `bundled` (nur dieser Rechner). Offen
/// bleibt immer online erlaubt, Vertraulich/Geheim immer nur auf diesem Rechner (fix).
#[tauri::command]
fn classification_policy_get(db: tauri::State<DbState>) -> Result<String, String> {
    let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.")?;
    Ok(match db::get_setting(&conn, "classif.restricted_max").as_deref().map(str::trim) {
        Some("bundled") => "bundled".into(),
        _ => "node".into(),
    })
}

/// Routing-Richtlinie setzen. Nur `node` oder `bundled` erlaubt (fail-closed: alles
/// andere wird abgelehnt). Die Änderung wird im Audit-Log protokolliert.
#[tauri::command]
fn classification_policy_set(
    db: tauri::State<DbState>,
    audit: tauri::State<'_, AuditState>,
    value: String,
) -> Result<String, String> {
    let v = match value.trim() {
        "node" => "node",
        "bundled" => "bundled",
        _ => return Err("Ungültige Richtlinie (nur node oder bundled).".into()),
    };
    {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.")?;
        db::set_setting(&conn, "classif.restricted_max", v)?;
    }
    if let Ok(mut a) = audit.0.lock() {
        a.record("classification_policy_set", &format!("restricted_max={v}"));
    }
    Ok(v.to_string())
}

fn egress_request(req: &EgressChatRequest) -> Result<(EgressRequest, String), String> {
    validate_chat(&req.messages)?;
    let provider = req.provider.clone();
    if !matches!(provider.as_str(), "ollama" | "openai" | "anthropic") {
        return Err("Dieser Provider ist nicht freigegeben.".into());
    }
    let local = provider == "ollama";
    let model = req
        .model
        .clone()
        .filter(|m| !m.trim().is_empty())
        .unwrap_or_else(|| match provider.as_str() {
            "openai" => "gpt-5.4".into(),
            "anthropic" => "claude-sonnet-4-5-20250929".into(),
            _ => "local".into(),
        });
    // S2: Modellname serverseitig prüfen (verhindert eingeschleuste/zu lange Werte in
    // Provider-Aufruf und Audit-Log). Erlaubt nur unverfängliche Modell-Kennungen.
    if model.is_empty()
        || model.chars().count() > MAX_MODEL_LEN
        || !model.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-' | '/'))
    {
        return Err("Ungültiger Modellname.".into());
    }
    let (system, message) = split_system_and_transcript(&req.messages);
    Ok((
        EgressRequest {
            provider,
            model: model.clone(),
            local,
            testmode: req.testmode,
            only_local: req.only_local,
            system,
            message,
            max_input_chars: Some(MAX_CHAT_MESSAGE_CHARS),
            extra_markings: Vec::new(),
            // Sichere Vorgaben; die Kommandos verfeinern Zielart und Richtlinie aus der DB.
            dest_tier: if local {
                classification::Tier::BundledLocal
            } else {
                classification::Tier::for_cloud()
            },
            policy: classification::RoutePolicy::strict_default(),
        },
        model,
    ))
}

/// Sind ausser dem eingebauten Ollama (127.0.0.1) weitere Knoten konfiguriert? Dann
/// könnte ein lokaler Versand ins Netz gehen – der Router nimmt das konservativ an.
fn ollama_has_remote_nodes(db: &tauri::State<'_, DbState>) -> bool {
    ollama_candidates(db)
        .iter()
        .any(|c| c != ollama_select::LOCAL)
}

/// Lädt die Routing-Richtlinie aus der zentralen DB (fail-closed Standard bei Lock-Fehler).
fn route_policy(db: &tauri::State<'_, DbState>) -> classification::RoutePolicy {
    match db.0.lock() {
        Ok(conn) => classification::RoutePolicy::load(&conn),
        Err(_) => classification::RoutePolicy::strict_default(),
    }
}

/// Setzt Zielart und Richtlinie des Egress-Requests aus der aktuellen Konfiguration.
fn apply_route_context(er: &mut EgressRequest, db: &tauri::State<'_, DbState>) {
    er.policy = route_policy(db);
    if er.local {
        er.dest_tier = classification::Tier::for_local_worstcase(ollama_has_remote_nodes(db));
    } else {
        er.dest_tier = classification::Tier::for_cloud();
    }
}

/// Schritt 1: harte Sperren prüfen und – wenn erlaubt – eine prüfsummen-gebundene
/// Vorschau mit Einmal-Token zurückgeben. Sendet nichts.
#[tauri::command]
fn egress_preview(
    app: tauri::AppHandle,
    state: tauri::State<EgressApprovalState>,
    db: tauri::State<DbState>,
    request: EgressChatRequest,
) -> Result<EgressPreview, String> {
    let (mut er, _model) = egress_request(&request)?;
    er.extra_markings = custom_markings(&app);
    apply_route_context(&mut er, &db);
    egress_preview_core(&state, &er)
}

/// Schritt 2: Token einlösen (einmalig, TTL, Prüfsumme, Sperren erneut), Budget prüfen,
/// erst dann tatsächlich senden und die Nutzung eintragen.
#[tauri::command]
async fn egress_send(
    app: tauri::AppHandle,
    approvals: tauri::State<'_, EgressApprovalState>,
    usage: tauri::State<'_, EgressUsageState>,
    budgets: tauri::State<'_, EgressBudgetState>,
    ratelimit: tauri::State<'_, EgressRateLimitState>,
    audit: tauri::State<'_, AuditState>,
    ollama: tauri::State<'_, OllamaState>,
    air_gap: tauri::State<'_, AirGapGuard>,
    db: tauri::State<'_, DbState>,
    request: EgressChatRequest,
    token: String,
) -> Result<ChatResult, String> {
    let (mut er, model) = egress_request(&request)?;
    er.extra_markings = custom_markings(&app);
    apply_route_context(&mut er, &db);
    egress_authorize(&approvals, &er, &token, request.cost_ok)?;
    let online = !er.local;
    // Einstufung des tatsächlich freigegebenen Inhalts (für die präzise Nachprüfung
    // am gewählten Ziel und für den Audit-Eintrag).
    let level = classification::level_of(&egress_governance::classify_with(
        &format!("{}\n{}", er.system, er.message),
        &er.extra_markings,
    ));

    // D8/D10: Air-Gap-Profil + Integritätsbruch-Reaktion — fail-closed, VOR allem
    // anderen. Ist das Air-Gap-Profil aktiv oder die Audit-Kette gebrochen, verlässt
    // nichts den Rechner. Lock-Fehler werden pessimistisch gewertet (sperren).
    if online && !er.testmode {
        let air_gap_on = air_gap.0.lock().map(|g| g.is_enabled()).unwrap_or(true);
        let integrity_ok = audit.0.lock().map(|l| l.verify().is_ok()).unwrap_or(false);
        if let Err(e) = air_gap::egress_decision(true, air_gap_on, integrity_ok) {
            let ev = air_gap::block_event(air_gap_on, integrity_ok);
            if let Ok(mut a) = audit.0.lock() {
                a.record(ev, &format!("{} {} – {}", er.provider, model, e));
            }
            return Err(e);
        }
    }

    let budget = budgets.0.lock().map_err(|_| "Budget nicht verfügbar.")?.get();

    if online && !er.testmode {
        // S1: Rate Limiting vor dem Versand (gleitendes Fenster, prozesslokal).
        {
            let mut rl = ratelimit.0.lock().map_err(|_| "Rate-Limit nicht verfügbar.")?;
            if let Err(e) = rl.check() {
                if let Ok(mut a) = audit.0.lock() {
                    a.record("egress_rate_limited", &format!("{} {} – {}", er.provider, model, e));
                }
                return Err(e);
            }
        }
        let mut book = usage.0.lock().map_err(|_| "Nutzungsbuch nicht verfügbar.")?;
        if let Err(e) = book.check(budget, 1) {
            if let Ok(mut a) = audit.0.lock() {
                a.record("egress_block", &format!("{} {} – {}", er.provider, model, e));
            }
            return Err(e);
        }
        book.record_request(&er.provider);
    }

    if er.testmode {
        return Ok(ChatResult {
            provider: er.provider,
            model,
            content: "[Testmodus: es wurde nichts gesendet.]".into(),
            input_tokens: None,
            output_tokens: None,
        });
    }

    // Ollama automatisch wählen: erreichbarer Knoten zuerst, sonst das eingebaute.
    // Das eingebaute Ollama nur starten, wenn tatsächlich lokal gearbeitet wird –
    // so bleibt der (schwache) PC entlastet, wenn ein Knoten die Arbeit übernimmt.
    let ollama_base = if request.provider == "ollama" {
        let base = ollama_select::resolve(ollama_candidates(&db)).await;
        if base == ollama_select::LOCAL {
            if let Ok(mut supervisor) = ollama.0.lock() { let _ = supervisor.ensure_ready(); }
        }
        base
    } else {
        ollama_select::LOCAL.to_string()
    };

    // Klassifikations-Router, präzise am tatsächlich gewählten Ziel (Verteidigung in
    // der Tiefe + Audit): jetzt steht fest, ob lokal der eingebaute 127.0.0.1 oder ein
    // Knoten genutzt wird. Verstösst das gegen die Einstufung, geht nichts hinaus.
    let actual_tier = if request.provider == "ollama" {
        classification::Tier::for_local_resolved(ollama_base == ollama_select::LOCAL)
    } else {
        classification::Tier::for_cloud()
    };
    let decision = er.policy.evaluate(level, actual_tier);
    if !decision.allowed {
        if let Ok(mut a) = audit.0.lock() {
            a.record(
                "egress_classification_block",
                &format!("{} {} \u{2013} {}", er.provider, model, decision.reason),
            );
        }
        return Err(decision.reason);
    }
    // Eingestufter Inhalt, der das Netz zu einem lokalen Knoten nutzt, wird protokolliert
    // (nachvollziehbares Routing, auch wenn er den Rechner nur ins eigene Netz verlässt).
    if actual_tier == classification::Tier::LocalNode && level != classification::Level::Open {
        if let Ok(mut a) = audit.0.lock() {
            a.record(
                "egress_classified_node",
                &format!("{} {} \u{2013} {} \u{2192} {}", er.provider, model, level.label(), actual_tier.label()),
            );
        }
    }

    let result = match request.provider.as_str() {
        "ollama" => ollama_chat(&ollama_base, model, &request.messages).await,
        "openai" => openai_chat(model, &request.messages).await,
        "anthropic" => anthropic_chat(model, &request.messages).await,
        _ => Err("Dieser Provider ist nicht freigegeben.".into()),
    }?;

    if online {
        if let Ok(mut book) = usage.0.lock() {
            book.record_usage(
                &er.provider,
                result.input_tokens.unwrap_or(0),
                result.output_tokens.unwrap_or(0),
                None,
            );
        }
        if let Ok(mut a) = audit.0.lock() {
            a.record(
                "egress_send",
                &format!(
                    "{} {} [{}] in={} out={}",
                    er.provider,
                    result.model,
                    level.label(),
                    result.input_tokens.unwrap_or(0),
                    result.output_tokens.unwrap_or(0)
                ),
            );
        }
    }
    Ok(result)
}

#[derive(Serialize)]
struct EgressUsage {
    month_requests: u64,
    month_tokens: u64,
    month_cost_usd: f64,
    budget_requests: u64,
    budget_tokens: u64,
    budget_cost_usd: f64,
}

#[tauri::command]
fn egress_usage(
    usage: tauri::State<EgressUsageState>,
    budgets: tauri::State<EgressBudgetState>,
) -> Result<EgressUsage, String> {
    let book = usage.0.lock().map_err(|_| "Nutzungsbuch nicht verfügbar.")?;
    let (r, t, c) = book.month_totals();
    let b = budgets.0.lock().map_err(|_| "Budget nicht verfügbar.")?.get();
    Ok(EgressUsage {
        month_requests: r,
        month_tokens: t,
        month_cost_usd: c,
        budget_requests: b.requests_per_month,
        budget_tokens: b.tokens_per_month,
        budget_cost_usd: b.cost_usd_per_month,
    })
}

#[tauri::command]
fn egress_get_budget(budgets: tauri::State<EgressBudgetState>) -> Result<Budget, String> {
    Ok(budgets.0.lock().map_err(|_| "Budget nicht verfügbar.")?.get())
}

#[tauri::command]
fn egress_set_budget(
    budgets: tauri::State<EgressBudgetState>,
    audit: tauri::State<AuditState>,
    budget: Budget,
) -> Result<Budget, String> {
    let saved = budgets
        .0
        .lock()
        .map_err(|_| "Budget nicht verfügbar.")?
        .set(budget)?;
    if let Ok(mut a) = audit.0.lock() {
        a.record(
            "budget_change",
            &format!(
                "req={} tok={} usd={}",
                saved.requests_per_month, saved.tokens_per_month, saved.cost_usd_per_month
            ),
        );
    }
    Ok(saved)
}

/// Letzte Audit-Einträge lesen (nur-anhängendes, hash-verkettetes Log).
#[tauri::command]
fn egress_audit_tail(
    audit: tauri::State<AuditState>,
    limit: Option<usize>,
) -> Result<Vec<AuditEntry>, String> {
    let log = audit.0.lock().map_err(|_| "Audit-Log nicht verfügbar.")?;
    Ok(log.tail(limit.unwrap_or(100)))
}

/// Integrität der Audit-Kette prüfen; Anzahl gültiger Einträge oder erster Bruch.
#[tauri::command]
fn egress_audit_verify(audit: tauri::State<AuditState>) -> Result<u64, String> {
    audit
        .0
        .lock()
        .map_err(|_| "Audit-Log nicht verfügbar.")?
        .verify()
}

/// Exportiert den aktuellen Audit-Anker (Eintragszahl + letzter Hash + Zeit) zum
/// Ablegen ausserhalb des Geräts (Write-Once/externer Speicher). Ein später damit
/// geprüftes Log entlarvt auch ein lokal in sich konsistentes Umschreiben von Log
/// UND lokalem Head – das die Kette mit lokalem Head allein nicht erkennt.
#[tauri::command]
fn egress_audit_export_anchor(audit: tauri::State<AuditState>) -> Result<AuditAnchor, String> {
    let log = audit.0.lock().map_err(|_| "Audit-Log nicht verfügbar.")?;
    Ok(log.anchor())
}

/// Prüft das Live-Log gegen einen zuvor extern gesicherten Anker: erkennt
/// Rückdatierung/Umschreiben nach dem externen Anker. Gibt die aktuelle
/// Eintragszahl zurück oder den Befund.
#[tauri::command]
fn egress_audit_verify_external(
    audit: tauri::State<AuditState>,
    anchor: AuditAnchor,
) -> Result<u64, String> {
    audit
        .0
        .lock()
        .map_err(|_| "Audit-Log nicht verfügbar.")?
        .verify_against(&anchor)
}

/// Exportiert ein vollständiges, selbst-verifizierendes Beweis-Bündel (alle
/// Einträge + Anker + Export-Zeit) zum Archivieren ausserhalb des Geräts, z. B.
/// für eine Begutachtung/Nachweissammlung.
#[tauri::command]
fn egress_audit_export(audit: tauri::State<AuditState>) -> Result<AuditExport, String> {
    let log = audit.0.lock().map_err(|_| "Audit-Log nicht verfügbar.")?;
    Ok(log.export())
}

/// Prüft ein zuvor exportiertes Beweis-Bündel eigenständig (Ketten-Integrität +
/// Anker-Übereinstimmung), ohne Zugriff auf das Live-Log. Gibt die Eintragszahl
/// zurück oder den Befund.
#[tauri::command]
fn egress_audit_verify_export(export: AuditExport) -> Result<u64, String> {
    AuditLog::verify_export(&export)
}

/// Selbstprüfung der Audit-Integrität (wie beim App-Start): prüft die Kette und
/// protokolliert einen Befund im Log selbst. Gibt die Eintragszahl zurück oder
/// den Bruch.
#[tauri::command]
fn egress_audit_self_check(audit: tauri::State<AuditState>) -> Result<u64, String> {
    audit
        .0
        .lock()
        .map_err(|_| "Audit-Log nicht verfügbar.")?
        .self_check()
}

// ===== D8 Air-Gap-Profil =====

#[derive(Serialize)]
struct AirGapStatus {
    enabled: bool,
}

/// Air-Gap-Profil lesen (global erzwungene Online-Sperre).
#[tauri::command]
fn air_gap_get(state: tauri::State<AirGapGuard>) -> Result<AirGapStatus, String> {
    let g = state.0.lock().map_err(|_| "Air-Gap-Status nicht verfügbar.")?;
    Ok(AirGapStatus { enabled: g.is_enabled() })
}

fn gov_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Live-Signale für den Governance-Report aus dem laufenden System einsammeln.
/// Fail-closed: nicht lesbare Zustände werden als „nicht prüfbar" (None) gemeldet,
/// nie optimistisch als erfüllt.
#[cfg(feature = "pro")]
fn collect_governance_signals(
    app: &tauri::AppHandle,
    audit: &tauri::State<AuditState>,
    air_gap: &tauri::State<AirGapGuard>,
    db: &tauri::State<DbState>,
) -> governance::Signals {
    let audit_chain_ok = audit.0.lock().map(|l| l.verify().is_ok()).ok();
    let air_gap_on = air_gap.0.lock().map(|g| g.is_enabled()).ok();
    let classif_restricted_max = db
        .0
        .lock()
        .ok()
        .and_then(|c| db::get_setting(&c, "classif.restricted_max"))
        .map(|v| if v.trim() == "bundled" { "bundled".to_string() } else { "node".to_string() })
        .unwrap_or_else(|| "node".into());
    let custom_markings = custom_markings(app).len();
    governance::Signals { audit_chain_ok, air_gap_on, classif_restricted_max, custom_markings }
}

/// Governance-Report (EU AI Act + ISO 42001) aus Katalog + Live-Signalen erzeugen.
#[cfg(feature = "pro")]
#[tauri::command]
fn governance_report(
    app: tauri::AppHandle,
    audit: tauri::State<AuditState>,
    air_gap: tauri::State<AirGapGuard>,
    db: tauri::State<DbState>,
) -> Result<governance::GovernanceReport, String> {
    let signals = collect_governance_signals(&app, &audit, &air_gap, &db);
    Ok(governance::build_report(gov_now_secs(), env!("CARGO_PKG_VERSION"), &signals))
}

/// Governance-Report erzeugen und als prüffähiges JSON in den App-Datenordner schreiben;
/// der Export wird im Audit-Log protokolliert. Gibt den Dateipfad zurück.
#[cfg(feature = "pro")]
#[tauri::command]
fn governance_report_export(
    app: tauri::AppHandle,
    audit: tauri::State<AuditState>,
    air_gap: tauri::State<AirGapGuard>,
    db: tauri::State<DbState>,
) -> Result<String, String> {
    if let Err(e) = require_feature(&db, "governance_export") {
        if let Ok(mut a) = audit.0.lock() {
            a.record("paid_action_denied", "governance_report_export: fehlendes Recht governance_export");
        }
        return Err(e);
    }
    let signals = collect_governance_signals(&app, &audit, &air_gap, &db);
    let report = governance::build_report(gov_now_secs(), env!("CARGO_PKG_VERSION"), &signals);
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    fs::create_dir_all(&dir).map_err(|e| format!("Ordner konnte nicht erstellt werden: {e}"))?;
    let target = dir.join(format!("governance_report_{}.json", gov_now_secs()));
    fs::write(&target, governance::to_pretty_json(&report))
        .map_err(|e| format!("Report konnte nicht geschrieben werden: {e}"))?;
    if let Ok(mut a) = audit.0.lock() {
        a.record(
            "governance_report_export",
            &format!("controls={} alert={}", report.body.summary.total, report.body.summary.integrity_alert),
        );
    }
    Ok(target.to_string_lossy().to_string())
}

/// Einen (ggf. extern aufbewahrten) Governance-Report gegen seinen Integritäts-Hash prüfen.
#[cfg(feature = "pro")]
#[tauri::command]
fn governance_report_verify(json: String) -> Result<governance::Summary, String> {
    governance::verify_report(&json)
}

/// Proof-Ledger: Governance-Report erzeugen und mit dem Ed25519-Schlüssel signieren.
/// Macht den Report authentisch (nicht nur hash-manipulationsevident). Audit-protokolliert.
#[cfg(feature = "pro")]
#[tauri::command]
fn governance_report_sign(
    app: tauri::AppHandle,
    audit: tauri::State<AuditState>,
    air_gap: tauri::State<AirGapGuard>,
    db: tauri::State<DbState>,
) -> Result<governance::SignedReport, String> {
    if let Err(e) = require_feature(&db, "proof_ledger") {
        if let Ok(mut a) = audit.0.lock() {
            a.record("paid_action_denied", "governance_report_sign: fehlendes Recht proof_ledger");
        }
        return Err(e);
    }
    let signals = collect_governance_signals(&app, &audit, &air_gap, &db);
    let report = governance::build_report(gov_now_secs(), env!("CARGO_PKG_VERSION"), &signals);
    let seed = proof_ledger_seed()?;
    let signed = governance::sign_report(report, &seed, gov_now_secs());
    if let Ok(mut a) = audit.0.lock() {
        let pk = signed.attestation.public_key.chars().take(16).collect::<String>();
        a.record("governance_report_sign", &format!("pubkey={pk}… alert={}", signed.report.body.summary.integrity_alert));
    }
    Ok(signed)
}

/// Einen signierten Report (Proof-Ledger) prüfen: Rumpf-Hash + Ed25519-Signatur.
#[cfg(feature = "pro")]
#[tauri::command]
fn governance_proof_verify(json: String) -> Result<governance::VerifiedProof, String> {
    governance::verify_signed(&json)
}

/// Öffentlichen Proof-Ledger-Schlüssel (hex) ausgeben – zum Pinnen/Bestätigen durch Prüfer.
#[cfg(feature = "pro")]
#[tauri::command]
fn governance_public_key() -> Result<String, String> {
    let seed = proof_ledger_seed()?;
    Ok(attest::Keypair::from_seed(&seed).public_hex())
}

fn empty_license_status(reason: &str) -> license::LicenseStatus {
    license::LicenseStatus {
        active: false,
        tier: String::new(),
        customer: String::new(),
        expires_at_unix: None,
        reason: reason.into(),
        features: vec![],
    }
}

/// Aktuellen Lizenzstatus prüfen: gespeicherte Lizenz gegen den eingebetteten öffentlichen
/// Schlüssel + Ablauf. Ohne hinterlegte Lizenz läuft die App als freier Kern.
#[tauri::command]
fn license_status(db: tauri::State<DbState>) -> Result<license::LicenseStatus, String> {
    let token = {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        db::get_setting(&conn, "license.token").unwrap_or_default()
    };
    if token.trim().is_empty() {
        return Ok(empty_license_status("keine Lizenz hinterlegt"));
    }
    Ok(license::verify_token(&token, gov_now_secs()))
}

/// Eine Lizenz einlösen: offline prüfen (Signatur + Ablauf); nur bei Gültigkeit speichern.
/// Audit-protokolliert. Ungültige Lizenz wird nicht gespeichert, der Grund geht ans UI zurück.
#[tauri::command]
fn license_activate(
    db: tauri::State<DbState>,
    audit: tauri::State<AuditState>,
    token: String,
) -> Result<license::LicenseStatus, String> {
    let status = license::verify_token(&token, gov_now_secs());
    if !status.active {
        return Ok(status);
    }
    {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        db::set_setting(&conn, "license.token", token.trim())?;
    }
    if let Ok(mut a) = audit.0.lock() {
        a.record(
            "license_activate",
            &format!("tier={} customer={}", status.tier, status.customer),
        );
    }
    Ok(status)
}

/// Hinterlegte Lizenz entfernen (zurück auf freien Kern). Audit-protokolliert.
#[tauri::command]
fn license_clear(
    db: tauri::State<DbState>,
    audit: tauri::State<AuditState>,
) -> Result<(), String> {
    {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        db::set_setting(&conn, "license.token", "")?;
    }
    if let Ok(mut a) = audit.0.lock() {
        a.record("license_deactivate", "Lizenz entfernt");
    }
    Ok(())
}

// ===== AEGIS-Abrufvertrag 0.2.1-local: Konto-Aktivierung (Loopback-Labor) =====
// Erzwingt die Kette Signatur(gepinnt) → Zeitanker → evaluate_bound. access_token nur im
// OS-Secret-Store; installation_id/Zeit-Höchststand/Status-Cache als nicht-geheime DB-Werte.

/// Gepinnter Schlüssel: kompile-fest, sonst Labor-Fallback aus der Einstellung (synthetischer
/// Pin von Codex, nur lokal). Leer ⇒ fail-closed in `apply_envelope`.
fn dsg_pin(conn: &rusqlite::Connection) -> String {
    let compiled = dsg_client::DSG_PINNED_PUBLIC_KEY_B64.trim();
    if !compiled.is_empty() {
        return compiled.to_string();
    }
    db::get_setting(conn, "dsg.lab_pinned_pubkey").unwrap_or_default()
}

/// Stabile Installations-ID: einmal erzeugen, danach fest (öffentlich/pseudonym, kein Nachweis).
fn dsg_installation_id_ensure(conn: &rusqlite::Connection) -> Result<String, String> {
    let cur = db::get_setting(conn, "dsg.installation_id").unwrap_or_default();
    if !cur.trim().is_empty() {
        return Ok(cur);
    }
    let id = dsg_client::new_installation_id()?;
    db::set_setting(conn, "dsg.installation_id", &id)?;
    Ok(id)
}

fn dsg_empty_view(reason: &str) -> dsg_license::DsgLicenseView {
    dsg_license::DsgLicenseView {
        status: "none".into(),
        product_id: String::new(),
        installation_id: String::new(),
        perpetual: false,
        expires_at: None,
        offline_valid_until: None,
        entitled_now: false,
        reason: reason.into(),
    }
}

/// Stabile Installations-ID (erzeugt sie beim ersten Aufruf).
#[tauri::command]
fn dsg_installation_id(db: tauri::State<DbState>) -> Result<String, String> {
    let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
    dsg_installation_id_ensure(&conn)
}

/// Zwischengespeicherter Konto-Lizenzstatus (letzte geprüfte Bewertung). Ohne Aktivierung:
/// nicht berechtigt. Offline-Anzeige; eine frische Prüfung macht `dsg_validate`.
#[tauri::command]
fn dsg_status(db: tauri::State<DbState>) -> Result<dsg_license::DsgLicenseView, String> {
    let (cache_raw, pin, installation_id, highwater) = {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        (
            db::get_setting(&conn, "dsg.envelope_cache").unwrap_or_default(),
            dsg_pin(&conn),
            dsg_installation_id_ensure(&conn)?,
            db::get_setting(&conn, "dsg.time_highwater").unwrap_or_default(),
        )
    };
    if cache_raw.trim().is_empty() {
        return Ok(dsg_empty_view("keine Konto-Aktivierung hinterlegt"));
    }
    let cache: dsg_client::CachedEnvelope =
        serde_json::from_str(&cache_raw).map_err(|_| "Envelope-Cache nicht lesbar.".to_string())?;
    // NEU bewerten: Pin + feste Bindung + aktueller Zeitanker (kein eingefrorener entitled_now).
    let system_now = dsg_client::unix_to_rfc3339(gov_now_secs() as i64);
    Ok(dsg_client::evaluate_cached(
        &cache,
        &pin,
        dsg_client::EXPECTED_PRODUCT_ID,
        &installation_id,
        &system_now,
        &highwater,
    ))
}

/// DSG-Ansicht + die aus dem **signierten** Envelope gelesenen booleschen Feature-Flags.
/// Die Flags werden nur zurückgegeben, wenn die Lizenz jetzt berechtigt ist (sonst leer).
fn dsg_view_and_features(
    db: &tauri::State<DbState>,
) -> Result<(dsg_license::DsgLicenseView, std::collections::BTreeMap<String, bool>), String> {
    let (cache_raw, pin, installation_id, highwater) = {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        (
            db::get_setting(&conn, "dsg.envelope_cache").unwrap_or_default(),
            dsg_pin(&conn),
            dsg_installation_id_ensure(&conn)?,
            db::get_setting(&conn, "dsg.time_highwater").unwrap_or_default(),
        )
    };
    if cache_raw.trim().is_empty() {
        return Ok((dsg_empty_view("keine Konto-Aktivierung hinterlegt"), Default::default()));
    }
    let cache: dsg_client::CachedEnvelope =
        serde_json::from_str(&cache_raw).map_err(|_| "Envelope-Cache nicht lesbar.".to_string())?;
    let system_now = dsg_client::unix_to_rfc3339(gov_now_secs() as i64);
    let view = dsg_client::evaluate_cached(
        &cache,
        &pin,
        dsg_client::EXPECTED_PRODUCT_ID,
        &installation_id,
        &system_now,
        &highwater,
    );
    // Flags nur bei aktueller Berechtigung; nur boolesche Werte (Zahlen sind keine Gate-Flags).
    let mut features = std::collections::BTreeMap::new();
    if view.entitled_now {
        if let Some(obj) = cache.signed_license.get("features").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                if let Some(b) = v.as_bool() {
                    features.insert(k.clone(), b);
                }
            }
        }
    }
    Ok((view, features))
}

/// Zentrale Entitlement-Quelle für die bezahlten Gates (Pro/Governance, Defense/VS-NfD).
/// Vereint die signatur-/produkt-/installationsgebundene DSG-Kontolizenz mit der manuellen
/// Zentrale Entitlement-Auflösung aus beiden signierten Quellen (manuell + DSG-Konto).
/// Reine Hilfsfunktion, geteilt von Command `entitlements` und den harten Command-Gates.
fn resolve_entitlement(db: &tauri::State<DbState>) -> Result<entitlements::Entitlement, String> {
    let manual = {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        db::get_setting(&conn, "license.token").unwrap_or_default()
    };
    let manual = if manual.trim().is_empty() {
        empty_license_status("keine Lizenz hinterlegt")
    } else {
        license::verify_token(&manual, gov_now_secs())
    };
    let (dsg_view, dsg_features) = dsg_view_and_features(db)?;
    // Produktgebundene Pro-Policy (aegis.pro.policy/1): nur die fürs bestätigte aegis-pro-Angebot
    // zulässigen Flags durchlassen. vsnfd_*/deployment_server/Fremdprodukt bleiben geschlossen,
    // selbst wenn irrtümlich signiert. Rein additiv – verengt nur die Eingangsmenge, erweitert nie.
    let dsg_features = pro_policy::admissible_pro_features(&dsg_view.product_id, &dsg_features);
    Ok(entitlements::resolve(&manual, &dsg_view, &dsg_features))
}

/// Fail-closed Gate für eine **bezahlte** Aktion: `Ok(())` nur bei exakt signiertem `flag`
/// (`Entitlement::require`). Freie Verifikations-/Monitoring-/Schutzbefehle rufen dies NICHT auf.
fn require_feature(db: &tauri::State<DbState>, flag: &str) -> Result<(), String> {
    resolve_entitlement(db)?.require(flag)
}

/// Lizenz. Core bleibt frei; fehlende/abgelaufene/widerrufene DSG-Lizenz gibt keine Rechte.
#[tauri::command]
fn entitlements(db: tauri::State<DbState>) -> Result<entitlements::Entitlement, String> {
    resolve_entitlement(&db)
}

// ===== AEGIS Content-Plugins (aegis.plugins/1): Transport08, Loopback-Labor, fail-closed =====
// Einrichten/Prüfen/Laden. Kein Command gibt rohe Schlüssel/Bearer/CEKs/Pfade zurück. Plugin-ID/
// Version/Feature ausschließlich aus dem internen Katalog; nur reine JSON-Daten, kein Code/WASM.

/// Nur-Testschalter: Content-Plugin-Transport im Loopback-Labor erlauben (synthetische Tests).
fn plugin_loopback_enabled(db: &tauri::State<DbState>) -> Result<bool, String> {
    let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
    Ok(db::get_setting(&conn, "dsg.plugin_test_loopback").unwrap_or_default() == "1")
}

/// Keyring-Store für den Installations-X25519-Key (Account = Produkt:Installation).
fn plugin_keystore_for(installation_id: &str) -> Result<plugin_keystore::KeyringStore, String> {
    plugin_keystore::KeyringStore::new(&plugin_keystore::account_for(
        dsg_client::EXPECTED_PRODUCT_ID,
        installation_id,
    ))
}

/// Frische DSG-Kontobindung (Produkt/Installation/entitled_now). Eine rein manuelle Lizenz öffnet
/// den neuen DSG-Pluginweg NICHT.
fn plugin_require_dsg(db: &tauri::State<DbState>) -> Result<(), String> {
    let (view, _features) = dsg_view_and_features(db)?;
    if !view.entitled_now {
        return Err("Keine aktive DSG-Kontolizenz – Plugin-Weg gesperrt.".into());
    }
    Ok(())
}

/// Air-Gap-Status + Integrität (wie bei dsg_activate).
fn plugin_gap_integrity(
    audit: &tauri::State<AuditState>,
    air: &tauri::State<AirGapGuard>,
) -> Result<(bool, bool), String> {
    let air_gap = air
        .0
        .lock()
        .map_err(|_| "Air-Gap-Status nicht verfügbar.".to_string())?
        .is_enabled();
    let integrity_ok = audit.0.lock().map(|l| l.verify().is_ok()).unwrap_or(false);
    Ok((air_gap, integrity_ok))
}

/// Lizenz-ID aus dem zwischengespeicherten DSG-Envelope (nicht geheim).
fn plugin_license_id(db: &tauri::State<DbState>) -> String {
    let conn = match db.0.lock() {
        Ok(c) => c,
        Err(_) => return String::new(),
    };
    let cache_raw = db::get_setting(&conn, "dsg.envelope_cache").unwrap_or_default();
    serde_json::from_str::<dsg_client::CachedEnvelope>(&cache_raw)
        .ok()
        .and_then(|c| {
            c.signed_license
                .get("license_id")
                .and_then(|v| v.as_str())
                .map(String::from)
        })
        .unwrap_or_default()
}

/// Nicht-geheimer Verlust-Marker, produkt-/installationsgebunden (nie als Berechtigung genutzt).
fn plugin_marker_key(installation_id: &str) -> String {
    format!("dsg.plugin_install_fp::{}:{}", dsg_client::EXPECTED_PRODUCT_ID, installation_id)
}

const PLUGIN_REVOKED_SETTING: &str = "dsg.plugin_access_revoked";

/// Strikter Leser für neue Sicherheitsmarker: SQL-Fehler werden NICHT verschluckt (anders als
/// db::get_setting mit .ok()). Ein DB-Fehler muss sperren/weitergereicht werden, nicht als
/// „kein Widerruf" gelten.
fn setting_read_strict(conn: &rusqlite::Connection, key: &str) -> Result<Option<String>, String> {
    use rusqlite::OptionalExtension;
    conn.query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| r.get::<_, String>(0))
        .optional()
        .map_err(|e| format!("DB-Lesefehler: {e}"))
}

/// Strikter Upsert für neue Sicherheitsmarker; Schreibfehler werden weitergereicht.
fn setting_write_strict(conn: &rusqlite::Connection, key: &str, value: &str) -> Result<(), String> {
    conn.execute(
        "INSERT INTO settings(key, value) VALUES(?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        rusqlite::params![key, value],
    )
    .map(|_| ())
    .map_err(|e| format!("DB-Schreibfehler: {e}"))
}

/// Gemerkter Kontowiderruf (kein Offline-Fallback). DB-Fehler sperren (werden propagiert).
fn plugin_access_revoked(db: &tauri::State<DbState>) -> Result<bool, String> {
    let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
    Ok(setting_read_strict(&conn, PLUGIN_REVOKED_SETTING)?.as_deref() == Some("1"))
}

/// Setzt/löscht den gemerkten Kontowiderruf; Fehler werden propagiert, nicht ignoriert.
fn plugin_set_revoked(db: &tauri::State<DbState>, revoked: bool) -> Result<(), String> {
    let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
    setting_write_strict(&conn, PLUGIN_REVOKED_SETTING, if revoked { "1" } else { "0" })
}

/// Nach jedem await, VOR Verifikation/Verwertung: Loopback-Schalter, beide Sicherheitswerte
/// (Air-Gap aus UND Integrität bestätigt), unveränderte Installation UND frische DSG-Bindung.
/// Die DSG-Nachprüfung ist bewusst nicht require_feature (das kann auch über manuelle Lizenz
/// true sein).
fn plugin_post_await_guard(
    db: &tauri::State<DbState>,
    audit: &tauri::State<AuditState>,
    air: &tauri::State<AirGapGuard>,
    installation_id: &str,
    expected_license_id: &str,
) -> Result<(), String> {
    if !plugin_loopback_enabled(db)? {
        return Err("Loopback-Testmodus deaktiviert – Antwort nicht verwertet.".into());
    }
    let (air_gap, integrity_ok) = plugin_gap_integrity(audit, air)?;
    if air_gap {
        return Err("Air-Gap aktiviert – Antwort nicht verwertet.".into());
    }
    if !integrity_ok {
        return Err("Audit-Integrität nicht bestätigt – Antwort nicht verwertet.".into());
    }
    let current = {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        dsg_installation_id_ensure(&conn)?
    };
    if current != installation_id {
        return Err("Installations-ID hat sich geändert – Antwort nicht verwertet.".into());
    }
    plugin_require_dsg(db)?;
    // Vor await erfasste Lizenz-ID gegen den frisch verifizierten DSG-Kontext.
    let current_license = plugin_license_id(db);
    if current_license.is_empty() || current_license != expected_license_id {
        return Err("Lizenz-ID hat sich geändert – Antwort nicht verwertet.".into());
    }
    Ok(())
}

/// Erweiterungen einrichten: X25519-Installations-Key sicherstellen (NUR hier Ersterstellung;
/// bei bekanntem Verlust-Marker ohne Store-Eintrag kein Neu-Erzeugen), Public-Key registrieren,
/// signierte Quittung gegen Pin + eigene Lizenz/Installation prüfen, Verlust-Marker ablegen.
#[tauri::command]
async fn plugin_setup_installation_key(
    db: tauri::State<'_, DbState>,
    audit: tauri::State<'_, AuditState>,
    air: tauri::State<'_, AirGapGuard>,
    base_url: String,
) -> Result<(), String> {
    if !plugin_loopback_enabled(&db)? {
        return Err("Content-Plugin-Transport nur im aktivierten Loopback-Testmodus.".into());
    }
    plugin_require_dsg(&db)?;
    let license_id = plugin_license_id(&db);
    if license_id.is_empty() {
        return Err("Keine Lizenz-ID in der Kontolizenz.".into());
    }
    let token = internal_credential("dsg-access-token")?
        .get_password()
        .map_err(|_| "Keine aktive Konto-Aktivierung (kein Zugangstoken).".to_string())?;
    let (installation_id, pin) = {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        (dsg_installation_id_ensure(&conn)?, dsg_pin(&conn))
    };
    let marker_key = plugin_marker_key(&installation_id);
    let marker = {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        setting_read_strict(&conn, &marker_key)?.unwrap_or_default()
    };
    let store = plugin_keystore_for(&installation_id)?;
    let secret = plugin_keystore::ensure_secret(&store, !marker.trim().is_empty())
        .map_err(|e| e.message().to_string())?;
    let (air_gap, integrity_ok) = plugin_gap_integrity(&audit, &air)?;
    let body = plugin_transport::InstallationKeyBody {
        product_id: dsg_client::EXPECTED_PRODUCT_ID.into(),
        installation_id: installation_id.clone(),
        software_version: env!("CARGO_PKG_VERSION").into(),
        public_key: plugin_keystore::public_b64(&secret),
    };
    let receipt = match plugin_transport::register_installation_key(
        &base_url,
        token.trim(),
        &body,
        air_gap,
        integrity_ok,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            if e.is_account_revocation() {
                plugin_set_revoked(&db, true)?;
            }
            if let Ok(mut a) = audit.0.lock() {
                a.record("plugin_key_register_blocked", e.audit_tag());
            }
            return Err(e.message());
        }
    };
    // Nach await: beide Sicherheitswerte, Loopback, Installation, Lizenz-ID UND frische DSG-Bindung.
    plugin_post_await_guard(&db, &audit, &air, &installation_id, &license_id)?;
    let now = gov_now_secs() as i64;
    let ctx = plugin_content::LoaderContext {
        pinned_ed25519_b64: &pin,
        installation_x25519_secret: &secret,
        expected_product_id: dsg_client::EXPECTED_PRODUCT_ID,
        expected_installation_id: &installation_id,
        now_unix: now,
    };
    plugin_content::verify_registration_receipt(&receipt, &ctx, &license_id)?;
    // Verlust-Marker produkt-/installationsgebunden; vorhandenen (ggf. fremden) Marker NICHT still
    // überschreiben.
    let fp = plugin_keystore::public_fingerprint(&secret);
    {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        let existing = setting_read_strict(&conn, &marker_key)?.unwrap_or_default();
        if existing.trim().is_empty() {
            setting_write_strict(&conn, &marker_key, &fp)?;
        } else if existing != fp {
            return Err("Vorhandener Installations-Marker weicht ab – nicht überschrieben.".into());
        }
    }
    // Frisch belegte Kontogültigkeit hebt eine zuvor gemerkte Sperre auf.
    plugin_set_revoked(&db, false)?;
    if let Ok(mut a) = audit.0.lock() {
        a.record("plugin_installation_key_registered", &format!("installation={installation_id}"));
    }
    Ok(())
}

/// Prüfen (kein Netzwerk, keine Ersterstellung): Key-Zustand + aktuelle DSG-Berechtigung + Katalog.
#[tauri::command]
fn plugin_status(db: tauri::State<DbState>) -> Result<serde_json::Value, String> {
    let installation_id = {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        dsg_installation_id_ensure(&conn)?
    };
    let marker = {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        setting_read_strict(&conn, &plugin_marker_key(&installation_id))?.unwrap_or_default()
    };
    let store = plugin_keystore_for(&installation_id)?;
    let key_state = match plugin_keystore::load_secret(&store) {
        Ok(_) => "present",
        Err(plugin_keystore::KeyError::Missing) if !marker.trim().is_empty() => "lost",
        Err(plugin_keystore::KeyError::Missing) => "absent",
        Err(plugin_keystore::KeyError::Invalid) => "invalid",
        Err(_) => "store_error",
    };
    let (view, _f) = dsg_view_and_features(&db)?;
    let catalog: Vec<serde_json::Value> = plugin_content::CONTENT_CATALOG
        .iter()
        .map(|e| {
            serde_json::json!({
                "plugin_id": e.plugin_id,
                "version": e.version,
                "required_feature": e.required_feature,
            })
        })
        .collect();
    Ok(serde_json::json!({
        "key_state": key_state,
        "dsg_entitled": view.entitled_now,
        "access_revoked": plugin_access_revoked(&db)?,
        "catalog": catalog,
    }))
}

/// Laden: Plugin aus internem Katalog, DSG-Bindung + exaktes require(feature), Bundle holen,
/// vollständig verifizieren (Pin/Lizenz/Installation/Feature/Zeit/Sealed-Box/AEAD/Hash),
/// Katalogtreue prüfen, nur reine Daten zurückgeben. Erzeugt nie einen Key.
#[tauri::command]
async fn plugin_load_content(
    db: tauri::State<'_, DbState>,
    audit: tauri::State<'_, AuditState>,
    air: tauri::State<'_, AirGapGuard>,
    base_url: String,
    plugin_id: String,
) -> Result<serde_json::Value, String> {
    if !plugin_loopback_enabled(&db)? {
        return Err("Content-Plugin-Transport nur im aktivierten Loopback-Testmodus.".into());
    }
    if plugin_access_revoked(&db)? {
        return Err("Plugin-Zugang gesperrt (Kontowiderruf) – bitte neu einrichten/verbinden.".into());
    }
    let entry = plugin_content::catalog_lookup(&plugin_id)
        .ok_or_else(|| "Unbekanntes Plugin (nicht im Katalog).".to_string())?;
    plugin_require_dsg(&db)?;
    let expected_license_id = plugin_license_id(&db);
    if expected_license_id.is_empty() {
        return Err("Keine Lizenz-ID in der Kontolizenz.".into());
    }
    require_feature(&db, entry.required_feature)?;
    let token = internal_credential("dsg-access-token")?
        .get_password()
        .map_err(|_| "Keine aktive Konto-Aktivierung (kein Zugangstoken).".to_string())?;
    let (installation_id, pin) = {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        (dsg_installation_id_ensure(&conn)?, dsg_pin(&conn))
    };
    let store = plugin_keystore_for(&installation_id)?;
    let secret = plugin_keystore::load_secret(&store).map_err(|e| e.message().to_string())?;
    let (air_gap, integrity_ok) = plugin_gap_integrity(&audit, &air)?;
    let body = plugin_transport::BundleBody {
        product_id: dsg_client::EXPECTED_PRODUCT_ID.into(),
        installation_id: installation_id.clone(),
        software_version: env!("CARGO_PKG_VERSION").into(),
        plugin_id: entry.plugin_id.into(),
        version: entry.version.into(),
    };
    let bundle = match plugin_transport::fetch_bundle(&base_url, token.trim(), &body, air_gap, integrity_ok)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            if e.is_account_revocation() {
                plugin_set_revoked(&db, true)?;
            }
            if let Ok(mut a) = audit.0.lock() {
                a.record("plugin_bundle_blocked", e.audit_tag());
            }
            return Err(e.message());
        }
    };
    // Nach await: beide Sicherheitswerte, Loopback, Installation, Lizenz-ID UND frische DSG-Bindung.
    plugin_post_await_guard(&db, &audit, &air, &installation_id, &expected_license_id)?;
    let now = gov_now_secs() as i64;
    let ctx = plugin_content::LoaderContext {
        pinned_ed25519_b64: &pin,
        installation_x25519_secret: &secret,
        expected_product_id: dsg_client::EXPECTED_PRODUCT_ID,
        expected_installation_id: &installation_id,
        now_unix: now,
    };
    let verified = plugin_content::verify_and_open(&bundle, &ctx).map_err(|e| {
        if let Ok(mut a) = audit.0.lock() {
            a.record("plugin_blocked", &format!("plugin={plugin_id}"));
        }
        e
    })?;
    if verified.plugin_id != entry.plugin_id
        || verified.required_feature != entry.required_feature
        || verified.version != entry.version
    {
        return Err("Bundle weicht vom Katalog ab (Plugin/Feature/Version).".into());
    }
    require_feature(&db, &verified.required_feature)?;
    if let Ok(mut a) = audit.0.lock() {
        a.record(
            "plugin_loaded",
            &format!("plugin={} v={} feature={}", verified.plugin_id, verified.version, verified.required_feature),
        );
    }
    Ok(verified.content)
}

// ===== AEGIS App-Kaufweg: geschützter Einstieg + serverseitiges Readiness-Signal (fail-closed) =====
// Die App öffnet nur den festen Backend-Einstieg für aegis-pro; OB der Knopf frei ist, entscheidet
// ein FRISCH abgefragtes serverseitiges Signal (GET /offer) — kein gespeicherter Schalter. Produktiv
// ist die Origin fest https://dsgsuisse.ch. Kein Payhip-Link, keine Secrets/WP-Session; eine
// Freischaltung erfolgt ausschließlich über den signierten Abrufweg `dsg_validate`.

/// Nur-Testschalter: Loopback-Basis statt fester Produktions-Origin (synthetische lokale Tests).
fn purchase_allow_loopback(db: &tauri::State<DbState>) -> Result<bool, String> {
    let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
    Ok(db::get_setting(&conn, "dsg.purchase_test_loopback").unwrap_or_default() == "1")
}

/// Protokolliert eine Kaufweg-Sperre und gibt den Grund zurück (für kurze Fehlerpfade).
fn purchase_audit_blocked(audit: &tauri::State<AuditState>, reason: String) -> String {
    if let Ok(mut a) = audit.0.lock() {
        a.record("purchase_entry_blocked", &reason);
    }
    reason
}

/// Verfügbarkeit des Kaufwegs: **frischer** Readiness-Abruf (kein gespeichertes true), fail-closed.
/// Öffnet nichts. Produktiv feste Origin; Loopback nur mit Testkonfiguration.
#[tauri::command]
async fn purchase_entry_status(
    db: tauri::State<'_, DbState>,
    air: tauri::State<'_, AirGapGuard>,
    base_url: Option<String>,
) -> Result<purchase::PurchaseEntryStatus, String> {
    let allow_loopback = purchase_allow_loopback(&db)?;
    let air_gap = air.0.lock().map_err(|_| "Air-Gap-Status nicht verfügbar.".to_string())?.is_enabled();
    let origin = match purchase::resolve_origin(allow_loopback, base_url.as_deref().unwrap_or("")) {
        Ok(o) => o,
        Err(e) => return Ok(purchase::PurchaseEntryStatus::blocked(e, air_gap)),
    };
    if air_gap {
        return Ok(purchase::PurchaseEntryStatus::blocked(
            "Air-Gap aktiv – externer Kaufweg gesperrt.",
            true,
        ));
    }
    let now = gov_now_secs() as i64;
    let status = match purchase::fetch_offer(&origin, air_gap).await {
        Ok(doc) => match purchase::evaluate_offer(&doc, now) {
            Ok(()) => purchase::PurchaseEntryStatus::ready(
                purchase::build_entry_url_from_origin(&origin),
                air_gap,
            ),
            Err(e) => purchase::PurchaseEntryStatus::blocked(e, air_gap),
        },
        Err(e) => purchase::PurchaseEntryStatus::blocked(e, air_gap),
    };
    Ok(status)
}

/// Öffnet den geschützten Kaufeinstieg im System-Browser — **nur**, wenn das frisch abgefragte
/// Readiness-Signal den Kauf freigibt. Fail-closed (Audit `purchase_entry_blocked`), kein
/// Shop-Fallback. GET erzeugt serverseitig keine Kaufreferenz; die Freischaltung erfolgt allein über
/// den signierten Lizenzabruf (`dsg_validate`). Keine URL aus der Antwort.
#[tauri::command]
async fn purchase_entry_open(
    db: tauri::State<'_, DbState>,
    audit: tauri::State<'_, AuditState>,
    air: tauri::State<'_, AirGapGuard>,
    base_url: Option<String>,
) -> Result<purchase::PurchaseEntryStatus, String> {
    let allow_loopback = purchase_allow_loopback(&db)?;
    let air_gap = air.0.lock().map_err(|_| "Air-Gap-Status nicht verfügbar.".to_string())?.is_enabled();

    let origin = match purchase::resolve_origin(allow_loopback, base_url.as_deref().unwrap_or("")) {
        Ok(o) => o,
        Err(e) => return Err(purchase_audit_blocked(&audit, e)),
    };
    if air_gap {
        return Err(purchase_audit_blocked(
            &audit,
            "Air-Gap aktiv – externer Kaufweg gesperrt.".to_string(),
        ));
    }
    let now = gov_now_secs() as i64;
    let doc = match purchase::fetch_offer(&origin, air_gap).await {
        Ok(d) => d,
        Err(e) => return Err(purchase_audit_blocked(&audit, e)),
    };
    if let Err(e) = purchase::evaluate_offer(&doc, now) {
        return Err(purchase_audit_blocked(&audit, e));
    }
    // Additive Abschlussprüfung: Air-Gap könnte WÄHREND der Netzabfrage eingeschaltet worden sein –
    // dann darf der Browser den Kaufweg nicht mehr öffnen (frischer Zustand direkt vor open::that).
    let air_gap_now = air
        .0
        .lock()
        .map_err(|_| "Air-Gap-Status nicht verfügbar.".to_string())?
        .is_enabled();
    if air_gap_now {
        return Err(purchase_audit_blocked(
            &audit,
            "Air-Gap aktiv – externer Kaufweg gesperrt.".to_string(),
        ));
    }
    let url = purchase::build_entry_url_from_origin(&origin);
    open::that(&url).map_err(|e| format!("Browser konnte nicht geöffnet werden: {e}"))?;
    if let Ok(mut a) = audit.0.lock() {
        // Nur Host protokollieren (keine Secrets; die URL trägt ohnehin nur action+product).
        let host = reqwest::Url::parse(&url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default();
        a.record(
            "purchase_entry_opened",
            &format!("backend={host} product={}", dsg_client::EXPECTED_PRODUCT_ID),
        );
    }
    Ok(purchase::PurchaseEntryStatus::ready(url, air_gap))
}

/// Aktivieren: Pairing-Token am Lab-Endpunkt einlösen → Envelope + access_token. Signatur gegen
/// gepinnten Schlüssel, Zeitanker, `evaluate_bound`; access_token sicher ablegen. Hält keine
/// Sperre über `await`.
#[tauri::command]
async fn dsg_activate(
    db: tauri::State<'_, DbState>,
    audit: tauri::State<'_, AuditState>,
    air: tauri::State<'_, AirGapGuard>,
    base_url: String,
    pairing_token: String,
) -> Result<dsg_license::DsgLicenseView, String> {
    if pairing_token.trim().is_empty() {
        return Err("Kein Pairing-Token angegeben.".into());
    }
    let (installation_id, pin, highwater) = {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        (
            dsg_installation_id_ensure(&conn)?,
            dsg_pin(&conn),
            db::get_setting(&conn, "dsg.time_highwater").unwrap_or_default(),
        )
    };
    let air_gap = air.0.lock().map_err(|_| "Air-Gap-Status nicht verfügbar.".to_string())?.is_enabled();
    let body = dsg_client::LicenseCallBody {
        product_id: dsg_client::EXPECTED_PRODUCT_ID.into(),
        installation_id: installation_id.clone(),
        software_version: env!("CARGO_PKG_VERSION").into(),
    };
    let url = format!("{}{}", dsg_client::api_base(&base_url), dsg_client::PATH_ACTIVATE);
    let resp = dsg_client::post_license_call(&url, pairing_token.trim(), &body, air_gap, true).await?;
    let system_now = dsg_client::unix_to_rfc3339(gov_now_secs() as i64);
    let applied = dsg_client::apply_envelope(
        &resp,
        &pin,
        dsg_client::EXPECTED_PRODUCT_ID,
        &installation_id,
        &system_now,
        &highwater,
    )?;
    if let Some(tok) = resp.access_token.as_deref() {
        if !tok.trim().is_empty() {
            internal_credential("dsg-access-token")?
                .set_password(tok)
                .map_err(|_| "Zugangstoken konnte nicht sicher gespeichert werden.".to_string())?;
        }
    }
    {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        db::set_setting(&conn, "dsg.time_highwater", &applied.time_highwater)?;
        let cache = serde_json::to_string(&resp.to_cache()).map_err(|e| e.to_string())?;
        db::set_setting(&conn, "dsg.envelope_cache", &cache)?;
    }
    if let Ok(mut a) = audit.0.lock() {
        a.record(
            "dsg_activate",
            &format!(
                "product={} installation={} entitled={}",
                applied.view.product_id, applied.view.installation_id, applied.view.entitled_now
            ),
        );
    }
    Ok(applied.view)
}

/// Onlineprüfung: gespeicherten access_token am Lab-Endpunkt neu bewerten (erneuert nur einen
/// noch gültigen Zugang). Erkennt Sperre/Refund und schreibt den Zeitanker fort.
#[tauri::command]
async fn dsg_validate(
    db: tauri::State<'_, DbState>,
    audit: tauri::State<'_, AuditState>,
    air: tauri::State<'_, AirGapGuard>,
    base_url: String,
) -> Result<dsg_license::DsgLicenseView, String> {
    let token = internal_credential("dsg-access-token")?
        .get_password()
        .map_err(|_| "Keine aktive Konto-Aktivierung (kein Zugangstoken).".to_string())?;
    let (installation_id, pin, highwater) = {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        (
            dsg_installation_id_ensure(&conn)?,
            dsg_pin(&conn),
            db::get_setting(&conn, "dsg.time_highwater").unwrap_or_default(),
        )
    };
    let air_gap = air.0.lock().map_err(|_| "Air-Gap-Status nicht verfügbar.".to_string())?.is_enabled();
    let body = dsg_client::LicenseCallBody {
        product_id: dsg_client::EXPECTED_PRODUCT_ID.into(),
        installation_id: installation_id.clone(),
        software_version: env!("CARGO_PKG_VERSION").into(),
    };
    let url = format!("{}{}", dsg_client::api_base(&base_url), dsg_client::PATH_VALIDATE);
    let resp = match dsg_client::post_license_call(&url, token.trim(), &body, air_gap, true).await {
        Ok(r) => r,
        Err(e) => {
            // 401/Refund: Zugang serverseitig gesperrt → alte gültige Anzeige NICHT fortschreiben.
            if e.contains("401") || e.contains("abgelehnt") {
                let _ = internal_credential("dsg-access-token")
                    .and_then(|c| c.delete_credential().map_err(|_| String::new()));
                if let Ok(conn) = db.0.lock() {
                    let _ = db::set_setting(&conn, "dsg.envelope_cache", "");
                }
                if let Ok(mut a) = audit.0.lock() {
                    a.record("dsg_validate", "Zugang serverseitig gesperrt – lokal invalidiert");
                }
                return Ok(dsg_empty_view("Zugang serverseitig gesperrt – bitte neu verbinden"));
            }
            return Err(e);
        }
    };
    let system_now = dsg_client::unix_to_rfc3339(gov_now_secs() as i64);
    let applied = dsg_client::apply_envelope(
        &resp,
        &pin,
        dsg_client::EXPECTED_PRODUCT_ID,
        &installation_id,
        &system_now,
        &highwater,
    )?;
    {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        db::set_setting(&conn, "dsg.time_highwater", &applied.time_highwater)?;
        let cache = serde_json::to_string(&resp.to_cache()).map_err(|e| e.to_string())?;
        db::set_setting(&conn, "dsg.envelope_cache", &cache)?;
    }
    if let Ok(mut a) = audit.0.lock() {
        a.record(
            "dsg_validate",
            &format!("installation={} entitled={}", applied.view.installation_id, applied.view.entitled_now),
        );
    }
    Ok(applied.view)
}

/// Deaktivieren: Installationsplatz am Lab-Endpunkt freigeben; lokal Zugangstoken + Status-Cache
/// löschen (zurück auf freien Kern). Audit-protokolliert.
#[tauri::command]
async fn dsg_deactivate(
    db: tauri::State<'_, DbState>,
    audit: tauri::State<'_, AuditState>,
    air: tauri::State<'_, AirGapGuard>,
    base_url: String,
) -> Result<dsg_license::DsgLicenseView, String> {
    let token = internal_credential("dsg-access-token")?
        .get_password()
        .map_err(|_| "Keine aktive Konto-Aktivierung (kein Zugangstoken).".to_string())?;
    let (installation_id, pin) = {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        (dsg_installation_id_ensure(&conn)?, dsg_pin(&conn))
    };
    let air_gap = air.0.lock().map_err(|_| "Air-Gap-Status nicht verfügbar.".to_string())?.is_enabled();
    let body = dsg_client::LicenseCallBody {
        product_id: dsg_client::EXPECTED_PRODUCT_ID.into(),
        installation_id: installation_id.clone(),
        software_version: env!("CARGO_PKG_VERSION").into(),
    };
    let url = format!("{}{}", dsg_client::api_base(&base_url), dsg_client::PATH_DEACTIVATE);
    let resp = dsg_client::post_license_call(&url, token.trim(), &body, air_gap, true).await?;
    // Server-Bestätigung NICHT ungeprüft übernehmen: Signatur + Produkt + Installation prüfen.
    let server_confirmed =
        dsg_client::verify_deactivation(&resp, &pin, dsg_client::EXPECTED_PRODUCT_ID, &installation_id);
    // Lokal immer entfernen (Token aus dem Secret-Store entfernen, Cache leeren).
    let _ = internal_credential("dsg-access-token").and_then(|e| {
        e.delete_credential().map_err(|_| "Zugangstoken konnte nicht entfernt werden.".to_string())
    });
    {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        db::set_setting(&conn, "dsg.envelope_cache", "")?;
    }
    let reason = if server_confirmed {
        "deaktiviert (server-signiert bestätigt)"
    } else {
        "deaktiviert (lokal entfernt; serverseitige Bestätigung nicht signaturgeprüft)"
    };
    if let Ok(mut a) = audit.0.lock() {
        a.record("dsg_deactivate", &format!("lokal entfernt; server_signiert_bestaetigt={server_confirmed}"));
    }
    Ok(dsg_empty_view(reason))
}

/// Pairing-Rückkanal + Aktivierung in einem Schritt: Loopback-Empfänger starten, WP-Pairing-Seite
/// im System-Browser öffnen (PKCE S256), Einmal-`code` entgegennehmen, gegen `pairing_token`
/// tauschen und aktivieren. Nur Loopback-Labor; kein Bearer im URL; hält keine Sperre über `await`.
#[tauri::command]
async fn dsg_pair_and_activate(
    db: tauri::State<'_, DbState>,
    audit: tauri::State<'_, AuditState>,
    air: tauri::State<'_, AirGapGuard>,
    base_url: Option<String>,
) -> Result<dsg_license::DsgLicenseView, String> {
    let origin = base_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| dsg_client::LAB_ORIGIN.to_string());
    let (installation_id, pin, highwater) = {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        (
            dsg_installation_id_ensure(&conn)?,
            dsg_pin(&conn),
            db::get_setting(&conn, "dsg.time_highwater").unwrap_or_default(),
        )
    };
    let air_gap = air.0.lock().map_err(|_| "Air-Gap-Status nicht verfügbar.".to_string())?.is_enabled();

    // 1) Loopback-Empfänger + PKCE + state.
    let (listener, redirect_uri) = dsg_client::bind_callback_listener()?;
    let (verifier, challenge) = dsg_client::pkce_pair()?;
    let state = dsg_client::random_state()?;
    let connect = dsg_client::build_connect_url(&origin, &redirect_uri, &state, &challenge)?;
    // 2) System-Browser öffnen (authentisierte WP-Sitzung + Nonce dort).
    open::that(&connect).map_err(|e| format!("Browser konnte nicht geöffnet werden: {e}"))?;
    // 3) Auf den Einmal-code warten (blockierend → spawn_blocking).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
    let (code, got_state) =
        tauri::async_runtime::spawn_blocking(move || dsg_client::wait_for_callback(&listener, deadline))
            .await
            .map_err(|e| e.to_string())??;
    if got_state != state {
        return Err("Pairing-Status (state) stimmt nicht überein – Abbruch.".into());
    }
    // 4) code → pairing_token (S256-gebunden, no-store).
    let pairing_token =
        dsg_client::exchange_pairing(&origin, &code, &verifier, &redirect_uri, air_gap, true).await?;
    // 5) Aktivieren (Signatur-Pin → Zeitanker → evaluate_bound).
    let url = format!("{}{}", dsg_client::api_base(&origin), dsg_client::PATH_ACTIVATE);
    let body = dsg_client::LicenseCallBody {
        product_id: dsg_client::EXPECTED_PRODUCT_ID.into(),
        installation_id: installation_id.clone(),
        software_version: env!("CARGO_PKG_VERSION").into(),
    };
    let resp = dsg_client::post_license_call(&url, pairing_token.trim(), &body, air_gap, true).await?;
    let system_now = dsg_client::unix_to_rfc3339(gov_now_secs() as i64);
    let applied = dsg_client::apply_envelope(
        &resp,
        &pin,
        dsg_client::EXPECTED_PRODUCT_ID,
        &installation_id,
        &system_now,
        &highwater,
    )?;
    if let Some(tok) = resp.access_token.as_deref() {
        if !tok.trim().is_empty() {
            internal_credential("dsg-access-token")?
                .set_password(tok)
                .map_err(|_| "Zugangstoken konnte nicht sicher gespeichert werden.".to_string())?;
        }
    }
    {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.".to_string())?;
        db::set_setting(&conn, "dsg.time_highwater", &applied.time_highwater)?;
        let cache = serde_json::to_string(&resp.to_cache()).map_err(|e| e.to_string())?;
        db::set_setting(&conn, "dsg.envelope_cache", &cache)?;
    }
    if let Ok(mut a) = audit.0.lock() {
        a.record(
            "dsg_activate",
            &format!(
                "pairing product={} installation={} entitled={}",
                applied.view.product_id, applied.view.installation_id, applied.view.entitled_now
            ),
        );
    }
    Ok(applied.view)
}

#[cfg(feature = "pro")]
const PROOF_ANCHOR_SCHEMA: &str = "aegis.proof.anchor/v1";

/// Proof-Anker-Bündel: ein signierter Report **plus** der Zustand der manipulationssicheren
/// Audit-Kette zum Signierzeitpunkt. Off-device abgelegt entlarvt es ein späteres Zurücksetzen
/// oder Umschreiben der Kette (und bindet den Beweis in die Append-only-Historie).
/// EHRLICH: bindet an die Append-only-Kette + lokale Zeit; eine *vertrauenswürdige* Zeit
/// (RFC 3161) bräuchte eine externe Zeitstempel-Instanz.
#[cfg(feature = "pro")]
#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct ProofAnchorBundle {
    schema: String,
    signed: governance::SignedReport,
    audit_anchor: AuditAnchor,
    anchored_at_unix: u64,
}

/// UI-Rückmeldung nach dem Verankern.
#[cfg(feature = "pro")]
#[derive(serde::Serialize)]
struct ProofAnchorInfo {
    public_key: String,
    audit_count: u64,
    audit_last_hash: String,
    anchored_at_unix: u64,
    saved_path: String,
}

/// UI-Rückmeldung nach dem Prüfen eines Anker-Bündels.
#[cfg(feature = "pro")]
#[derive(serde::Serialize)]
struct ProofAnchorVerify {
    proof: governance::VerifiedProof,
    anchored_at_unix: u64,
    audit_entries_at_anchor: u64,
    audit_entries_now: u64,
}

/// Governance-Report signieren UND in der Audit-Kette verankern; das Bündel (Report +
/// Signatur + Kettenanker) als JSON ablegen, damit es off-device gesichert werden kann.
#[cfg(feature = "pro")]
#[tauri::command]
fn governance_report_anchor(
    app: tauri::AppHandle,
    audit: tauri::State<AuditState>,
    air_gap: tauri::State<AirGapGuard>,
    db: tauri::State<DbState>,
) -> Result<ProofAnchorInfo, String> {
    if let Err(e) = require_feature(&db, "proof_ledger") {
        if let Ok(mut a) = audit.0.lock() {
            a.record("paid_action_denied", "governance_report_anchor: fehlendes Recht proof_ledger");
        }
        return Err(e);
    }
    let signals = collect_governance_signals(&app, &audit, &air_gap, &db);
    let report = governance::build_report(gov_now_secs(), env!("CARGO_PKG_VERSION"), &signals);
    let seed = proof_ledger_seed()?;
    let now = gov_now_secs();
    let signed = governance::sign_report(report, &seed, now);
    // Erst den Beweis in die Append-only-Kette schreiben (bindet ihn in die Historie) …
    {
        let mut a = audit.0.lock().map_err(|_| "Audit-Log nicht verfügbar.".to_string())?;
        let pk = signed.attestation.public_key.chars().take(16).collect::<String>();
        let sg = signed.attestation.signature.chars().take(16).collect::<String>();
        a.record(
            "governance_proof_anchor",
            &format!("hash={} pubkey={pk}… sig={sg}…", signed.report.content_sha256),
        );
    }
    // … dann den Kettenanker ziehen (enthält diesen Eintrag).
    let anchor = {
        let log = audit.0.lock().map_err(|_| "Audit-Log nicht verfügbar.".to_string())?;
        log.anchor()
    };
    let bundle = ProofAnchorBundle {
        schema: PROOF_ANCHOR_SCHEMA.into(),
        signed,
        audit_anchor: anchor.clone(),
        anchored_at_unix: now,
    };
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    fs::create_dir_all(&dir).map_err(|e| format!("Ordner konnte nicht erstellt werden: {e}"))?;
    let target = dir.join(format!("governance_proof_anchor_{now}.json"));
    let json = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
    fs::write(&target, json).map_err(|e| format!("Anker konnte nicht geschrieben werden: {e}"))?;
    Ok(ProofAnchorInfo {
        public_key: bundle.signed.attestation.public_key.clone(),
        audit_count: anchor.count,
        audit_last_hash: anchor.last_hash,
        anchored_at_unix: now,
        saved_path: target.to_string_lossy().to_string(),
    })
}

/// Ein Anker-Bündel prüfen: der signierte Report (Hash + Signatur) UND die Live-Audit-Kette
/// gegen den eingebetteten Anker (erkennt Kürzen/Zurücksetzen/Umschreiben seit dem Verankern).
#[cfg(feature = "pro")]
#[tauri::command]
fn governance_anchor_verify(
    audit: tauri::State<AuditState>,
    json: String,
) -> Result<ProofAnchorVerify, String> {
    let bundle: ProofAnchorBundle =
        serde_json::from_str(&json).map_err(|e| format!("Anker-Bündel nicht lesbar: {e}"))?;
    let signed_json = serde_json::to_string(&bundle.signed).map_err(|e| e.to_string())?;
    let proof = governance::verify_signed(&signed_json)?;
    let entries_now = {
        let log = audit.0.lock().map_err(|_| "Audit-Log nicht verfügbar.".to_string())?;
        log.verify_against(&bundle.audit_anchor)?
    };
    Ok(ProofAnchorVerify {
        proof,
        anchored_at_unix: bundle.anchored_at_unix,
        audit_entries_at_anchor: bundle.audit_anchor.count,
        audit_entries_now: entries_now,
    })
}

/// VS-NfD-Baseline-Selbstprüfung: technischer Schutzzustand + organisatorische Pflichten.
/// Ehrlich: keine VS-Zulassung, nur der technische Baustein des VS-NfD-Pakets.
#[cfg(feature = "defense")]
#[tauri::command]
fn vsnfd_readiness(
    app: tauri::AppHandle,
    audit: tauri::State<AuditState>,
    air_gap: tauri::State<AirGapGuard>,
    db: tauri::State<DbState>,
) -> Result<vsnfd::Readiness, String> {
    let signals = collect_governance_signals(&app, &audit, &air_gap, &db);
    Ok(vsnfd::evaluate(&signals))
}

/// VS-NfD-Modus in einem Schritt aktivieren: Air-Gap an + Routing eingestufter Inhalte auf
/// „nur dieser Rechner". Beides ist die sichere (strengere) Richtung und reversibel; die
/// Änderung wird protokolliert. Gibt die frische Baseline zurück.
#[cfg(feature = "defense")]
#[tauri::command]
fn vsnfd_mode_enable(
    app: tauri::AppHandle,
    audit: tauri::State<AuditState>,
    air_gap: tauri::State<AirGapGuard>,
    db: tauri::State<DbState>,
) -> Result<vsnfd::Readiness, String> {
    if let Err(e) = require_feature(&db, "vsnfd_mode") {
        if let Ok(mut a) = audit.0.lock() {
            a.record("paid_action_denied", "vsnfd_mode_enable: fehlendes Recht vsnfd_mode");
        }
        return Err(e);
    }
    {
        let mut g = air_gap.0.lock().map_err(|_| "Air-Gap-Status nicht verfügbar.")?;
        g.set(true)?;
    }
    {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.")?;
        db::set_setting(&conn, "classif.restricted_max", "bundled")?;
    }
    if let Ok(mut a) = audit.0.lock() {
        a.record("vsnfd_mode_enable", "air_gap=true restricted_max=bundled");
    }
    let signals = collect_governance_signals(&app, &audit, &air_gap, &db);
    Ok(vsnfd::evaluate(&signals))
}

/// Air-Gap-Profil setzen; die Änderung wird im Audit-Log protokolliert.
#[tauri::command]
fn air_gap_set(
    state: tauri::State<AirGapGuard>,
    audit: tauri::State<AuditState>,
    enabled: bool,
) -> Result<AirGapStatus, String> {
    let saved = {
        let mut g = state.0.lock().map_err(|_| "Air-Gap-Status nicht verfügbar.")?;
        g.set(enabled)?
    };
    if let Ok(mut a) = audit.0.lock() {
        a.record("air_gap_set", &format!("enabled={saved}"));
    }
    Ok(AirGapStatus { enabled: saved })
}

// ===== D2 Benutzer-Authentisierung + Rollen (RBAC) =====

#[derive(Serialize)]
struct AuthStatus {
    bootstrapped: bool,
    user_count: usize,
}

#[derive(Serialize)]
struct SessionInfo {
    username: String,
    role: auth::Role,
}

#[derive(Serialize)]
struct UserInfo {
    username: String,
    role: auth::Role,
}

/// Erststatus: existiert schon ein Konto? (Wenn nicht, ist der erste Nutzer Admin.)
#[tauri::command]
fn auth_status(state: tauri::State<AuthGuard>) -> Result<AuthStatus, String> {
    let users = state.users.lock().map_err(|_| "Benutzerspeicher nicht verfügbar.")?;
    Ok(AuthStatus { bootstrapped: !users.is_empty(), user_count: users.list().len() })
}

/// Konto anlegen. Erstes Konto (Bootstrap) ohne Token und wird Admin; danach ist
/// ein Admin-Token (ManageUsers) nötig.
#[tauri::command]
fn auth_create_user(
    state: tauri::State<AuthGuard>,
    audit: tauri::State<AuditState>,
    token: Option<String>,
    username: String,
    password: String,
    role: String,
) -> Result<(), String> {
    let r = auth::Role::from_str(&role).ok_or("Unbekannte Rolle.")?;
    {
        let mut users = state.users.lock().map_err(|_| "Benutzerspeicher nicht verfügbar.")?;
        if !users.is_empty() {
            let tok = token.clone().ok_or("Anmeldung als Admin erforderlich.")?;
            let mut sessions = state.sessions.lock().map_err(|_| "Sitzungen nicht verfügbar.")?;
            sessions.authorize(&tok, auth::Permission::ManageUsers)?;
        }
        users.create_user(&username, &password, r)?;
    }
    if let Ok(mut a) = audit.0.lock() {
        a.record("auth_user_create", &format!("user={} role={}", username.trim().to_lowercase(), r.as_str()));
    }
    Ok(())
}

/// Anmelden: bei Erfolg Sitzungs-Token; Erfolg und Fehlschlag werden protokolliert
/// (ohne Passwort).
#[tauri::command]
fn auth_login(
    state: tauri::State<AuthGuard>,
    audit: tauri::State<AuditState>,
    username: String,
    password: String,
) -> Result<String, String> {
    let role = {
        let users = state.users.lock().map_err(|_| "Benutzerspeicher nicht verfügbar.")?;
        users.authenticate(&username, &password)
    };
    match role {
        Some(r) => {
            let token = {
                let mut sessions = state.sessions.lock().map_err(|_| "Sitzungen nicht verfügbar.")?;
                sessions.start(&username.trim().to_lowercase(), r)?
            };
            if let Ok(mut a) = audit.0.lock() {
                a.record("auth_login", &format!("user={} role={}", username.trim().to_lowercase(), r.as_str()));
            }
            Ok(token)
        }
        None => {
            if let Ok(mut a) = audit.0.lock() {
                a.record("auth_login_failed", &format!("user={}", username.trim().to_lowercase()));
            }
            Err("Benutzername oder Passwort ist falsch.".into())
        }
    }
}

/// Abmelden (Sitzung beenden).
#[tauri::command]
fn auth_logout(state: tauri::State<AuthGuard>, token: String) -> Result<(), String> {
    let mut sessions = state.sessions.lock().map_err(|_| "Sitzungen nicht verfügbar.")?;
    sessions.end(&token);
    Ok(())
}

/// Aktuelle Sitzung (wer bin ich, welche Rolle).
#[tauri::command]
fn auth_whoami(state: tauri::State<AuthGuard>, token: String) -> Result<SessionInfo, String> {
    let mut sessions = state.sessions.lock().map_err(|_| "Sitzungen nicht verfügbar.")?;
    let s = sessions.get(&token).ok_or("Keine gültige Sitzung.")?;
    Ok(SessionInfo { username: s.username, role: s.role })
}

/// Benutzerliste (nur mit ManageUsers-Befugnis).
#[tauri::command]
fn auth_list_users(state: tauri::State<AuthGuard>, token: String) -> Result<Vec<UserInfo>, String> {
    {
        let mut sessions = state.sessions.lock().map_err(|_| "Sitzungen nicht verfügbar.")?;
        sessions.authorize(&token, auth::Permission::ManageUsers)?;
    }
    let users = state.users.lock().map_err(|_| "Benutzerspeicher nicht verfügbar.")?;
    Ok(users.list().into_iter().map(|(username, role)| UserInfo { username, role }).collect())
}

/// Rolle ändern (nur Admin/ManageUsers).
#[tauri::command]
fn auth_set_role(
    state: tauri::State<AuthGuard>,
    audit: tauri::State<AuditState>,
    token: String,
    username: String,
    role: String,
) -> Result<(), String> {
    let r = auth::Role::from_str(&role).ok_or("Unbekannte Rolle.")?;
    {
        let mut sessions = state.sessions.lock().map_err(|_| "Sitzungen nicht verfügbar.")?;
        sessions.authorize(&token, auth::Permission::ManageUsers)?;
    }
    state.users.lock().map_err(|_| "Benutzerspeicher nicht verfügbar.")?.set_role(&username, r)?;
    if let Ok(mut a) = audit.0.lock() {
        a.record("auth_role_change", &format!("user={} role={}", username.trim().to_lowercase(), r.as_str()));
    }
    Ok(())
}

/// Konto löschen (nur Admin/ManageUsers; letzter Admin geschützt).
#[tauri::command]
fn auth_delete_user(
    state: tauri::State<AuthGuard>,
    audit: tauri::State<AuditState>,
    token: String,
    username: String,
) -> Result<(), String> {
    {
        let mut sessions = state.sessions.lock().map_err(|_| "Sitzungen nicht verfügbar.")?;
        sessions.authorize(&token, auth::Permission::ManageUsers)?;
    }
    state.users.lock().map_err(|_| "Benutzerspeicher nicht verfügbar.")?.delete_user(&username)?;
    if let Ok(mut a) = audit.0.lock() {
        a.record("auth_user_delete", &format!("user={}", username.trim().to_lowercase()));
    }
    Ok(())
}

/// Eigenes Passwort ändern (Sitzung nötig; altes Passwort wird geprüft).
#[tauri::command]
fn auth_change_password(
    state: tauri::State<AuthGuard>,
    audit: tauri::State<AuditState>,
    token: String,
    old_password: String,
    new_password: String,
) -> Result<(), String> {
    let username = {
        let mut sessions = state.sessions.lock().map_err(|_| "Sitzungen nicht verfügbar.")?;
        sessions.get(&token).ok_or("Keine gültige Sitzung.")?.username
    };
    state
        .users
        .lock()
        .map_err(|_| "Benutzerspeicher nicht verfügbar.")?
        .change_password(&username, &old_password, &new_password)?;
    if let Ok(mut a) = audit.0.lock() {
        a.record("auth_password_change", &format!("user={username}"));
    }
    Ok(())
}

// ===== Zentrale DB: Pfade/Ablageorte, Gedächtnis, Einstellungen =====

/// Baut die geräteabhängige Platzhalter-Zuordnung aus den Systemordnern dieses Rechners.
fn places_for(app: &tauri::AppHandle) -> paths::Places {
    let p = app.path();
    paths::Places::new()
        .with("DATA", p.app_data_dir().ok())
        .with("HOME", p.home_dir().ok())
        .with("DOCUMENTS", p.document_dir().ok())
        .with("DOWNLOADS", p.download_dir().ok())
        .with("DESKTOP", p.desktop_dir().ok())
}

/// Liste der benannten Orte (Wissensbasen/Ablage/Sonstiges) mit aufgelöstem Pfad und
/// „existiert?"-Anzeige. Portable Platzhalter (`{DOCUMENTS}` …) werden hier aufgelöst.
#[tauri::command]
fn locations_list(app: tauri::AppHandle, db: tauri::State<DbState>) -> Result<Vec<db::Location>, String> {
    let places = places_for(&app);
    let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.")?;
    Ok(db::locations_list(&conn, &places))
}

/// Einen Ort anlegen (kind: wissensbasis|ablage|sonstiges). Ein absoluter Pfad wird auf
/// den passenden portablen Platzhalter zurückgeführt, damit der Ort geräteübergreifend gilt.
#[tauri::command]
fn location_add(app: tauri::AppHandle, db: tauri::State<DbState>, kind: String, label: String, path: String) -> Result<i64, String> {
    let stored = places_for(&app).collapse(path.trim());
    let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.")?;
    db::location_add(&conn, &kind, &label, &stored)
}

/// Ein bekannter Platzhalter mit seinem echten Zielordner auf diesem Gerät.
#[derive(Serialize)]
struct Placeholder {
    token: String,
    dir: String,
}

/// Verfügbare portable Platzhalter + die vorgeschlagene Standard-Ablage (für die Oberfläche).
#[derive(Serialize)]
struct PathsInfo {
    placeholders: Vec<Placeholder>,
    /// Vorschlag für neue Orte: die App-eigene Ablage, immer vorhanden.
    default_storage: String,
}

/// Portable Platzhalter dieses Geräts auflisten (für „Wissen & Pfade").
#[tauri::command]
fn paths_placeholders(app: tauri::AppHandle) -> PathsInfo {
    let placeholders = places_for(&app)
        .known()
        .into_iter()
        .map(|(token, dir)| Placeholder { token, dir })
        .collect();
    PathsInfo { placeholders, default_storage: "{DATA}".into() }
}

/// Einen Ort löschen.
#[tauri::command]
fn location_delete(db: tauri::State<DbState>, id: i64) -> Result<(), String> {
    let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.")?;
    db::location_delete(&conn, id)
}

/// Gedächtnis-Einträge (neueste zuerst).
#[tauri::command]
fn memory_list(db: tauri::State<DbState>, limit: Option<i64>) -> Result<Vec<db::MemoryEntry>, String> {
    let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.")?;
    Ok(db::memory_list(&conn, limit.unwrap_or(200)))
}

/// Gedächtnis-Eintrag anlegen.
#[tauri::command]
fn memory_add(db: tauri::State<DbState>, kind: String, label: String, content: String) -> Result<i64, String> {
    let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.")?;
    db::memory_add(&conn, &kind, &label, &content)
}

/// Gedächtnis-Eintrag löschen.
#[tauri::command]
fn memory_delete(db: tauri::State<DbState>, id: i64) -> Result<(), String> {
    let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.")?;
    db::memory_delete(&conn, id)
}

/// Eine Einstellung lesen (z. B. den Ollama-Endpunkt).
#[tauri::command]
fn setting_get(db: tauri::State<DbState>, key: String) -> Result<Option<String>, String> {
    let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.")?;
    Ok(db::get_setting(&conn, &key))
}

/// Eine Einstellung setzen.
#[tauri::command]
fn setting_set(db: tauri::State<DbState>, key: String, value: String) -> Result<(), String> {
    let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.")?;
    db::set_setting(&conn, &key, &value)
}

// ===== SSO (OpenID Connect) – Schritt 1: Konfiguration + Freigabe-Richtlinie =====

/// Kurzstatus für Oberfläche/Anmeldung: ist SSO aktiv und vollständig konfiguriert?
#[derive(serde::Serialize)]
struct SsoStatus {
    enabled: bool,
    ready: bool,
    issuer: String,
}

/// SSO-Konfiguration lesen (nur Admin-Oberfläche; enthält keine Geheimnisse – öffentlicher Client).
#[tauri::command]
fn sso_config_get(db: tauri::State<DbState>) -> Result<sso::SsoConfig, String> {
    let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.")?;
    Ok(sso::SsoConfig::load(&conn))
}

/// SSO-Konfiguration speichern. „enabled" greift nur, wenn Issuer, Client-ID und mindestens
/// eine erlaubte Domäne gesetzt sind (fail-closed).
#[tauri::command]
fn sso_config_set(
    db: tauri::State<DbState>,
    audit: tauri::State<AuditState>,
    config: sso::SsoConfig,
) -> Result<sso::SsoConfig, String> {
    let saved = {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.")?;
        config.save(&conn)?;
        sso::SsoConfig::load(&conn)
    };
    if let Ok(mut a) = audit.0.lock() {
        a.record("sso_config_set", &format!("enabled={} issuer={}", saved.enabled, saved.issuer));
    }
    Ok(saved)
}

/// Status für die Anmeldemaske: nur wenn aktiv + vollständig, wird SSO angeboten.
#[tauri::command]
fn sso_status(db: tauri::State<DbState>) -> Result<SsoStatus, String> {
    let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.")?;
    let c = sso::SsoConfig::load(&conn);
    Ok(SsoStatus { enabled: c.enabled, ready: c.is_ready(), issuer: c.issuer })
}

/// Interaktive SSO-Anmeldung (OIDC, Browser + PKCE). Öffnet den System-Browser, prüft das
/// ID-Token streng, setzt die Freigabe-Richtlinie durch (erlaubte Domäne) und legt bei Bedarf
/// ein lokales Konto mit der Standardrolle an. Gibt wie `auth_login` ein Sitzungs-Token zurück.
/// Hält bewusst keine Sperre über `await`, damit das Kommando Send bleibt.
#[tauri::command]
async fn sso_login_start(
    state: tauri::State<'_, AuthGuard>,
    db: tauri::State<'_, DbState>,
    audit: tauri::State<'_, AuditState>,
    air: tauri::State<'_, AirGapGuard>,
) -> Result<String, String> {
    // Air-Gap: SSO braucht Internet – im abgeschotteten Betrieb nur lokale Anmeldung.
    {
        let g = air.0.lock().map_err(|_| "Air-Gap-Status nicht verfügbar.")?;
        if g.is_enabled() {
            return Err("Air-Gap ist aktiv – SSO benötigt Internet. Bitte lokal anmelden.".into());
        }
    }
    // Konfiguration lesen und Sperre sofort wieder freigeben.
    let cfg = {
        let conn = db.0.lock().map_err(|_| "Datenbank nicht verfügbar.")?;
        sso::SsoConfig::load(&conn)
    };
    if !cfg.enabled || !cfg.is_ready() {
        return Err("SSO ist nicht aktiv oder unvollständig konfiguriert.".into());
    }

    // Interaktiver OIDC-Login (Browser, PKCE, strenge Token-Prüfung).
    let (claims, _refresh) = sso::interactive_login(&cfg).await?;
    let email = sso::identity_email(&claims)
        .ok_or("Im Anbieter-Token ist keine E-Mail/Kennung enthalten.")?;
    if !sso::is_allowed(&email, &cfg.allowed_domains) {
        if let Ok(mut a) = audit.0.lock() {
            a.record(
                "sso_login_denied",
                &format!("domain={}", sso::email_domain(&email).unwrap_or_default()),
            );
        }
        return Err("Diese Kennung ist für SSO nicht freigegeben.".into());
    }

    let username = sso::username_from_email(&email);
    let role = cfg.role();
    let token = {
        let mut users = state.users.lock().map_err(|_| "Benutzerspeicher nicht verfügbar.")?;
        users.ensure_external(&username, role)?;
        // Effektive Rolle ist die des (ggf. schon vorhandenen) Kontos.
        let mut sessions = state.sessions.lock().map_err(|_| "Sitzungen nicht verfügbar.")?;
        sessions.start(&username, role)?
    };
    if let Ok(mut a) = audit.0.lock() {
        a.record("sso_login", &format!("user={} role={}", username, role.as_str()));
    }
    Ok(token)
}

// ===== D7 SIEM-Export + Alarme =====

/// Audit-Log als CEF (für SIEM) exportieren. Pro-Funktion (feature = "pro").
#[cfg(feature = "pro")]
#[tauri::command]
fn egress_audit_export_siem(audit: tauri::State<AuditState>, limit: Option<usize>) -> Result<String, String> {
    let log = audit.0.lock().map_err(|_| "Audit-Log nicht verfügbar.")?;
    let entries = log.tail(limit.unwrap_or(usize::MAX));
    Ok(siem::export_cef(&entries, env!("CARGO_PKG_VERSION")))
}

/// Nur die sicherheitskritischen Alarm-Ereignisse (Gate-Blockaden, Rate-Limit,
/// Integritätsbruch) aus dem Audit-Log. Pro-Funktion (feature = "pro").
#[cfg(feature = "pro")]
#[tauri::command]
fn egress_audit_alarms(audit: tauri::State<AuditState>, limit: Option<usize>) -> Result<Vec<AuditEntry>, String> {
    let log = audit.0.lock().map_err(|_| "Audit-Log nicht verfügbar.")?;
    let entries = log.tail(limit.unwrap_or(usize::MAX));
    Ok(siem::alarms(&entries))
}

// ===== D4 Verschlüsselter Ablagespeicher (At-rest) =====

#[derive(Serialize)]
struct AtRestStatus {
    key_present: bool,
    entries: usize,
}

/// Status des At-rest-Speichers (ist ein Schlüssel vorhanden, wie viele Einträge).
#[tauri::command]
fn secure_status(app: tauri::AppHandle) -> Result<AtRestStatus, String> {
    let key_present = internal_credential("at-rest-dek").and_then(|e| {
        match e.get_password() {
            Ok(_) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(_) => Err("Keyring nicht lesbar.".to_string()),
        }
    })?;
    let entries = secure_store(&app).map(|s| s.list().len()).unwrap_or(0);
    Ok(AtRestStatus { key_present, entries })
}

/// Vertraulichen Eintrag verschlüsselt ablegen.
#[tauri::command]
fn secure_put(
    app: tauri::AppHandle,
    audit: tauri::State<'_, AuditState>,
    name: String,
    content: String,
) -> Result<(), String> {
    secure_store(&app)?.put(&name, content.as_bytes())?;
    if let Ok(mut a) = audit.0.lock() {
        a.record("secure_store_put", &format!("name={}", name.trim()));
    }
    Ok(())
}

/// Vertraulichen Eintrag entschlüsselt lesen.
#[tauri::command]
fn secure_get(app: tauri::AppHandle, name: String) -> Result<String, String> {
    let bytes = secure_store(&app)?.get(&name)?;
    String::from_utf8(bytes).map_err(|_| "Eintrag ist kein Text.".into())
}

/// Namen aller verschlüsselten Einträge.
#[tauri::command]
fn secure_list(app: tauri::AppHandle) -> Result<Vec<String>, String> {
    Ok(secure_store(&app)?.list())
}

/// Vertraulichen Eintrag löschen.
#[tauri::command]
fn secure_delete(
    app: tauri::AppHandle,
    audit: tauri::State<'_, AuditState>,
    name: String,
) -> Result<(), String> {
    secure_store(&app)?.delete(&name)?;
    if let Ok(mut a) = audit.0.lock() {
        a.record("secure_store_delete", &format!("name={}", name.trim()));
    }
    Ok(())
}

/// Resolve the bundled Ollama executable: an explicit dev directory, then the
/// packaged resource, then next to the installed app binary.
fn resolve_ollama_executable(app: &tauri::App) -> PathBuf {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(dev) = std::env::var_os("OLLAMA_SIDECAR_DIR") {
        candidates.push(PathBuf::from(dev).join("ollama.exe"));
    }
    if let Ok(resource_dir) = app.path().resource_dir() {
        candidates.push(resource_dir.join("ollama").join("ollama.exe"));
    }
    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(parent) = current_exe.parent() {
            candidates.push(parent.join("ollama").join("ollama.exe"));
        }
    }
    candidates
        .into_iter()
        .find(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from("ollama/ollama.exe"))
}

#[tauri::command]
fn ollama_runtime_status(ollama: tauri::State<'_, OllamaState>) -> ollama_supervisor::OllamaStatus {
    match ollama.0.lock() {
        Ok(supervisor) => supervisor.status(),
        Err(_) => ollama_supervisor::OllamaStatus {
            available: ollama_supervisor::health_ok(),
            running: ollama_supervisor::health_ok(),
            endpoint: None,
            model: None,
            message: Some("Ollama-Status ist nicht verfügbar.".into()),
        },
    }
}

#[tauri::command]
fn ollama_start(
    ollama: tauri::State<'_, OllamaState>,
) -> Result<ollama_supervisor::OllamaStatus, String> {
    let mut supervisor = ollama
        .0
        .lock()
        .map_err(|_| "Ollama-Status ist nicht verfügbar.".to_string())?;
    supervisor.ensure_ready()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(DeveloperApprovalState::default())
        .manage(EgressApprovalState::default())
        .manage(EgressRateLimitState::default())
        .manage(agent_service::AgentServiceState::default())
        .plugin(tauri_plugin_store::Builder::new().build())
        .plugin(tauri_plugin_sql::Builder::default().build())
        .setup(|app| {
            // Nutzungsbuch und Budget mit dem App-Datenpfad laden (überleben den Neustart).
            let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
            let _ = std::fs::create_dir_all(&dir);
            app.manage(EgressUsageState(std::sync::Mutex::new(UsageBook::load(
                dir.join("egress_usage.json"),
            ))));
            app.manage(EgressBudgetState(std::sync::Mutex::new(BudgetBook::load(
                dir.join("egress_budget.json"),
            ))));
            // Audit-Log laden und beim Start die Integrität selbst prüfen; ein Befund
            // wird im Log protokolliert (kontinuierliche Überwachung). Der Start wird
            // dadurch nicht blockiert.
            let mut audit_log = AuditLog::load(dir.join("egress_audit.jsonl"));
            if let Err(e) = audit_log.self_check() {
                eprintln!("Audit-Selbstprüfung beim Start fehlgeschlagen: {}", e);
            }
            app.manage(AuditState(std::sync::Mutex::new(audit_log)));
            // D8 Air-Gap-Profil (persistent, global erzwungen) und D2 Benutzer/Rollen laden.
            app.manage(AirGapGuard(std::sync::Mutex::new(air_gap::AirGapState::load(
                dir.join("air_gap.json"),
            ))));
            // Benutzer/Rollen liegen jetzt in der zentralen SQLite-DB (aegis.db).
            // Ein vorhandenes altes users.json wird einmalig importiert.
            app.manage(AuthGuard {
                users: std::sync::Mutex::new(auth::UserStore::load_migrating(
                    dir.join("aegis.db"),
                    Some(dir.join("users.json")),
                )),
                sessions: std::sync::Mutex::new(auth::SessionManager::new(8 * 3600)),
            });
            // Zentrale DB-Verbindung für Pfade/Ablageorte, Gedächtnis und Einstellungen.
            app.manage(DbState(std::sync::Mutex::new(db::open(&dir.join("aegis.db")))));
            // Gebündelte, offline Ollama-Laufzeit: Pfade auflösen, verwalten und im
            // Hintergrund starten, damit das Fenster sofort erscheint.
            let ollama_executable = resolve_ollama_executable(app);
            let seed_models = app
                .path()
                .resource_dir()
                .ok()
                .map(|root| root.join("ollama-models"))
                .filter(|path| path.is_dir());
            app.manage(OllamaState(std::sync::Mutex::new(
                ollama_supervisor::OllamaSupervisor::new(ollama_supervisor::OllamaConfig {
                    executable: ollama_executable,
                    models_dir: std::env::var_os("OLLAMA_MODELS_DIR")
                        .map(PathBuf::from)
                        .unwrap_or_else(|| dir.join("ollama").join("models")),
                    seed_models,
                    model: ollama_supervisor::DEFAULT_MODEL.into(),
                    start_timeout_ms: 90_000,
                }),
            )));
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                let state = handle.state::<OllamaState>();
                let locked = state.0.lock();
                if let Ok(mut supervisor) = locked {
                    let _ = supervisor.ensure_ready();
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![developer_status, provider_status, save_provider_key, delete_provider_key, pick_workspace, list_projects, save_project, delete_project, workspace_status, run_developer_action, plan_developer_action, execute_developer_action, ollama_models, ollama_active_endpoint, ollama_runtime_status, ollama_start, egress_preview, egress_send, egress_usage, egress_get_budget, egress_set_budget, egress_audit_tail, egress_audit_verify, egress_audit_export_anchor, egress_audit_verify_external, egress_audit_export, egress_audit_verify_export, egress_audit_self_check, get_classification_markings, set_classification_markings, classification_policy_get, classification_policy_set, #[cfg(feature = "pro")] governance_report, #[cfg(feature = "pro")] governance_report_export, #[cfg(feature = "pro")] governance_report_verify, #[cfg(feature = "pro")] governance_report_sign, #[cfg(feature = "pro")] governance_proof_verify, #[cfg(feature = "pro")] governance_public_key, #[cfg(feature = "pro")] governance_report_anchor, #[cfg(feature = "pro")] governance_anchor_verify, license_status, license_activate, license_clear, entitlements, purchase_entry_status, purchase_entry_open, dsg_installation_id, dsg_status, dsg_activate, dsg_pair_and_activate, dsg_validate, dsg_deactivate, #[cfg(feature = "defense")] vsnfd_readiness, #[cfg(feature = "defense")] vsnfd_mode_enable, air_gap_get, air_gap_set, auth_status, auth_create_user, auth_login, auth_logout, auth_whoami, auth_list_users, auth_set_role, auth_delete_user, auth_change_password, #[cfg(feature = "pro")] egress_audit_export_siem, #[cfg(feature = "pro")] egress_audit_alarms, secure_status, secure_put, secure_get, secure_list, secure_delete, locations_list, location_add, location_delete, paths_placeholders, memory_list, memory_add, memory_delete, setting_get, setting_set, sso_config_get, sso_config_set, sso_status, sso_login_start, agent_service::agent_status, agent_service::agent_runs, agent_service::create_agent_plan, agent_service::approve_agent_plan, agent_service::prepare_agent_promotion, agent_service::approve_agent_promotion, agent_service::cancel_agent_run, plugin_setup_installation_key, plugin_status, plugin_load_content])
        .run(tauri::generate_context!()).expect("error while running Daniels AI Workshop");
}

#[cfg(test)]
mod plugin_marker_strict_tests {
    use super::{setting_read_strict, setting_write_strict};

    fn conn_with_settings() -> rusqlite::Connection {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);")
            .unwrap();
        conn
    }

    #[test]
    fn strict_reader_writer_roundtrip() {
        let conn = conn_with_settings();
        // Unbekannter Schlüssel => Ok(None), NICHT „kein Widerruf" per verschlucktem Fehler.
        assert_eq!(setting_read_strict(&conn, "dsg.plugin_access_revoked").unwrap(), None);
        setting_write_strict(&conn, "dsg.plugin_access_revoked", "1").unwrap();
        assert_eq!(
            setting_read_strict(&conn, "dsg.plugin_access_revoked").unwrap().as_deref(),
            Some("1")
        );
        setting_write_strict(&conn, "dsg.plugin_access_revoked", "0").unwrap();
        assert_eq!(
            setting_read_strict(&conn, "dsg.plugin_access_revoked").unwrap().as_deref(),
            Some("0")
        );
    }

    #[test]
    fn strict_reader_propagates_db_error() {
        // Fehlende Tabelle => Lesefehler MUSS propagiert werden (nicht Ok(None) ⇒ nicht „kein Widerruf").
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        assert!(setting_read_strict(&conn, "dsg.plugin_access_revoked").is_err());
    }

    #[test]
    fn strict_writer_propagates_db_error() {
        // Fehlende Tabelle => Schreibfehler MUSS propagiert werden (nicht still ignoriert).
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        assert!(setting_write_strict(&conn, "dsg.plugin_access_revoked", "1").is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn provider_allowlist_rejects_unknown_services() { assert!(credential("unknown").is_err()); }

    #[test]
    fn generated_ids_are_backend_generated_and_unique() {
        let first = generated_id("project");
        let second = generated_id("project");
        assert!(first.starts_with("project-"));
        assert_ne!(first, second);
    }

    #[test]
    fn filesystem_root_is_not_an_allowed_workspace() {
        let root = if cfg!(windows) { r"C:\" } else { "/" };
        assert!(canonical_workspace(root).is_err());
    }

    fn chat_req(provider: &str) -> EgressChatRequest {
        EgressChatRequest {
            provider: provider.into(),
            model: None,
            messages: vec![ChatMessage { role: "user".into(), content: "hallo".into() }],
            only_local: false,
            testmode: false,
            cost_ok: false,
        }
    }

    // Regression: Nach dem Entfernen des ungeprüften `ai_chat` ist `egress_request`
    // (und damit das Gate) der einzige Weg zu einem Provider-Aufruf. Hier wird fixiert,
    // dass nur die drei freigegebenen Provider durchkommen, „auto"/unbekannt abgewiesen
    // werden und lokal/Cloud korrekt eingestuft wird (Cloud ⇒ Gate-Sperren greifen).
    #[test]
    fn egress_request_only_accepts_allowlisted_providers() {
        assert!(egress_request(&chat_req("auto")).is_err(), "auto darf keinen Versand auslösen");
        assert!(egress_request(&chat_req("evil")).is_err());
        assert!(egress_request(&chat_req("")).is_err());
        let (local, _) = egress_request(&chat_req("ollama")).expect("ollama ist freigegeben");
        assert!(local.local, "Ollama muss als lokal gelten");
        let (openai, _) = egress_request(&chat_req("openai")).expect("openai ist freigegeben");
        assert!(!openai.local, "OpenAI muss als Cloud gelten (Gate-Sperren greifen)");
        let (anthropic, _) = egress_request(&chat_req("anthropic")).expect("anthropic ist freigegeben");
        assert!(!anthropic.local, "Anthropic muss als Cloud gelten");
    }

    // --- S2: serverseitige Chat-Eingabeprüfung (validate_chat), läuft vor Vorschau UND Versand ---
    fn msg(role: &str, content: &str) -> ChatMessage {
        ChatMessage { role: role.into(), content: content.into() }
    }

    #[test]
    fn validate_chat_accepts_normal_input() {
        assert!(validate_chat(&[msg("system", "regeln"), msg("user", "hallo")]).is_ok());
    }

    #[test]
    fn validate_chat_rejects_empty_or_blank_last_message() {
        assert!(validate_chat(&[]).is_err(), "gar keine Nachricht");
        assert!(validate_chat(&[msg("user", "   ")]).is_err(), "letzte Nachricht nur Whitespace");
    }

    #[test]
    fn validate_chat_enforces_role_whitelist() {
        assert!(validate_chat(&[msg("root", "x")]).is_err(), "fremde Rolle muss abgewiesen werden");
        assert!(validate_chat(&[msg("", "x")]).is_err(), "leere Rolle muss abgewiesen werden");
        for r in ["system", "user", "assistant"] {
            assert!(validate_chat(&[msg(r, "x")]).is_ok(), "{r} ist eine gültige Rolle");
        }
    }

    #[test]
    fn validate_chat_rejects_too_many_messages() {
        let many: Vec<ChatMessage> = (0..=MAX_CHAT_MESSAGES).map(|_| msg("user", "x")).collect();
        assert!(many.len() > MAX_CHAT_MESSAGES);
        assert!(validate_chat(&many).is_err());
    }

    #[test]
    fn validate_chat_rejects_oversized_single_message() {
        let big = "a".repeat(MAX_CHAT_MESSAGE_CHARS + 1);
        assert!(validate_chat(&[msg("user", &big)]).is_err());
    }

    #[test]
    fn validate_chat_rejects_total_over_limit() {
        // Jede Nachricht genau am Einzel-Limit (nicht darüber), Summe über dem Gesamt-Limit,
        // Nachrichtenzahl unter MAX_CHAT_MESSAGES ⇒ es greift ausschliesslich das Gesamtlimit.
        let chunk = "a".repeat(MAX_CHAT_MESSAGE_CHARS);
        let n = MAX_CHAT_TOTAL_CHARS / MAX_CHAT_MESSAGE_CHARS + 1;
        let msgs: Vec<ChatMessage> = (0..n).map(|_| msg("user", &chunk)).collect();
        assert!(msgs.len() <= MAX_CHAT_MESSAGES, "unter dem Nachrichtenlimit bleiben");
        assert!(validate_chat(&msgs).is_err());
    }
}
