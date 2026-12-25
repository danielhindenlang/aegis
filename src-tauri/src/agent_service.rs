//! Tauri-facing, fail-closed service for Developer Agent plans and runs.
//!
//! The service deliberately does not expose a shell. A plan is bound to the
//! canonical workspace and current Git HEAD. Approval creates only an isolated
//! lab worktree; actual edits require a separately installed, ready adapter.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tauri::Manager;

use crate::{generated_id, project_workspace, unix_time};

const PLAN_TTL_MS: u64 = 10 * 60 * 1_000;
const OPENCODE_VERSION: &str = "1.18.31";
const STORE_VERSION: u32 = 1;

struct ActiveRun {
    supervisor: crate::opencode_supervisor::OpenCodeSupervisor,
    client: crate::opencode_client::OpenCodeClient,
    session_id: String,
}

#[derive(Default)]
pub(crate) struct AgentServiceState {
    store: Mutex<()>,
    active: Mutex<HashMap<String, ActiveRun>>,
    refreshing: Mutex<HashSet<String>>,
    refresh_errors: Mutex<HashMap<String, String>>,
}

// The task owns its AppHandle; this guard borrows managed state only while the
// task runs. Always release its project slot, including on panic/cancellation.
struct RefreshGuard<'a> {
    state: &'a AgentServiceState,
    project_id: &'a str,
    result_recorded: bool,
}

impl Drop for RefreshGuard<'_> {
    fn drop(&mut self) {
        if !self.result_recorded {
            if let Ok(mut errors) = self.state.refresh_errors.lock() {
                errors.insert(self.project_id.to_owned(),
                    "Die Agentenprüfung wurde unerwartet unterbrochen. Bitte den Status erneut prüfen.".into());
            }
        }
        if let Ok(mut refreshing) = self.state.refreshing.lock() {
            refreshing.remove(self.project_id);
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct AgentServiceStatus {
    pub available: bool,
    pub state: String,
    pub adapter: String,
    pub message: String,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct AgentPlanView {
    pub run_id: String,
    pub token: String,
    pub summary: String,
    pub risk: String,
    pub approval_required: bool,
    pub steps: Vec<String>,
    pub files: Vec<String>,
    pub diff: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct PromotionPlanView {
    pub run_id: String,
    pub token: String,
    pub base_head: String,
    pub candidate_head: String,
    pub target_branch: Option<String>,
    pub files: Vec<String>,
    pub diff: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredRun {
    pub run_id: String,
    pub project_id: String,
    pub task: String,
    pub state: String,
    pub adapter: String,
    pub summary: String,
    pub risk: String,
    pub approval_required: bool,
    pub steps: Vec<String>,
    pub files: Vec<String>,
    pub diff: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub expires_at: u64,
    pub message: String,
    workspace: PathBuf,
    base_head: String,
    tool: String,
    tool_args: Vec<String>,
    diff_binding: String,
    approval_token: Option<String>,
    lab_path: Option<PathBuf>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    promotion_token: Option<String>,
    #[serde(default)]
    promotion_expires_at: Option<u64>,
    #[serde(default)]
    promotion_candidate_head: Option<String>,
    #[serde(default)]
    promotion_target_branch: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RunStore {
    version: u32,
    runs: HashMap<String, StoredRun>,
}

impl Default for RunStore {
    fn default() -> Self {
        Self { version: STORE_VERSION, runs: HashMap::new() }
    }
}

fn store_path(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    fs::create_dir_all(&dir).map_err(|e| format!("Agentendaten konnten nicht angelegt werden: {e}"))?;
    Ok(dir.join("agent-runs.json"))
}

fn lab_root(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let root = app.path().app_data_dir().map_err(|e| e.to_string())?.join("agent-labs");
    fs::create_dir_all(&root).map_err(|e| format!("Lab-Verzeichnis konnte nicht angelegt werden: {e}"))?;
    Ok(root)
}

fn read_store(app: &tauri::AppHandle) -> Result<RunStore, String> {
    let path = store_path(app)?;
    if !path.exists() { return Ok(RunStore::default()); }
    let bytes = fs::read(&path).map_err(|e| format!("Agentenläufe konnten nicht gelesen werden: {e}"))?;
    let store: RunStore = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Agentenspeicher ist beschädigt: {e}"))?;
    if store.version != STORE_VERSION { return Err("Nicht unterstützte Version des Agentenspeichers.".into()); }
    Ok(store)
}

fn write_store(app: &tauri::AppHandle, store: &RunStore) -> Result<(), String> {
    let target = store_path(app)?;
    let temporary = target.with_extension("json.tmp");
    let backup = target.with_extension("json.bak");
    let bytes = serde_json::to_vec_pretty(store).map_err(|e| e.to_string())?;
    fs::write(&temporary, bytes).map_err(|e| format!("Agentenspeicher konnte nicht geschrieben werden: {e}"))?;
    if target.exists() {
        let _ = fs::remove_file(&backup);
        fs::rename(&target, &backup).map_err(|e| format!("Agentenspeicher konnte nicht gesichert werden: {e}"))?;
    }
    if let Err(error) = fs::rename(&temporary, &target) {
        if backup.exists() { let _ = fs::rename(&backup, &target); }
        return Err(format!("Agentenspeicher konnte nicht ersetzt werden: {error}"));
    }
    let _ = fs::remove_file(backup);
    Ok(())
}

fn bundled_opencode(app: &tauri::AppHandle) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(resource_dir) = app.path().resource_dir() {
        candidates.push(resource_dir.join("opencode.exe"));
    }
    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(parent) = current_exe.parent() {
            candidates.push(parent.join("opencode.exe"));
        }
    }
    candidates.into_iter().find_map(|candidate| {
        let canonical = candidate.canonicalize().ok()?;
        canonical.is_file().then_some(canonical)
    })
}

fn exact_program_version(program: &Path) -> Option<String> {
    crate::opencode_supervisor::verify_pinned_version(program, OPENCODE_VERSION)
        .ok().map(|()| OPENCODE_VERSION.to_owned())
}

fn ollama_ready() -> bool {
    // The bundled Ollama runtime is not on PATH, so probe its loopback endpoint
    // instead of shelling out to an `ollama` binary.
    crate::ollama_supervisor::health_ok() && !crate::ollama_supervisor::list_models().is_empty()
}

fn adapter_status(app: &tauri::AppHandle) -> AgentServiceStatus {
    let path = bundled_opencode(app);
    let version = path.as_deref().and_then(exact_program_version);
    let ollama = ollama_ready();
    match (version, ollama) {
        (Some(version), true) => AgentServiceStatus {
            available: true, state: "ready".into(), adapter: "opencode".into(),
            message: "OpenCode und Ollama sind lokal einsatzbereit.".into(), version: Some(version),
        },
        (Some(version), false) => AgentServiceStatus {
            available: false, state: "waiting_for_model".into(), adapter: "opencode".into(),
            message: "OpenCode ist vorhanden, aber Ollama ist nicht erreichbar oder enthält kein abrufbares Modell.".into(), version: Some(version),
        },
        (None, _) => AgentServiceStatus {
            available: false, state: "not_installed".into(), adapter: "none".into(),
            message: "Der mitgelieferte und geprüfte OpenCode-Sidecar wurde nicht gefunden oder hat nicht die freigegebene Version 1.18.31.".into(), version: None,
        },
    }
}

/// Kandidatenliste für die Ollama-Auto-Auswahl aus der DB (ohne den DB-Lock über
/// ein await zu halten). Ohne DB oder Konfiguration bleibt nur das eingebaute Ollama.
fn ollama_candidates(app: &tauri::AppHandle) -> Vec<String> {
    match tauri::Manager::try_state::<crate::DbState>(app) {
        Some(db) => match db.0.lock() {
            Ok(conn) => crate::ollama_select::candidates(&conn),
            Err(_) => vec![crate::ollama_select::LOCAL.to_string()],
        },
        None => vec![crate::ollama_select::LOCAL.to_string()],
    }
}

fn supervisor_for(app: &tauri::AppHandle) -> Result<crate::opencode_supervisor::OpenCodeSupervisor, String> {
    let executable = bundled_opencode(app).ok_or("Der geprüfte OpenCode-Sidecar wurde nicht gefunden.")?;
    let install_root = executable.parent().ok_or("Ungültiger OpenCode-Installationspfad.")?.to_path_buf();
    Ok(crate::opencode_supervisor::OpenCodeSupervisor::new(
        crate::opencode_supervisor::OpenCodeConfig {
            install_root,
            executable,
            expected_version: OPENCODE_VERSION.into(),
            start_timeout_ms: 15_000,
        },
    ))
}

fn validate_task(task: &str) -> Result<String, String> {
    let task = task.trim();
    if task.is_empty() { return Err("Bitte eine konkrete Entwicklungsaufgabe eingeben.".into()); }
    if task.len() > 20_000 { return Err("Die Entwicklungsaufgabe ist zu lang.".into()); }
    Ok(task.to_owned())
}

fn current_head(workspace: &Path) -> Result<String, String> {
    crate::git_lab::inspect_repository(workspace).map(|r| r.head).map_err(|e| e.to_string())
}

fn unix_time_ms() -> u64 { unix_time().saturating_mul(1_000) }

fn approval_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    fill_random(&mut bytes)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[cfg(unix)]
fn fill_random(bytes: &mut [u8]) -> Result<(), String> {
    fs::File::open("/dev/urandom").and_then(|mut file| file.read_exact(bytes))
        .map_err(|_| "Sichere Zufallsquelle ist nicht verfügbar.".to_string())
}

#[cfg(windows)]
fn fill_random(bytes: &mut [u8]) -> Result<(), String> {
    #[link(name = "bcrypt")]
    extern "system" { fn BCryptGenRandom(algorithm: *mut std::ffi::c_void, buffer: *mut u8, length: u32, flags: u32) -> i32; }
    const SYSTEM_RNG: u32 = 0x0000_0002;
    // SAFETY: BCrypt writes exactly into the supplied valid mutable slice.
    let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), bytes.as_mut_ptr(), bytes.len() as u32, SYSTEM_RNG) };
    (status == 0).then_some(()).ok_or_else(|| "Sichere Zufallsquelle ist nicht verfügbar.".to_string())
}

fn public_run(run: &StoredRun) -> serde_json::Value {
    serde_json::json!({
        "id": &run.run_id,
        "project_id": &run.project_id,
        "task": &run.task,
        "status": &run.state,
        "adapter": &run.adapter,
        "summary": &run.summary,
        "risk": &run.risk,
        "approval_required": run.approval_required,
        "steps": &run.steps,
        "files": &run.files,
        "diff": &run.diff,
        "created_at": run.created_at,
        "updated_at": run.updated_at,
        "expires_at": run.expires_at,
        "message": &run.message,
        "promotion_ready": run.state == "succeeded",
        "promotion_awaiting_approval": run.state == "awaiting_promotion",
        "activities": [{"kind":"state","title":"Agentenstatus","message":&run.message,"status":&run.state,"at":run.updated_at}],
    })
}

fn mark_failed(app: &tauri::AppHandle, state: &AgentServiceState, run_id: &str, message: &str) -> Result<(), String> {
    let _guard = state.store.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?;
    let mut store = read_store(app)?;
    let run = store.runs.get_mut(run_id).ok_or("Agentenlauf wurde nicht gefunden.")?;
    // A completed cancellation must not be overwritten by a delayed startup
    // or verification failure.
    if !matches!(run.state.as_str(), "starting" | "executing" | "testing") { return Ok(()); }
    run.state = "failed".into();
    run.updated_at = unix_time_ms();
    run.message = message.chars().take(2_000).collect();
    write_store(app, &store)
}

// Changed manifests, dependency locks and toolchain/build configuration need
// a separate review before any automatic package installation or build.
fn blocks_automatic_verification(status_path: &str) -> bool {
    let normalized = status_path.replace('\\', "/");
    // Git's short status can describe a rename; inspect both source and target.
    normalized.split(" -> ").any(|path| {
        path.trim().trim_matches('"').split('/').any(|component| {
            matches!(component.to_ascii_lowercase().as_str(),
                ".cargo" | "build.rs" | "cargo.toml" | "package.json"
                | "cargo.lock" | "package-lock.json" | "npm-shrinkwrap.json"
                | ".npmrc" | "rust-toolchain" | "rust-toolchain.toml")
        })
    })
}

fn run_verification(lab: &Path) -> Result<String, String> {
    let registry = crate::process_policy::CommandRegistry::for_workspace(lab)
        .map_err(|_| "Build-Workspace konnte nicht validiert werden.".to_string())?;
    let mut actions = Vec::new();
    if lab.join("package.json").is_file() {
        actions.push((crate::process_policy::AllowlistedAction::NpmCi, lab.to_path_buf(), "npm ci"));
        actions.push((crate::process_policy::AllowlistedAction::NpmBuild, lab.to_path_buf(), "npm build"));
    }
    let cargo_dir = if lab.join("Cargo.toml").is_file() { Some(lab.to_path_buf()) }
        else if lab.join("src-tauri").join("Cargo.toml").is_file() { Some(lab.join("src-tauri")) } else { None };
    if let Some(dir) = cargo_dir {
        actions.push((crate::process_policy::AllowlistedAction::CargoTestLocked, dir, "cargo test"));
    }
    if actions.is_empty() { return Err("Kein freigegebener Build- oder Testschritt wurde im Projekt erkannt.".into()); }
    let mut results = Vec::new();
    for (action, directory, label) in actions {
        let prepared = registry.prepare(action, &directory).map_err(|_| format!("{label} konnte nicht sicher vorbereitet werden."))?;
        let result = crate::process_runner::run_prepared(
            &prepared, &crate::process_runner::CancellationToken::new(),
        ).map_err(|e| format!("{label} konnte nicht sicher ausgeführt werden: {e}"))?;
        let mut text = result.stdout.text;
        if !result.stderr.text.is_empty() {
            if !text.is_empty() { text.push('\n'); }
            text.push_str(&result.stderr.text);
        }
        if result.stdout.truncated || result.stderr.truncated { text.push_str("\n… [Ausgabe gekürzt]"); }
        if !result.success { return Err(format!("{label} fehlgeschlagen ({:?}):\n{text}", result.completion)); }
        results.push(format!("{label}: erfolgreich"));
    }
    Ok(results.join("; "))
}

async fn refresh_runs(app: &tauri::AppHandle, state: &AgentServiceState, project_id: &str) -> Result<(), String> {
    let active = {
        let guard = state.active.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?;
        guard.iter().filter(|(_, active)| {
            // Project filtering is revalidated against the persistent run below.
            !active.session_id.is_empty()
        }).map(|(id, active)| (id.clone(), active.client.clone(), active.session_id.clone())).collect::<Vec<_>>()
    };
    for (run_id, client, session_id) in active {
        let belongs = {
            let _guard = state.store.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?;
            read_store(app)?.runs.get(&run_id).is_some_and(|run| run.project_id == project_id && run.state == "executing")
        };
        if !belongs { continue; }
        let statuses = match client.session_status().await {
            Ok(statuses) => statuses,
            Err(_) => continue,
        };
        // Missing, busy, and retry statuses are non-terminal. Only OpenCode's
        // explicit idle state permits diff inspection and verification.
        if !statuses.get(&session_id).is_some_and(crate::opencode_client::SessionStatus::is_idle) {
            continue;
        }
        let lab = {
            let _guard = state.store.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?;
            let mut store = read_store(app)?;
            let run = store.runs.get_mut(&run_id).ok_or("Agentenlauf wurde nicht gefunden.")?;
            if !claim_verification(run) { continue; }
            let lab = run.lab_path.clone().ok_or("Lab-Workspace des Agentenlaufs fehlt.")?;
            write_store(app, &store)?;
            lab
        };
        let changes = match crate::git_lab::inspect_lab(&lab_root(app)?, &run_id) {
            Ok(changes) => changes,
            Err(error) => {
                mark_failed(app, state, &run_id, &format!("Diff-Prüfung fehlgeschlagen: {error}"))?;
                if let Some(mut runtime) = state.active.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?.remove(&run_id) {
                    let _ = runtime.supervisor.stop();
                }
                continue;
            }
        };
        if !changes.dirty {
            mark_failed(app, state, &run_id, "Der Coding-Agent hat keine prüfbaren Änderungen erzeugt.")?;
        } else if changes.status.iter().any(|entry| {
            blocks_automatic_verification(entry.get(3..).unwrap_or(entry))
        }) {
            mark_failed(app, state, &run_id, "Der Agent hat ausführbare Build-Konfiguration verändert. Dieser Bootstrap-Stand verweigert deshalb Build und Tests.")?;
        } else {
            // Preparation and builds are blocking work. Keep the async runtime
            // available for status requests and cancellation while they run.
            let verification_app = app.clone();
            let verification_lab = lab.clone();
            let verification = tauri::async_runtime::spawn_blocking(move || {
                crate::build_preparation::prepare_workshop_lab(&verification_app, &verification_lab)
                    .and_then(|()| run_verification(&verification_lab))
            }).await.unwrap_or_else(|error| {
                Err(format!("Build-Prüfung konnte nicht abgeschlossen werden: {error}"))
            });
            let _guard = state.store.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?;
            let mut store = read_store(app)?;
            let run = store.runs.get_mut(&run_id).ok_or("Agentenlauf wurde nicht gefunden.")?;
            if run.state != "testing" { continue; }
            run.diff = changes.diff;
            run.files = changes.status;
            run.updated_at = unix_time_ms();
            match verification {
                Ok(summary) => { run.state = "succeeded".into(); run.message = format!("Änderungen im Lab geprüft. {summary}. Stable wurde nicht verändert."); }
                Err(error) => { run.state = "failed".into(); run.message = error.chars().take(2_000).collect(); }
            }
            write_store(app, &store)?;
        }
        if let Some(mut runtime) = state.active.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?.remove(&run_id) {
            let _ = runtime.supervisor.stop();
        }
    }
    Ok(())
}

#[tauri::command]
pub(crate) fn agent_status(app: tauri::AppHandle, project_id: String) -> Result<AgentServiceStatus, String> {
    let _ = project_workspace(&app, &project_id)?;
    Ok(adapter_status(&app))
}

#[tauri::command]
pub(crate) async fn agent_runs(app: tauri::AppHandle, state: tauri::State<'_, AgentServiceState>, project_id: String) -> Result<Vec<serde_json::Value>, String> {
    if let Some(error) = state.refresh_errors.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?.remove(&project_id) {
        return Err(error);
    }
    {
        let _guard = state.store.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?;
        // Match startup's store -> active lock order and take a coherent
        // snapshot so registration cannot be mistaken for a lost runtime.
        let active_ids = state.active.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?.keys().cloned().collect::<Vec<_>>();
        let mut store = read_store(&app)?;
        let mut changed = false;
        for run in store.runs.values_mut().filter(|run| run.project_id == project_id && matches!(run.state.as_str(), "starting" | "executing" | "testing")) {
            let stale_start = run.state == "starting" && unix_time_ms().saturating_sub(run.updated_at) > 60_000;
            if !active_ids.contains(&run.run_id) && (matches!(run.state.as_str(), "executing" | "testing") || stale_start) {
                run.state = "failed".into();
                run.updated_at = unix_time_ms();
                run.message = "Der Agentenlauf wurde durch einen Neustart unterbrochen und nicht automatisch fortgesetzt.".into();
                changed = true;
            }
        }
        if changed { write_store(&app, &store)?; }
    }
    let start_refresh = state.refreshing.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?
        .insert(project_id.clone());
    if start_refresh {
        let refresh_app = app.clone();
        let refresh_project = project_id.clone();
        tauri::async_runtime::spawn(async move {
            let state = refresh_app.state::<AgentServiceState>();
            let mut guard = RefreshGuard { state: &state, project_id: &refresh_project, result_recorded: false };
            match refresh_runs(&refresh_app, &state, &refresh_project).await {
                Ok(()) => guard.result_recorded = true,
                Err(error) => {
                    if let Ok(mut errors) = state.refresh_errors.lock() {
                        errors.insert(refresh_project.clone(), error);
                        guard.result_recorded = true;
                    }
                }
            }
        });
    }
    // Return the snapshot immediately, including `testing`, while the single
    // project worker performs health checks and potentially lengthy builds.
    let _guard = state.store.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?;
    let mut runs = read_store(&app)?.runs.into_values().filter(|r| r.project_id == project_id).collect::<Vec<_>>();
    runs.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    Ok(runs.iter().map(public_run).collect())
}

#[tauri::command]
pub(crate) fn create_agent_plan(app: tauri::AppHandle, state: tauri::State<AgentServiceState>, project_id: String, task: String) -> Result<AgentPlanView, String> {
    let task = validate_task(&task)?;
    let workspace = project_workspace(&app, &project_id)?;
    let base_head = current_head(&workspace)?;
    let now = unix_time_ms();
    let expires_at = now + PLAN_TTL_MS;
    let run_id = generated_id("run");
    let token = approval_token()?;
    let status = adapter_status(&app);
    let steps = vec![
        "Repository und relevante Dateien im freigegebenen Workspace analysieren".into(),
        "Änderungen ausschließlich im isolierten Lab-Worktree vorbereiten".into(),
        "Diff prüfen und erlaubte Build- und Testschritte ausführen".into(),
        "Ergebnis zur Prüfung anzeigen; Stable bleibt unverändert".into(),
    ];
    let summary = format!("Sicherer Entwicklungsplan: {task}");
    let risk = "Codeänderungen und lokale Build-Prozesse; Ausführung nur im isolierten Lab nach einmaliger Freigabe".to_string();
    let diff = String::new();
    let run = StoredRun {
        run_id: run_id.clone(), project_id: project_id.clone(), task, state: "awaiting_approval".into(),
        adapter: status.adapter, summary: summary.clone(), risk: risk.clone(), approval_required: true,
        steps: steps.clone(), files: Vec::new(), diff: diff.clone(), created_at: now, updated_at: now,
        expires_at, message: if status.available { "Plan bereit zur Freigabe.".into() } else { status.message },
        workspace, base_head, tool: "create_lab_worktree".into(),
        tool_args: vec![project_id, run_id.clone()], diff_binding: "empty-before-execution".into(),
        approval_token: Some(token.clone()), lab_path: None, session_id: None,
        promotion_token: None, promotion_expires_at: None, promotion_candidate_head: None,
        promotion_target_branch: None,
    };
    let _guard = state.store.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?;
    let mut store = read_store(&app)?;
    store.runs.insert(run_id.clone(), run);
    write_store(&app, &store)?;
    Ok(AgentPlanView { run_id, token, summary, risk, approval_required: true, steps, files: Vec::new(), diff, expires_at })
}


fn claim_verification(run: &mut StoredRun) -> bool {
    if run.state != "executing" { return false; }
    run.state = "testing".into();
    run.updated_at = unix_time_ms();
    run.message = "Agentenänderungen werden geprüft.".into();
    true
}

fn needs_promotion_commit(run: &StoredRun, head: &str, dirty: bool) -> Result<bool, String> {
    if let Some(candidate) = &run.promotion_candidate_head {
        if candidate != head || dirty {
            return Err("Der bereits geprüfte Kandidat wurde verändert. Eine erneute Prüfung ist erforderlich.".into());
        }
        return Ok(false);
    }
    if run.state == "succeeded" && dirty && head == run.base_head { return Ok(true); }
    Err("Kein unveränderter, geprüfter Übernahmekandidat vorhanden.".into())
}

fn consume_promotion_approval(run: &mut StoredRun, token: &str, now: u64) -> Result<(), String> {
    if run.state != "awaiting_promotion" {
        return Err("Für diesen Lauf ist keine Übernahmefreigabe offen.".into());
    }
    if run.promotion_expires_at.map_or(true, |expiry| now >= expiry) {
        return Err("Die Übernahmefreigabe ist abgelaufen. Bitte erneut vorbereiten.".into());
    }
    if run.promotion_token.as_deref() != Some(token) {
        return Err("Die Übernahmefreigabe ist ungültig.".into());
    }
    run.promotion_token = None;
    run.promotion_expires_at = None;
    Ok(())
}

#[tauri::command]
pub(crate) fn prepare_agent_promotion(
    app: tauri::AppHandle,
    state: tauri::State<AgentServiceState>,
    project_id: String,
    run_id: String,
) -> Result<PromotionPlanView, String> {
    let _guard = state.store.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?;
    let mut store = read_store(&app)?;
    let run = store.runs.get_mut(&run_id).ok_or("Agentenlauf wurde nicht gefunden.")?;
    if run.project_id != project_id { return Err("Der Agentenlauf gehört nicht zu diesem Projekt.".into()); }
    if !matches!(run.state.as_str(), "succeeded" | "awaiting_promotion") {
        return Err("Nur ein erfolgreich geprüfter Agentenlauf kann übernommen werden.".into());
    }
    if run.lab_path.is_none() { return Err("Der geprüfte Lab-Workspace ist nicht mehr vorhanden.".into()); }
    let workspace = project_workspace(&app, &project_id)?;
    if workspace != run.workspace { return Err("Der Projekt-Workspace hat sich geändert.".into()); }
    let root = lab_root(&app)?;
    let lab = crate::git_lab::inspect_lab(&root, &run_id).map_err(|e| e.to_string())?;
    let candidate_head = if needs_promotion_commit(run, &lab.head, lab.dirty)? {
        crate::git_lab::commit_lab(&root, &run_id, "Developer Agent: geprüfte Änderungen")
            .map_err(|e| e.to_string())?
    } else {
        lab.head
    };
    // Remember the committed candidate before target revalidation. A refused
    // or expired preparation can then be resumed without another commit.
    run.state = "awaiting_promotion".into();
    run.promotion_candidate_head = Some(candidate_head.clone());
    run.promotion_token = None;
    run.promotion_expires_at = None;
    run.updated_at = unix_time_ms();
    run.message = "Kandidat gespeichert; die Übernahme muss erneut geprüft und freigegeben werden.".into();
    let base_head = run.base_head.clone();
    write_store(&app, &store)?;
    let plan = crate::git_lab::prepare_promotion(&workspace, &root, &run_id, &base_head)
        .map_err(|e| e.to_string())?;
    let candidate = crate::git_lab::inspect_lab(&root, &run_id).map_err(|e| e.to_string())?;
    if plan.requires_revalidation || plan.candidate_head != candidate_head
        || candidate.head != candidate_head || candidate.dirty
    {
        return Err("Stable oder der geprüfte Kandidat hat sich verändert. Eine Übernahme wurde verweigert.".into());
    }
    let run = store.runs.get_mut(&run_id).ok_or("Agentenlauf wurde nicht gefunden.")?;
    let target_branch = plan.target_branch.clone()
        .ok_or("Stable muss für eine Übernahme auf einem benannten Git-Branch stehen.")?;
    let token = approval_token()?;
    let expires_at = unix_time_ms().saturating_add(PLAN_TTL_MS);
    run.state = "awaiting_promotion".into();
    run.updated_at = unix_time_ms();
    run.promotion_token = Some(token.clone());
    run.promotion_expires_at = Some(expires_at);
    run.promotion_candidate_head = Some(candidate_head.clone());
    run.promotion_target_branch = Some(target_branch);
    run.diff = plan.diff.clone();
    run.message = "Übernahme in Stable ist vorbereitet und benötigt eine sichtbare Freigabe.".into();
    let view = PromotionPlanView {
        run_id: run_id.clone(), token, base_head: run.base_head.clone(), candidate_head,
        target_branch: plan.target_branch, files: run.files.clone(), diff: plan.diff, expires_at,
    };
    write_store(&app, &store)?;
    Ok(view)
}

#[tauri::command]
pub(crate) fn approve_agent_promotion(
    app: tauri::AppHandle,
    state: tauri::State<AgentServiceState>,
    project_id: String,
    run_id: String,
    token: String,
) -> Result<serde_json::Value, String> {
    let _guard = state.store.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?;
    let mut store = read_store(&app)?;
    let run = store.runs.get_mut(&run_id).ok_or("Agentenlauf wurde nicht gefunden.")?;
    if run.project_id != project_id { return Err("Der Agentenlauf gehört nicht zu diesem Projekt.".into()); }
    let candidate_head = run.promotion_candidate_head.clone()
        .ok_or("Der gebundene Kandidat fehlt. Bitte erneut vorbereiten.")?;
    let target_branch = run.promotion_target_branch.clone()
        .ok_or("Der gebundene Ziel-Branch fehlt. Bitte erneut vorbereiten.")?;
    let workspace = project_workspace(&app, &project_id)?;
    if workspace != run.workspace { return Err("Der Projekt-Workspace hat sich geändert.".into()); }

    consume_promotion_approval(run, &token, unix_time_ms())?;
    let base_head = run.base_head.clone();
    run.updated_at = unix_time_ms();
    run.message = "Übernahmefreigabe verbraucht; Ergebnis der Übernahme wird geprüft.".into();
    // Persist the one-shot consumption BEFORE any Git mutation. A failed
    // mutation can only be retried after fresh preparation and approval.
    write_store(&app, &store)?;
    let promotion = match crate::git_lab::apply_promotion(
        &workspace, &lab_root(&app)?, &run_id, &base_head, &candidate_head, &target_branch,
    ) {
        Ok(promotion) => promotion,
        Err(error) => {
            let run = store.runs.get_mut(&run_id).ok_or("Agentenlauf wurde nicht gefunden.")?;
            run.message = format!("Übernahme nicht bestätigt: {error}. Repository-Stand prüfen und die Übernahme erneut vorbereiten.");
            run.updated_at = unix_time_ms();
            write_store(&app, &store)?;
            return Err(error.to_string());
        }
    };
    let run = store.runs.get_mut(&run_id).ok_or("Agentenlauf wurde nicht gefunden.")?;
    run.state = "promoted".into();
    run.updated_at = unix_time_ms();
    if promotion.lab_cleaned { run.lab_path = None; }
    run.promotion_candidate_head = None;
    run.promotion_target_branch = None;
    run.approval_required = false;
    run.message = if promotion.lab_cleaned {
        format!("Geprüfte Änderungen wurden in Stable übernommen ({}).", promotion.head)
    } else {
        format!("Geprüfte Änderungen wurden in Stable übernommen ({}). Das Lab konnte nicht automatisch bereinigt werden.", promotion.head)
    };
    let response = public_run(run);
    write_store(&app, &store)?;
    Ok(response)
}

#[tauri::command]
pub(crate) async fn approve_agent_plan(app: tauri::AppHandle, state: tauri::State<'_, AgentServiceState>, project_id: String, run_id: String, token: String) -> Result<serde_json::Value, String> {
    let (task, workspace, lab_path) = {
        let _guard = state.store.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?;
        let mut store = read_store(&app)?;
        let run = store.runs.get_mut(&run_id).ok_or("Agentenlauf wurde nicht gefunden.")?;
        if run.project_id != project_id { return Err("Der Agentenlauf gehört nicht zu diesem Projekt.".into()); }
        if run.state != "awaiting_approval" { return Err("Dieser Plan wartet nicht auf eine Freigabe.".into()); }
        if unix_time_ms() >= run.expires_at { return Err("Die Freigabe ist abgelaufen. Bitte einen neuen Plan erstellen.".into()); }
        if run.approval_token.as_deref() != Some(token.as_str()) { return Err("Die Freigabe ist ungültig.".into()); }
        let workspace = project_workspace(&app, &project_id)?;
        if workspace != run.workspace || current_head(&workspace)? != run.base_head || run.tool != "create_lab_worktree"
            || run.tool_args != [project_id.clone(), run_id.clone()] || run.diff_binding != "empty-before-execution"
        { return Err("Workspace oder Git-Stand hat sich seit der Planung geändert. Bitte neu planen.".into()); }
        // Harte Voraussetzung ist nur der geprüfte OpenCode-Sidecar. Welches Ollama
        // genutzt wird (erreichbarer Knoten oder das eingebaute), entscheidet die
        // Auto-Auswahl erst beim Start – so bleibt der schwache PC verschont, wenn
        // ein Knoten die Arbeit übernimmt, und das eingebaute Ollama greift sonst.
        let adapter = adapter_status(&app);
        if adapter.adapter == "none" { return Err(adapter.message); }
        let lab = crate::git_lab::create_lab_worktree(&workspace, &lab_root(&app)?, &run_id).map_err(|e| e.to_string())?;
        run.state = "starting".into();
        run.updated_at = unix_time_ms();
        run.approval_token = None;
        run.lab_path = Some(lab.path.clone());
        run.message = "Lab erstellt; der lokale Coding-Agent wird gestartet.".into();
        let task = run.task.clone();
        write_store(&app, &store)?;
        (task, workspace, lab.path)
    };

    let startup = async {
        let mut supervisor = supervisor_for(&app)?;
        // Ollama automatisch wählen: erreichbarer Knoten zuerst, sonst das eingebaute.
        let base = crate::ollama_select::resolve(ollama_candidates(&app)).await;
        // Das eingebaute Ollama nur hochfahren, wenn tatsächlich lokal gearbeitet wird –
        // so bleibt der schwache PC entlastet, wenn ein Knoten die Arbeit übernimmt.
        let ensure_local = |app: &tauri::AppHandle| {
            if let Some(state) = tauri::Manager::try_state::<crate::OllamaState>(app) {
                if let Ok(mut ollama) = state.0.lock() { let _ = ollama.ensure_ready(); }
            }
        };
        if base == crate::ollama_select::LOCAL { ensure_local(&app); }
        // Modell am gewählten Endpunkt; ist ein Knoten erreichbar, aber ohne Modell,
        // auf das eingebaute Ollama zurückfallen (garantierter Rückfall).
        let preferred = crate::ollama_supervisor::DEFAULT_MODEL;
        let (base, model) = match crate::ollama_select::pick_model(&base, preferred).await {
            Some(model) => (base, model),
            None if base != crate::ollama_select::LOCAL => {
                ensure_local(&app);
                let local = crate::ollama_select::LOCAL.to_string();
                let model = crate::ollama_select::pick_model(&local, preferred).await
                    .ok_or("Ollama enthält kein einsatzbereites Modell.")?;
                (local, model)
            }
            None => return Err("Ollama enthält kein einsatzbereites Modell.".to_string()),
        };
        supervisor.start_for_workspace_with_ollama(&lab_path, &model, &base).map_err(|e| e.to_string())?;
        let (endpoint, username, password) = supervisor.connection().map_err(|e| e.to_string())?;
        let client = crate::opencode_client::OpenCodeClient::new(&endpoint, username, password, lab_path.clone())
            .map_err(|e| e.to_string())?;
        client.health().await.map_err(|e| e.to_string())?;
        let session = client.create_session(Some("Daniels AI Workshop Developer Agent")).await.map_err(|e| e.to_string())?;
        let prompt = crate::opencode_client::PromptRequest {
            model: Some(crate::opencode_client::ModelSelection { provider_id: "ollama".into(), model_id: model }),
            agent: Some("build".into()),
            parts: vec![crate::opencode_client::PromptPart::Text { text: format!(
                "Arbeite ausschließlich in diesem bereits isolierten Git-Lab-Workspace. Aufgabe: {task}\nAnalysiere zuerst das Repository, ändere nur erforderliche Dateien, führe keine Netzwerk-, Installations-, Push- oder Publish-Aktion aus. Hinterlasse alle Änderungen uncommitted für Diff und Prüfung durch Daniels AI Workshop."
            ) }],
        };
        client.prompt_async(&session.id, &prompt).await.map_err(|e| e.to_string())?;
        Ok::<_, String>((supervisor, client, session.id))
    }.await;

    let (mut supervisor, client, session_id) = match startup {
        Ok(value) => value,
        Err(error) => {
            mark_failed(&app, &state, &run_id, &format!("OpenCode konnte nicht gestartet werden: {error}"))?;
            let _ = crate::git_lab::rollback_lab(&workspace, &lab_root(&app)?, &run_id);
            return Err(error);
        }
    };
    // Cancellation and startup registration share the store -> active lock
    // order, so a cancelled startup cannot publish a runtime afterwards.
    let _guard = state.store.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?;
    let mut store = read_store(&app)?;
    let run = store.runs.get_mut(&run_id).ok_or("Agentenlauf wurde nicht gefunden.")?;
    if let Err(error) = complete_startup(run, &session_id) {
        let _ = supervisor.stop();
        return Err(error);
    }
    let response = public_run(run);
    let mut active = state.active.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?;
    write_store(&app, &store)?;
    active.insert(run_id, ActiveRun { supervisor, client, session_id });
    Ok(response)
}

fn complete_startup(run: &mut StoredRun, session_id: &str) -> Result<(), String> {
    if run.state != "starting" {
        return Err("Der Agentenstart wurde abgebrochen oder ist nicht mehr aktiv.".into());
    }
    run.state = "executing".into();
    run.session_id = Some(session_id.to_owned());
    run.updated_at = unix_time_ms();
    run.message = "OpenCode bearbeitet die Aufgabe im isolierten Lab.".into();
    Ok(())
}

// Keep authorization and removal together: a caller must never be able to stop
// another project's runtime merely by supplying a known run ID.
fn take_owned_active<T>(
    store: &RunStore,
    active: &mut HashMap<String, T>,
    project_id: &str,
    run_id: &str,
) -> Result<Option<T>, String> {
    let run = store.runs.get(run_id).ok_or("Agentenlauf wurde nicht gefunden.")?;
    if run.project_id != project_id {
        return Err("Der Agentenlauf gehört nicht zu diesem Projekt.".into());
    }
    Ok(active.remove(run_id))
}

#[tauri::command]
pub(crate) async fn cancel_agent_run(app: tauri::AppHandle, state: tauri::State<'_, AgentServiceState>, project_id: String, run_id: String) -> Result<serde_json::Value, String> {
    let active = {
        let _guard = state.store.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?;
        let mut store = read_store(&app)?;
        let mut active = state.active.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?;
        // Validate before either changing persistent state or removing a runtime.
        let run = store.runs.get_mut(&run_id).ok_or("Agentenlauf wurde nicht gefunden.")?;
        if run.project_id != project_id { return Err("Der Agentenlauf gehört nicht zu diesem Projekt.".into()); }
        if !matches!(run.state.as_str(), "succeeded" | "failed" | "cancelled" | "promoted") {
            run.state = "cancelling".into();
            run.updated_at = unix_time_ms();
            run.approval_token = None;
            write_store(&app, &store)?;
        }
        take_owned_active(&store, &mut active, &project_id, &run_id)?
    };
    if let Some(mut active) = active {
        let _ = active.client.abort(&active.session_id).await;
        let _ = active.supervisor.stop();
    }
    let _guard = state.store.lock().map_err(|_| "Agentendienst ist nicht verfügbar.")?;
    let mut store = read_store(&app)?;
    let run = store.runs.get_mut(&run_id).ok_or("Agentenlauf wurde nicht gefunden.")?;
    if run.project_id != project_id { return Err("Der Agentenlauf gehört nicht zu diesem Projekt.".into()); }
    if matches!(run.state.as_str(), "succeeded" | "failed" | "cancelled" | "promoted") { return Ok(public_run(run)); }
    if run.lab_path.is_some() {
        crate::git_lab::rollback_lab(&run.workspace, &lab_root(&app)?, &run_id).map_err(|e| e.to_string())?;
        run.lab_path = None;
    }
    run.state = "cancelled".into();
    run.updated_at = unix_time_ms();
    run.approval_token = None;
    run.message = "Agentenlauf abgebrochen; ein vorhandenes Lab wurde zurückgesetzt.".into();
    let response = public_run(run);
    write_store(&app, &store)?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_store() -> RunStore {
        let run = StoredRun {
            run_id: "run-1".into(), project_id: "owner".into(),
            task: String::new(), state: "executing".into(), adapter: "opencode".into(),
            summary: String::new(), risk: String::new(), approval_required: false,
            steps: Vec::new(), files: Vec::new(), diff: String::new(),
            created_at: 0, updated_at: 0, expires_at: 0, message: String::new(),
            workspace: PathBuf::new(), base_head: String::new(), tool: String::new(),
            tool_args: Vec::new(), diff_binding: String::new(), approval_token: None,
            lab_path: None, session_id: None, promotion_token: None,
            promotion_expires_at: None, promotion_candidate_head: None,
            promotion_target_branch: None,
        };
        RunStore { version: STORE_VERSION, runs: HashMap::from([(run.run_id.clone(), run)]) }
    }

    #[test]
    fn cancellation_cannot_remove_another_projects_runtime() {
        let store = run_store();
        let mut active = HashMap::from([("run-1".into(), 42)]);
        assert!(take_owned_active(&store, &mut active, "other-project", "run-1").is_err());
        assert_eq!(active.get("run-1"), Some(&42));
    }

    #[test]
    fn cancellation_cannot_remove_runtime_without_persisted_run() {
        let mut active = HashMap::from([("orphan".into(), 42)]);
        assert!(take_owned_active(&run_store(), &mut active, "owner", "orphan").is_err());
        assert_eq!(active.get("orphan"), Some(&42));
    }

    #[test]
    fn owner_can_take_only_the_requested_runtime_once() {
        let store = run_store();
        let mut active = HashMap::from([("run-1".into(), 42), ("run-2".into(), 7)]);
        assert_eq!(take_owned_active(&store, &mut active, "owner", "run-1").unwrap(), Some(42));
        assert_eq!(active.get("run-2"), Some(&7));
        assert_eq!(take_owned_active(&store, &mut active, "owner", "run-1").unwrap(), None);
    }
    #[test]
    fn cancelled_startup_cannot_be_registered_as_executing() {
        for state in ["cancelling", "cancelled", "failed", "promoted", "executing"] {
            let mut store = run_store();
            let run = store.runs.get_mut("run-1").unwrap();
            run.state = state.into();
            assert!(complete_startup(run, "late-session").is_err());
            assert_eq!(run.state, state);
            assert!(run.session_id.is_none());
        }
    }

    #[test]
    fn live_startup_registers_its_session() {
        let mut store = run_store();
        let run = store.runs.get_mut("run-1").unwrap();
        run.state = "starting".into();
        complete_startup(run, "session-1").unwrap();
        assert_eq!(run.state, "executing");
        assert_eq!(run.session_id.as_deref(), Some("session-1"));
    }

    #[test]
    fn verification_can_be_claimed_only_once_and_not_after_cancellation() {
        let mut store = run_store();
        let run = store.runs.get_mut("run-1").unwrap();
        assert!(claim_verification(run));
        assert_eq!(run.state, "testing");
        assert!(!claim_verification(run));
        run.state = "cancelled".into();
        assert!(!claim_verification(run));
        assert_eq!(run.state, "cancelled");
    }

    #[test]
    fn first_promotion_commits_only_changes_on_the_verified_base() {
        let mut store = run_store();
        let run = store.runs.get_mut("run-1").unwrap();
        run.state = "succeeded".into();
        run.base_head = "base".into();
        assert_eq!(needs_promotion_commit(run, "base", true), Ok(true));
        assert!(needs_promotion_commit(run, "base", false).is_err());
        assert!(needs_promotion_commit(run, "different", true).is_err());
    }

    #[test]
    fn resumed_promotion_reuses_only_the_clean_bound_candidate() {
        let mut store = run_store();
        let run = store.runs.get_mut("run-1").unwrap();
        run.state = "awaiting_promotion".into();
        run.promotion_candidate_head = Some("candidate".into());
        assert_eq!(needs_promotion_commit(run, "candidate", false), Ok(false));
        assert!(needs_promotion_commit(run, "changed", false).is_err());
        assert!(needs_promotion_commit(run, "candidate", true).is_err());
        run.promotion_candidate_head = None;
        assert!(needs_promotion_commit(run, "candidate", false).is_err());
    }

    #[test]
    fn consumed_promotion_token_stays_unusable_after_store_reload() {
        let mut store = run_store();
        let run = store.runs.get_mut("run-1").unwrap();
        run.state = "awaiting_promotion".into();
        run.promotion_token = Some("approved".into());
        run.promotion_expires_at = Some(100);
        consume_promotion_approval(run, "approved", 50).unwrap();
        let saved = serde_json::to_vec(&store).unwrap();
        let mut reloaded: RunStore = serde_json::from_slice(&saved).unwrap();
        let run = reloaded.runs.get_mut("run-1").unwrap();
        assert!(run.promotion_token.is_none());
        assert!(run.promotion_expires_at.is_none());
        assert_eq!(run.state, "awaiting_promotion");
        assert!(consume_promotion_approval(run, "approved", 51).is_err());
    }

    #[test]
    fn incorrect_or_expired_promotion_approval_cannot_be_consumed() {
        let mut store = run_store();
        let run = store.runs.get_mut("run-1").unwrap();
        run.state = "awaiting_promotion".into();
        run.promotion_token = Some("approved".into());
        run.promotion_expires_at = Some(100);
        assert!(consume_promotion_approval(run, "other", 50).is_err());
        assert_eq!(run.promotion_token.as_deref(), Some("approved"));
        assert!(consume_promotion_approval(run, "approved", 100).is_err());
        assert_eq!(run.promotion_token.as_deref(), Some("approved"));
    }

    #[test]
    fn automatic_verification_rejects_build_configuration_at_any_depth() {
        for path in [
            "build.rs", "src-tauri/build.rs", "crates/worker/build.rs",
            "Cargo.toml", "src-tauri/Cargo.toml", "package.json", "packages/ui/package.json",
            ".cargo/config.toml", "src-tauri/.cargo/config.toml", "nested/.cargo/config",
            "Cargo.lock", "src-tauri/Cargo.lock", "package-lock.json",
            "nested/package-lock.json", "npm-shrinkwrap.json", "nested/npm-shrinkwrap.json",
            ".npmrc", "packages/ui/.npmrc", "rust-toolchain", "rust-toolchain.toml",
            "nested/rust-toolchain", "nested/rust-toolchain.toml",
            r"src-tauri\.cargo\config.toml", r"src-tauri\build.rs",
            "SRC-TAURI/BUILD.RS", "nested/.CARGO/config.toml",
            "old.txt -> src-tauri/build.rs", "src-tauri/build.rs -> old.txt",
            "\"folder with spaces/package.json\"",
        ] {
            assert!(blocks_automatic_verification(path), "must require review: {path}");
        }
    }

    #[test]
    fn automatic_verification_allows_ordinary_source_and_documentation_paths() {
        for path in [
            "src/App.tsx", "src-tauri/src/lib.rs", "README.md", "docs/build.rs.md",
            "docs/Cargo.toml.example", "package-lock.json.md", "src/cargo_helpers.rs",
            "src/old.ts -> src/new.ts", r"src-tauri\src\agent_service.rs",
        ] {
            assert!(!blocks_automatic_verification(path), "ordinary source: {path}");
        }
    }

    #[test]
    fn background_refresh_slot_is_released_after_recorded_result() {
        let state = AgentServiceState::default();
        assert!(state.refreshing.lock().unwrap().insert("project".into()));
        assert!(!state.refreshing.lock().unwrap().insert("project".into()));
        {
            let _guard = RefreshGuard { state: &state, project_id: "project", result_recorded: true };
        }
        assert!(!state.refreshing.lock().unwrap().contains("project"));
        assert!(state.refresh_errors.lock().unwrap().is_empty());
    }

    #[test]
    fn interrupted_background_refresh_reports_error_and_releases_slot() {
        let state = AgentServiceState::default();
        state.refreshing.lock().unwrap().insert("project".into());
        {
            let _guard = RefreshGuard { state: &state, project_id: "project", result_recorded: false };
        }
        assert!(!state.refreshing.lock().unwrap().contains("project"));
        assert!(state.refresh_errors.lock().unwrap().contains_key("project"));
    }

}
