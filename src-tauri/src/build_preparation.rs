//! Prepare this application's disposable lab without executing repository hooks.
//! Other projects are untouched; normal builds remain governed by process policy.
use std::{fs, io::{Read, Write}, path::{Path, PathBuf}};
use tauri::Manager;

fn is_workshop(package: &serde_json::Value, config: &serde_json::Value) -> bool {
    package["name"] == "daniels-ai-workshop"
        && config["identifier"] == "ch.dsgsuisse.daniels-ai-workshop"
        && config.pointer("/bundle/externalBin").and_then(|v| v.as_array())
            .is_some_and(|bins| bins.len() == 1 && bins[0] == "binaries/opencode")
}

fn read_manifest(lab: &Path, relative: &str) -> Result<serde_json::Value, String> {
    let text = crate::workspace_files::read_utf8_limited(lab, Path::new(relative), 128 * 1024)
        .map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|_| "Ungültige Workshop-Buildkonfiguration.".into())
}

pub(crate) fn prepare_workshop_lab(app: &tauri::AppHandle, lab: &Path) -> Result<(), String> {
    if !lab.join("package.json").exists() || !lab.join("src-tauri/tauri.conf.json").exists() { return Ok(()); }
    let package = read_manifest(lab, "package.json")?;
    if package["name"] != "daniels-ai-workshop" { return Ok(()); }
    let config = read_manifest(lab, "src-tauri/tauri.conf.json")?;
    if !is_workshop(&package, &config) {
        return Err("Workshop-Sidecar-Konfiguration wurde verändert; automatische Vorbereitung verweigert.".into());
    }
    if !cfg!(all(windows, target_arch = "x86_64")) {
        return Err("Der Workshop-Lab-Build benötigt derzeit Windows x64.".into());
    }
    crate::workspace_files::resolve_existing_path(lab, Path::new("src-tauri/Cargo.lock"))
        .map_err(|_| "Im Workshop-Lab fehlt das eingecheckte Cargo.lock.".to_string())?;
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(resources) = app.path().resource_dir() { candidates.push(resources.join("opencode.exe")); }
    if let Ok(executable) = std::env::current_exe() {
        if let Some(parent) = executable.parent() { candidates.push(parent.join("opencode.exe")); }
    }
    let source = candidates.into_iter().find(|p| p.is_file())
        .ok_or("Der mitgelieferte OpenCode-Sidecar fehlt; Installation reparieren.")?;
    crate::opencode_supervisor::verify_pinned_version(&source, "1.18.31").map_err(|e| e.to_string())?;
    copy_sidecar(lab, &source)
}

fn copy_sidecar(lab: &Path, source: &Path) -> Result<(), String> {
    const LIMIT: u64 = 256 * 1024 * 1024;
    let directory = Path::new("src-tauri/binaries");
    if !lab.join(directory).exists() {
        let path = crate::workspace_files::resolve_write_path(lab, directory).map_err(|e| e.to_string())?;
        fs::create_dir(&path).map_err(|e| e.to_string())?;
    }
    crate::workspace_files::resolve_existing_path(lab, directory).map_err(|e| e.to_string())?;
    let relative = directory.join("opencode-x86_64-pc-windows-msvc.exe");
    let target = crate::workspace_files::resolve_write_path(lab, &relative).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    fs::File::open(source).map_err(|e| e.to_string())?.take(LIMIT + 1)
        .read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.is_empty() || bytes.len() as u64 > LIMIT { return Err("Unzulässige Sidecar-Dateigrösse.".into()); }
    if target.exists() {
        let metadata = fs::metadata(&target).map_err(|e| e.to_string())?;
        if metadata.len() != bytes.len() as u64 || fs::read(&target).map_err(|e| e.to_string())? != bytes {
            return Err("Vorhandener Lab-Sidecar weicht von der Installation ab; kein automatisches Überschreiben.".into());
        }
        return Ok(());
    }
    // create_new refuses a concurrent file/link replacement. No repository code
    // or download is executed to prepare this known, ignored build resource.
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&target).map_err(|e| e.to_string())?;
    if let Err(error) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&target);
        return Err(error.to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preparation_requires_exact_application_and_sidecar_contract() {
        let package = serde_json::json!({"name":"daniels-ai-workshop"});
        let mut config = serde_json::json!({"identifier":"ch.dsgsuisse.daniels-ai-workshop","bundle":{"externalBin":["binaries/opencode"]}});
        assert!(is_workshop(&package, &config));
        config["bundle"]["externalBin"] = serde_json::json!(["../../untrusted"]);
        assert!(!is_workshop(&package, &config));
    }
    #[test]
    fn lab_preparation_copies_once_and_refuses_changed_binary() {
        let root = std::env::temp_dir().join(crate::generated_id("lab-preparation-test"));
        fs::create_dir_all(root.join("src-tauri")).unwrap();
        let source = root.join("source.exe");
        fs::write(&source, b"test binary").unwrap();
        copy_sidecar(&root, &source).unwrap();
        copy_sidecar(&root, &source).unwrap();
        fs::write(root.join("src-tauri/binaries/opencode-x86_64-pc-windows-msvc.exe"), b"changed").unwrap();
        assert!(copy_sidecar(&root, &source).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
