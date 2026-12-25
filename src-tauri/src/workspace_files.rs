//! Bounded, workspace-confined file operations for the Developer Agent.
//!
//! This module deliberately does not follow symbolic links.  Canonical path
//! checks provide defence in depth, but callers must still serialize writes to
//! a workspace: `std` alone cannot close every path-swap race on every OS.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
pub enum WorkspaceFileError {
    InvalidWorkspace,
    InvalidRelativePath,
    OutsideWorkspace,
    SymlinkNotAllowed,
    LimitExceeded(&'static str),
    FileTooLarge { limit: u64 },
    NotUtf8,
    ContentChanged { expected: String, actual: Option<String> },
    Io(io::Error),
}

impl fmt::Display for WorkspaceFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWorkspace => write!(f, "workspace is not an accessible directory"),
            Self::InvalidRelativePath => write!(f, "path must be a non-empty, safe relative path"),
            Self::OutsideWorkspace => write!(f, "path resolves outside the workspace"),
            Self::SymlinkNotAllowed => write!(f, "symbolic links and junctions are not allowed"),
            Self::LimitExceeded(kind) => write!(f, "workspace {kind} limit exceeded"),
            Self::FileTooLarge { limit } => write!(f, "file exceeds the {limit}-byte limit"),
            Self::NotUtf8 => write!(f, "file is not valid UTF-8"),
            Self::ContentChanged { expected, actual } => write!(
                f,
                "content changed (expected {expected}, found {})",
                actual.as_deref().unwrap_or("missing")
            ),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for WorkspaceFileError {}

impl From<io::Error> for WorkspaceFileError {
    fn from(value: io::Error) -> Self { Self::Io(value) }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceFile {
    pub relative_path: PathBuf,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct ListOptions {
    pub max_files: usize,
    pub max_depth: usize,
    pub ignore_directories: Vec<String>,
}

impl Default for ListOptions {
    fn default() -> Self {
        Self {
            max_files: 20_000,
            max_depth: 32,
            ignore_directories: [".git", "node_modules", "target", "dist", "build", ".idea", ".vscode"]
                .into_iter().map(str::to_owned).collect(),
        }
    }
}

fn canonical_workspace(workspace: &Path) -> Result<PathBuf, WorkspaceFileError> {
    let root = workspace.canonicalize().map_err(|_| WorkspaceFileError::InvalidWorkspace)?;
    if !root.is_dir() || root.parent().is_none() { return Err(WorkspaceFileError::InvalidWorkspace); }
    Ok(root)
}

fn validate_relative(relative: &Path) -> Result<(), WorkspaceFileError> {
    if relative.as_os_str().is_empty() || relative.is_absolute() {
        return Err(WorkspaceFileError::InvalidRelativePath);
    }
    if relative.components().any(|part| !matches!(part, Component::Normal(_))) {
        return Err(WorkspaceFileError::InvalidRelativePath);
    }
    Ok(())
}

/// Resolves an existing file or directory and proves that it remains below the
/// canonical workspace. Symlink/junction path components are rejected.
pub fn resolve_existing_path(workspace: &Path, relative: &Path) -> Result<PathBuf, WorkspaceFileError> {
    let root = canonical_workspace(workspace)?;
    validate_relative(relative)?;
    let mut current = root.clone();
    for component in relative.components() {
        let Component::Normal(name) = component else { unreachable!() };
        current.push(name);
        if fs::symlink_metadata(&current)?.file_type().is_symlink() {
            return Err(WorkspaceFileError::SymlinkNotAllowed);
        }
    }
    let resolved = current.canonicalize()?;
    if !resolved.starts_with(&root) { return Err(WorkspaceFileError::OutsideWorkspace); }
    Ok(resolved)
}

/// Resolves a possibly new file path. Every existing ancestor is checked and
/// the immediate parent must already exist, preventing writes through links.
pub fn resolve_write_path(workspace: &Path, relative: &Path) -> Result<PathBuf, WorkspaceFileError> {
    let root = canonical_workspace(workspace)?;
    validate_relative(relative)?;
    let target = root.join(relative);
    let parent = target.parent().ok_or(WorkspaceFileError::InvalidRelativePath)?;
    let parent_relative = parent.strip_prefix(&root).map_err(|_| WorkspaceFileError::OutsideWorkspace)?;
    let resolved_parent = if parent_relative.as_os_str().is_empty() {
        root.clone()
    } else {
        resolve_existing_path(&root, parent_relative)?
    };
    if resolved_parent != parent || !resolved_parent.starts_with(&root) {
        return Err(WorkspaceFileError::OutsideWorkspace);
    }
    if let Ok(metadata) = fs::symlink_metadata(&target) {
        if metadata.file_type().is_symlink() { return Err(WorkspaceFileError::SymlinkNotAllowed); }
        let resolved = target.canonicalize()?;
        if !resolved.starts_with(&root) { return Err(WorkspaceFileError::OutsideWorkspace); }
    }
    Ok(target)
}

pub fn list_workspace_files(workspace: &Path, options: &ListOptions) -> Result<Vec<WorkspaceFile>, WorkspaceFileError> {
    let root = canonical_workspace(workspace)?;
    let mut files = Vec::new();
    let mut pending = vec![(root.clone(), 0usize)];
    while let Some((directory, depth)) = pending.pop() {
        if depth > options.max_depth { return Err(WorkspaceFileError::LimitExceeded("depth")); }
        let canonical = directory.canonicalize()?;
        if !canonical.starts_with(&root) { return Err(WorkspaceFileError::OutsideWorkspace); }
        for entry in fs::read_dir(&canonical)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_symlink() { continue; }
            let path = entry.path();
            if file_type.is_dir() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if options.ignore_directories.iter().any(|ignored| ignored == &name) { continue; }
                if depth == options.max_depth { return Err(WorkspaceFileError::LimitExceeded("depth")); }
                pending.push((path, depth + 1));
            } else if file_type.is_file() {
                if files.len() >= options.max_files { return Err(WorkspaceFileError::LimitExceeded("file count")); }
                let relative_path = path.strip_prefix(&root).map_err(|_| WorkspaceFileError::OutsideWorkspace)?.to_path_buf();
                files.push(WorkspaceFile { relative_path, size: entry.metadata()?.len() });
            }
        }
    }
    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(files)
}

pub fn read_utf8_limited(workspace: &Path, relative: &Path, max_bytes: u64) -> Result<String, WorkspaceFileError> {
    let path = resolve_existing_path(workspace, relative)?;
    let metadata = fs::metadata(&path)?;
    if !metadata.is_file() { return Err(WorkspaceFileError::InvalidRelativePath); }
    if metadata.len() > max_bytes { return Err(WorkspaceFileError::FileTooLarge { limit: max_bytes }); }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(path)?.take(max_bytes.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes { return Err(WorkspaceFileError::FileTooLarge { limit: max_bytes }); }
    String::from_utf8(bytes).map_err(|_| WorkspaceFileError::NotUtf8)
}

/// Writes only if the current SHA-256 matches `expected_hash`. `None` means
/// that the target is expected not to exist, preventing blind overwrites.
pub fn atomic_write_utf8(
    workspace: &Path,
    relative: &Path,
    content: &str,
    expected_hash: Option<&str>,
    max_bytes: u64,
) -> Result<String, WorkspaceFileError> {
    if content.len() as u64 > max_bytes { return Err(WorkspaceFileError::FileTooLarge { limit: max_bytes }); }
    let target = resolve_write_path(workspace, relative)?;
    let actual = match fs::read(&target) {
        Ok(bytes) => Some(sha256_hex(&bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let expected = expected_hash.map(str::to_ascii_lowercase);
    if expected.as_deref() != actual.as_deref() {
        return Err(WorkspaceFileError::ContentChanged {
            expected: expected.unwrap_or_else(|| "missing".to_owned()),
            actual,
        });
    }

    // Revalidate after reading. This narrows (but cannot fully eliminate with
    // portable std APIs) the path-swap window.
    if resolve_write_path(workspace, relative)? != target { return Err(WorkspaceFileError::OutsideWorkspace); }
    let parent = target.parent().ok_or(WorkspaceFileError::InvalidRelativePath)?;
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(".daw-write-{}-{nonce}-{sequence}.tmp", std::process::id()));
    let result = (|| -> Result<(), WorkspaceFileError> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&temp)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, &target)?;
        if let Ok(directory) = File::open(parent) { let _ = directory.sync_all(); }
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_file(&temp); }
    result?;
    Ok(sha256_hex(content.as_bytes()))
}

pub fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    ];
    let mut data = input.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    data.push(0x80);
    while data.len() % 64 != 56 { data.push(0); }
    data.extend_from_slice(&bit_len.to_be_bytes());
    let mut h = [0x6a09e667u32,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    for chunk in data.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in w[..16].iter_mut().enumerate() {
            *word = u32::from_be_bytes(chunk[i*4..i*4+4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh=g; g=f; f=e; e=d.wrapping_add(t1); d=c; c=b; b=a; a=t1.wrapping_add(t2);
        }
        let next = [a,b,c,d,e,f,g,hh];
        for i in 0..8 { h[i] = h[i].wrapping_add(next[i]); }
    }
    h.iter().map(|word| format!("{word:08x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace() -> PathBuf {
        let path = std::env::temp_dir().join(format!("daw-workspace-files-{}-{}", std::process::id(), TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn rejects_traversal_and_limits_reads() {
        let root = workspace();
        fs::write(root.join("file.txt"), "hello").unwrap();
        assert!(matches!(resolve_existing_path(&root, Path::new("../file.txt")), Err(WorkspaceFileError::InvalidRelativePath)));
        assert!(matches!(read_utf8_limited(&root, Path::new("file.txt"), 4), Err(WorkspaceFileError::FileTooLarge { .. })));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn lists_with_ignores_and_file_limit() {
        let root = workspace();
        fs::create_dir(root.join(".git")).unwrap();
        fs::write(root.join(".git/secret"), "x").unwrap();
        fs::write(root.join("visible"), "x").unwrap();
        let files = list_workspace_files(&root, &ListOptions::default()).unwrap();
        assert_eq!(files.iter().map(|f| &f.relative_path).collect::<Vec<_>>(), vec![&PathBuf::from("visible")]);
        let options = ListOptions { max_files: 0, ..ListOptions::default() };
        assert!(matches!(list_workspace_files(&root, &options), Err(WorkspaceFileError::LimitExceeded("file count"))));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn atomic_write_requires_expected_state() {
        let root = workspace();
        let hash = atomic_write_utf8(&root, Path::new("file.txt"), "one", None, 100).unwrap();
        assert!(matches!(atomic_write_utf8(&root, Path::new("file.txt"), "two", None, 100), Err(WorkspaceFileError::ContentChanged { .. })));
        let new_hash = atomic_write_utf8(&root, Path::new("file.txt"), "two", Some(&hash), 100).unwrap();
        assert_eq!(new_hash, sha256_hex(b"two"));
        assert_eq!(fs::read_to_string(root.join("file.txt")).unwrap(), "two");
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape() {
        use std::os::unix::fs::symlink;
        let root = workspace();
        let outside = workspace();
        fs::write(outside.join("secret"), "x").unwrap();
        symlink(&outside, root.join("link")).unwrap();
        assert!(matches!(resolve_existing_path(&root, Path::new("link/secret")), Err(WorkspaceFileError::SymlinkNotAllowed)));
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }
}
