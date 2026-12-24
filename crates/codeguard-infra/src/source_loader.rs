use crate::error::{InfraError, Result};
use codeguard_domain::config::{
    CodeguardConfig, WorkspaceConfig, find_workspace_for_rel_path, is_source_file, lang_from_path,
};
use codeguard_domain::models::ScannedFile;
use codeguard_domain::util::{build_globset, is_excluded_build_path};
use ignore::WalkBuilder;
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// Lightweight file metadata stamp used for incremental cache refreshes without reading file contents.
#[derive(Debug, Clone)]
pub struct FileStamp {
    pub workspace: String,
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub lang: &'static str,
    pub len: u64,
    pub modified_ns: u128,
}

pub fn collect_workspace_file_stamps(root: &Path, ws: &WorkspaceConfig) -> Vec<FileStamp> {
    let ws_root = if ws.root == "." {
        root.to_path_buf()
    } else {
        root.join(&ws.root)
    };
    if !ws_root.exists() {
        return Vec::new();
    }

    let ignore_set = build_globset(&ws.ignore_paths);
    let walker = WalkBuilder::new(&ws_root)
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .build();

    let mut stamps = Vec::new();
    for entry in walker.flatten() {
        let p = entry.path();
        if !p.is_file() || !is_source_file(p) {
            continue;
        }
        let rel_ws = p
            .strip_prefix(&ws_root)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/");

        if is_excluded_build_path(&rel_ws) {
            continue;
        }
        if let Some(ref ig) = ignore_set
            && ig.is_match(&rel_ws)
        {
            continue;
        }
        let Ok(meta) = fs::metadata(p) else {
            continue;
        };
        if meta.len() > 512 * 1024 {
            continue;
        }
        let modified_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let rel_path = p
            .strip_prefix(root)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/");
        stamps.push(FileStamp {
            workspace: ws.name.clone(),
            rel_path,
            abs_path: p.to_path_buf(),
            lang: lang_from_path(p),
            len: meta.len(),
            modified_ns,
        });
    }
    stamps
}

pub fn collect_all_file_stamps(root: &Path, cfg: &CodeguardConfig) -> Vec<FileStamp> {
    let mut all = Vec::new();
    for ws in &cfg.workspaces {
        all.extend(collect_workspace_file_stamps(root, ws));
    }
    all
}

pub fn read_scanned_file(stamp: &FileStamp) -> Option<ScannedFile> {
    let content = fs::read_to_string(&stamp.abs_path).ok()?;
    Some(ScannedFile {
        workspace: stamp.workspace.clone(),
        rel_path: stamp.rel_path.clone(),
        lang: stamp.lang,
        content,
    })
}

/// Ensure a target path exists and resolves strictly inside `root` (blocks path traversal).
pub fn resolve_safe_path(root: &Path, fp: &str) -> Result<PathBuf> {
    let raw = if Path::new(fp).is_absolute() {
        PathBuf::from(fp)
    } else {
        root.join(fp)
    };
    if !raw.is_file() {
        return Err(InfraError::FileNotFound(fp.to_string()));
    }
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let canon_file = fs::canonicalize(&raw)?;
    if !canon_file.starts_with(&canon_root) {
        return Err(InfraError::PathOutsideRoot(fp.to_string()));
    }
    Ok(canon_file)
}

pub fn load_single_scanned(root: &Path, cfg: &CodeguardConfig, fp: &str) -> Result<ScannedFile> {
    let abs = resolve_safe_path(root, fp)?;
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let rel = abs
        .strip_prefix(&canon_root)
        .unwrap_or(&abs)
        .to_string_lossy()
        .replace('\\', "/");
    let ws_name = find_workspace_for_rel_path(&cfg.workspaces, &rel)
        .map(|w| w.name.clone())
        .unwrap_or_else(|| "default".into());

    Ok(ScannedFile {
        workspace: ws_name,
        rel_path: rel,
        lang: lang_from_path(&abs),
        content: fs::read_to_string(&abs)?,
    })
}

pub fn collect_workspace_files(root: &Path, ws: &WorkspaceConfig) -> Vec<ScannedFile> {
    let stamps = collect_workspace_file_stamps(root, ws);
    stamps.par_iter().filter_map(read_scanned_file).collect()
}

pub fn collect_all_files(root: &Path, cfg: &CodeguardConfig) -> Vec<ScannedFile> {
    let mut all = Vec::new();
    for ws in &cfg.workspaces {
        all.extend(collect_workspace_files(root, ws));
    }
    all
}

/// Deterministic sorted bounded-depth DFS file walker shared across config/tool discovery.
pub fn walk_files_bounded(
    start: PathBuf,
    max_depth: usize,
    skip_dir: impl Fn(&str) -> bool,
    mut on_file: impl FnMut(&Path, &str) -> std::ops::ControlFlow<()>,
) {
    let mut stack = vec![(start, 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > max_depth {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut sorted: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        sorted.sort();
        for path in sorted {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if path.is_dir() {
                if !skip_dir(name) {
                    stack.push((path, depth + 1));
                }
            } else if on_file(&path, name).is_break() {
                return;
            }
        }
    }
}
