use codeguard_domain::config::CodeguardConfig;
use codeguard_domain::models::{ConstantDef, ScannedFile, SymbolInfo};
use codeguard_engines::ast::analyze_file_ast;
use codeguard_engines::constants::{ConstantDefExtractor, ConstantIndex};
use codeguard_engines::reuse::SymbolIndex;
use codeguard_infra::git_client::compute_workspace_git_signature;
use codeguard_infra::source_loader::{
    FileStamp, collect_all_file_stamps, collect_all_files, read_scanned_file,
};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

const FILE_CACHE_IDLE_TTL: Duration = Duration::from_secs(120);
const MAX_INCREMENTAL_FILES: usize = 50;

struct FileIndexEntry {
    len: u64,
    modified_ns: u128,
    exported_symbols: Vec<SymbolInfo>,
    constant_defs: Vec<ConstantDef>,
    readable: bool,
}

/// Compute CPU-friendly Rayon worker count:
/// - `CODEGUARD_THREADS=0` -> use all available cores (useful on CI)
/// - `CODEGUARD_THREADS=N` -> use `N` threads (`1..=max(cores*2, 16)` to guard against accidental DoS)
/// - unset/invalid         -> `(cores / 2).clamp(1, 4)` so 4-vCPU dev machines cap at 2 threads (~50% CPU)
///   and 8+ core machines cap at 4 threads, leaving headroom for IDE/LSP/OS.
pub fn resolve_thread_count(cores: usize, env_override: Option<&str>) -> usize {
    if let Some(raw) = env_override
        && let Ok(parsed) = raw.trim().parse::<usize>()
    {
        let max_threads = cores.max(1).saturating_mul(2).max(16);
        return if parsed == 0 {
            cores.max(1)
        } else {
            parsed.min(max_threads)
        };
    }
    (cores / 2).clamp(1, 4)
}

/// Configure the global Rayon thread pool once at process startup.
/// Pass `Some(1)` for single-file hooks (`pre-edit` / `post-edit`), or `None` to use
/// `CODEGUARD_THREADS` / `(cores / 2).clamp(1, 4)`.
pub fn configure_thread_pool(explicit_threads: Option<usize>) {
    let threads = match explicit_threads {
        Some(n) => n.max(1),
        None => {
            let cores = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4);
            let env_val = std::env::var("CODEGUARD_THREADS").ok();
            resolve_thread_count(cores, env_val.as_deref())
        }
    };
    let _ = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build_global();
}

/// Limit the global Rayon thread pool for long-lived MCP server daemons so worker threads
/// do not saturate vCPUs or pin per-thread allocator arenas in RSS while idle.
pub fn configure_mcp_thread_pool() {
    configure_thread_pool(None);
}

/// Memory-efficient in-memory session cache shared by MCP server and services so repeated queries
/// (`find_reuse`, `references`, `context`, `check_file`) run in < 5-15 ms without holding
/// hundreds of MB of raw file contents or AST `ident_counts` in RAM permanently.
#[derive(Default)]
pub struct WorkspaceSession {
    files: Vec<ScannedFile>,
    file_entries: HashMap<String, FileIndexEntry>,
    pub total_files: usize,
    pub sym_index: Option<SymbolIndex>,
    pub const_index: Option<ConstantIndex>,
    last_refresh: Option<Instant>,
    files_last_used: Option<Instant>,
    last_git_sig: String,
    last_refresh_reparsed: usize,
    sent_context_hashes: HashMap<String, String>,
}

impl WorkspaceSession {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of raw `ScannedFile` buffers currently retained in memory.
    pub fn cached_files_len(&self) -> usize {
        self.files.len()
    }

    /// Number of source files actually read & parsed during the most recent refresh
    /// (0 on unchanged / non-source git edits, K on incremental edits, N on cold rebuild).
    pub fn last_refresh_reparsed_files(&self) -> usize {
        self.last_refresh_reparsed
    }

    /// Borrow currently cached raw `ScannedFile` buffers (call `ensure_files_loaded` first).
    pub fn cached_files(&self) -> &[ScannedFile] {
        &self.files
    }

    /// Refresh compact `SymbolIndex` (symbols only, `analyses` dropped immediately) & `ConstantIndex`.
    /// Uses incremental `(len, modified_ns)` diffing so editing 1-50 files only reparses changed files.
    pub fn ensure_fresh(&mut self, root: &Path, cfg: &CodeguardConfig) {
        self.refresh(root, cfg, false);
    }

    /// Lazily load raw `ScannedFile` contents only for tools that genuinely scan full source
    /// (`codeguard_references`, `codeguard_complexity`), reading from disk at most once per refresh.
    pub fn ensure_files_loaded(&mut self, root: &Path, cfg: &CodeguardConfig) -> &[ScannedFile] {
        self.refresh(root, cfg, true);
        if self.files.is_empty() && self.total_files > 0 {
            self.files = collect_all_files(root, cfg);
            self.total_files = self.files.len();
        }
        self.files_last_used = Some(Instant::now());
        &self.files
    }

    fn refresh(&mut self, root: &Path, cfg: &CodeguardConfig, keep_files: bool) {
        let should_check = match self.last_refresh {
            None => true,
            Some(t) => t.elapsed() >= Duration::from_secs(3),
        };
        if !should_check && self.sym_index.is_some() {
            return;
        }

        let sig = compute_workspace_git_signature(root);
        if self.sym_index.is_some() && sig == self.last_git_sig {
            self.last_refresh = Some(Instant::now());
            self.last_refresh_reparsed = 0;
            return;
        }

        let stamps = collect_all_file_stamps(root, cfg);
        if self.sym_index.is_some()
            && !self.file_entries.is_empty()
            && self.try_incremental_refresh(&stamps, cfg, keep_files, &sig)
        {
            return;
        }

        self.full_rebuild(&stamps, cfg, keep_files, sig);
    }

    /// Clear the 3-second debounce timer without dropping cached entries (next `ensure_fresh`
    /// checks git signature & incremental file stamps immediately).
    pub fn reset_refresh_debounce(&mut self) {
        self.last_refresh = None;
    }

    fn try_incremental_refresh(
        &mut self,
        stamps: &[FileStamp],
        cfg: &CodeguardConfig,
        keep_files: bool,
        sig: &str,
    ) -> bool {
        let current_paths: HashSet<&str> = stamps.iter().map(|s| s.rel_path.as_str()).collect();
        let deleted: Vec<String> = self
            .file_entries
            .keys()
            .filter(|k| !current_paths.contains(k.as_str()))
            .cloned()
            .collect();
        let changed: Vec<&FileStamp> = stamps
            .iter()
            .filter(|s| {
                self.file_entries
                    .get(&s.rel_path)
                    .is_none_or(|e| e.len != s.len || e.modified_ns != s.modified_ns)
            })
            .collect();

        if changed.len() > MAX_INCREMENTAL_FILES {
            return false;
        }
        if changed.is_empty() && deleted.is_empty() {
            self.last_git_sig = sig.to_string();
            self.last_refresh = Some(Instant::now());
            self.last_refresh_reparsed = 0;
            return true;
        }

        let (reparsed, index_dirty) = self.apply_incremental_delta(&changed, &deleted, cfg);
        let total_readable = self.file_entries.values().filter(|e| e.readable).count();
        if !index_dirty {
            self.total_files = total_readable;
            self.last_git_sig = sig.to_string();
            self.last_refresh = Some(Instant::now());
            self.last_refresh_reparsed = 0;
            return true;
        }
        self.rebuild_indexes_from_entries(total_readable, reparsed, keep_files, sig);
        true
    }

    fn apply_incremental_delta(
        &mut self,
        changed: &[&FileStamp],
        deleted: &[String],
        cfg: &CodeguardConfig,
    ) -> (usize, bool) {
        let had_cached_files = !self.files.is_empty();
        let mut index_dirty = false;
        for del in deleted {
            if self.file_entries.remove(del).is_some_and(|e| e.readable) {
                index_dirty = true;
            }
        }
        if had_cached_files && !deleted.is_empty() {
            let del_set: HashSet<&str> = deleted.iter().map(String::as_str).collect();
            self.files
                .retain(|f| !del_set.contains(f.rel_path.as_str()));
        }

        let read_results = read_changed_stamps(changed);
        let mut scanned_changed = Vec::new();
        for (st, maybe_sf) in read_results {
            match maybe_sf {
                Some(sf) => scanned_changed.push((st, sf)),
                None => {
                    if self.record_unreadable_entry(st, had_cached_files) {
                        index_dirty = true;
                    }
                }
            }
        }

        let reparsed_count = scanned_changed.len();
        if reparsed_count == 0 {
            return (0, index_dirty);
        }
        index_dirty = true;

        let parsed_updates = parse_changed_files(scanned_changed, cfg);
        for (st, sf, mut syms, defs) in parsed_updates {
            if let Some(prev) = self.file_entries.get(&st.rel_path) {
                let prev_usage: HashMap<&str, usize> = prev
                    .exported_symbols
                    .iter()
                    .map(|s| (s.name.as_str(), s.usage_count))
                    .collect();
                for s in &mut syms {
                    if let Some(&cnt) = prev_usage.get(s.name.as_str()) {
                        s.usage_count = cnt;
                    }
                }
            }
            self.file_entries.insert(
                st.rel_path.clone(),
                FileIndexEntry {
                    len: st.len,
                    modified_ns: st.modified_ns,
                    exported_symbols: syms,
                    constant_defs: defs,
                    readable: true,
                },
            );
            if had_cached_files {
                if let Some(slot) = self.files.iter_mut().find(|f| f.rel_path == sf.rel_path) {
                    *slot = sf;
                } else {
                    self.files.push(sf);
                }
            }
        }
        (reparsed_count, index_dirty)
    }

    fn record_unreadable_entry(&mut self, st: FileStamp, had_cached_files: bool) -> bool {
        let was_readable = self
            .file_entries
            .get(&st.rel_path)
            .is_some_and(|e| e.readable);
        if was_readable && had_cached_files {
            self.files.retain(|f| f.rel_path != st.rel_path);
        }
        self.file_entries.insert(
            st.rel_path,
            FileIndexEntry {
                len: st.len,
                modified_ns: st.modified_ns,
                exported_symbols: Vec::new(),
                constant_defs: Vec::new(),
                readable: false,
            },
        );
        was_readable
    }

    fn rebuild_indexes_from_entries(
        &mut self,
        total_files: usize,
        reparsed_count: usize,
        keep_files: bool,
        sig: &str,
    ) {
        let all_syms: Vec<SymbolInfo> = self
            .file_entries
            .values()
            .flat_map(|e| e.exported_symbols.iter().cloned())
            .collect();
        let all_defs: Vec<ConstantDef> = self
            .file_entries
            .values()
            .flat_map(|e| e.constant_defs.iter().cloned())
            .collect();

        self.total_files = total_files;
        self.sym_index = Some(SymbolIndex::from_symbols(all_syms));
        self.const_index = Some(ConstantIndex::build_from_defs(all_defs));
        self.last_git_sig = sig.to_string();
        self.last_refresh = Some(Instant::now());
        self.last_refresh_reparsed = reparsed_count;
        self.sent_context_hashes.clear();
        if keep_files && !self.files.is_empty() {
            self.files_last_used = Some(Instant::now());
        }
    }

    fn full_rebuild(
        &mut self,
        stamps: &[FileStamp],
        cfg: &CodeguardConfig,
        keep_files: bool,
        sig: String,
    ) {
        let stamp_by_path: HashMap<&str, (u64, u128)> = stamps
            .iter()
            .map(|s| (s.rel_path.as_str(), (s.len, s.modified_ns)))
            .collect();
        let files: Vec<ScannedFile> = stamps.par_iter().filter_map(read_scanned_file).collect();
        self.total_files = files.len();

        let mut idx = SymbolIndex::build(&files);
        let mut syms_by_file: HashMap<String, Vec<SymbolInfo>> = HashMap::new();
        for s in &idx.symbols {
            syms_by_file
                .entry(s.file.clone())
                .or_default()
                .push(s.clone());
        }
        idx.drop_analyses();

        let const_extractor = ConstantDefExtractor::new(&cfg.constants);
        let per_file_defs: Vec<(String, Vec<ConstantDef>)> = files
            .par_iter()
            .map(|f| (f.rel_path.clone(), const_extractor.extract(f)))
            .collect();
        let mut all_defs = Vec::new();
        let mut entries = HashMap::with_capacity(stamps.len());
        for (rel, defs) in per_file_defs {
            all_defs.extend(defs.iter().cloned());
            let (len, modified_ns) = stamp_by_path.get(rel.as_str()).copied().unwrap_or((0, 0));
            let exported_symbols = syms_by_file.remove(&rel).unwrap_or_default();
            entries.insert(
                rel,
                FileIndexEntry {
                    len,
                    modified_ns,
                    exported_symbols,
                    constant_defs: defs,
                    readable: true,
                },
            );
        }
        // Record unreadable / non-UTF-8 source stamps so future incremental refreshes do not
        // repeatedly classify them as newly changed files.
        for st in stamps {
            entries
                .entry(st.rel_path.clone())
                .or_insert_with(|| FileIndexEntry {
                    len: st.len,
                    modified_ns: st.modified_ns,
                    exported_symbols: Vec::new(),
                    constant_defs: Vec::new(),
                    readable: false,
                });
        }

        let cidx = ConstantIndex::build_from_defs(all_defs);
        if keep_files {
            self.files = files;
            self.files_last_used = Some(Instant::now());
        } else {
            self.files = Vec::new();
            self.files_last_used = None;
        }
        self.file_entries = entries;
        self.sym_index = Some(idx);
        self.const_index = Some(cidx);
        self.last_git_sig = sig;
        self.last_refresh = Some(Instant::now());
        self.last_refresh_reparsed = self.total_files;
        self.sent_context_hashes.clear();
    }

    /// Release raw `ScannedFile` buffer once it has been idle for `FILE_CACHE_IDLE_TTL`.
    pub fn evict_idle_files(&mut self) {
        self.evict_idle_files_after(FILE_CACHE_IDLE_TTL);
    }

    /// Release raw `ScannedFile` buffer once it has been idle for at least `ttl`.
    pub fn evict_idle_files_after(&mut self, ttl: Duration) {
        if let Some(last) = self.files_last_used
            && last.elapsed() >= ttl
            && !self.files.is_empty()
        {
            self.files = Vec::new();
            self.files_last_used = None;
        }
    }

    /// Record a fingerprint for a static `codeguard_context` section (e.g. `rules:backend:ts`).
    /// Returns `true` if the exact same payload was already sent earlier in this session.
    pub fn mark_context_section_sent(&mut self, key: &str, fingerprint: &str) -> bool {
        if self.sent_context_hashes.get(key).map(String::as_str) == Some(fingerprint) {
            return true;
        }
        self.sent_context_hashes
            .insert(key.to_string(), fingerprint.to_string());
        false
    }

    pub fn invalidate(&mut self) {
        self.last_refresh = None;
        self.files_last_used = None;
        self.files = Vec::new();
        self.file_entries.clear();
        self.sym_index = None;
        self.const_index = None;
        self.last_refresh_reparsed = 0;
        self.sent_context_hashes.clear();
    }
}

fn read_changed_stamps(changed: &[&FileStamp]) -> Vec<(FileStamp, Option<ScannedFile>)> {
    if changed.len() <= 2 {
        changed
            .iter()
            .map(|s| ((*s).clone(), read_scanned_file(s)))
            .collect()
    } else {
        changed
            .par_iter()
            .map(|s| ((*s).clone(), read_scanned_file(s)))
            .collect()
    }
}

fn parse_changed_files(
    scanned_changed: Vec<(FileStamp, ScannedFile)>,
    cfg: &CodeguardConfig,
) -> Vec<(FileStamp, ScannedFile, Vec<SymbolInfo>, Vec<ConstantDef>)> {
    let const_extractor = ConstantDefExtractor::new(&cfg.constants);
    let parse_one = |(st, sf): (FileStamp, ScannedFile)| {
        let ast = analyze_file_ast(&sf);
        let defs = const_extractor.extract(&sf);
        (st, sf, ast.exported_symbols, defs)
    };
    if scanned_changed.len() <= 2 {
        scanned_changed.into_iter().map(parse_one).collect()
    } else {
        scanned_changed.into_par_iter().map(parse_one).collect()
    }
}
