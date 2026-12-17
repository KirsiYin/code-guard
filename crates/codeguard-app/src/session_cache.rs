use codeguard_domain::config::CodeguardConfig;
use codeguard_domain::models::ScannedFile;
use codeguard_engines::constants::ConstantIndex;
use codeguard_engines::reuse::SymbolIndex;
use codeguard_infra::git_client::compute_workspace_git_signature;
use codeguard_infra::source_loader::collect_all_files;
use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

const FILE_CACHE_IDLE_TTL: Duration = Duration::from_secs(120);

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
    pub total_files: usize,
    pub sym_index: Option<SymbolIndex>,
    pub const_index: Option<ConstantIndex>,
    last_refresh: Option<Instant>,
    files_last_used: Option<Instant>,
    last_git_sig: String,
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

    /// Borrow currently cached raw `ScannedFile` buffers (call `ensure_files_loaded` first).
    pub fn cached_files(&self) -> &[ScannedFile] {
        &self.files
    }

    /// Refresh compact `SymbolIndex` (symbols only, `analyses` dropped immediately) & `ConstantIndex`.
    /// Does NOT keep raw `files` contents in RAM unless explicitly requested via `ensure_files_loaded`.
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
            return;
        }

        let files = collect_all_files(root, cfg);
        self.total_files = files.len();
        let mut idx = SymbolIndex::build(&files);
        idx.drop_analyses(); // Free ~40-60 MB of per-file ident_counts unused by MCP queries
        let cidx = ConstantIndex::build(&files, &cfg.constants);
        if keep_files {
            self.files = files;
            self.files_last_used = Some(Instant::now());
        } else {
            self.files = Vec::new();
            self.files_last_used = None;
        }
        self.sym_index = Some(idx);
        self.const_index = Some(cidx);
        self.last_git_sig = sig;
        self.last_refresh = Some(Instant::now());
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
        self.sym_index = None;
        self.const_index = None;
        self.sent_context_hashes.clear();
    }
}
