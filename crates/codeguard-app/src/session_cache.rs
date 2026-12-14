use codeguard_domain::config::CodeguardConfig;
use codeguard_domain::models::ScannedFile;
use codeguard_engines::constants::ConstantIndex;
use codeguard_engines::reuse::SymbolIndex;
use codeguard_infra::git_client::compute_workspace_git_signature;
use codeguard_infra::source_loader::collect_all_files;
use std::path::Path;
use std::time::{Duration, Instant};

/// In-memory session cache shared by MCP server and services so repeated queries
/// (`find_reuse`, `references`, `context`, `check_file`) run in < 5-15 ms.
#[derive(Default)]
pub struct WorkspaceSession {
    pub files: Vec<ScannedFile>,
    pub sym_index: Option<SymbolIndex>,
    pub const_index: Option<ConstantIndex>,
    last_refresh: Option<Instant>,
    last_git_sig: String,
}

impl WorkspaceSession {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn ensure_fresh(&mut self, root: &Path, cfg: &CodeguardConfig) {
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
        let idx = SymbolIndex::build(&files);
        let cidx = ConstantIndex::build(&files, &cfg.constants);
        self.files = files;
        self.sym_index = Some(idx);
        self.const_index = Some(cidx);
        self.last_git_sig = sig;
        self.last_refresh = Some(Instant::now());
    }

    pub fn invalidate(&mut self) {
        self.last_refresh = None;
        self.sym_index = None;
        self.const_index = None;
    }
}
