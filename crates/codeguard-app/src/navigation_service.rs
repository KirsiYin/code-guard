use crate::session_cache::WorkspaceSession;
use anyhow::Result;
use codeguard_domain::config::CodeguardConfig;
use codeguard_domain::models::{
    FunctionComplexity, OutlineEntry, ReferenceHit, ScannedFile, SymbolInfo,
};
use codeguard_engines::ast::{
    analyze_file_complexity, extract_outline, find_ast_references_in_file_with_options,
    read_symbol_slice,
};
use codeguard_engines::reuse::SymbolIndex;
use codeguard_infra::source_loader::{collect_all_files, load_single_scanned};
use rayon::prelude::*;
use std::path::Path;
use std::time::Instant;

pub struct OutlineResult {
    pub file: String,
    pub total_lines: usize,
    pub entries: Vec<OutlineEntry>,
}

pub struct ReadSymbolResult {
    pub file: String,
    pub lang: &'static str,
    pub slices: Vec<(OutlineEntry, String)>,
}

pub struct ReuseSearchResult {
    pub total_indexed: usize,
    pub total_files: usize,
    pub matches: Vec<SymbolInfo>,
}

pub struct ComplexityReportResult {
    pub duration_ms: u128,
    pub total_functions: usize,
    pub critical: usize,
    pub high: usize,
    pub functions: Vec<FunctionComplexity>,
}

pub struct NavigationService;

impl NavigationService {
    pub fn outline(
        root: &Path,
        cfg: &CodeguardConfig,
        fp: &str,
        filter: Option<&str>,
    ) -> Result<OutlineResult> {
        let scanned = load_single_scanned(root, cfg, fp)?;
        let total_lines = scanned.content.lines().count();
        let mut entries = extract_outline(&scanned);
        if let Some(f) = filter {
            let fl = f.to_lowercase();
            if !fl.is_empty() {
                entries.retain(|e| {
                    e.name.to_lowercase().contains(&fl) || e.signature.to_lowercase().contains(&fl)
                });
            }
        }
        Ok(OutlineResult {
            file: scanned.rel_path,
            total_lines,
            entries,
        })
    }

    pub fn read_symbol(
        root: &Path,
        cfg: &CodeguardConfig,
        fp: &str,
        symbol: &str,
    ) -> Result<ReadSymbolResult> {
        if symbol.trim().is_empty() {
            anyhow::bail!("symbol_name is required");
        }
        let scanned = load_single_scanned(root, cfg, fp)?;
        let slices = read_symbol_slice(&scanned, symbol);
        Ok(ReadSymbolResult {
            file: scanned.rel_path,
            lang: scanned.lang,
            slices,
        })
    }

    pub fn find_references(
        root: &Path,
        cfg: &CodeguardConfig,
        session: Option<&mut WorkspaceSession>,
        symbol: &str,
        workspace: Option<&str>,
    ) -> Result<Vec<ReferenceHit>> {
        Self::find_references_with_options(root, cfg, session, symbol, workspace, false)
    }

    pub fn find_references_with_options(
        root: &Path,
        cfg: &CodeguardConfig,
        session: Option<&mut WorkspaceSession>,
        symbol: &str,
        workspace: Option<&str>,
        include_enclosing_symbol: bool,
    ) -> Result<Vec<ReferenceHit>> {
        let sym = symbol.trim();
        if sym.is_empty() {
            anyhow::bail!("symbol_name is required");
        }

        let owned_files: Vec<ScannedFile>;
        let files: &[ScannedFile] = match session {
            Some(sess) => sess.ensure_files_loaded(root, cfg),
            None => {
                owned_files = collect_all_files(root, cfg);
                &owned_files
            }
        };

        let hits: Vec<ReferenceHit> = files
            .par_iter()
            .filter(|f| match workspace {
                Some(w) if !w.is_empty() && w != "all" => f.workspace.eq_ignore_ascii_case(w),
                _ => true,
            })
            .flat_map(|f| {
                find_ast_references_in_file_with_options(f, sym, include_enclosing_symbol)
            })
            .collect();

        Ok(hits)
    }

    pub fn search_reuse(
        root: &Path,
        cfg: &CodeguardConfig,
        session: Option<&mut WorkspaceSession>,
        query: &str,
        kind: Option<&str>,
        workspace: Option<&str>,
        limit: usize,
    ) -> ReuseSearchResult {
        match session {
            Some(sess) => {
                sess.ensure_fresh(root, cfg);
                let idx = sess.sym_index.as_ref().unwrap();
                let matches = idx
                    .search(query, kind, workspace, limit)
                    .into_iter()
                    .cloned()
                    .collect();
                ReuseSearchResult {
                    total_indexed: idx.symbols.len(),
                    total_files: sess.total_files,
                    matches,
                }
            }
            None => {
                let files = collect_all_files(root, cfg);
                let idx = SymbolIndex::build(&files);
                let matches = idx
                    .search(query, kind, workspace, limit)
                    .into_iter()
                    .cloned()
                    .collect();
                ReuseSearchResult {
                    total_indexed: idx.symbols.len(),
                    total_files: files.len(),
                    matches,
                }
            }
        }
    }

    pub fn analyze_complexity(
        root: &Path,
        cfg: &CodeguardConfig,
        session: Option<&mut WorkspaceSession>,
        path_filter: Option<&str>,
        workspace_filter: Option<&str>,
        min_cc: usize,
    ) -> ComplexityReportResult {
        let start = Instant::now();
        let owned_files: Vec<ScannedFile>;
        let files: &[ScannedFile] = match session {
            Some(sess) => sess.ensure_files_loaded(root, cfg),
            None => {
                owned_files = collect_all_files(root, cfg);
                &owned_files
            }
        };

        let target_files: Vec<&ScannedFile> = files
            .iter()
            .filter(|f| {
                if let Some(w) = workspace_filter
                    && !w.is_empty()
                    && w != "all"
                    && !f.workspace.eq_ignore_ascii_case(w)
                {
                    return false;
                }
                if let Some(p) = path_filter
                    && !p.is_empty()
                    && !f.rel_path.contains(p)
                {
                    return false;
                }
                true
            })
            .collect();

        let mut fns: Vec<FunctionComplexity> = target_files
            .par_iter()
            .flat_map(|f| analyze_file_complexity(f))
            .collect();

        let total_functions = fns.len();
        let critical = fns.iter().filter(|f| f.grade == "CRITICAL").count();
        let high = fns.iter().filter(|f| f.grade == "HIGH").count();

        fns.retain(|f| f.cyclomatic >= min_cc || f.lines >= 80 || f.max_nesting >= 5);
        fns.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| b.cyclomatic.cmp(&a.cyclomatic))
        });

        ComplexityReportResult {
            duration_ms: start.elapsed().as_millis(),
            total_functions,
            critical,
            high,
            functions: fns,
        }
    }
}
