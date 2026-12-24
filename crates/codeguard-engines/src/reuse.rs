use crate::ast::{FileAstAnalysis, analyze_file_ast, ident_hash};
use codeguard_domain::models::{ScannedFile, SymbolInfo};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};

pub struct SymbolIndex {
    pub symbols: Vec<SymbolInfo>,
    pub analyses: Vec<FileAstAnalysis>,
}

impl SymbolIndex {
    pub fn build(files: &[ScannedFile]) -> Self {
        let analyses: Vec<FileAstAnalysis> = files
            .par_iter()
            .map(|f| {
                let mut a = analyze_file_ast(f);
                a.compact_idents();
                a
            })
            .collect();
        Self::build_from_analyses(analyses)
    }

    /// Build `SymbolIndex` from pre-extracted `FileAstAnalysis` entries (single-pass audit).
    /// Only tracks identifier file sets for actual exported symbols (skipping ~99% local idents).
    pub fn build_from_analyses(analyses: Vec<FileAstAnalysis>) -> Self {
        let exported_hashes: HashSet<u64> = analyses
            .iter()
            .flat_map(|a| a.exported_symbols.iter().map(|s| ident_hash(&s.name)))
            .collect();

        let mut ident_files: HashMap<u64, Vec<&str>> =
            HashMap::with_capacity(exported_hashes.len());
        for a in &analyses {
            a.for_each_ident_hash(|h, _| {
                if exported_hashes.contains(&h) {
                    ident_files.entry(h).or_default().push(a.rel_path.as_str());
                }
            });
        }

        let mut symbols: Vec<SymbolInfo> = Vec::new();
        for a in &analyses {
            for sym in &a.exported_symbols {
                let mut s = sym.clone();
                if let Some(paths) = ident_files.get(&ident_hash(&s.name)) {
                    s.usage_count = paths.iter().filter(|&&p| p != s.file).count();
                }
                symbols.push(s);
            }
        }

        symbols.sort_by(|a, b| {
            b.usage_count
                .cmp(&a.usage_count)
                .then_with(|| a.name.cmp(&b.name))
        });

        Self { symbols, analyses }
    }

    /// Assemble a compact `SymbolIndex` (empty `analyses`) from pre-extracted symbol entries.
    pub fn from_symbols(mut symbols: Vec<SymbolInfo>) -> Self {
        symbols.sort_by(|a, b| {
            b.usage_count
                .cmp(&a.usage_count)
                .then_with(|| a.name.cmp(&b.name))
        });
        Self {
            symbols,
            analyses: Vec::new(),
        }
    }

    /// Release per-file AST `ident_counts` analyses (~40-60 MB) when only symbol search is needed
    /// (e.g. long-lived `WorkspaceSession` in `codeguard serve`).
    pub fn drop_analyses(&mut self) {
        self.analyses = Vec::new();
    }

    pub fn search(
        &self,
        query: &str,
        kind: Option<&str>,
        workspace: Option<&str>,
        limit: usize,
    ) -> Vec<&SymbolInfo> {
        let q = query.trim().to_lowercase();
        let q_tokens: Vec<&str> = q
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .filter(|t| !t.is_empty())
            .collect();

        let mut scored: Vec<(i32, &SymbolInfo)> = self
            .symbols
            .iter()
            .filter(|s| {
                if let Some(k) = kind
                    && !k.is_empty()
                    && k != "all"
                    && !s.kind.eq_ignore_ascii_case(k)
                {
                    return false;
                }
                if let Some(ws) = workspace
                    && !ws.is_empty()
                    && ws != "all"
                    && !s.workspace.eq_ignore_ascii_case(ws)
                {
                    return false;
                }
                true
            })
            .filter_map(|s| {
                if q.is_empty() {
                    return Some((s.usage_count as i32, s));
                }
                let name_l = s.name.to_lowercase();
                let file_l = s.file.to_lowercase();
                let sig_l = s.signature.to_lowercase();

                let mut score = 0i32;
                if name_l == q {
                    score += 100;
                } else if name_l.starts_with(&q) {
                    score += 60;
                } else if name_l.contains(&q) {
                    score += 40;
                }

                for tok in &q_tokens {
                    if name_l.contains(tok) {
                        score += 20;
                    } else if file_l.contains(tok) {
                        score += 12;
                    } else if sig_l.contains(tok) {
                        score += 8;
                    }
                }

                if score == 0 {
                    return None;
                }
                score += (s.usage_count.min(20)) as i32;
                Some((score, s))
            })
            .collect();

        scored.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.usage_count.cmp(&a.1.usage_count))
        });
        scored.into_iter().take(limit).map(|(_, s)| s).collect()
    }
}
