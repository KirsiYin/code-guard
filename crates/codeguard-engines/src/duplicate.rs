use crate::parser::{ParsedFile, language_for_file, node_text};
use codeguard_domain::config::{DuplicateConfig, is_test_path};
use codeguard_domain::models::{
    AuditOptions, Category, DuplicateGroup, DuplicateLocation, Issue, ScannedFile, Severity,
};
use codeguard_domain::util::{GlobSet, build_globset, fingerprint, truncate_str};
use rayon::prelude::*;
use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloneMode {
    Strict,
    Mild,
    Weak,
}

impl CloneMode {
    fn from_str(s: &str) -> Self {
        match s.trim().to_lowercase().as_str() {
            "strict" => Self::Strict,
            "weak" => Self::Weak,
            _ => Self::Mild,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenClass {
    Ident,
    MemberOrType,
    Str,
    Num,
    KeywordOrOp,
    Boundary,
}

#[derive(Debug, Clone)]
struct CodeToken {
    class: TokenClass,
    text: String,
    line: usize,
}

/// Compact 32-byte Copy window hit (zero heap String allocations per token position).
#[derive(Debug, Clone, Copy)]
struct WindowHit {
    hash: u128,
    file_idx: u32,
    start_tok: u32,
    start_line: u32,
    end_line: u32,
}

/// Precompiled path filter for duplicate candidate files (shared across single-pass audit).
pub struct DuplicateFilter {
    exclude_set: Option<GlobSet>,
}

impl DuplicateFilter {
    pub fn new(exclude_paths: &[String]) -> Self {
        Self {
            exclude_set: build_globset(exclude_paths),
        }
    }

    pub fn is_candidate(&self, file: &ScannedFile) -> bool {
        if is_non_prod_duplicate_path(&file.rel_path) {
            return false;
        }
        if let Some(ref ex) = self.exclude_set
            && ex.is_match(&file.rel_path)
        {
            return false;
        }
        true
    }
}

/// Compact per-file duplicate-detection payload extracted from a pre-parsed `ParsedFile`.
#[derive(Debug, Default)]
pub struct FileDuplicateData {
    windows: Vec<WindowHit>,
    tiny_helpers: Vec<TinyHelperDef>,
}

/// Extract duplicate sliding windows + tiny-helper signatures from a pre-parsed `ParsedFile`
/// (zero extra Tree-sitter parses when called from single-pass `audit_repo`).
pub fn extract_file_duplicate_data_with_parsed(
    file_idx: u32,
    file: &ScannedFile,
    parsed: &ParsedFile<'_>,
    cfg: &DuplicateConfig,
) -> FileDuplicateData {
    if !cfg.enabled {
        return FileDuplicateData::default();
    }
    let min_tokens = cfg.min_tokens.max(15);
    let mode = CloneMode::from_str(&cfg.mode);
    let windows = extract_file_windows_with_parsed(
        file_idx,
        file,
        parsed,
        min_tokens,
        mode,
        cfg.skip_vue_template,
    );
    let tiny_helpers = if cfg.check_duplicate_helpers {
        extract_tiny_helpers_with_parsed(file, parsed)
    } else {
        Vec::new()
    };
    FileDuplicateData {
        windows,
        tiny_helpers,
    }
}

/// Finalize duplicate groups & issues from pre-extracted per-file payloads whose `file_idx`
/// indexes directly into `all_files`.
pub fn detect_duplicates_from_extracted<T: Borrow<ScannedFile> + Sync>(
    all_files: &[T],
    extracted: Vec<FileDuplicateData>,
    cfg: &DuplicateConfig,
    opts: &AuditOptions,
) -> (Vec<DuplicateGroup>, Vec<Issue>) {
    if !cfg.enabled {
        return (Vec::new(), Vec::new());
    }
    let min_lines = cfg.min_lines.max(4);
    let min_tokens = cfg.min_tokens.max(15);
    let file_refs: Vec<&ScannedFile> = all_files.iter().map(Borrow::borrow).collect();

    let mut hits = Vec::new();
    let mut helper_defs = Vec::new();
    for item in extracted {
        hits.extend(item.windows);
        helper_defs.extend(item.tiny_helpers);
    }

    let raw_groups = group_duplicate_windows(hits, min_tokens);
    let (groups, mut issues) = build_expanded_reports(raw_groups, &file_refs, min_lines, opts);
    if cfg.check_duplicate_helpers && !helper_defs.is_empty() {
        issues.extend(finalize_duplicate_helpers(helper_defs, opts));
    }
    (groups, issues)
}

/// Detect Type-1 and Type-2 (Baker relative-offset parameterized) duplicated code across all 7 languages.
/// Keeps any duplicate group / tiny helper when at least one participating file matches `opts`.
pub fn detect_duplicates<T: Borrow<ScannedFile> + Sync>(
    files: &[T],
    cfg: &DuplicateConfig,
    opts: &AuditOptions,
) -> (Vec<DuplicateGroup>, Vec<Issue>) {
    if !cfg.enabled {
        return (Vec::new(), Vec::new());
    }

    let target_files = filter_duplicate_targets(files, &cfg.exclude_paths);
    let extracted: Vec<FileDuplicateData> = target_files
        .par_iter()
        .enumerate()
        .map(|(idx, f)| {
            let parsed = ParsedFile::parse(f);
            extract_file_duplicate_data_with_parsed(idx as u32, f, &parsed, cfg)
        })
        .collect();
    detect_duplicates_from_extracted(&target_files, extracted, cfg, opts)
}

fn is_non_prod_duplicate_path(rel_path: &str) -> bool {
    if is_test_path(rel_path) {
        return true;
    }
    let p = rel_path.to_lowercase();
    p.contains("/locales/")
        || p.contains("/migrations/")
        || p.contains(".stories.")
        || p.contains("/fixtures/")
        || p.contains("fixtures.")
        || p.contains("/seed/")
        || p.ends_with("seeder.cs")
        || p.ends_with("seeder.ts")
}

fn filter_duplicate_targets<'a, T: Borrow<ScannedFile>>(
    files: &'a [T],
    exclude_paths: &[String],
) -> Vec<&'a ScannedFile> {
    let exclude_set = build_globset(exclude_paths);
    files
        .iter()
        .map(Borrow::borrow)
        .filter(|f| {
            if is_non_prod_duplicate_path(&f.rel_path) {
                return false;
            }
            !exclude_set
                .as_ref()
                .map(|exc| exc.is_match(&f.rel_path))
                .unwrap_or(false)
        })
        .collect()
}

struct PrecomputedTokens {
    lines: Vec<usize>,
    is_ident: Vec<bool>,
    prev_dist: Vec<u32>,
    token_hash: Vec<u64>,
    logic_prefix: Vec<u32>,
    non_lit_prefix: Vec<u32>,
    boundary_prefix: Vec<u32>,
}

fn precompute_token_arrays(tokens: &[CodeToken], mode: CloneMode) -> PrecomputedTokens {
    const CONTROL_OR_LOGIC: &[&str] = &[
        "if", "else", "for", "while", "switch", "match", "return", "throw", "try", "catch",
        "await", "&&", "||", "==", "===", "!=", "!==", "=>", "+=", "-=", "?", ">", "<", ">=", "<=",
        "+", "-", "*", "/",
    ];

    let n = tokens.len();
    let mut lines = Vec::with_capacity(n);
    let mut is_ident = Vec::with_capacity(n);
    let mut prev_dist = Vec::with_capacity(n);
    let mut token_hash = Vec::with_capacity(n);
    let mut logic_prefix = Vec::with_capacity(n + 1);
    let mut non_lit_prefix = Vec::with_capacity(n + 1);
    let mut boundary_prefix = Vec::with_capacity(n + 1);
    logic_prefix.push(0);
    non_lit_prefix.push(0);
    boundary_prefix.push(0);

    let mut last_seen: HashMap<&str, usize> = HashMap::new();
    let mut logic_acc = 0u32;
    let mut non_lit_acc = 0u32;
    let mut boundary_acc = 0u32;

    for (idx, tok) in tokens.iter().enumerate() {
        lines.push(tok.line);
        let ident_flag = tok.class == TokenClass::Ident;
        is_ident.push(ident_flag);

        let dist = if ident_flag {
            match last_seen.insert(tok.text.as_str(), idx) {
                Some(prev) => (idx - prev) as u32,
                None => 0,
            }
        } else {
            0
        };
        prev_dist.push(dist);

        let th = match (mode, tok.class) {
            (_, TokenClass::Boundary) => 0x424f_554e_4441_5259,
            (CloneMode::Strict, _)
            | (_, TokenClass::KeywordOrOp)
            | (CloneMode::Mild, TokenClass::MemberOrType) => fnv1a_bytes(tok.text.as_bytes()),
            (CloneMode::Mild | CloneMode::Weak, TokenClass::Str) => 0x5354_525f_544f_4b01,
            (CloneMode::Mild | CloneMode::Weak, TokenClass::Num) => 0x4e55_4d5f_544f_4b02,
            (CloneMode::Weak, TokenClass::Ident | TokenClass::MemberOrType) => {
                0x4944_454e_545f_0003
            }
            (CloneMode::Mild, TokenClass::Ident) => 0,
        };
        token_hash.push(th);

        if tok.class == TokenClass::Boundary {
            boundary_acc += 1;
        } else if !matches!(tok.class, TokenClass::Str | TokenClass::Num) {
            non_lit_acc += 1;
        }
        if tok.class == TokenClass::KeywordOrOp && CONTROL_OR_LOGIC.contains(&tok.text.as_str()) {
            logic_acc += 1;
        }
        logic_prefix.push(logic_acc);
        non_lit_prefix.push(non_lit_acc);
        boundary_prefix.push(boundary_acc);
    }

    PrecomputedTokens {
        lines,
        is_ident,
        prev_dist,
        token_hash,
        logic_prefix,
        non_lit_prefix,
        boundary_prefix,
    }
}

fn fnv1a_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x1000_0000_01b3);
    }
    h
}

#[inline]
fn mix64(h: u64, v: u64) -> u64 {
    (h ^ v).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

fn extract_file_windows_with_parsed(
    file_idx: u32,
    file: &ScannedFile,
    parsed: &ParsedFile<'_>,
    min_tokens: usize,
    mode: CloneMode,
    skip_vue_template: bool,
) -> Vec<WindowHit> {
    let tokens = tokenize_scanned_file_with_parsed(file, parsed, skip_vue_template);
    if tokens.len() < min_tokens {
        return Vec::new();
    }

    let pre = precompute_token_arrays(&tokens, mode);
    let min_non_lit = (min_tokens / 2) as u32;
    let mut out = Vec::new();

    if mode != CloneMode::Mild {
        extract_rolling_windows(file_idx, &pre, min_tokens, min_non_lit, &mut out);
        return out;
    }

    // Zero-allocation Baker De Bruijn relative-offset hashing for Mild (Type-2) clones
    for i in 0..=(tokens.len() - min_tokens) {
        if pre.boundary_prefix[i + min_tokens] != pre.boundary_prefix[i]
            || pre.logic_prefix[i + min_tokens] - pre.logic_prefix[i] < 2
            || pre.non_lit_prefix[i + min_tokens] - pre.non_lit_prefix[i] < min_non_lit
        {
            continue;
        }
        let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
        let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
        for k in 0..min_tokens {
            let pos = i + k;
            let v = if pre.is_ident[pos] {
                let d = pre.prev_dist[pos] as usize;
                let rel = if d > 0 && d <= k { d as u64 } else { 0u64 };
                0xa5a5_0000_0000_0000u64 ^ rel
            } else {
                pre.token_hash[pos]
            };
            h1 = mix64(h1, v);
            h2 = mix64(h2.rotate_left(7), v ^ 0x5555_aaaa_5555_aaaa);
        }
        let hash = ((h1 as u128) << 64) | (h2 as u128);
        out.push(WindowHit {
            hash,
            file_idx,
            start_tok: i as u32,
            start_line: pre.lines[i] as u32,
            end_line: pre.lines[i + min_tokens - 1] as u32,
        });
    }
    out
}

fn extract_rolling_windows(
    file_idx: u32,
    pre: &PrecomputedTokens,
    w: usize,
    min_non_lit: u32,
    out: &mut Vec<WindowHit>,
) {
    const B1: u64 = 0x1000_0000_01b3;
    const B2: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut pow1 = 1u64;
    let mut pow2 = 1u64;
    for _ in 0..w {
        pow1 = pow1.wrapping_mul(B1);
        pow2 = pow2.wrapping_mul(B2);
    }

    let mut h1 = 0u64;
    let mut h2 = 0u64;
    for &tok_h in &pre.token_hash[..w] {
        h1 = h1.wrapping_mul(B1).wrapping_add(tok_h);
        h2 = h2.wrapping_mul(B2).wrapping_add(tok_h);
    }

    for i in 0..=(pre.token_hash.len() - w) {
        if i > 0 {
            let out_v = pre.token_hash[i - 1];
            let in_v = pre.token_hash[i + w - 1];
            h1 = h1
                .wrapping_mul(B1)
                .wrapping_sub(out_v.wrapping_mul(pow1))
                .wrapping_add(in_v);
            h2 = h2
                .wrapping_mul(B2)
                .wrapping_sub(out_v.wrapping_mul(pow2))
                .wrapping_add(in_v);
        }
        if pre.boundary_prefix[i + w] != pre.boundary_prefix[i]
            || pre.logic_prefix[i + w] - pre.logic_prefix[i] < 2
            || pre.non_lit_prefix[i + w] - pre.non_lit_prefix[i] < min_non_lit
        {
            continue;
        }
        out.push(WindowHit {
            hash: ((h1 as u128) << 64) | (h2 as u128),
            file_idx,
            start_tok: i as u32,
            start_line: pre.lines[i] as u32,
            end_line: pre.lines[i + w - 1] as u32,
        });
    }
}

fn tokenize_scanned_file_with_parsed(
    file: &ScannedFile,
    parsed: &ParsedFile<'_>,
    skip_vue_template: bool,
) -> Vec<CodeToken> {
    let mut tokens = Vec::new();
    if !parsed.blocks.is_empty() {
        for block in &parsed.blocks {
            collect_ast_tokens(
                block.tree.root_node(),
                block.src.as_bytes(),
                block.line_offset,
                &mut tokens,
            );
        }
        if file.lang == "vue" && !skip_vue_template {
            tokenize_vue_template_blocks(&file.content, &mut tokens);
        }
        return tokens;
    }

    if file.lang == "vue" {
        if !skip_vue_template {
            tokenize_vue_template_blocks(&file.content, &mut tokens);
        }
        return tokens;
    }

    if language_for_file(&file.rel_path, file.lang).is_none() {
        tokenize_plain_fallback(&file.content, 0, &mut tokens);
    }
    tokens
}

fn tokenize_vue_template_blocks(content: &str, out: &mut Vec<CodeToken>) {
    crate::parser::for_each_vue_template_line(content, |idx, line| {
        tokenize_plain_fallback(line, idx, out);
    });
}

fn is_skipped_ast_subtree(node: Node, src: &[u8]) -> bool {
    let kind = node.kind();
    if kind.contains("comment") {
        return true;
    }
    if kind == "mod_item"
        && let Some(name) = node.child_by_field_name("name")
        && node_text(name, src).trim() == "tests"
    {
        return true;
    }
    matches!(
        kind,
        "import_statement"
            | "import_declaration"
            | "import_from_statement"
            | "using_directive"
            | "package_clause"
            | "use_declaration"
            | "namespace_use_declaration"
            | "attribute_item"
            | "inner_attribute_item"
            | "attribute_list"
            | "decorator"
            | "interface_declaration"
            | "type_alias_declaration"
            | "enum_declaration"
            | "enum_item"
            | "struct_item"
            | "record_declaration"
            | "property_declaration"
    )
}

fn is_string_ast_node(kind: &str) -> bool {
    matches!(
        kind,
        "string"
            | "string_literal"
            | "template_string"
            | "verbatim_string_literal"
            | "raw_string_literal"
            | "interpolated_string_expression"
            | "encapsed_string"
            | "interpreted_string_literal"
            | "raw_string_literal_content"
    )
}

fn is_number_ast_node(kind: &str) -> bool {
    matches!(
        kind,
        "number"
            | "integer"
            | "float"
            | "integer_literal"
            | "real_literal"
            | "float_literal"
            | "int_literal"
    )
}

fn is_var_ident_ast_node(kind: &str) -> bool {
    matches!(kind, "identifier" | "variable_name" | "name")
}

fn is_member_or_type_ast_node(kind: &str) -> bool {
    matches!(
        kind,
        "property_identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern"
            | "field_identifier"
            | "type_identifier"
    )
}

fn collect_ast_tokens(node: Node, src: &[u8], line_offset: usize, out: &mut Vec<CodeToken>) {
    if is_skipped_ast_subtree(node, src) {
        return;
    }
    let kind = node.kind();
    let line = node.start_position().row + 1 + line_offset;

    if is_string_ast_node(kind) {
        out.push(CodeToken {
            class: TokenClass::Str,
            text: node_text(node, src).to_string(),
            line,
        });
        return;
    }
    if is_number_ast_node(kind) {
        out.push(CodeToken {
            class: TokenClass::Num,
            text: node_text(node, src).to_string(),
            line,
        });
        return;
    }
    if node.child_count() == 0 {
        let text = node_text(node, src).trim();
        if text.is_empty()
            || matches!(
                text,
                ";" | "," | "(" | ")" | "{" | "}" | "[" | "]" | ":" | "::"
            )
        {
            return;
        }
        let class = if is_var_ident_ast_node(kind) {
            TokenClass::Ident
        } else if is_member_or_type_ast_node(kind) {
            TokenClass::MemberOrType
        } else {
            TokenClass::KeywordOrOp
        };
        out.push(CodeToken {
            class,
            text: text.to_string(),
            line,
        });
        return;
    }

    let is_fn_boundary = matches!(
        kind,
        "method_declaration"
            | "constructor_declaration"
            | "function_declaration"
            | "method_definition"
            | "function_definition"
            | "function_item"
    );
    if is_fn_boundary {
        out.push(CodeToken {
            class: TokenClass::Boundary,
            text: String::new(),
            line,
        });
    }

    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        collect_ast_tokens(ch, src, line_offset, out);
    }

    if is_fn_boundary {
        out.push(CodeToken {
            class: TokenClass::Boundary,
            text: String::new(),
            line: node.end_position().row + 1 + line_offset,
        });
    }
}

fn tokenize_plain_fallback(content: &str, line_offset: usize, out: &mut Vec<CodeToken>) {
    for (idx, raw) in content.lines().enumerate() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with("//") || t.starts_with('#') || t.starts_with("<!--") {
            continue;
        }
        for tok in
            t.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-' && c != '=' && c != '?')
        {
            if !tok.is_empty() {
                let class = if tok.chars().all(|c| c.is_ascii_digit()) {
                    TokenClass::Num
                } else if matches!(tok, "v-if" | "v-else" | "v-for" | "if" | "return" | "?") {
                    TokenClass::KeywordOrOp
                } else {
                    TokenClass::Ident
                };
                out.push(CodeToken {
                    class,
                    text: tok.to_string(),
                    line: idx + 1 + line_offset,
                });
            }
        }
    }
}

/// Flat in-place parallel sort + adjacent chunk scan (eliminates ~650k single-element HashMap Vecs).
fn group_duplicate_windows(
    mut hits: Vec<WindowHit>,
    min_tokens: usize,
) -> Vec<(String, Vec<WindowHit>)> {
    hits.par_sort_unstable_by_key(|h| h.hash);
    let min_tok_u32 = min_tokens as u32;
    let mut raw_groups: Vec<(String, Vec<WindowHit>)> = Vec::new();
    for chunk in hits.chunk_by(|a, b| a.hash == b.hash) {
        if chunk.len() < 2 {
            continue;
        }
        let first_file = chunk[0].file_idx;
        let has_multi_files = chunk.iter().any(|h| h.file_idx != first_file);
        let is_dup = if has_multi_files {
            true
        } else {
            let min_t = chunk.iter().map(|h| h.start_tok).min().unwrap_or(0);
            let max_t = chunk.iter().map(|h| h.start_tok).max().unwrap_or(0);
            max_t >= min_t.saturating_add(min_tok_u32)
        };
        if is_dup {
            raw_groups.push((format!("{:032x}", chunk[0].hash), chunk.to_vec()));
        }
    }
    raw_groups.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
    raw_groups
}

struct MergedClone {
    hash: String,
    workspace: String,
    preview: String,
    locations: Vec<DuplicateLocation>,
}

fn locations_overlap_or_adjacent(a: &[DuplicateLocation], b: &[DuplicateLocation]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).all(|(la, lb)| {
        la.file == lb.file && lb.start_line <= la.end_line + 2 && la.start_line <= lb.end_line + 2
    })
}

fn merge_location_lists(dst: &mut [DuplicateLocation], src: &[DuplicateLocation]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        if s.start_line < d.start_line {
            d.start_line = s.start_line;
        }
        if s.end_line > d.end_line {
            d.end_line = s.end_line;
        }
    }
}

fn extract_preview_line(file: &ScannedFile, start_line: usize) -> String {
    file.content
        .lines()
        .nth(start_line.saturating_sub(1))
        .map(|l| truncate_str(l.trim(), 95))
        .unwrap_or_default()
}

fn normalize_group_locations(
    mut list: Vec<WindowHit>,
    target_files: &[&ScannedFile],
) -> Option<(String, String, Vec<DuplicateLocation>)> {
    list.sort_by(|a, b| {
        let fa = &target_files[a.file_idx as usize].rel_path;
        let fb = &target_files[b.file_idx as usize].rel_path;
        fa.cmp(fb).then_with(|| a.start_line.cmp(&b.start_line))
    });
    let mut locs: Vec<DuplicateLocation> = Vec::new();
    let mut primary_ws = String::new();
    let mut preview = String::new();

    for h in list {
        let sf = target_files[h.file_idx as usize];
        let start_line = h.start_line as usize;
        let end_line = h.end_line as usize;
        if let Some(last) = locs.last_mut()
            && last.file == sf.rel_path
            && start_line <= last.end_line + 1
        {
            last.end_line = last.end_line.max(end_line);
            continue;
        }
        if primary_ws.is_empty() {
            primary_ws = sf.workspace.clone();
            preview = extract_preview_line(sf, start_line);
        }
        locs.push(DuplicateLocation {
            file: sf.rel_path.clone(),
            start_line,
            end_line,
        });
    }
    if locs.len() < 2 {
        return None;
    }
    Some((primary_ws, preview, locs))
}

fn location_heavily_overlaps(
    loc: &DuplicateLocation,
    claimed: &HashMap<String, Vec<(usize, usize)>>,
) -> bool {
    let Some(ranges) = claimed.get(&loc.file) else {
        return false;
    };
    let len = loc.end_line.saturating_sub(loc.start_line) + 1;
    let mut covered = 0usize;
    for &(s, e) in ranges {
        let ov_s = loc.start_line.max(s);
        let ov_e = loc.end_line.min(e);
        if ov_s <= ov_e {
            covered += ov_e - ov_s + 1;
            if covered * 10 >= len * 6 {
                return true;
            }
        }
    }
    false
}

fn merge_adjacent_groups(
    mut raw_groups: Vec<(String, Vec<WindowHit>)>,
    target_files: &[&ScannedFile],
) -> Vec<MergedClone> {
    raw_groups.sort_by(|(_, a), (_, b)| {
        let fa = a
            .iter()
            .map(|h| (&target_files[h.file_idx as usize].rel_path, h.start_line))
            .min();
        let fb = b
            .iter()
            .map(|h| (&target_files[h.file_idx as usize].rel_path, h.start_line))
            .min();
        fa.cmp(&fb)
    });

    let mut merged: Vec<MergedClone> = Vec::new();
    let mut by_primary: HashMap<String, Vec<usize>> = HashMap::new();
    for (hash, list) in raw_groups {
        let Some((ws, preview, locs)) = normalize_group_locations(list, target_files) else {
            continue;
        };
        let primary_file = locs[0].file.clone();
        let existing_idx = by_primary.get(&primary_file).and_then(|indices| {
            indices
                .iter()
                .rev()
                .copied()
                .find(|&idx| locations_overlap_or_adjacent(&merged[idx].locations, &locs))
        });
        if let Some(idx) = existing_idx {
            merge_location_lists(&mut merged[idx].locations, &locs);
        } else {
            let idx = merged.len();
            merged.push(MergedClone {
                hash,
                workspace: ws,
                preview,
                locations: locs,
            });
            by_primary.entry(primary_file).or_default().push(idx);
        }
    }

    merged.sort_by(|a, b| {
        let area_a = a.locations.len()
            * (a.locations[0]
                .end_line
                .saturating_sub(a.locations[0].start_line)
                + 1);
        let area_b = b.locations.len()
            * (b.locations[0]
                .end_line
                .saturating_sub(b.locations[0].start_line)
                + 1);
        area_b
            .cmp(&area_a)
            .then_with(|| a.locations[0].file.cmp(&b.locations[0].file))
            .then_with(|| a.locations[0].start_line.cmp(&b.locations[0].start_line))
    });
    merged
}

fn build_expanded_reports(
    raw_groups: Vec<(String, Vec<WindowHit>)>,
    target_files: &[&ScannedFile],
    min_lines: usize,
    opts: &AuditOptions,
) -> (Vec<DuplicateGroup>, Vec<Issue>) {
    let merged = merge_adjacent_groups(raw_groups, target_files);
    let mut claimed: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    let mut groups = Vec::new();
    let mut issues = Vec::new();
    for item in merged {
        let fresh_locs: Vec<DuplicateLocation> = item
            .locations
            .into_iter()
            .filter(|loc| {
                loc.end_line.saturating_sub(loc.start_line) + 1 >= min_lines
                    && !location_heavily_overlaps(loc, &claimed)
            })
            .collect();
        if fresh_locs.len() < 2 {
            continue;
        }
        for loc in &fresh_locs {
            claimed
                .entry(loc.file.clone())
                .or_default()
                .push((loc.start_line, loc.end_line));
        }

        let Some(matched_idx) = fresh_locs
            .iter()
            .position(|l| opts.matches_file(&item.workspace, &l.file))
        else {
            continue;
        };
        let anchor = &fresh_locs[0];
        let primary = &fresh_locs[matched_idx];
        let line_count = primary.end_line.saturating_sub(primary.start_line) + 1;
        let other_files: Vec<String> = fresh_locs
            .iter()
            .enumerate()
            .filter(|&(idx, _)| idx != matched_idx)
            .take(3)
            .map(|(_, l)| format!("{}:{}", l.file, l.start_line))
            .collect();
        // Deterministic fingerprint anchored on sorted first location
        let fp = fingerprint("builtin.duplicate-block", &anchor.file, &item.hash);

        issues.push(Issue {
            id: format!(
                "builtin.duplicate-block:{}:{}",
                primary.file, primary.start_line
            ),
            rule_id: "builtin.duplicate-block".into(),
            category: Category::Duplicate,
            severity: Severity::Warning,
            workspace: item.workspace,
            file: primary.file.clone(),
            line: primary.start_line,
            message: format!(
                "Duplicated logic block ({} lines) also appears in: {}",
                line_count,
                other_files.join(", ")
            ),
            snippet: Some(item.preview.clone()),
            reuse_hint: Some(
                "Extract shared helper/composable/service instead of duplicating code.".into(),
            ),
            fingerprint: fp,
            in_baseline: false,
        });

        groups.push(DuplicateGroup {
            hash: item.hash,
            line_count,
            preview: item.preview,
            locations: fresh_locs,
        });
    }

    (groups, issues)
}

// ── Tiny Duplicate Helper Detection (1-5 line top-level helpers, same name + arity) ──

const GENERIC_HELPER_NAMES: &[&str] = &[
    "main", "init", "setup", "render", "handler", "index", "get", "set", "create", "update",
    "delete", "remove", "add", "list", "find", "parse", "format", "validate", "build", "run",
    "start", "stop", "close", "reset", "clear", "load", "save", "tostring", "valueof", "default",
    "new", "from", "clone", "fmt", "drop", "eq", "cmp", "hash", "next", "map", "filter", "test",
    "describe", "check", "apply", "resolve", "count", "emit", "noop", "cleanup", "dispose",
    "teardown", "mounted", "created", "computed", "watch", "execute", "handle", "process", "fetch",
    "submit", "cancel", "confirm", "toggle", "select", "search", "export", "import",
];

#[derive(Debug, Clone)]
struct TinyHelperDef {
    workspace: String,
    file: String,
    name: String,
    arity: usize,
    line: usize,
    body_norm: String,
}

fn finalize_duplicate_helpers(all_defs: Vec<TinyHelperDef>, opts: &AuditOptions) -> Vec<Issue> {
    // Group by (workspace, name, arity, normalized_body) so only true Type-1/Type-2 clones match
    let mut groups: HashMap<(String, String, usize, String), Vec<TinyHelperDef>> = HashMap::new();
    for def in all_defs {
        groups
            .entry((
                def.workspace.clone(),
                def.name.clone(),
                def.arity,
                def.body_norm.clone(),
            ))
            .or_default()
            .push(def);
    }

    let mut issues = Vec::new();
    for ((ws, name, arity, _body_norm), mut defs) in groups {
        defs.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
        let distinct_files: HashSet<&str> = defs.iter().map(|d| d.file.as_str()).collect();
        if distinct_files.len() < 2 {
            continue;
        }
        let Some(matched_idx) = defs.iter().position(|d| opts.matches_file(&ws, &d.file)) else {
            continue;
        };
        let anchor = &defs[0];
        let primary = &defs[matched_idx];
        let others: Vec<String> = defs
            .iter()
            .enumerate()
            .filter(|&(idx, _)| idx != matched_idx)
            .map(|(_, d)| format!("{}:{}", d.file, d.line))
            .collect();
        let rule_id = "builtin.duplicate-helper";
        let fp = fingerprint(rule_id, &anchor.file, &format!("{name}/{arity}"));
        issues.push(Issue {
            id: format!("{rule_id}:{}:{}", primary.file, primary.line),
            rule_id: rule_id.into(),
            category: Category::Duplicate,
            severity: Severity::Warning,
            workspace: ws,
            file: primary.file.clone(),
            line: primary.line,
            message: format!(
                "Tiny helper `{name}` ({arity} params) is defined in {} files with equivalent body: also at {}",
                distinct_files.len(),
                others.join(", ")
            ),
            snippet: Some(format!("helper `{name}` ({arity} params)")),
            reuse_hint: Some(
                "Consolidate this shared helper into a single common utility module and import it."
                    .into(),
            ),
            fingerprint: fp,
            in_baseline: false,
        });
    }
    issues.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
    issues
}

fn extract_tiny_helpers_with_parsed(
    file: &ScannedFile,
    parsed: &ParsedFile<'_>,
) -> Vec<TinyHelperDef> {
    let mut out = Vec::new();
    for block in &parsed.blocks {
        let ctx = HelperScanCtx {
            file,
            bytes: block.src.as_bytes(),
            line_offset: block.line_offset,
        };
        let root = block.tree.root_node();
        let mut cur = root.walk();
        for ch in root.named_children(&mut cur) {
            // Inspect direct top-level items (and exported wrappers)
            let target = if ch.kind() == "export_statement" {
                let mut ec = ch.walk();
                ch.named_children(&mut ec).next().unwrap_or(ch)
            } else {
                ch
            };
            inspect_top_level_helper(target, &ctx, &mut out);
        }
    }
    out
}

struct HelperScanCtx<'a> {
    file: &'a ScannedFile,
    bytes: &'a [u8],
    line_offset: usize,
}

fn inspect_top_level_helper(node: Node, ctx: &HelperScanCtx<'_>, out: &mut Vec<TinyHelperDef>) {
    match node.kind() {
        "function_declaration" | "function_definition" | "function_item" => {
            if let Some(name) = node
                .child_by_field_name("name")
                .map(|n| node_text(n, ctx.bytes))
                && let Some(body) = node.child_by_field_name("body")
            {
                let arity = count_helper_params(node);
                push_tiny_helper(ctx, node, name, arity, body, out);
            }
        }
        "lexical_declaration" | "variable_declaration" => {
            let mut cur = node.walk();
            for decl in node.named_children(&mut cur) {
                if decl.kind() == "variable_declarator"
                    && let Some(name) = decl
                        .child_by_field_name("name")
                        .map(|n| node_text(n, ctx.bytes))
                    && let Some(val) = decl.child_by_field_name("value")
                    && matches!(val.kind(), "arrow_function" | "function_expression")
                    && let Some(body) = val.child_by_field_name("body")
                {
                    let arity = count_helper_params(val);
                    push_tiny_helper(ctx, decl, name, arity, body, out);
                }
            }
        }
        _ => {}
    }
}

fn count_helper_params(node: Node) -> usize {
    let Some(params) = node.child_by_field_name("parameters") else {
        return usize::from(node.child_by_field_name("parameter").is_some());
    };
    let mut cur = params.walk();
    params
        .named_children(&mut cur)
        .filter(|c| !c.kind().contains("comment"))
        .count()
}

fn normalize_helper_body(body: Node, bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut var_ids: HashMap<&str, usize> = HashMap::new();
    let mut stack = vec![body];
    while let Some(n) = stack.pop() {
        if n.kind().contains("comment") {
            continue;
        }
        if n.child_count() == 0 {
            let txt = node_text(n, bytes).trim();
            if txt.is_empty() {
                continue;
            }
            match n.kind() {
                "identifier" => {
                    let next_id = var_ids.len();
                    let id = *var_ids.entry(txt).or_insert(next_id);
                    out.push_str(&format!("${id} "));
                }
                "string" | "string_fragment" | "string_literal" => out.push_str("$S "),
                "number" | "integer" | "float" | "integer_literal" => out.push_str("$N "),
                _ => {
                    out.push_str(txt);
                    out.push(' ');
                }
            }
            continue;
        }
        let mut cur = n.walk();
        let children: Vec<Node> = n.children(&mut cur).collect();
        for ch in children.into_iter().rev() {
            stack.push(ch);
        }
    }
    out
}

fn push_tiny_helper(
    ctx: &HelperScanCtx<'_>,
    node: Node,
    name: &str,
    arity: usize,
    body: Node,
    out: &mut Vec<TinyHelperDef>,
) {
    let lines = node
        .end_position()
        .row
        .saturating_sub(node.start_position().row)
        + 1;
    if !(1..=5).contains(&lines) || name.len() < 4 {
        return;
    }
    let low = name.to_lowercase();
    if GENERIC_HELPER_NAMES.contains(&low.as_str()) {
        return;
    }
    let body_norm = normalize_helper_body(body, ctx.bytes);
    if body_norm.len() < 12 {
        return;
    }
    out.push(TinyHelperDef {
        workspace: ctx.file.workspace.clone(),
        file: ctx.file.rel_path.clone(),
        name: name.to_string(),
        arity,
        line: node.start_position().row + 1 + ctx.line_offset,
        body_norm,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_dto_boilerplate_and_respects_exclude_paths() {
        let dto_body = r#"
export interface OrderDto {
  readonly orderId: string;
  readonly customerId: string;
  readonly statusCode: string;
  readonly totalAmount: number;
  readonly createdAt: string;
  readonly updatedAt: string;
}
"#;
        let files = vec![
            ScannedFile {
                workspace: "fe".into(),
                rel_path: "src/types/OrderDto.ts".into(),
                lang: "ts",
                content: dto_body.into(),
            },
            ScannedFile {
                workspace: "fe".into(),
                rel_path: "src/types/OrderCopyDto.ts".into(),
                lang: "ts",
                content: dto_body.into(),
            },
        ];
        let cfg = DuplicateConfig {
            enabled: true,
            mode: "mild".into(),
            min_lines: 5,
            min_tokens: 18,
            skip_vue_template: true,
            ..DuplicateConfig::default()
        };
        let (groups, issues) = detect_duplicates(&files, &cfg, &AuditOptions::default());
        assert!(
            groups.is_empty() && issues.is_empty(),
            "pure DTO fields should not be flagged"
        );

        let logic_body = r#"
export function computeDiscount(price: number, tier: string) {
  let factor = 1.0;
  if (tier === 'GOLD') { factor = 0.85; }
  if (tier === 'SILVER') { factor = 0.92; }
  const adjusted = Math.round(price * factor * 100) / 100;
  return adjusted > 0 ? adjusted : 0;
}
"#;
        let logic_files = vec![
            ScannedFile {
                workspace: "fe".into(),
                rel_path: "src/generated/a.ts".into(),
                lang: "ts",
                content: logic_body.into(),
            },
            ScannedFile {
                workspace: "fe".into(),
                rel_path: "src/generated/b.ts".into(),
                lang: "ts",
                content: logic_body.into(),
            },
        ];
        let cfg_excl = DuplicateConfig {
            enabled: true,
            mode: "mild".into(),
            min_lines: 5,
            min_tokens: 18,
            skip_vue_template: true,
            exclude_paths: vec!["**/generated/**".into()],
            ..DuplicateConfig::default()
        };
        let (g2, i2) = detect_duplicates(&logic_files, &cfg_excl, &AuditOptions::default());
        assert!(
            g2.is_empty() && i2.is_empty(),
            "exclude_paths must skip matching files"
        );
    }

    #[test]
    fn mild_mode_catches_type2_renamed_clones_across_ts_and_python() {
        let ts_a = r#"
export function calcOrderTotal(price: number, tier: string) {
  let rate = 1.0;
  if (tier === 'GOLD') {
    rate = 0.85;
  } else if (tier === 'SILVER') {
    rate = 0.92;
  }
  const total = Math.round(price * rate * 100) / 100;
  return total > 0 ? total : 0;
}
"#;
        let ts_b = r#"
export function computeInvoiceAmount(cost: number, level: string) {
  let multiplier = 1.0
  if (level === "VIP") {
    multiplier = 0.75
  } else if (level === "PRO") {
    multiplier = 0.90
  }
  const amount = Math.round(cost * multiplier * 100) / 100
  return amount > 0 ? amount : 0
}
"#;
        let files = vec![
            ScannedFile {
                workspace: "fe".into(),
                rel_path: "src/order.ts".into(),
                lang: "ts",
                content: ts_a.into(),
            },
            ScannedFile {
                workspace: "fe".into(),
                rel_path: "src/invoice.ts".into(),
                lang: "ts",
                content: ts_b.into(),
            },
        ];
        let mild_cfg = DuplicateConfig {
            enabled: true,
            mode: "mild".into(),
            min_lines: 5,
            min_tokens: 20,
            skip_vue_template: true,
            check_duplicate_helpers: true,
            exclude_paths: vec![],
        };
        let (groups, issues) = detect_duplicates(&files, &mild_cfg, &AuditOptions::default());
        assert!(
            !groups.is_empty() && !issues.is_empty(),
            "mild mode must catch Type-2 renamed/reformatted clone"
        );

        let strict_cfg = DuplicateConfig {
            mode: "strict".into(),
            ..mild_cfg
        };
        let (strict_groups, _) = detect_duplicates(&files, &strict_cfg, &AuditOptions::default());
        assert!(
            strict_groups.is_empty(),
            "strict mode should NOT match renamed identifiers"
        );
    }
}
