use crate::ast::language_for_file;
use crate::config::ConstantsConfig;
use crate::models::{Category, Issue};
use crate::scanner::{build_globset, fingerprint, truncate_str, ScannedFile};
use rayon::prelude::*;
use regex::Regex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;
use tree_sitter::{Language, Node, Parser};

#[derive(Debug, Clone)]
pub struct ConstantDef {
    pub workspace: String,
    pub qualified_name: String,
    pub value: String,
    pub file: String,
    pub dir: String,
    pub line: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ConstantIndex {
    /// Key: (workspace_name, literal_value) -> definitions
    by_value: HashMap<(String, String), Vec<ConstantDef>>,
    /// Key: (workspace_name, dir) -> sorted distinct owner class/file summaries for `codeguard_context`
    by_dir: HashMap<(String, String), Vec<(String, String, usize)>>,
    pub total_defs: usize,
}

impl ConstantIndex {
    /// Fast parallel constant-declaration index across source files (no Tree-sitter parsing needed).
    pub fn build(files: &[ScannedFile], cfg: &ConstantsConfig) -> Self {
        let extra_excl = build_globset(&cfg.exclude_paths);
        let ignored: HashSet<String> = cfg.ignore_values.iter().map(|s| s.to_uppercase()).collect();

        let defs: Vec<ConstantDef> = files
            .par_iter()
            .filter(|f| !should_skip_constant_def_file(&f.rel_path, extra_excl.as_ref()))
            .flat_map(|f| extract_constant_defs_fast(f, &ignored))
            .collect();

        let mut by_value: HashMap<(String, String), Vec<ConstantDef>> = HashMap::new();
        let mut dir_owners: HashMap<(String, String), BTreeMap<(String, String), usize>> =
            HashMap::new();
        let total_defs = defs.len();

        for d in defs {
            let owner = d
                .qualified_name
                .split('.')
                .next()
                .unwrap_or(&d.qualified_name)
                .to_string();
            *dir_owners
                .entry((d.workspace.clone(), d.dir.clone()))
                .or_default()
                .entry((owner, d.file.clone()))
                .or_default() += 1;

            by_value
                .entry((d.workspace.clone(), d.value.clone()))
                .or_default()
                .push(d);
        }

        for list in by_value.values_mut() {
            list.sort_by(|a, b| a.qualified_name.cmp(&b.qualified_name).then(a.file.cmp(&b.file)));
            list.dedup_by(|a, b| a.qualified_name == b.qualified_name && a.file == b.file);
        }

        let by_dir = dir_owners
            .into_iter()
            .map(|(k, map)| {
                let mut v: Vec<(String, String, usize)> = map
                    .into_iter()
                    .map(|((owner, file), count)| (owner, file, count))
                    .collect();
                v.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
                (k, v)
            })
            .collect();

        Self {
            by_value,
            by_dir,
            total_defs,
        }
    }

    pub fn lookup(&self, workspace: &str, value: &str) -> Option<&[ConstantDef]> {
        self.by_value
            .get(&(workspace.to_string(), value.to_string()))
            .map(|v| v.as_slice())
    }

    /// Returns nearby constant classes/files in the same directory or parent module for `codeguard_context`.
    pub fn nearby_constant_groups(&self, workspace: &str, rel_path: &str, limit: usize) -> Vec<serde_json::Value> {
        let target_dir = parent_dir(rel_path);
        let mut scored: Vec<(usize, &String, &String, usize)> = Vec::new();
        for ((ws, dir), owners) in &self.by_dir {
            if ws != workspace {
                continue;
            }
            let proximity = if dir == &target_dir {
                3
            } else if !dir.is_empty() && target_dir.starts_with(dir.as_str()) {
                2
            } else if dir.to_lowercase().contains("constant")
                || dir.to_lowercase().contains("enum")
                || dir.to_lowercase().contains("common")
            {
                1
            } else {
                0
            };
            if proximity == 0 {
                continue;
            }
            for (owner, file, count) in owners {
                scored.push((proximity, owner, file, *count));
            }
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0).then(b.3.cmp(&a.3)).then(a.1.cmp(b.1)));
        scored
            .into_iter()
            .take(limit)
            .map(|(_, owner, file, count)| {
                serde_json::json!({
                    "name": owner,
                    "file": file,
                    "constants_count": count
                })
            })
            .collect()
    }
}

/// Check a single file for:
/// 1. `ast.known-constant-literal`: hardcoded domain literal matching an existing constant in the workspace
/// 2. `ast.magic-domain-literal`: repeated or switch-branched UPPER_SNAKE literal not yet extracted to a constant
pub fn check_file_constants(
    file: &ScannedFile,
    index: &ConstantIndex,
    cfg: &ConstantsConfig,
) -> Vec<Issue> {
    if !cfg.enabled || (!cfg.check_known_literals && !cfg.check_magic_literals) {
        return Vec::new();
    }
    let extra_excl = build_globset(&cfg.exclude_paths);
    if should_skip_checked_file(&file.rel_path, extra_excl.as_ref()) {
        return Vec::new();
    }

    let ignored: HashSet<String> = cfg.ignore_values.iter().map(|s| s.to_uppercase()).collect();
    let mut hits = Vec::new();

    if file.lang == "vue" {
        let lines: Vec<&str> = file.content.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            let t = lines[i].trim();
            if t.starts_with("<script") && !t.contains("</script>") {
                let start_line = i + 1;
                let mut j = start_line;
                while j < lines.len() && !lines[j].trim().starts_with("</script>") {
                    j += 1;
                }
                let script_src = lines[start_line..j].join("\n");
                let lang: Language = tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
                collect_literal_hits_in_source(
                    &script_src,
                    start_line,
                    lang,
                    "ts",
                    cfg.check_sql_literals,
                    &ignored,
                    &mut hits,
                );
                i = j + 1;
            } else {
                i += 1;
            }
        }
    } else if let Some(language) = language_for_file(&file.rel_path, file.lang) {
        collect_literal_hits_in_source(
            &file.content,
            0,
            language,
            file.lang,
            cfg.check_sql_literals,
            &ignored,
            &mut hits,
        );
    }

    if hits.is_empty() {
        return Vec::new();
    }

    let file_lines: Vec<&str> = file.content.lines().collect();
    let file_dir = parent_dir(&file.rel_path);
    let mut issues = Vec::new();
    let mut seen_known: HashSet<(usize, String)> = HashSet::new();
    let mut unknown_occurrences: HashMap<String, Vec<LiteralHit>> = HashMap::new();

    for hit in hits {
        if let Some(defs) = index.lookup(&file.workspace, &hit.value) {
            // Never flag a file for constants it defines itself
            let external_defs: Vec<&ConstantDef> = defs
                .iter()
                .filter(|d| d.file != file.rel_path)
                .collect();
            if external_defs.is_empty() {
                continue;
            }

            // Rank definitions in the same directory/module first
            let same_module: Vec<&ConstantDef> = external_defs
                .iter()
                .copied()
                .filter(|d| d.dir == file_dir || (!d.dir.is_empty() && file_dir.starts_with(&d.dir)))
                .collect();

            // For short 2-char values in loose call/array positions, require same-module constant match
            if hit.context == HitContext::LooseArg && hit.value.len() <= 2 && same_module.is_empty() {
                continue;
            }

            if cfg.check_known_literals && seen_known.insert((hit.line, hit.value.clone())) {
                let ranked = if !same_module.is_empty() {
                    &same_module
                } else {
                    &external_defs
                };
                let candidates: Vec<String> = ranked
                    .iter()
                    .take(3)
                    .map(|d| d.qualified_name.clone())
                    .collect();
                let primary = ranked[0];
                let snip = file_lines
                    .get(hit.line.saturating_sub(1))
                    .map(|l| truncate_str(l.trim(), 120))
                    .unwrap_or_else(|| hit.value.clone());

                let rule_id = "ast.known-constant-literal";
                let fp = fingerprint(rule_id, &file.rel_path, &format!("{}|{}", hit.value, snip));
                issues.push(Issue {
                    id: format!("{}:{}:{}", rule_id, file.rel_path, hit.line),
                    rule_id: rule_id.into(),
                    category: Category::Hardcode,
                    severity: cfg.severity,
                    workspace: file.workspace.clone(),
                    file: file.rel_path.clone(),
                    line: hit.line,
                    message: format!(
                        "Hardcoded literal \"{}\" matches existing constant `{}` ({}).",
                        hit.value,
                        candidates.join(" / "),
                        primary.file
                    ),
                    snippet: Some(snip),
                    reuse_hint: Some(format!(
                        "Replace literal \"{}\" with `{}` (defined at {}:{}).",
                        hit.value, primary.qualified_name, primary.file, primary.line
                    )),
                    fingerprint: fp,
                    in_baseline: false,
                });
            }
        } else if cfg.check_magic_literals && hit.context != HitContext::LooseArg {
            unknown_occurrences
                .entry(hit.value.clone())
                .or_default()
                .push(hit);
        }
    }

    // Rule 2: Unknown magic domain literals (repeated >= min_occurrences OR used in switch/case)
    let min_occ = cfg.min_occurrences.max(1);
    let mut unknown_keys: Vec<String> = unknown_occurrences.keys().cloned().collect();
    unknown_keys.sort();

    for val in unknown_keys {
        let occs = &unknown_occurrences[&val];
        let has_switch = occs.iter().any(|h| h.context == HitContext::SwitchBranch);
        // Require >= min_occ occurrences, or switch branch with length >= 3 (avoids 2-char switch noise)
        if occs.len() < min_occ && !(has_switch && val.len() >= 3) {
            continue;
        }
        // Deduplicate per line
        let mut seen_lines = HashSet::new();
        for hit in occs {
            if !seen_lines.insert(hit.line) {
                continue;
            }
            let snip = file_lines
                .get(hit.line.saturating_sub(1))
                .map(|l| truncate_str(l.trim(), 120))
                .unwrap_or_else(|| val.clone());
            let rule_id = "ast.magic-domain-literal";
            let fp = fingerprint(rule_id, &file.rel_path, &format!("{}|{}", val, snip));
            issues.push(Issue {
                id: format!("{}:{}:{}", rule_id, file.rel_path, hit.line),
                rule_id: rule_id.into(),
                category: Category::Hardcode,
                severity: cfg.severity,
                workspace: file.workspace.clone(),
                file: file.rel_path.clone(),
                line: hit.line,
                message: format!(
                    "Magic domain literal \"{}\" ({} occurrence(s) in file) has no centralized constant.",
                    val,
                    occs.len()
                ),
                snippet: Some(snip),
                reuse_hint: Some(format!(
                    "Define a constant/enum for \"{}\" in a shared *Codes / *Constants / *Enums module.",
                    val
                )),
                fingerprint: fp,
                in_baseline: false,
            });
        }
    }

    issues
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HitContext {
    Comparison,
    SwitchBranch,
    SqlLiteral,
    LooseArg,
}

#[derive(Debug, Clone)]
struct LiteralHit {
    value: String,
    line: usize,
    context: HitContext,
}

fn collect_literal_hits_in_source(
    source: &str,
    line_offset: usize,
    language: Language,
    lang: &str,
    check_sql: bool,
    ignored: &HashSet<String>,
    out: &mut Vec<LiteralHit>,
) {
    let mut parser = Parser::new();
    if parser.set_language(&language).is_err() {
        return;
    }
    let Some(tree) = parser.parse(source, None) else {
        return;
    };
    walk_ast_for_literals(
        tree.root_node(),
        source.as_bytes(),
        line_offset,
        lang,
        check_sql,
        ignored,
        out,
    );
}

fn walk_ast_for_literals(
    node: Node,
    src: &[u8],
    line_offset: usize,
    lang: &str,
    check_sql: bool,
    ignored: &HashSet<String>,
    out: &mut Vec<LiteralHit>,
) {
    let kind = node.kind();

    // Skip comments, attributes/decorators, imports, and constant/enum declarations completely
    if kind.contains("comment")
        || matches!(
            kind,
            "attribute"
                | "attribute_list"
                | "decorator"
                | "using_directive"
                | "import_statement"
                | "import_declaration"
                | "enum_declaration"
                | "enum_member_declaration"
                | "enum_member"
                | "const_item"
                | "const_declaration"
        )
    {
        return;
    }

    // Skip C# `const` scalar declarations (`public const string X = "Y";`), but still inspect SQL raw/interpolated const strings
    if lang == "cs" && matches!(kind, "field_declaration" | "local_declaration_statement") {
        let text = node_text(node, src);
        if text.contains("const ") && !(check_sql && looks_like_sql(text)) {
            return;
        }
    }

    // Skip dictionary/indexer access like `row["ID"]` or `obj["CODE"]`
    if matches!(
        kind,
        "bracketed_argument_list" | "subscript_expression" | "subscript" | "index_expression"
    ) {
        return;
    }

    // Handle string nodes (both code literals and SQL strings)
    if is_string_node(kind) {
        let raw = node_text(node, src);
        let base_line = node.start_position().row + 1 + line_offset;

        // 1. SQL string check (including interpolated & raw multiline strings)
        if check_sql && looks_like_sql(raw) {
            extract_sql_literal_hits(raw, base_line, ignored, out);
            // Do not descend into interpolated string fragments for SQL strings, but DO still walk
            // interpolation expressions (`{expr}`) for nested C# logic if present
            if kind == "interpolated_string_expression" || kind == "template_string" {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if matches!(child.kind(), "interpolation" | "template_substitution") {
                        walk_ast_for_literals(child, src, line_offset, lang, check_sql, ignored, out);
                    }
                }
            }
            return;
        }

        // 2. Plain code string literal (skip interpolated templates for plain literal checks)
        if !matches!(kind, "interpolated_string_expression" | "template_string") {
            if let Some(val) = unquote_plain_string(raw) {
                if is_domain_literal_candidate(&val, ignored) {
                    if let Some(ctx) = classify_code_literal_context(node, src, lang) {
                        out.push(LiteralHit {
                            value: val,
                            line: base_line,
                            context: ctx,
                        });
                    }
                }
            }
            return;
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_ast_for_literals(child, src, line_offset, lang, check_sql, ignored, out);
    }
}

fn is_string_node(kind: &str) -> bool {
    matches!(
        kind,
        "string_literal"
            | "verbatim_string_literal"
            | "raw_string_literal"
            | "interpolated_string_expression"
            | "string"
            | "template_string"
            | "interpreted_string_literal"
            | "raw_string_literal_content"
            | "encapsed_string"
    )
}

fn classify_code_literal_context(node: Node, src: &[u8], lang: &str) -> Option<HitContext> {
    let mut cur = node.parent()?;

    // Unwrap trivial expression wrappers (e.g. constant_pattern, argument, expression_statement)
    for _ in 0..4 {
        let k = cur.kind();
        match k {
            // Skip logging / formatting calls immediately
            "invocation_expression" | "call_expression" | "call" => {
                let head = first_line(node_text(cur, src)).to_lowercase();
                if head.contains("log")
                    || head.contains("format")
                    || head.contains("getproperty")
                    || head.contains("trygetproperty")
                    || head.contains("header")
                    || head.contains("claim")
                {
                    return None;
                }
                if head.contains(".equals(") || head.contains("equals(") {
                    return Some(HitContext::Comparison);
                }
                return Some(HitContext::LooseArg);
            }
            // Binary equality / inequality comparison
            "binary_expression" | "comparison_operator" => {
                let txt = node_text(cur, src);
                if txt.contains("==") || txt.contains("!=") {
                    return Some(HitContext::Comparison);
                }
                return None;
            }
            // Pattern matching (`is "ACTIVE"`, `is not "CANCELLED"`)
            "is_pattern_expression" | "or_pattern" | "negated_pattern" | "constant_pattern" => {
                if let Some(p) = cur.parent() {
                    if matches!(
                        p.kind(),
                        "switch_expression_arm" | "case_pattern_switch_label" | "case_switch_label"
                    ) {
                        return Some(HitContext::SwitchBranch);
                    }
                    if p.kind() == "is_pattern_expression" || p.kind() == "negated_pattern" || p.kind() == "or_pattern" {
                        cur = p;
                        continue;
                    }
                }
                return Some(HitContext::Comparison);
            }
            // Switch / match arms across languages
            "case_switch_label"
            | "case_pattern_switch_label"
            | "switch_expression_arm"
            | "switch_case"
            | "case_clause"
            | "expression_case"
            | "match_arm"
            | "match_conditional_expression" => {
                // Only match if literal is on the pattern side (not necessarily result, though result is handled below)
                return Some(HitContext::SwitchBranch);
            }
            // Ternary / conditional expression (`? "PARTIAL" : "WAITING"`, `? ws : "ALL"`)
            "conditional_expression" | "ternary_expression" => {
                return Some(HitContext::Comparison);
            }
            // Collection / array literals (`["NEW", "OUT", "IN"]`)
            "collection_expression" | "array" | "list" | "initializer_expression" => {
                return Some(HitContext::LooseArg);
            }
            // Object / constructor arguments (`new InvEmptySlipBody("IN", ...)`)
            "object_creation_expression" | "implicit_object_creation_expression" | "new_expression" => {
                return Some(HitContext::LooseArg);
            }
            // Wrapper nodes — walk up one more level
            "argument"
            | "argument_list"
            | "arguments"
            | "parenthesized_expression"
            | "expression_list"
            | "pattern" => {
                cur = cur.parent()?;
            }
            // Skip property/key-value assignments like `["key"] = "val"` or `name = "VAL"` unless known
            "assignment_expression" | "pair" | "variable_declarator" => {
                if lang == "cs" && k == "variable_declarator" {
                    return None;
                }
                return None;
            }
            _ => return None,
        }
    }
    None
}

fn looks_like_sql(raw: &str) -> bool {
    if !raw.contains('\'') {
        return false;
    }
    static SQL_KW: OnceLock<Regex> = OnceLock::new();
    let re = SQL_KW.get_or_init(|| {
        Regex::new(r"(?i)\b(SELECT|WHERE|JOIN|UPDATE|INSERT\s+INTO|DELETE\s+FROM|HAVING|CASE\s+WHEN)\b").unwrap()
    });
    re.is_match(raw)
}

fn extract_sql_literal_hits(
    raw: &str,
    base_line: usize,
    ignored: &HashSet<String>,
    out: &mut Vec<LiteralHit>,
) {
    static SQL_CMP: OnceLock<Regex> = OnceLock::new();
    static SQL_IN_BLOCK: OnceLock<Regex> = OnceLock::new();
    static SQL_QUOTED: OnceLock<Regex> = OnceLock::new();

    let cmp_re = SQL_CMP.get_or_init(|| {
        Regex::new(r"(?i)(?:=|!=|<>|\bWHEN\b)\s*'([A-Z][A-Z0-9_]{1,40})'").unwrap()
    });
    let in_re = SQL_IN_BLOCK.get_or_init(|| {
        Regex::new(r"(?i)\bIN\s*\(([^()]{1,240})\)").unwrap()
    });
    let q_re = SQL_QUOTED.get_or_init(|| {
        Regex::new(r"'([A-Z][A-Z0-9_]{1,40})'").unwrap()
    });

    for cap in cmp_re.captures_iter(raw) {
        if let Some(m) = cap.get(1) {
            let val = m.as_str();
            if is_domain_literal_candidate(val, ignored) {
                let line = base_line + count_newlines(&raw[..m.start()]);
                out.push(LiteralHit {
                    value: val.to_string(),
                    line,
                    context: HitContext::SqlLiteral,
                });
            }
        }
    }

    for cap in in_re.captures_iter(raw) {
        if let Some(inner) = cap.get(1) {
            let inner_start = inner.start();
            for qm in q_re.captures_iter(inner.as_str()) {
                if let Some(m) = qm.get(1) {
                    let val = m.as_str();
                    if is_domain_literal_candidate(val, ignored) {
                        let abs_off = inner_start + m.start();
                        let line = base_line + count_newlines(&raw[..abs_off]);
                        out.push(LiteralHit {
                            value: val.to_string(),
                            line,
                            context: HitContext::SqlLiteral,
                        });
                    }
                }
            }
        }
    }
}

fn count_newlines(s: &str) -> usize {
    s.as_bytes().iter().filter(|&&b| b == b'\n').count()
}

fn unquote_plain_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("\"\"\"") {
        return None;
    }
    let s = trimmed.strip_prefix('@').unwrap_or(trimmed);
    if s.len() < 2 {
        return None;
    }
    let first = s.as_bytes()[0];
    let last = s.as_bytes()[s.len() - 1];
    if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
        Some(s[1..s.len() - 1].to_string())
    } else {
        None
    }
}

fn is_domain_literal_candidate(val: &str, ignored: &HashSet<String>) -> bool {
    if val.len() < 2 || val.len() > 40 {
        return false;
    }
    let bytes = val.as_bytes();
    if !bytes[0].is_ascii_uppercase() {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    {
        return false;
    }
    // Must contain at least 2 letters (avoid pure codes like "A1" or "T2")
    let alpha_cnt = bytes.iter().filter(|b| b.is_ascii_uppercase()).count();
    if alpha_cnt < 2 {
        return false;
    }
    if ignored.contains(val) || is_universal_stopword(val) {
        return false;
    }
    true
}

fn is_universal_stopword(val: &str) -> bool {
    matches!(
        val,
        "ID" | "OK"
            | "OR"
            | "AS"
            | "BY"
            | "ON"
            | "IS"
            | "NO"
            | "TO"
            | "AT"
            | "OF"
            | "AND"
            | "NOT"
            | "NULL"
            | "TRUE"
            | "FALSE"
            | "ASC"
            | "DESC"
            | "GET"
            | "POST"
            | "PUT"
            | "PATCH"
            | "DELETE"
            | "HEAD"
            | "OPTIONS"
            | "UTF"
            | "UTF8"
            | "UTC"
            | "JSON"
            | "HTML"
            | "XML"
            | "CSV"
            | "PDF"
            | "XLSX"
            | "SQL"
            | "API"
            | "URL"
            | "URI"
            | "HTTP"
            | "HTTPS"
            | "JWT"
            | "UUID"
            | "ISO"
            | "YES"
            | "NA"
            | "TBD"
            | "TODO"
            | "FIXME"
            | "ERROR"
            | "WARN"
            | "WARNING"
            | "INFO"
            | "DEBUG"
            | "TRACE"
            | "FATAL"
            | "DEV"
            | "PROD"
            | "STAGING"
            | "LOCAL"
            | "TEST"
            | "VN"
            | "EN"
            | "VI"
            | "JA"
            | "US"
            | "GB"
    )
}

fn should_skip_constant_def_file(rel_path: &str, extra_excl: Option<&globset::GlobSet>) -> bool {
    let p = rel_path.to_lowercase();
    if p.contains(".spec.")
        || p.contains(".test.")
        || p.contains("/__tests__/")
        || p.contains("/tests/")
        || p.contains(".stories.")
        || p.contains("seeder")
        || p.contains("/seed/")
        || p.contains("fixture")
        || p.contains("/migrations/")
        || p.contains("messagecatalog")
        || p.contains("messagecodes")
        || p.contains("invmessages")
        || p.contains("invmessagecatalog")
        || p.contains("/locales/")
        || p.contains("/i18n/")
        || p.contains("errorcodes")
    {
        return true;
    }
    if let Some(ex) = extra_excl {
        if ex.is_match(rel_path) {
            return true;
        }
    }
    false
}

fn should_skip_checked_file(rel_path: &str, extra_excl: Option<&globset::GlobSet>) -> bool {
    let p = rel_path.to_lowercase();
    if p.contains(".spec.")
        || p.contains(".test.")
        || p.contains("/__tests__/")
        || p.contains("/tests/")
        || p.contains(".stories.")
        || p.contains("seeder")
        || p.contains("/seed/")
        || p.contains("fixture")
        || p.contains("/migrations/")
        || p.contains("messagecatalog")
        || p.contains("messagecodes")
        || p.contains("invmessages")
        || p.contains("invmessagecatalog")
        || p.contains("/locales/")
        || p.contains("/i18n/")
        || p.contains("/constants/")
        || p.contains("/enums/")
        || p.ends_with("codes.cs")
        || p.ends_with("constants.cs")
        || p.ends_with("enums.cs")
        || p.ends_with("enums.ts")
        || p.ends_with("constants.ts")
    {
        return true;
    }
    if let Some(ex) = extra_excl {
        if ex.is_match(rel_path) {
            return true;
        }
    }
    false
}

fn extract_constant_defs_fast(file: &ScannedFile, ignored: &HashSet<String>) -> Vec<ConstantDef> {
    let dir = parent_dir(&file.rel_path);
    match file.lang {
        "cs" => extract_csharp_constants(file, &dir, ignored),
        "ts" | "js" | "vue" => extract_ts_constants(file, &dir, ignored),
        "go" => extract_go_constants(file, &dir, ignored),
        "py" => extract_python_constants(file, &dir, ignored),
        "rs" => extract_rust_constants(file, &dir, ignored),
        "php" => extract_php_constants(file, &dir, ignored),
        _ => Vec::new(),
    }
}

fn extract_csharp_constants(
    file: &ScannedFile,
    dir: &str,
    ignored: &HashSet<String>,
) -> Vec<ConstantDef> {
    static CLS_RE: OnceLock<Regex> = OnceLock::new();
    static CONST_RE: OnceLock<Regex> = OnceLock::new();
    let cls_re = CLS_RE.get_or_init(|| {
        Regex::new(r"\b(?:public|internal)\s+(?:static\s+|sealed\s+|partial\s+)*(?:class|struct|record)\s+([A-Za-z_]\w*)").unwrap()
    });
    let const_re = CONST_RE.get_or_init(|| {
        Regex::new(r#"\b(?:public|internal)\s+const\s+string\s+([A-Za-z_]\w*)\s*=\s*"([A-Z][A-Z0-9_]{1,40})"\s*;"#).unwrap()
    });

    let mut out = Vec::new();
    let mut owner_stack: Vec<(String, i32, bool)> = Vec::new();
    let mut depth: i32 = 0;

    for (idx, line) in file.content.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") {
            continue;
        }
        if let Some(cap) = cls_re.captures(t) {
            owner_stack.push((cap[1].to_string(), depth, false));
        }
        if let Some(cap) = const_re.captures(t) {
            let name = &cap[1];
            let val = &cap[2];
            if is_domain_literal_candidate(val, ignored) {
                let qname = if let Some((owner, _, _)) = owner_stack.last() {
                    format!("{}.{}", owner, name)
                } else {
                    name.to_string()
                };
                out.push(ConstantDef {
                    workspace: file.workspace.clone(),
                    qualified_name: qname,
                    value: val.to_string(),
                    file: file.rel_path.clone(),
                    dir: dir.to_string(),
                    line: idx + 1,
                });
            }
        }
        let opens = t.matches('{').count() as i32;
        let closes = t.matches('}').count() as i32;
        depth += opens;
        if opens > 0 {
            for item in owner_stack.iter_mut() {
                if !item.2 && depth > item.1 {
                    item.2 = true;
                }
            }
        }
        depth -= closes;
        while let Some((_, start_depth, has_opened)) = owner_stack.last() {
            if *has_opened && depth <= *start_depth {
                owner_stack.pop();
            } else {
                break;
            }
        }
    }
    out
}

fn extract_ts_constants(
    file: &ScannedFile,
    dir: &str,
    ignored: &HashSet<String>,
) -> Vec<ConstantDef> {
    static ENUM_OPEN: OnceLock<Regex> = OnceLock::new();
    static OBJ_OPEN: OnceLock<Regex> = OnceLock::new();
    static MEMBER_RE: OnceLock<Regex> = OnceLock::new();
    static TOP_CONST: OnceLock<Regex> = OnceLock::new();

    let enum_re = ENUM_OPEN.get_or_init(|| Regex::new(r"\bexport\s+(?:const\s+)?enum\s+([A-Za-z_]\w*)").unwrap());
    let obj_re = OBJ_OPEN.get_or_init(|| Regex::new(r"\bexport\s+const\s+([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*\{").unwrap());
    let mem_re = MEMBER_RE.get_or_init(|| Regex::new(r#"^\s*([A-Za-z_]\w*)\s*(?:=|:)\s*['"]([A-Z][A-Z0-9_]{1,40})['"]"#).unwrap());
    let top_re = TOP_CONST.get_or_init(|| Regex::new(r#"\bexport\s+const\s+([A-Z][A-Z0-9_]+)\s*(?::\s*string\s*)?=\s*['"]([A-Z][A-Z0-9_]{1,40})['"]"#).unwrap());

    let mut out = Vec::new();
    let mut owner_stack: Vec<(String, i32)> = Vec::new();
    let mut depth: i32 = 0;

    for (idx, line) in file.content.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") {
            continue;
        }
        if let Some(cap) = enum_re.captures(t).or_else(|| obj_re.captures(t)) {
            owner_stack.push((cap[1].to_string(), depth));
        } else if let Some(cap) = top_re.captures(t) {
            let val = &cap[2];
            if is_domain_literal_candidate(val, ignored) {
                out.push(ConstantDef {
                    workspace: file.workspace.clone(),
                    qualified_name: cap[1].to_string(),
                    value: val.to_string(),
                    file: file.rel_path.clone(),
                    dir: dir.to_string(),
                    line: idx + 1,
                });
            }
        } else if let Some((owner, _)) = owner_stack.last() {
            if let Some(cap) = mem_re.captures(t) {
                let val = &cap[2];
                if is_domain_literal_candidate(val, ignored) {
                    out.push(ConstantDef {
                        workspace: file.workspace.clone(),
                        qualified_name: format!("{}.{}", owner, &cap[1]),
                        value: val.to_string(),
                        file: file.rel_path.clone(),
                        dir: dir.to_string(),
                        line: idx + 1,
                    });
                }
            }
        }
        depth += t.matches('{').count() as i32;
        depth -= t.matches('}').count() as i32;
        while let Some((_, start_depth)) = owner_stack.last() {
            if depth <= *start_depth {
                owner_stack.pop();
            } else {
                break;
            }
        }
    }
    out
}

fn extract_go_constants(
    file: &ScannedFile,
    dir: &str,
    ignored: &HashSet<String>,
) -> Vec<ConstantDef> {
    static GO_CONST: OnceLock<Regex> = OnceLock::new();
    let re = GO_CONST.get_or_init(|| {
        Regex::new(r#"(?:^|\bconst\s+)([A-Z][A-Za-z0-9_]*)\s*(?:[A-Za-z0-9_.*]+\s*)?=\s*"([A-Z][A-Z0-9_]{1,40})""#).unwrap()
    });
    let mut out = Vec::new();
    let mut in_const_block = false;
    for (idx, line) in file.content.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") {
            continue;
        }
        if t.starts_with("const (") || t == "const(" {
            in_const_block = true;
            continue;
        }
        if in_const_block && t.starts_with(')') {
            in_const_block = false;
            continue;
        }
        if !in_const_block && !t.starts_with("const ") {
            continue;
        }
        if let Some(cap) = re.captures(t) {
            let val = &cap[2];
            if is_domain_literal_candidate(val, ignored) {
                out.push(ConstantDef {
                    workspace: file.workspace.clone(),
                    qualified_name: cap[1].to_string(),
                    value: val.to_string(),
                    file: file.rel_path.clone(),
                    dir: dir.to_string(),
                    line: idx + 1,
                });
            }
        }
    }
    out
}

fn extract_python_constants(
    file: &ScannedFile,
    dir: &str,
    ignored: &HashSet<String>,
) -> Vec<ConstantDef> {
    static CLS_RE: OnceLock<Regex> = OnceLock::new();
    static CONST_RE: OnceLock<Regex> = OnceLock::new();
    let cls_re = CLS_RE.get_or_init(|| Regex::new(r"^class\s+([A-Za-z_]\w*)\b").unwrap());
    let const_re = CONST_RE.get_or_init(|| {
        Regex::new(r#"^(\s*)([A-Z][A-Z0-9_]+)\s*(?::\s*str\s*)?=\s*['"]([A-Z][A-Z0-9_]{1,40})['"]"#).unwrap()
    });
    let mut out = Vec::new();
    let mut current_class: Option<String> = None;
    for (idx, line) in file.content.lines().enumerate() {
        if let Some(cap) = cls_re.captures(line) {
            current_class = Some(cap[1].to_string());
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') && !line.trim().is_empty() {
            current_class = None;
        }
        if let Some(cap) = const_re.captures(line) {
            let indent = cap[1].len();
            let name = &cap[2];
            let val = &cap[3];
            if is_domain_literal_candidate(val, ignored) {
                let qname = if indent > 0 {
                    current_class
                        .as_ref()
                        .map(|c| format!("{}.{}", c, name))
                        .unwrap_or_else(|| name.to_string())
                } else {
                    name.to_string()
                };
                out.push(ConstantDef {
                    workspace: file.workspace.clone(),
                    qualified_name: qname,
                    value: val.to_string(),
                    file: file.rel_path.clone(),
                    dir: dir.to_string(),
                    line: idx + 1,
                });
            }
        }
    }
    out
}

fn extract_rust_constants(
    file: &ScannedFile,
    dir: &str,
    ignored: &HashSet<String>,
) -> Vec<ConstantDef> {
    static RS_CONST: OnceLock<Regex> = OnceLock::new();
    let re = RS_CONST.get_or_init(|| {
        Regex::new(r#"\bpub(?:\([^)]*\))?\s+const\s+([A-Z][A-Z0-9_]+)\s*:\s*&str\s*=\s*"([A-Z][A-Z0-9_]{1,40})""#).unwrap()
    });
    let mut out = Vec::new();
    for (idx, line) in file.content.lines().enumerate() {
        if let Some(cap) = re.captures(line.trim()) {
            let val = &cap[2];
            if is_domain_literal_candidate(val, ignored) {
                out.push(ConstantDef {
                    workspace: file.workspace.clone(),
                    qualified_name: cap[1].to_string(),
                    value: val.to_string(),
                    file: file.rel_path.clone(),
                    dir: dir.to_string(),
                    line: idx + 1,
                });
            }
        }
    }
    out
}

fn extract_php_constants(
    file: &ScannedFile,
    dir: &str,
    ignored: &HashSet<String>,
) -> Vec<ConstantDef> {
    static CLS_RE: OnceLock<Regex> = OnceLock::new();
    static CONST_RE: OnceLock<Regex> = OnceLock::new();
    let cls_re = CLS_RE.get_or_init(|| Regex::new(r"\b(?:class|enum)\s+([A-Za-z_]\w*)").unwrap());
    let const_re = CONST_RE.get_or_init(|| {
        Regex::new(r#"\b(?:public\s+const|case)\s+([A-Za-z_]\w*)\s*=\s*['"]([A-Z][A-Z0-9_]{1,40})['"]"#).unwrap()
    });
    let mut out = Vec::new();
    let mut owner: Option<String> = None;
    for (idx, line) in file.content.lines().enumerate() {
        let t = line.trim();
        if let Some(cap) = cls_re.captures(t) {
            owner = Some(cap[1].to_string());
        }
        if let Some(cap) = const_re.captures(t) {
            let val = &cap[2];
            if is_domain_literal_candidate(val, ignored) {
                let qname = owner
                    .as_ref()
                    .map(|o| format!("{}::{}", o, &cap[1]))
                    .unwrap_or_else(|| cap[1].to_string());
                out.push(ConstantDef {
                    workspace: file.workspace.clone(),
                    qualified_name: qname,
                    value: val.to_string(),
                    file: file.rel_path.clone(),
                    dir: dir.to_string(),
                    line: idx + 1,
                });
            }
        }
    }
    out
}

fn parent_dir(rel_path: &str) -> String {
    match rel_path.rfind('/') {
        Some(idx) => rel_path[..idx].to_string(),
        None => String::new(),
    }
}

fn node_text<'a>(node: Node, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or(s).trim()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_file(ws: &str, path: &str, lang: &'static str, content: &str) -> ScannedFile {
        ScannedFile {
            workspace: ws.into(),
            rel_path: path.into(),
            lang,
            content: content.into(),
        }
    }

    #[test]
    fn detects_csharp_known_constants_in_code_and_sql() {
        let codes = mk_file(
            "backend",
            "app/backend/src/Inv/InvCodes.cs",
            "cs",
            r#"
public static class InvLocationRoles
{
    public const string MainWarehouse = "MAIN_WAREHOUSE";
}
public static class InvWorkshopScopes
{
    public const string All = "ALL";
}
"#,
        );
        let svc = mk_file(
            "backend",
            "app/backend/src/Inv/InventoryService.cs",
            "cs",
            r#"
public class InventoryService {
    public void Demo(string ws, Dictionary<string, string> row) {
        var scope = ws == "ALL" ? ws : "ALL";
        var sql = "SELECT role = 'MAIN_WAREHOUSE' FROM inv.location WHERE code = @code";
        var safe = $"SELECT role = '{InvLocationRoles.MainWarehouse}' FROM inv.location";
        var dictKey = row["ALL"];
    }
}
"#,
        );
        let cfg = ConstantsConfig::enabled_default();
        let idx = ConstantIndex::build(&[codes.clone(), svc.clone()], &cfg);
        let issues = check_file_constants(&svc, &idx, &cfg);

        assert!(issues.iter().any(|i| i.rule_id == "ast.known-constant-literal" && i.message.contains("InvWorkshopScopes.All")));
        assert!(issues.iter().any(|i| i.rule_id == "ast.known-constant-literal" && i.message.contains("InvLocationRoles.MainWarehouse")));
        // Interpolated constant usage & dictionary indexer key must NOT be flagged
        assert!(!issues.iter().any(|i| i.line == 6));
        assert!(!issues.iter().any(|i| i.line == 7));
    }

    #[test]
    fn detects_unknown_repeated_magic_literals_in_switch_and_sql() {
        let empties = mk_file(
            "backend",
            "app/backend/src/Inv/InventoryService.Empties.cs",
            "cs",
            r#"
public class InventoryService {
    public string MapDir(string dir) {
        var sql = "SELECT * FROM inv.empty_slip s WHERE s.direction IN ('OUT', 'IN')";
        if (dir == "IN") return "a";
        return dir switch {
            "NEW" => "n",
            "OUT" => "o",
            _ => "i",
        };
    }
}
"#,
        );
        let cfg = ConstantsConfig::enabled_default();
        let idx = ConstantIndex::build(&[empties.clone()], &cfg);
        let issues = check_file_constants(&empties, &idx, &cfg);

        assert!(issues.iter().any(|i| i.rule_id == "ast.magic-domain-literal" && i.message.contains("\"NEW\"")));
        assert!(issues.iter().any(|i| i.rule_id == "ast.magic-domain-literal" && i.message.contains("\"OUT\"")));
        assert!(issues.iter().any(|i| i.rule_id == "ast.magic-domain-literal" && i.message.contains("\"IN\"")));
    }

    #[test]
    fn detects_typescript_enum_and_const_literals() {
        let enums = mk_file(
            "frontend",
            "app/frontend/src/constants/statusEnums.ts",
            "ts",
            r#"
export enum OrderStatus {
  PendingApproval = 'PENDING_APPROVAL',
  Approved = 'APPROVED',
}
"#,
        );
        let view = mk_file(
            "frontend",
            "app/frontend/src/services/order.ts",
            "ts",
            r#"
export function isReady(status: string) {
  return status === 'PENDING_APPROVAL';
}
"#,
        );
        let cfg = ConstantsConfig::enabled_default();
        let idx = ConstantIndex::build(&[enums.clone(), view.clone()], &cfg);
        let issues = check_file_constants(&view, &idx, &cfg);

        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].rule_id, "ast.known-constant-literal");
        assert!(issues[0].message.contains("OrderStatus.PendingApproval"));
    }
}
