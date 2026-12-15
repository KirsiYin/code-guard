use codeguard_domain::config::*;
use codeguard_domain::models::*;
use codeguard_engines::ast::*;
use codeguard_engines::deadcode::*;
use codeguard_engines::duplicate::*;
use codeguard_engines::parser::*;
use codeguard_engines::pipeline::*;
use codeguard_engines::ratchet::*;
use codeguard_engines::reuse::*;
use codeguard_engines::rules::*;
use codeguard_engines::templates::*;
use std::collections::{BTreeMap, HashSet};

fn make_file(rel: &str, lang: &'static str, content: &str) -> ScannedFile {
    ScannedFile {
        workspace: "ws".into(),
        rel_path: rel.into(),
        lang,
        content: content.into(),
    }
}

fn minimal_cfg() -> CodeguardConfig {
    CodeguardConfig {
        version: 1,
        mode: "ratchet".into(),
        inherit_tool_configs: "sync".into(),
        baseline: ".codeguard/baseline.json".into(),
        workspaces: vec![],
        rules: RulesConfig::default(),
        duplicate: DuplicateConfig::default(),
        deadcode: DeadcodeConfig::default(),
        protected_paths: default_protected_paths(),
        templates: vec![],
        architecture: ArchitectureConfig::default(),
        naming: NamingConfig::default(),
        complexity: ComplexityConfig::enabled_default(),
        constants: ConstantsConfig::enabled_default(),
    }
}

#[test]
fn parser_extracts_vue_script_blocks_and_languages() {
    assert!(language_for_file("a.ts", "ts").is_some());
    assert!(language_for_file("a.tsx", "ts").is_some());
    assert!(language_for_file("a.js", "js").is_some());
    assert!(language_for_file("a.cs", "cs").is_some());
    assert!(language_for_file("a.py", "py").is_some());
    assert!(language_for_file("a.go", "go").is_some());
    assert!(language_for_file("a.php", "php").is_some());
    assert!(language_for_file("a.rs", "rs").is_some());
    assert!(language_for_file("a.txt", "other").is_none());

    let vue = "<template><div>hi</div></template>\n<script lang=\"ts\">\nexport const a = 1;\n</script>\n<script setup lang=\"ts\">\nconst b = 2;\n</script>\n";
    let blocks = extract_vue_script_blocks(vue);
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0].0, 2);
    assert!(blocks[0].1.contains("export const a = 1;"));
    assert_eq!(blocks[1].0, 5);
    assert!(blocks[1].1.contains("const b = 2;"));
}

#[test]
fn ast_symbols_outline_read_and_references_across_7_languages() {
    let ts = make_file(
        "src/composables/useAuth.ts",
        "ts",
        r#"import { ref, unusedImp } from 'vue';
/// Auth composable
export function useAuth() {
  const token = ref('');
  return helper(token.value);
}
function helper(v: string) { return v; }
function deadLocal() { return 0; }
export class AuthManager {
  login() { return useAuth(); }
}
export interface AuthUser { id: number; }
export enum AuthRole { Admin = 'ADMIN' }
"#,
    );
    let ts_ast = analyze_file_ast(&ts);
    assert!(ts_ast.exported_symbols.iter().any(|s| s.name == "useAuth" && s.kind == "composable"));
    assert!(ts_ast.exported_symbols.iter().any(|s| s.name == "AuthManager" && s.kind == "class"));
    assert!(ts_ast.private_decls.iter().any(|d| d.name == "deadLocal"));
    assert!(ts_ast.imports.iter().any(|i| i.name == "unusedImp"));

    let outline = extract_outline(&ts);
    assert!(outline.iter().any(|e| e.name == "useAuth" && e.kind == "function"));
    assert!(outline.iter().any(|e| e.name == "login" && e.parent.as_deref() == Some("AuthManager")));

    let slices = read_symbol_slice(&ts, "useAuth");
    assert_eq!(slices.len(), 1);
    assert!(slices[0].1.contains("export function useAuth"));

    let refs = find_ast_references_in_file(&ts, "useAuth");
    assert_eq!(refs.len(), 2);

    // Vue SFC with template reference + kebab-case component
    let vue = make_file(
        "src/components/atoms/AButton.vue",
        "vue",
        r#"<template><order-badge :label="lbl" /></template>
<script setup lang="ts">
import OrderBadge from './OrderBadge.vue';
import UnusedUtil from './unused';
const props = defineProps<{ lbl: string }>();
</script>
"#,
    );
    let vue_ast = analyze_file_ast(&vue);
    assert!(vue_ast.exported_symbols.iter().any(|s| s.name == "AButton" && s.kind == "component:atom"));
    assert!(vue_ast.template_idents.contains("OrderBadge"));
    let vue_refs = find_ast_references_in_file(&vue, "OrderBadge");
    assert!(!vue_refs.is_empty());
    let unused_imp_issues = detect_unused_imports_for_file(&vue);
    assert_eq!(unused_imp_issues.len(), 1);
    assert!(unused_imp_issues[0].message.contains("UnusedUtil"));

    // C#, Python, Go, PHP, Rust
    let cs = make_file(
        "src/Services/OrderService.cs",
        "cs",
        "public class OrderService {\n  public void Run() { Helper(); }\n  private void Helper() {}\n  private void DeadMethod() {}\n}\n",
    );
    assert!(extract_outline(&cs).iter().any(|e| e.name == "OrderService"));
    assert!(analyze_file_ast(&cs).private_decls.iter().any(|d| d.name == "DeadMethod"));

    let py = make_file(
        "src/orders.py",
        "py",
        "@decorator\nclass OrderMgr:\n    pass\ndef process_order(a, b):\n    return a + b\ndef _unused_helper():\n    return 1\n",
    );
    assert!(extract_outline(&py).iter().any(|e| e.name == "process_order"));
    assert!(analyze_file_ast(&py).private_decls.iter().any(|d| d.name == "_unused_helper"));

    let go = make_file(
        "pkg/order.go",
        "go",
        "package pkg\ntype Order struct{}\nfunc CreateOrder() {}\nfunc unusedHelper() {}\n",
    );
    assert!(extract_outline(&go).iter().any(|e| e.name == "CreateOrder"));
    assert!(analyze_file_ast(&go).private_decls.iter().any(|d| d.name == "unusedHelper"));

    let php = make_file(
        "app/OrderService.php",
        "php",
        "<?php\nclass OrderService { public function create() {} }\n",
    );
    assert!(extract_outline(&php).iter().any(|e| e.name == "OrderService"));
    assert!(analyze_file_ast(&php).exported_symbols.iter().any(|s| s.name == "OrderService"));

    let rs = make_file(
        "src/lib.rs",
        "rs",
        "pub struct Engine;\nimpl Engine { pub fn run(&self) {} }\nfn private_dead() {}\n",
    );
    assert!(extract_outline(&rs).iter().any(|e| e.name == "Engine"));
    assert!(analyze_file_ast(&rs).private_decls.iter().any(|d| d.name == "private_dead"));
}

#[test]
fn fallback_detector_catches_hardcoded_arrays_and_catch_mocks() {
    let ts = make_file(
        "src/services/orderApi.ts",
        "ts",
        r#"export async function loadStatuses() {
  try {
    const items = await fetchStatuses() ?? ['DRAFT', 'PUBLISHED'];
    return items;
  } catch (e) {
    return [{ code: 'FALLBACK', name: 'Bad' }];
  }
}
export async function loadFallbackSym() {
  try {
    return await fetchItems();
  } catch (e) {
    return MOCK_ITEMS;
  }
}
"#,
    );
    let issues = detect_hardcoded_fallbacks(&ts);
    assert_eq!(issues.len(), 3);
    assert!(issues.iter().any(|i| i.rule_id == "ast.hardcoded-fallback-array"));
    assert!(issues.iter().any(|i| i.rule_id == "ast.catch-hardcoded-fallback"));

    // Test files must be skipped
    let spec = make_file("src/services/orderApi.spec.ts", "ts", "const x = a ?? ['A', 'B'];");
    assert!(detect_hardcoded_fallbacks(&spec).is_empty());

    // C# `?? new[] { ... }`, Python `or [...]`, Vue `<script>` fallback, and benign tuples
    let cs_fb = make_file(
        "src/OrderRepo.cs",
        "cs",
        r#"public class OrderRepo {
  public string[] Load(string[]? xs) {
    var a = xs ?? new[] { "DRAFT", "APPROVED" };
    var b = xs ?? MOCK_LIST;
    try { return a; } catch { return new[] { "X", "Y" }; }
  }
}
"#,
    );
    let cs_issues = detect_hardcoded_fallbacks(&cs_fb);
    assert!(cs_issues.len() >= 2);

    let py_fb = make_file(
        "src/orders.py",
        "py",
        "def load(xs):\n    a = xs or ['A', 'B']\n    try:\n        return a\n    except Exception:\n        return ['C', 'D']\n",
    );
    assert!(detect_hardcoded_fallbacks(&py_fb).len() >= 2);

    let vue_fb = make_file(
        "src/Orders.vue",
        "vue",
        "<template><div/></template>\n<script setup lang=\"ts\">\nconst x = items ?? (['A', 'B'] as const);\nconst ok = status ?? fallbackError;\nconst okTuple = x ?? [status, 'mute'];\n</script>\n",
    );
    let vue_issues = detect_hardcoded_fallbacks(&vue_fb);
    assert_eq!(vue_issues.len(), 1);
}

#[test]
fn constants_engine_covers_vue_python_go_rust_php_nearby_groups_and_exclusions() {
    use codeguard_engines::constants::{check_file_constants, ConstantIndex};

    let files = vec![
        make_file(
            "src/constants/codes.py",
            "py",
            "ORDER_APPROVED = 'ORDER_APPROVED'\nORDER_CANCELLED = 'ORDER_CANCELLED'\n",
        ),
        make_file(
            "src/constants/codes.go",
            "go",
            "package constants\nconst OrderApproved = \"ORDER_APPROVED\"\n",
        ),
        make_file(
            "src/constants/codes.rs",
            "rs",
            "pub const ORDER_APPROVED: &str = \"ORDER_APPROVED\";\n",
        ),
        make_file(
            "src/constants/codes.php",
            "php",
            "<?php\nclass OrderCodes { public const APPROVED = 'ORDER_APPROVED'; }\n",
        ),
        make_file(
            "src/services/orders.py",
            "py",
            "def check(s):\n    if s == 'ORDER_APPROVED':\n        return True\n    if s == 'CUSTOM_MAGIC' or s == 'CUSTOM_MAGIC':\n        return False\n",
        ),
        make_file(
            "src/services/orders.vue",
            "vue",
            "<template><div>ok</div></template>\n<script setup lang=\"ts\">\nexport function f(s: string) {\n  if (s === 'ORDER_APPROVED') return 1;\n  return 0;\n}\n</script>\n",
        ),
    ];

    let mut cfg = ConstantsConfig::enabled_default();
    cfg.ignore_values.push("IGNORED_VAL".into());
    cfg.exclude_paths.push("**/ignored/**".into());

    let idx = ConstantIndex::build(&files, &cfg);
    assert!(idx.total_defs >= 4);
    assert!(idx.lookup("ws", "ORDER_APPROVED").is_some());

    let nearby = idx.nearby_constant_groups("ws", "src/services/orders.py", 5);
    assert!(!nearby.is_empty());

    let py_issues = check_file_constants(&files[4], &idx, &cfg);
    assert!(py_issues.iter().any(|i| i.rule_id == "ast.known-constant-literal"));

    let vue_issues = check_file_constants(&files[5], &idx, &cfg);
    assert!(vue_issues.iter().any(|i| i.rule_id == "ast.known-constant-literal"));

    // Excluded file produces 0 issues
    let excl = make_file("src/ignored/foo.py", "py", "x = 'ORDER_APPROVED'\n");
    assert!(check_file_constants(&excl, &idx, &cfg).is_empty());
}

#[test]
fn rules_engine_detects_secrets_bypass_test_gaming_and_vue_sections() {
    let cfg = minimal_cfg();
    let custom = vec![RuleDefinition {
        id: "custom.script-only".into(),
        severity: Severity::Warning,
        category: Category::Hardcode,
        languages: vec!["vue".into()],
        include_paths: vec![],
        exclude_paths: vec![],
        pattern: r"FORBIDDEN_TOKEN".into(),
        not_pattern: Some(r"ALLOWED_CONTEXT".into()),
        vue_section: Some("script".into()),
        message: "Forbidden in script".into(),
        reuse_hint: None,
    }];
    let compiled = compile_rules(&cfg, custom);

    // 1. Secret detection
    let secret_file = make_file(
        "src/cfg.ts",
        "ts",
        "const api_key = \"AbCdEfGhIjKlMnOpQrStUvWx\";\n// comment ignored\nconst url = \"http://safe\"; // trailing comment\n",
    );
    let sec_issues = scan_single_file(&secret_file, &compiled);
    assert!(sec_issues.iter().any(|i| i.rule_id == "builtin.hardcoded-secret"));

    // 2. Vue section + not_pattern filtering
    let vue_file = make_file(
        "src/App.vue",
        "vue",
        "<template><div>FORBIDDEN_TOKEN</div></template>\n<script setup lang=\"ts\">\nconst ok = 'FORBIDDEN_TOKEN ALLOWED_CONTEXT';\nconst bad = 'FORBIDDEN_TOKEN';\n</script>\n",
    );
    let vue_issues = scan_single_file(&vue_file, &compiled);
    assert_eq!(vue_issues.len(), 1);
    assert_eq!(vue_issues[0].line, 4);

    // 3. Anti-test-gaming on test file
    let skipped_js = concat!("it.", "skip('broken test', () => {});\n");
    let test_file = make_file("src/Order.spec.ts", "ts", skipped_js);
    let tg_issues = scan_single_file(&test_file, &compiled);
    assert!(tg_issues.iter().any(|i| i.rule_id == "builtin.anti-test-gaming"));

    // 4. Helper functions for PreToolUse hook
    let bypass_line = concat!("// ", "eslint", "-disable-next-line");
    assert!(contains_bypass_directive(bypass_line));
    assert!(has_disallowed_bypass_line(bypass_line, None));
    let allow_re = regex::Regex::new("EF1002").unwrap();
    let pragma_ok = concat!("#", "pragma warning disable EF1002");
    assert!(!has_disallowed_bypass_line(pragma_ok, Some(&allow_re)));

    let fact_skip = concat!("[Fact(", "Sk", "ip = \"flaky\")]");
    let commented_skip = concat!("// it.", "skip('commented')");
    assert!(contains_test_gaming_directive(skipped_js));
    assert!(contains_test_gaming_directive(fact_skip));
    assert!(!contains_test_gaming_directive(commented_skip));
}

#[test]
fn reuse_deadcode_duplicate_ratchet_and_unified_pipeline() {
    let f1 = make_file(
        "src/utils/mathUtil.ts",
        "ts",
        r#"export function computeTax(amount: number) { return amount * 0.1; }
export function unusedExportFn() { return 99; }
function unusedPrivateFn() { return 1; }
// const dead1 = 1;
// const dead2 = 2;
// const dead3 = 3;
// const dead4 = 4;
// const dead5 = 5;
// const dead6 = 6;
// const dead7 = 7;
"#,
    );
    let f2 = make_file(
        "src/views/CheckoutView.vue",
        "vue",
        "<template><div/></template>\n<script setup lang=\"ts\">\nimport { computeTax } from '../utils/mathUtil';\nconst x = computeTax(100);\n</script>\n",
    );
    let f3 = make_file(
        "src/utils/orphanHelper.ts",
        "ts",
        "export const ghost = 123;\n",
    );

    let files = vec![f1.clone(), f2, f3];
    let idx = SymbolIndex::build(&files);
    let hits = idx.search("computeTax", None, None, 5);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].usage_count, 1);

    let dead = detect_deadcode(
        &files,
        &idx,
        &DeadcodeConfig::default(),
        &codeguard_domain::models::ExternalRefs::default(),
    );
    assert!(dead.iter().any(|i| i.rule_id == "builtin.orphan-file" && i.file.contains("orphanHelper")));
    assert!(dead.iter().any(|i| i.rule_id == "builtin.unused-export" && i.message.contains("unusedExportFn")));
    assert!(dead.iter().any(|i| i.rule_id == "ast.unused-private-fn" && i.message.contains("unusedPrivateFn")));
    assert!(dead.iter().any(|i| i.rule_id == "builtin.commented-code"));

    // Duplicate real logic across 2 files
    let dup_logic = "export function calc(a: number, b: number) {\n  const x = a * 2 + b;\n  const y = x > 10 ? x - 5 : x + 5;\n  if (y > 20) { return y * 3; }\n  if (y < 0) { return -y; }\n  return y + a + b;\n}\n";
    let dup_files = vec![
        make_file("src/a.ts", "ts", dup_logic),
        make_file("src/b.ts", "ts", dup_logic),
    ];
    let (groups, dup_issues) = detect_duplicates(
        &dup_files,
        &DuplicateConfig {
            enabled: true,
            min_lines: 5,
            min_tokens: 15,
            exclude_paths: vec![],
            ..DuplicateConfig::default()
        },
    );
    assert_eq!(groups.len(), 1);
    assert_eq!(dup_issues.len(), 1);

    // Ratchet: issue in baseline passes in ratchet mode, fails in strict mode
    let mut ratchet_issues = vec![Issue {
        id: "r:a.ts:1".into(),
        rule_id: "r".into(),
        category: Category::Hardcode,
        severity: Severity::Error,
        workspace: "ws".into(),
        file: "a.ts".into(),
        line: 1,
        message: "err".into(),
        snippet: None,
        reuse_hint: None,
        fingerprint: "fp123".into(),
        in_baseline: false,
    }];
    let mut entries = BTreeMap::new();
    entries.insert(
        "fp123".into(),
        BaselineEntry {
            rule_id: "r".into(),
            category: Category::Hardcode,
            file: "a.ts".into(),
            line: 1,
            message: "err".into(),
        },
    );
    let base = BaselineFile {
        version: 1,
        created_at_epoch: 0,
        total_fingerprints: 1,
        entries,
    };
    assert!(apply_ratchet(&mut ratchet_issues, Some(&base), "ratchet"));
    assert!(ratchet_issues[0].in_baseline);
    assert!(!apply_ratchet(&mut ratchet_issues, Some(&base), "strict"));

    // Unified pipeline executes across files
    let cfg = minimal_cfg();
    let compiled = compile_rules(&cfg, vec![]);
    let _pipe_issues = analyze_files_parallel(&[f1], &cfg, &compiled, None);

    // Template AST imports across Python, Go, PHP, Rust
    assert!(!extract_ast_imports(&make_file("a.py", "py", "from pkg import foo\nimport os\n")).is_empty());
    assert!(!extract_ast_imports(&make_file("a.go", "go", "package main\nimport \"fmt\"\n")).is_empty());
    assert!(!extract_ast_imports(&make_file("a.php", "php", "<?php\nuse App\\Models\\User;\n")).is_empty());
    assert!(!extract_ast_imports(&make_file("a.rs", "rs", "use std::path::Path;\n")).is_empty());
}

#[test]
fn import_graph_catches_dead_islands_test_only_barrels_multi_lang_and_respects_docker_refs() {
    use codeguard_domain::models::{ExternalRefs, PackageDepManifest};
    use codeguard_engines::deadcode::detect_deadcode;

    let files = vec![
        // Active TS entrypoint importing activeHelper via tsconfig alias `@/`
        make_file(
            "src/main.ts",
            "ts",
            "// comment mentioning auth should NOT keep auth.ts alive\nimport axios from 'axios';\nimport { activeFn } from '@/activeHelper';\nconsole.log(axios, activeFn());\n",
        ),
        make_file(
            "src/activeHelper.ts",
            "ts",
            "export function activeFn() { return 1; }\nexport type DeadType = { id: string };\nconst deadArrowHelper = (x: number) => x + 1;\n",
        ),
        // Common-name orphan (previously missed due to substring match on comment!)
        make_file("src/auth.ts", "ts", "export function deadAuth() { return false; }\n"),
        // Dead island: deadA imports deadB, neither reachable from main.ts
        make_file("src/deadA.ts", "ts", "import { b } from './deadB';\nexport const a = b;\n"),
        make_file("src/deadB.ts", "ts", "export const b = 42;\n"),
        // Test-only production file: imported ONLY by spec file -> dead in production_only mode
        make_file("src/onlyTested.ts", "ts", "export function legacyCalc() { return 9; }\n"),
        make_file(
            "src/onlyTested.spec.ts",
            "ts",
            "import { legacyCalc } from './onlyTested';\nconsole.log(legacyCalc());\n",
        ),
        // Barrel file re-exporting an unused export from activeHelper
        make_file("src/index.ts", "ts", "export { activeFn, DeadType } from './activeHelper';\n"),
        // Script referenced by Dockerfile (MUST NOT be reported as orphan!)
        make_file("scripts/dockerWorker.mjs", "js", "console.log('running from docker');\n"),
        // Script with shebang (MUST NOT be reported as orphan!)
        make_file("scripts/runCli.py", "py", "#!/usr/bin/env python3\nprint('ok')\n"),
        // Python: active entry importing active_py vs dead_py + unused import
        make_file("pyapp/manage.py", "py", "from pyapp.used_mod import run\nrun()\n"),
        make_file("pyapp/used_mod.py", "py", "import json\ndef run():\n    return 1\n"),
        make_file("pyapp/orphan_mod.py", "py", "def unused_py():\n    return 2\n"),
        // Rust: main.rs declaring mod active_rs vs orphan_rs
        make_file("rsapp/src/main.rs", "rs", "mod active_rs;\nfn main() { active_rs::go(); }\n"),
        make_file("rsapp/src/active_rs.rs", "rs", "pub fn go() {}\n"),
        make_file("rsapp/src/orphan_rs.rs", "rs", "pub fn ghost() {}\n"),
    ];

    let mut ext = ExternalRefs::default();
    ext.referenced_paths.insert("scripts/dockerWorker.mjs".into());
    ext.path_aliases.push(("@/".into(), "src/".into()));
    ext.package_manifests.push(PackageDepManifest {
        workspace: "ws".into(),
        manifest_path: "package.json".into(),
        dependencies: vec!["axios".into(), "vue".into(), "unused-leftover-pkg".into()],
        all_declared_deps: ["axios", "vue", "unused-leftover-pkg"]
            .into_iter()
            .map(String::from)
            .collect(),
        script_text: "vite build".into(),
    });

    let cfg = DeadcodeConfig {
        check_unused_types: true,
        production_only: true,
        check_unused_deps: true,
        ..Default::default()
    };

    let idx = SymbolIndex::build(&files);
    let dead = detect_deadcode(&files, &idx, &cfg, &ext);

    let has = |rule: &str, needle: &str| {
        dead.iter()
            .any(|i| i.rule_id == rule && (i.file.contains(needle) || i.message.contains(needle)))
    };

    assert!(has("builtin.orphan-file", "src/auth.ts"), "common-name orphan must be caught");
    assert!(has("builtin.orphan-file", "src/deadA.ts"), "dead island A must be caught");
    assert!(has("builtin.orphan-file", "src/deadB.ts"), "dead island B must be caught");
    assert!(has("builtin.orphan-file", "src/onlyTested.ts"), "test-only file must be caught");
    assert!(has("builtin.orphan-file", "pyapp/orphan_mod.py"), "Python orphan must be caught");
    assert!(has("builtin.orphan-file", "rsapp/src/orphan_rs.rs"), "Rust orphan must be caught");
    assert!(!has("builtin.orphan-file", "src/activeHelper.ts"), "active alias import must stay alive");
    assert!(!has("builtin.orphan-file", "scripts/dockerWorker.mjs"), "Docker-referenced script must stay alive");
    assert!(!has("builtin.orphan-file", "scripts/runCli.py"), "shebang script must stay alive");
    assert!(!has("builtin.orphan-file", "pyapp/used_mod.py"), "imported Python module must stay alive");
    assert!(!has("builtin.orphan-file", "rsapp/src/active_rs.rs"), "wired Rust mod must stay alive");
    assert!(has("builtin.unused-export", "DeadType"), "unused TS type (even re-exported in barrel) must be caught");
    assert!(has("ast.unused-private-fn", "deadArrowHelper"), "unused local arrow fn must be caught");
    assert!(has("ast.unused-import", "json"), "unused Python import must be caught");
    assert!(has("builtin.unused-dependency", "unused-leftover-pkg"), "unused npm dep must be caught");
    assert!(!has("builtin.unused-dependency", "axios"), "imported npm dep must not be flagged");
    assert!(!has("builtin.unused-dependency", "vue"), "implicit runtime dep must not be flagged");
}

#[test]
fn token_duplicate_catches_type2_clones_across_csharp_python_rust_and_vue() {
    let cs_a = r#"
public class A {
    public decimal CalcOrder(decimal price, string tier) {
        decimal rate = 1.0m;
        if (tier == "GOLD") { rate = 0.85m; }
        if (tier == "SILVER") { rate = 0.92m; }
        var total = price * rate;
        return total > 0 ? total : 0;
    }
}
"#;
    let cs_b = r#"
public class B {
    public decimal CalcInvoice(decimal amount, string level) {
        decimal mult = 1.0m;
        if (level == "VIP") { mult = 0.75m; }
        if (level == "PRO") { mult = 0.90m; }
        var finalVal = amount * mult;
        return finalVal > 0 ? finalVal : 0;
    }
}
"#;
    let py_a = r#"
def process_user(items, limit):
    result = []
    for item in items:
        if item > 0 and item < limit:
            result.append(item * 2)
    return result
"#;
    let py_b = r#"
def process_order(rows, cap):
    out = []
    for row in rows:
        if row > 10 and row < cap:
            out.append(row * 5)
    return out
"#;
    let cfg = DuplicateConfig {
        enabled: true,
        mode: "mild".into(),
        min_lines: 5,
        min_tokens: 20,
        skip_vue_template: true,
        exclude_paths: vec![],
    };
    let (cs_groups, _) = detect_duplicates(
        &[make_file("A.cs", "cs", cs_a), make_file("B.cs", "cs", cs_b)],
        &cfg,
    );
    assert_eq!(cs_groups.len(), 1, "C# Type-2 renamed clone must be caught");

    let (py_groups, _) = detect_duplicates(
        &[make_file("a.py", "py", py_a), make_file("b.py", "py", py_b)],
        &cfg,
    );
    assert_eq!(py_groups.len(), 1, "Python Type-2 renamed clone must be caught");
}

#[test]
fn v011_strict_export_edges_unnecessary_exports_unlisted_deps_config_entrypoint_and_file_max_lines() {
    use codeguard_domain::models::{ExternalRefs, PackageDepManifest};
    use codeguard_engines::ast::check_file_complexity_issues;
    use codeguard_engines::deadcode::detect_deadcode;

    let files = vec![
        make_file(
            "vite.config.ts",
            "ts",
            "export default { plugins: [] };\n",
        ),
        make_file(
            "src/main.ts",
            "ts",
            "import secretPkg from 'unlisted-pkg';\nimport { usedHelper } from './utils';\nimport { runOther } from './unrelated';\nconsole.log(secretPkg, usedHelper(), runOther());\n",
        ),
        make_file(
            "src/unrelated.ts",
            "ts",
            "export function runOther() { const shadowName = 123; return shadowName; }\n",
        ),
        make_file(
            "src/utils.ts",
            "ts",
            "export function usedHelper() { return internalOnly(); }\nexport function internalOnly() { return 1; }\nexport const shadowName = 999;\n",
        ),
        make_file("src/other/worker.js", "js", "export const x = 1;\n"),
    ];

    let mut ext = ExternalRefs::default();
    // Bare basename `worker.js` MUST NOT exempt `src/other/worker.js` ([L2])
    ext.referenced_paths.insert("worker.js".into());
    ext.package_manifests.push(PackageDepManifest {
        workspace: "ws".into(),
        manifest_path: "package.json".into(),
        dependencies: vec!["unused-a".into(), "unused-b".into()],
        all_declared_deps: ["unused-a", "unused-b"].into_iter().map(String::from).collect(),
        script_text: String::new(),
    });

    let dcfg = DeadcodeConfig {
        entrypoints: vec!["**/main.*".into()], // Legacy config omitting **/*.config.*
        check_unnecessary_exports: true,
        ..Default::default()
    };

    let idx = SymbolIndex::build(&files);
    let dead = detect_deadcode(&files, &idx, &dcfg, &ext);

    assert!(
        !dead.iter().any(|i| i.rule_id == "builtin.orphan-file" && i.file == "vite.config.ts"),
        "vite.config.ts must be implicit entrypoint even on legacy config ([M1])"
    );
    assert!(
        dead.iter().any(|i| i.rule_id == "builtin.orphan-file" && i.file == "src/other/worker.js"),
        "bare basename ref must not exempt unrelated subfolder file ([L2])"
    );
    assert!(
        dead.iter().any(|i| i.rule_id == "builtin.unused-export" && i.message.contains("shadowName")),
        "unimported file sharing identifier name must not keep export alive ([H2])"
    );
    assert!(
        dead.iter().any(|i| i.rule_id == "builtin.unnecessary-export" && i.message.contains("internalOnly")),
        "same-file-only export must be flagged as builtin.unnecessary-export ([H2])"
    );
    assert!(
        dead.iter().any(|i| i.rule_id == "builtin.unlisted-dependency" && i.message.contains("unlisted-pkg")),
        "imported undeclared pkg must be flagged ([L1])"
    );
    let unused_ids: HashSet<_> = dead
        .iter()
        .filter(|i| i.rule_id == "builtin.unused-dependency")
        .map(|i| i.id.clone())
        .collect();
    assert_eq!(unused_ids.len(), 2, "each unused dependency must have a unique Issue.id ([L1])");

    // Test ast.file-max-lines
    let big_file = make_file("src/big.ts", "ts", &"export const x = 1;\n".repeat(30));
    let ccfg = ComplexityConfig {
        enabled: true,
        max_file_lines: Some(20),
        ..ComplexityConfig::enabled_default()
    };
    let c_issues = check_file_complexity_issues(&big_file, &ccfg);
    assert!(c_issues.iter().any(|i| i.rule_id == "ast.file-max-lines"));
}

#[test]
fn v011_facade_reexports_and_custom_alias_css_assets_have_zero_false_positives() {
    use codeguard_domain::models::{ExternalRefs, PackageDepManifest};
    use codeguard_engines::deadcode::detect_deadcode;

    let files = vec![
        // View importing symbol through a facade store that ALSO has its own logic + `export * from`
        make_file(
            "src/views/RecipesView.vue",
            "vue",
            "<script setup lang=\"ts\">\nimport '@/styles/theme.css';\nimport '@app/assets/logo.svg';\nimport 'third-party/theme.css';\nimport { getTotalKg } from '@/stores/facadeStore';\nconst kg = getTotalKg();\n</script>\n<template><div>{{ kg }}</div></template>\n",
        ),
        // Facade store: has OWN logic (`useFacadeStore`) AND re-exports `./helpers`
        make_file(
            "src/stores/facadeStore.ts",
            "ts",
            "export * from './helpers';\nexport function useFacadeStore() { return 1; }\n",
        ),
        make_file(
            "src/stores/helpers.ts",
            "ts",
            "export function getTotalKg() { return 42; }\nexport function trulyDeadHelper() { return 0; }\n",
        ),
        // Ambient .d.ts and .config.ts exports MUST NOT be flagged as unused-export
        make_file(
            "src/types/shim.d.ts",
            "ts",
            "export declare const SHIM_MSG: string;\n",
        ),
        make_file(
            "vite.config.ts",
            "ts",
            "export const buildConfig = { minify: true };\n",
        ),
    ];

    let mut ext = ExternalRefs::default();
    ext.path_aliases.push(("@/".into(), "src/".into()));
    ext.path_aliases.push(("@app/".into(), "src/".into()));
    ext.package_manifests.push(PackageDepManifest {
        workspace: "ws".into(),
        manifest_path: "package.json".into(),
        dependencies: vec![],
        all_declared_deps: HashSet::new(),
        script_text: String::new(),
    });

    let dcfg = DeadcodeConfig::default();
    let idx = SymbolIndex::build(&files);
    let dead = detect_deadcode(&files, &idx, &dcfg, &ext);

    assert!(
        !dead.iter().any(|i| i.rule_id == "builtin.unused-export" && i.message.contains("getTotalKg")),
        "facade re-export consumer must keep getTotalKg alive ([H2])"
    );
    assert!(
        dead.iter().any(|i| i.rule_id == "builtin.unused-export" && i.message.contains("trulyDeadHelper")),
        "truly dead helper inside re-exported file must still be caught"
    );
    assert!(
        !dead.iter().any(|i| i.rule_id == "builtin.unlisted-dependency"),
        "alias & asset CSS/SVG imports must never trigger unlisted-dependency ([H1])"
    );
    assert!(
        !dead.iter().any(|i| i.file.ends_with(".d.ts") || i.file.contains(".config.")),
        ".d.ts and .config.ts exports must not be flagged ([M1])"
    );
}

#[test]
fn v011_boundary_isolation_symbol_level_imports_named_reexports_and_csharp_methods() {
    use codeguard_domain::models::ExternalRefs;
    use codeguard_engines::deadcode::detect_deadcode;

    // 1. C# Controller thin 1-line expression-bodied endpoints MUST NOT stitch across method boundaries!
    let ctrl_a = r#"
public class InvController {
    [HttpGet("meta")]
    public Task<object> Meta(CancellationToken ct) => inv.GetMetaAsync(ct);
    [HttpGet("locations")]
    public Task<object> Locations(CancellationToken ct) => inv.ListLocationsAsync(ct);
    [HttpGet("items")]
    public Task<object> Items(CancellationToken ct) => inv.ListItemsAsync(ct);
    [HttpGet("shifts")]
    public Task<object> Shifts(CancellationToken ct) => inv.ListShiftsAsync(ct);
    [HttpGet("vendors")]
    public Task<object> Vendors(CancellationToken ct) => inv.ListVendorsAsync(ct);
}
"#;
    let ctrl_b = r#"
public class LimsController {
    [HttpGet("summary")]
    public Task<object> Summary(CancellationToken ct) => lims.GetSummaryAsync(ct);
    [HttpGet("samples")]
    public Task<object> Samples(CancellationToken ct) => lims.ListSamplesAsync(ct);
    [HttpGet("batches")]
    public Task<object> Batches(CancellationToken ct) => lims.ListBatchesAsync(ct);
    [HttpGet("specs")]
    public Task<object> Specs(CancellationToken ct) => lims.ListSpecsAsync(ct);
    [HttpGet("units")]
    public Task<object> Units(CancellationToken ct) => lims.ListUnitsAsync(ct);
}
"#;
    let dup_cfg = DuplicateConfig {
        enabled: true,
        mode: "mild".into(),
        min_lines: 5,
        min_tokens: 18,
        skip_vue_template: true,
        exclude_paths: vec![],
    };
    let (ctrl_groups, _) = detect_duplicates(
        &[
            make_file("InvController.cs", "cs", ctrl_a),
            make_file("LimsController.cs", "cs", ctrl_b),
        ],
        &dup_cfg,
    );
    assert!(
        ctrl_groups.is_empty(),
        "thin 1-line controller endpoints must never stitch across method boundaries"
    );

    // 2. FE symbol-level named import binding (categoryRank) + named re-exports (viNumber, sameNumber)
    let fe_files = vec![
        make_file(
            "src/views/OverviewView.vue",
            "vue",
            "<script setup lang=\"ts\">\nimport { formatDate } from '@/shared';\nimport { categoryRank } from '@/categories';\nimport { viNumbersIn } from '@/limsVerdict';\nconsole.log(formatDate(), categoryRank(), viNumbersIn());\n</script>\n<template><div /></template>\n",
        ),
        make_file(
            "src/shared.ts",
            "ts",
            "export function formatDate() { return '2026'; }\nexport function categoryRank() { return 1; }\n",
        ),
        make_file(
            "src/categories.ts",
            "ts",
            "export function categoryRank() { return 2; }\n",
        ),
        make_file(
            "src/limsVerdict.ts",
            "ts",
            "export { viNumber, viNumbersIn, sameNumber } from './limsNumber';\nexport function verdict() { return true; }\n",
        ),
        make_file(
            "src/limsNumber.ts",
            "ts",
            "export function viNumber() { return 1; }\nexport function viNumbersIn() { return [1]; }\nexport function sameNumber() { return true; }\n",
        ),
    ];
    let mut ext = ExternalRefs::default();
    ext.path_aliases.push(("@/".into(), "src/".into()));
    let fe_idx = SymbolIndex::build(&fe_files);
    let fe_dead = detect_deadcode(&fe_files, &fe_idx, &DeadcodeConfig::default(), &ext);

    assert!(
        fe_dead.iter().any(|i| i.file == "src/shared.ts" && i.message.contains("categoryRank")),
        "unimported symbol `categoryRank` in shared.ts must be caught even when OverviewView imports other symbols from shared.ts"
    );
    assert!(
        !fe_dead.iter().any(|i| i.file == "src/categories.ts" && i.message.contains("categoryRank")),
        "imported `categoryRank` in categories.ts must stay alive"
    );
    assert!(
        fe_dead.iter().any(|i| i.file == "src/limsVerdict.ts" && i.message.contains("viNumber")),
        "unused named re-export `viNumber` must be caught"
    );
    assert!(
        fe_dead.iter().any(|i| i.file == "src/limsVerdict.ts" && i.message.contains("sameNumber")),
        "unused named re-export `sameNumber` must be caught"
    );

    // 3. BE C# partial-class private method + public static helper/extension method
    let cs_files = vec![
        make_file(
            "src/InventoryService.cs",
            "cs",
            "public partial class InventoryService {\n  private int DeadPartialHelper() { return 0; }\n  private int AlivePartialHelper() { return 1; }\n}\n",
        ),
        make_file(
            "src/InventoryService.Part2.cs",
            "cs",
            "public partial class InventoryService {\n  public int Run() { return AlivePartialHelper() + HelperExt.UsedStatic(); }\n}\n",
        ),
        make_file(
            "src/HelperExt.cs",
            "cs",
            "public static class HelperExt {\n  public static int UsedStatic() { return 1; }\n  public static int DeadStatic() { return 2; }\n  public static int TestOnlyStatic() { return 3; }\n}\n",
        ),
        make_file(
            "tests/HelperExtTests.cs",
            "cs",
            "public class HelperExtTests { public void Test() { HelperExt.TestOnlyStatic(); } }\n",
        ),
    ];
    let cs_idx = SymbolIndex::build(&cs_files);
    let cs_dead = detect_deadcode(&cs_files, &cs_idx, &DeadcodeConfig::default(), &ExternalRefs::default());

    assert!(
        cs_dead.iter().any(|i| i.rule_id == "ast.unused-private-fn" && i.message.contains("DeadPartialHelper")),
        "dead private method in partial class must be caught"
    );
    assert!(
        !cs_dead.iter().any(|i| i.message.contains("AlivePartialHelper")),
        "private method called from sibling partial file must stay alive"
    );
    assert!(
        cs_dead.iter().any(|i| i.rule_id == "builtin.unused-export" && i.message.contains("DeadStatic")),
        "dead public static method must be caught"
    );
    assert!(
        cs_dead.iter().any(|i| i.rule_id == "builtin.unused-export" && i.message.contains("TestOnlyStatic")),
        "test-only public static method must be caught in production_only mode"
    );
    assert!(
        !cs_dead.iter().any(|i| i.message.contains("UsedStatic")),
        "used public static method must stay alive"
    );
}
