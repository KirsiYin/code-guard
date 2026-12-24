use codeguard_app::audit_service::{AuditService, PreEditVerdict};
use codeguard_app::context_service::ContextService;
use codeguard_app::governance_service::GovernanceService;
use codeguard_app::navigation_service::NavigationService;
use codeguard_app::session_cache::WorkspaceSession;
use codeguard_domain::config::*;
use codeguard_domain::models::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempRepo(PathBuf);
impl TempRepo {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "codeguard_app_test_{}_{}_{}",
            prefix,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Command::new("git")
            .args(["init"])
            .current_dir(&dir)
            .output()
            .unwrap();
        Self(dir)
    }
    fn path(&self) -> &PathBuf {
        &self.0
    }
}
impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn seed_sample_repo(r: &Path) {
    fs::create_dir_all(r.join("src/Api/Controllers")).unwrap();
    fs::create_dir_all(r.join("src/Application/Services")).unwrap();
    fs::create_dir_all(r.join("src/Constants")).unwrap();
    fs::create_dir_all(r.join("src/Domain")).unwrap();

    fs::write(
        r.join("Demo.csproj"),
        "<Project Sdk=\"Microsoft.NET.Sdk.Web\"></Project>\n",
    )
    .unwrap();
    fs::write(
        r.join("src/Constants/StatusCodes.cs"),
        "namespace Demo.Constants;\npublic static class StatusCodes {\n    public const string APPROVED = \"APPROVED\";\n    public const string DRAFT = \"DRAFT\";\n}\n",
    )
    .unwrap();
    fs::write(
        r.join("src/Api/Controllers/AuthController.cs"),
        "using Microsoft.AspNetCore.Mvc;\nnamespace Demo.Api.Controllers;\n[ApiController]\npublic class AuthController {\n    public string Login() => \"ok\";\n}\n",
    )
    .unwrap();
    fs::write(
        r.join("src/Application/Services/OrderService.cs"),
        r#"namespace Demo.Application.Services;
public class OrderService {
    public bool IsApproved(string status) {
        if (status == "APPROVED") {
            return true;
        }
        return false;
    }
}
"#,
    )
    .unwrap();
}

#[test]
fn governance_audit_context_and_navigation_services_end_to_end() {
    let repo = TempRepo::new("full");
    let r = repo.path();
    seed_sample_repo(r);

    // 1. Init & config load
    let msg = GovernanceService::init(r, true, true, &[], false).unwrap();
    assert!(msg.contains("CodeGuard initialized successfully"));
    let yaml = GovernanceService::read_config_yaml(r).unwrap();
    assert!(yaml.contains("dotnet"));

    // Add template + architecture rules to config
    let mut cfg = GovernanceService::load_config(r).unwrap();
    cfg.templates.push(TemplateRule {
        name: "api-controller".into(),
        description: Some("Controller blueprint".into()),
        match_paths: vec!["**/Controllers/**/*Controller.cs".into()],
        exclude_paths: vec![],
        golden_file: Some("src/Api/Controllers/AuthController.cs".into()),
        max_lines: Some(200),
        severity: Severity::Error,
        required_patterns: vec![TemplatePattern {
            pattern: r"\[ApiController\]".into(),
            message: "Requires [ApiController].".into(),
            reuse_hint: None,
        }],
        forbidden_patterns: vec![TemplatePattern {
            pattern: r"\bAppDbContext\b".into(),
            message: "No DbContext in controller.".into(),
            reuse_hint: None,
        }],
    });
    cfg.architecture.rules.push(ArchitectureRule {
        id: "arch.domain-pure".into(),
        from: vec!["**/Domain/**".into()],
        exclude_paths: vec![],
        forbid_imports: vec!["Microsoft.EntityFrameworkCore".into()],
        message: "Domain cannot import EF Core.".into(),
        reuse_hint: None,
        severity: Severity::Error,
    });

    let mut session = WorkspaceSession::new();

    // 2. Smart ContextService
    let ctx = ContextService::build_context(
        r,
        &cfg,
        &mut session,
        "src/Api/Controllers/OrdersController.cs",
    )
    .unwrap();
    assert_eq!(ctx["matched_templates"].as_array().unwrap().len(), 1);
    assert!(
        !ctx["matched_templates"][0]["golden_template"]["outline"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        ctx["related_reusable_symbols"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "OrderService")
    );
    assert!(ctx["indexed_constants_count"].as_u64().unwrap() >= 2);

    // 3. NavigationService (outline, read_symbol, refs, reuse, complexity)
    let out = NavigationService::outline(r, &cfg, "src/Application/Services/OrderService.cs", None)
        .unwrap();
    assert!(out.entries.iter().any(|e| e.name == "IsApproved"));

    let slice = NavigationService::read_symbol(
        r,
        &cfg,
        "src/Application/Services/OrderService.cs",
        "IsApproved",
    )
    .unwrap();
    assert_eq!(slice.slices.len(), 1);

    let refs =
        NavigationService::find_references(r, &cfg, Some(&mut session), "OrderService", None)
            .unwrap();
    assert!(!refs.is_empty());

    let reuse =
        NavigationService::search_reuse(r, &cfg, Some(&mut session), "Order", None, None, 10);
    assert!(reuse.matches.iter().any(|s| s.name == "OrderService"));

    let cc = NavigationService::analyze_complexity(r, &cfg, Some(&mut session), None, None, 1);
    assert!(cc.total_functions >= 2);

    // 4. AuditService: constants + single-file + repo + baseline ratchet
    let const_rep = AuditService::audit_constants(r, &cfg, None, None);
    assert!(const_rep.known_count >= 1);

    let sf = AuditService::check_single_file(
        r,
        &cfg,
        Some(&mut session),
        "src/Application/Services/OrderService.cs",
        true,
        false,
    )
    .unwrap();
    assert!(
        sf.issues
            .iter()
            .any(|i| i.rule_id == "ast.known-constant-literal")
    );

    // Snapshot baseline then re-check -> ratchet passes!
    let snap = GovernanceService::snapshot_baseline(r).unwrap();
    assert!(snap.baseline.total_fingerprints >= 1);
    let rep_after = AuditService::audit_repo(r, &cfg, &AuditOptions::default()).unwrap();
    assert!(rep_after.passed);

    // 5. Promote rule
    let promoted = GovernanceService::promote_rule(
        r,
        &cfg,
        &mut session,
        RuleDefinition {
            id: "custom.no-return-false".into(),
            severity: Severity::Warning,
            category: Category::Convention,
            languages: vec!["cs".into()],
            include_paths: vec![],
            exclude_paths: vec![],
            pattern: r"return false;".into(),
            not_pattern: None,
            vue_section: None,
            message: "Avoid raw return false".into(),
            reuse_hint: None,
        },
    )
    .unwrap();
    assert_eq!(promoted.existing_matches, 1);

    // 6. Pre-edit guard verdicts
    // 6a. Protected path blocked
    assert!(matches!(
        AuditService::validate_pre_edit(r, &cfg, Some(".codeguard.yml"), &[], None),
        PreEditVerdict::Deny(_)
    ));
    // 6b. Bypass directive blocked on source file, allowed on markdown
    let bypass = concat!("// ", "eslint", "-disable");
    assert!(matches!(
        AuditService::validate_pre_edit(r, &cfg, Some("src/a.ts"), &[bypass], None),
        PreEditVerdict::Deny(_)
    ));
    assert!(matches!(
        AuditService::validate_pre_edit(r, &cfg, Some("README.md"), &[bypass], None),
        PreEditVerdict::Allow
    ));
    // 6c. Anti-test-gaming blocked on test file
    let tg = concat!("it.", "skip('x', () => {})");
    assert!(matches!(
        AuditService::validate_pre_edit(r, &cfg, Some("src/a.spec.ts"), &[tg], None),
        PreEditVerdict::Deny(_)
    ));
    // 6d. Pre-write blueprint + architecture + naming blocked on new file
    assert!(matches!(
        AuditService::validate_pre_edit(
            r,
            &cfg,
            Some("src/Api/Controllers/OrdersController.cs"),
            &[],
            Some("public class OrdersController { AppDbContext _db; }")
        ),
        PreEditVerdict::Deny(_)
    ));
    assert!(matches!(
        AuditService::validate_pre_edit(
            r,
            &cfg,
            Some("src/Api/Controllers/OrdersController.cs"),
            &[],
            Some("[ApiController]\npublic class OrdersController {}")
        ),
        PreEditVerdict::Allow
    ));
}

#[test]
fn multi_workspace_tool_policies_stay_isolated_in_deadcode_and_duplicate() {
    let tmp = TempRepo::new("multi_ws_policy");
    let r = tmp.path();
    fs::create_dir_all(r.join("fe/src")).unwrap();
    fs::create_dir_all(r.join("be")).unwrap();

    // Workspace 1 (fe): has unused import AND its own .jscpd.json (high minLines=50)
    fs::write(r.join("fe/package.json"), r#"{"name":"fe"}"#).unwrap();
    fs::write(
        r.join("fe/.jscpd.json"),
        r#"{"minLines": 50, "minTokens": 200}"#,
    )
    .unwrap();
    fs::write(
        r.join("fe/src/main.ts"),
        "import { unusedThing } from './helper';\nexport const ok = 1;\n",
    )
    .unwrap();
    fs::write(
        r.join("fe/src/helper.ts"),
        "export const unusedThing = 2;\n",
    )
    .unwrap();

    // Workspace 2 (be): disables ast.unused-import via .editorconfig IDE0005=none
    fs::write(r.join("be/Demo.csproj"), "<Project />").unwrap();
    fs::write(
        r.join("be/.editorconfig"),
        "[*.cs]\ndotnet_diagnostic.IDE0005.severity = none\n",
    )
    .unwrap();
    fs::write(
        r.join("be/Program.cs"),
        "public class Program { static void Main() {} }\n",
    )
    .unwrap();

    let mut cfg = GovernanceService::load_config(r).unwrap();
    cfg.workspaces = vec![
        codeguard_domain::config::WorkspaceConfig {
            name: "fe".into(),
            root: "fe".into(),
            stack: "js-ts".into(),
            solution: None,
            golden_examples: BTreeMap::new(),
            reuse_roots: vec![],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec![],
        },
        codeguard_domain::config::WorkspaceConfig {
            name: "be".into(),
            root: "be".into(),
            stack: "dotnet".into(),
            solution: None,
            golden_examples: BTreeMap::new(),
            reuse_roots: vec![],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec![],
        },
    ];

    let rep = AuditService::audit_repo(
        r,
        &cfg,
        &AuditOptions {
            category_filter: Some("deadcode"),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        rep.issues
            .iter()
            .any(|i| i.workspace == "fe" && i.rule_id == "ast.unused-import"),
        "BE .editorconfig disabling IDE0005 must NOT silence ast.unused-import in FE ([M2])"
    );
}

#[test]
fn v013_stale_baseline_shrink_check_and_multi_category_filter() {
    let tmp = TempRepo::new("stale_baseline");
    let r = tmp.path();
    fs::create_dir_all(r.join("src")).unwrap();
    fs::write(
        r.join("package.json"),
        r#"{"name":"demo","dependencies":{"vue":"^3.4.0"}}"#,
    )
    .unwrap();
    // Create an issue (swallowed error) + orphan file
    fs::write(
        r.join("src/main.ts"),
        "export function run() { try { return 1; } catch (e) {} }\n",
    )
    .unwrap();
    fs::write(r.join("src/orphan.ts"), "export const deadVal = 42;\n").unwrap();

    let cfg = GovernanceService::load_config(r).unwrap();
    GovernanceService::snapshot_baseline(r).unwrap();

    // Fix the swallowed error -> baseline now has 1 stale entry!
    fs::write(
        r.join("src/main.ts"),
        "export function run() { try { return 1; } catch (e) { console.error(e); } }\n",
    )
    .unwrap();

    let rep_normal = AuditService::audit_repo(r, &cfg, &AuditOptions::default()).unwrap();
    assert!(
        rep_normal.stale_baseline_count >= 1,
        "resolved baseline entry must be detected as stale"
    );
    assert!(
        rep_normal.passed,
        "normal mode warns without failing on stale baseline"
    );

    let rep_strict = AuditService::audit_repo(
        r,
        &cfg,
        &AuditOptions {
            strict_baseline: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        !rep_strict.passed,
        "--strict-baseline must fail when resolved entries can shrink"
    );

    // Comma-separated category filter: deadcode,duplicate
    let rep_multi = AuditService::audit_repo(
        r,
        &cfg,
        &AuditOptions {
            category_filter: Some("deadcode,duplicate"),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        rep_multi
            .issues
            .iter()
            .any(|i| i.category == Category::Deadcode)
    );
    assert!(
        rep_multi
            .issues
            .iter()
            .all(|i| matches!(i.category, Category::Deadcode | Category::Duplicate))
    );

    // C4 regression: --category deadcode,duplicate --strict-baseline detects stale deadcode entry!
    fs::remove_file(r.join("src/orphan.ts")).unwrap();
    let rep_cat_strict = AuditService::audit_repo(
        r,
        &cfg,
        &AuditOptions {
            category_filter: Some("deadcode,duplicate"),
            strict_baseline: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        rep_cat_strict.stale_baseline_count >= 1 && !rep_cat_strict.passed,
        "--strict-baseline with --category must detect stale entries in those categories (C4)"
    );
}

#[test]
fn v0131_workspace_session_lifecycle_drop_analyses_and_idle_eviction() {
    use codeguard_app::session_cache::configure_mcp_thread_pool;
    use std::time::Duration;

    // Repeated calls must never panic
    configure_mcp_thread_pool();
    configure_mcp_thread_pool();

    let tmp = TempRepo::new("session_lifecycle");
    let r = tmp.path();
    seed_sample_repo(r);
    let cfg = GovernanceService::load_config(r).unwrap();

    // 1. ensure_fresh populates compact symbols, drops analyses, and retains 0 raw file buffers
    let mut sess = WorkspaceSession::new();
    sess.ensure_fresh(r, &cfg);
    assert!(sess.total_files >= 3);
    assert_eq!(
        sess.cached_files_len(),
        0,
        "ensure_fresh must not hold raw file buffers in RAM"
    );
    let sym_idx = sess.sym_index.as_ref().expect("sym_index populated");
    assert!(!sym_idx.symbols.is_empty());
    assert!(
        sym_idx.analyses.is_empty(),
        "analyses must be dropped in WorkspaceSession"
    );

    // 2. ensure_files_loaded populates files on demand while preserving sym_index
    let loaded = sess.ensure_files_loaded(r, &cfg);
    assert_eq!(loaded.len(), sess.total_files);
    assert_eq!(sess.cached_files_len(), sess.total_files);
    assert!(sess.sym_index.is_some());

    // 3. evict_idle_files_after frees raw files once idle past TTL while keeping sym_index intact
    sess.evict_idle_files_after(Duration::ZERO);
    assert_eq!(
        sess.cached_files_len(),
        0,
        "evict_idle_files must free raw file cache"
    );
    assert!(sess.sym_index.is_some());

    // 4. Cold ensure_files_loaded builds index and retains files in a single pass
    let mut cold = WorkspaceSession::new();
    let cold_loaded = cold.ensure_files_loaded(r, &cfg);
    assert!(cold_loaded.len() >= 3);
    assert!(cold.sym_index.as_ref().unwrap().analyses.is_empty());
    assert_eq!(cold.cached_files_len(), cold.total_files);
}

#[test]
fn v0132_thread_count_policy_and_post_edit_fast_path() {
    use codeguard_app::session_cache::resolve_thread_count;

    // CPU-safe default: half cores clamped to 1..=4 (so 4-vCPU machine uses 2 threads, not 4)
    assert_eq!(resolve_thread_count(1, None), 1);
    assert_eq!(resolve_thread_count(2, None), 1);
    assert_eq!(resolve_thread_count(4, None), 2);
    assert_eq!(resolve_thread_count(6, None), 3);
    assert_eq!(resolve_thread_count(8, None), 4);
    assert_eq!(resolve_thread_count(16, None), 4);
    // Explicit env override: 0 = full cores (CI), N = clamped count, invalid = fallback
    assert_eq!(resolve_thread_count(4, Some("0")), 4);
    assert_eq!(resolve_thread_count(4, Some("3")), 3);
    assert_eq!(resolve_thread_count(4, Some("10000")), 16);
    assert_eq!(resolve_thread_count(16, Some("10000")), 32);
    assert_eq!(resolve_thread_count(4, Some("invalid")), 2);

    // Fast post-edit path skips full-workspace ConstantIndex while still enforcing single-file rules
    let tmp = TempRepo::new("post_edit_fast");
    let r = tmp.path();
    seed_sample_repo(r);
    let cfg = GovernanceService::load_config(r).unwrap();

    let fast = AuditService::check_single_file_fast(
        r,
        &cfg,
        "src/Application/Services/OrderService.cs",
        false,
        true,
    )
    .unwrap();
    assert!(
        !fast
            .issues
            .iter()
            .any(|i| i.rule_id == "ast.known-constant-literal"),
        "check_single_file_fast must skip cross-file ConstantIndex build"
    );

    let mut sess = WorkspaceSession::new();
    let cached = AuditService::check_single_file(
        r,
        &cfg,
        Some(&mut sess),
        "src/Application/Services/OrderService.cs",
        true,
        false,
    )
    .unwrap();
    assert!(
        cached
            .issues
            .iter()
            .any(|i| i.rule_id == "ast.known-constant-literal"),
        "MCP check_single_file with WorkspaceSession must still detect ast.known-constant-literal"
    );
}

#[test]
fn p0_batch_service_executes_all_ops_shares_session_and_isolates_errors() {
    use codeguard_app::batch_service::{BatchRequest, BatchService};
    use serde_json::json;

    let tmp = TempRepo::new("batch_service");
    let r = tmp.path();
    seed_sample_repo(r);
    let cfg = GovernanceService::load_config(r).unwrap();
    let mut sess = WorkspaceSession::new();

    let reqs = vec![
        BatchRequest {
            id: Some(json!(1)),
            op: "outline".into(),
            args: json!({"file_path": "src/Application/Services/OrderService.cs"}),
        },
        BatchRequest {
            id: Some(json!(2)),
            op: "read".into(),
            args: json!({"file": "src/Application/Services/OrderService.cs", "symbol": "IsApproved"}),
        },
        BatchRequest {
            id: Some(json!(3)),
            op: "refs".into(),
            args: json!({"symbol_name": "StatusCodes"}),
        },
        BatchRequest {
            id: Some(json!(4)),
            op: "reuse".into(),
            args: json!({"query": "Order"}),
        },
        BatchRequest {
            id: Some(json!(5)),
            op: "context".into(),
            args: json!({"target_path": "src/Application/Services/OrderService.cs"}),
        },
        BatchRequest {
            id: Some(json!(6)),
            op: "check_file".into(),
            args: json!({"file_path": "src/Application/Services/OrderService.cs"}),
        },
        BatchRequest {
            id: Some(json!(7)),
            op: "complexity".into(),
            args: json!({"min_cc": 1}),
        },
        BatchRequest {
            id: Some(json!(8)),
            op: "constants".into(),
            args: json!({}),
        },
        BatchRequest {
            id: Some(json!(9)),
            op: "audit".into(),
            args: json!({"category": "hardcode"}),
        },
        BatchRequest {
            id: Some(json!(10)),
            op: "final_verify".into(),
            args: json!({"scope": "all", "deep": false}),
        },
        // Error isolation: path traversal must fail cleanly without stopping the batch
        BatchRequest {
            id: Some(json!("err-path")),
            op: "outline".into(),
            args: json!({"file_path": "/etc/hosts"}),
        },
        // Error isolation: unknown op
        BatchRequest {
            id: Some(json!("err-op")),
            op: "does_not_exist".into(),
            args: json!({}),
        },
        // Valid follow-up after errors confirms batch continued cleanly
        BatchRequest {
            id: Some(json!(13)),
            op: "outline".into(),
            args: json!({"file_path": "src/Constants/StatusCodes.cs"}),
        },
    ];

    let responses = BatchService::execute_many(r, &cfg, &mut sess, reqs, false);
    assert_eq!(responses.len(), 13);

    // Warm session must be populated and reused across requests
    assert!(sess.sym_index.is_some());
    assert!(sess.const_index.is_some());

    for resp in responses.iter().take(10) {
        assert!(
            resp.ok,
            "op {} failed unexpectedly: {:?}",
            resp.op, resp.error
        );
        assert!(resp.result.is_some());
    }
    assert!(
        responses[0].result.as_ref().unwrap()["total_symbols"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert_eq!(responses[1].result.as_ref().unwrap()["found"], true);
    assert!(
        responses[2].result.as_ref().unwrap()["total_hits"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert!(
        responses[3].result.as_ref().unwrap()["total_indexed"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert_eq!(
        responses[4].result.as_ref().unwrap()["target"],
        "src/Application/Services/OrderService.cs"
    );

    // Path traversal & unknown op isolated as ok=false
    assert!(!responses[10].ok);
    assert!(
        responses[10]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Access denied")
    );
    assert!(!responses[11].ok);
    assert!(
        responses[11]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Unknown op")
    );
    // Request after errors succeeded
    assert!(responses[12].ok);

    // fail_fast stops immediately after the first failing item
    let ff_reqs = vec![
        BatchRequest {
            id: Some(json!(1)),
            op: "outline".into(),
            args: json!({"file_path": "/etc/hosts"}),
        },
        BatchRequest {
            id: Some(json!(2)),
            op: "outline".into(),
            args: json!({"file_path": "src/Constants/StatusCodes.cs"}),
        },
    ];
    let ff_responses = BatchService::execute_many(r, &cfg, &mut sess, ff_reqs, true);
    assert_eq!(ff_responses.len(), 1);
    assert!(!ff_responses[0].ok);
}

#[test]
fn p1_enclosing_symbol_and_context_progressive_disclosure_and_session_dedup() {
    use codeguard_app::context_service::{ContextOptions, ContextService};
    use codeguard_app::navigation_service::NavigationService;

    let tmp = TempRepo::new("p1_features");
    let r = tmp.path();
    seed_sample_repo(r);
    let cfg = GovernanceService::load_config(r).unwrap();
    let mut sess = WorkspaceSession::new();

    // 1. Default find_references omits enclosing_symbol; with_options(true) populates it
    let plain_hits =
        NavigationService::find_references(r, &cfg, Some(&mut sess), "status", None).unwrap();
    assert!(!plain_hits.is_empty());
    assert!(plain_hits.iter().all(|h| h.enclosing_symbol.is_none()));

    let enriched_hits = NavigationService::find_references_with_options(
        r,
        &cfg,
        Some(&mut sess),
        "status",
        None,
        true,
    )
    .unwrap();
    assert!(
        enriched_hits
            .iter()
            .any(|h| h.enclosing_symbol.as_deref() == Some("OrderService.IsApproved")),
        "expected enclosing_symbol OrderService.IsApproved, got: {enriched_hits:?}"
    );

    // 2. Context progressive disclosure: sections filter returns only requested sections
    //    and reports unknown section names cleanly on typos
    let filtered = ContextService::build_context_with_options(
        r,
        &cfg,
        &mut sess,
        "src/Application/Services/OrderService.cs",
        &ContextOptions {
            sections: Some(vec![
                "templates".into(),
                "reuse".into(),
                "templatess".into(),
            ]),
            deduplicate: false,
        },
    )
    .unwrap();
    assert!(filtered.get("matched_templates").is_some());
    assert!(filtered.get("related_reusable_symbols").is_some());
    assert!(filtered.get("active_rules").is_none());
    assert!(filtered.get("golden_examples").is_none());
    assert!(filtered.get("naming_rules").is_none());
    assert_eq!(
        filtered["unknown_sections"],
        serde_json::json!(["templatess"])
    );

    // 3. Context session deduplication: 1st call returns full active_rules, 2nd returns unchanged marker
    let dedup_opts = ContextOptions {
        sections: None,
        deduplicate: true,
    };
    let first = ContextService::build_context_with_options(
        r,
        &cfg,
        &mut sess,
        "src/Application/Services/OrderService.cs",
        &dedup_opts,
    )
    .unwrap();
    assert!(first["active_rules"].is_array());
    assert!(first["complexity_limits"].is_object());
    assert!(
        first["complexity_limits"]
            .get("unchanged_in_session")
            .is_none()
    );

    let second = ContextService::build_context_with_options(
        r,
        &cfg,
        &mut sess,
        "src/Api/Controllers/AuthController.cs",
        &dedup_opts,
    )
    .unwrap();
    assert_eq!(second["active_rules"]["unchanged_in_session"], true);
    assert!(
        second["active_rules"]["hint"]
            .as_str()
            .unwrap_or("")
            .contains("deduplicate=false")
    );
    assert_eq!(second["complexity_limits"]["unchanged_in_session"], true);
    assert_eq!(second["golden_examples"]["unchanged_in_session"], true);

    // After session.invalidate(), full sections are emitted again
    sess.invalidate();
    let after_inv = ContextService::build_context_with_options(
        r,
        &cfg,
        &mut sess,
        "src/Api/Controllers/AuthController.cs",
        &dedup_opts,
    )
    .unwrap();
    assert!(after_inv["active_rules"].is_array());
}

#[test]
fn p2_check_changed_fast_catches_bulk_script_edits() {
    use std::process::Command;

    let tmp = TempRepo::new("p2_changed_fast");
    let r = tmp.path();
    Command::new("git")
        .args(["init"])
        .current_dir(r)
        .output()
        .unwrap();
    fs::create_dir_all(r.join("src")).unwrap();
    fs::write(r.join("package.json"), r#"{"name":"demo"}"#).unwrap();
    fs::write(r.join("src/clean.ts"), "export const ok = 1;\n").unwrap();
    fs::write(
        r.join("src/scriptEdited.ts"),
        "export function f(x: string) {\n  // eslint-disable-next-line\n  return x;\n}\n",
    )
    .unwrap();

    let mut cfg = GovernanceService::load_config(r).unwrap();
    // Add 5 ignored files sorting alphabetically BEFORE `src/scriptEdited.ts` (`a_generated/*`)
    // and pass `max_files = 2`: D3 regression — ignore_paths MUST be filtered BEFORE truncation!
    fs::create_dir_all(r.join("a_generated")).unwrap();
    for idx in 0..5 {
        fs::write(
            r.join(format!("a_generated/skip_{idx}.ts")),
            "export function g() {\n  // eslint-disable-next-line\n  return 1;\n}\n",
        )
        .unwrap();
    }
    cfg.workspaces[0].ignore_paths.push("a_generated/**".into());

    let res = AuditService::check_changed_fast(r, &cfg, 2).unwrap();
    assert_eq!(res.checked_files, 2);
    assert!(res.has_blocking);
    assert!(
        res.failed_files
            .contains(&"src/scriptEdited.ts".to_string())
    );
    assert!(!res.failed_files.contains(&"src/clean.ts".to_string()));
    assert!(
        !res.failed_files
            .iter()
            .any(|f| f.starts_with("a_generated/")),
        "check_changed_fast must filter ws.ignore_paths BEFORE max_files truncation"
    );
    assert!(
        res.actionable_issues
            .iter()
            .any(|i| i.file == "src/scriptEdited.ts")
    );

    // D7 regression: specific sub-workspace (`./frontend`) must match ahead of root `.` workspace
    let ws_list = vec![
        codeguard_domain::config::WorkspaceConfig {
            name: "root".into(),
            root: ".".into(),
            stack: "generic".into(),
            solution: None,
            golden_examples: BTreeMap::new(),
            reuse_roots: vec![],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec![],
        },
        codeguard_domain::config::WorkspaceConfig {
            name: "fe".into(),
            root: "./frontend".into(),
            stack: "ts-vue".into(),
            solution: None,
            golden_examples: BTreeMap::new(),
            reuse_roots: vec![],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec![],
        },
    ];
    let matched =
        codeguard_domain::config::find_workspace_for_rel_path(&ws_list, "frontend/src/App.vue")
            .unwrap();
    assert_eq!(matched.name, "fe");
    assert_eq!(
        codeguard_domain::config::workspace_relative_path(matched, "frontend/src/App.vue"),
        "src/App.vue"
    );
}

#[test]
fn cpu_perf_phase1_and_phase2_scoped_stop_and_incremental_session_cache() {
    use std::process::Command;

    let tmp = TempRepo::new("cpu_perf_opt");
    let r = tmp.path();
    Command::new("git")
        .args(["init"])
        .current_dir(r)
        .output()
        .unwrap();
    Command::new("git")
        .args(["config", "user.email", "ci@test.local"])
        .current_dir(r)
        .output()
        .unwrap();
    Command::new("git")
        .args(["config", "user.name", "CI"])
        .current_dir(r)
        .output()
        .unwrap();

    // Two workspaces: `fe` (TS) and `be` (C#)
    fs::create_dir_all(r.join("fe/src")).unwrap();
    fs::create_dir_all(r.join("be/src")).unwrap();
    fs::write(r.join("fe/package.json"), r#"{"name":"fe"}"#).unwrap();
    fs::write(
        r.join("fe/src/constants.ts"),
        "export enum OrderStatus {\n  Approved = 'ORDER_APPROVED_V1',\n}\n",
    )
    .unwrap();
    fs::write(
        r.join("fe/src/main.ts"),
        "import { OrderStatus } from './constants';\nexport function run() { return OrderStatus.Approved; }\n",
    )
    .unwrap();
    fs::write(
        r.join("be/Api.csproj"),
        "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>",
    )
    .unwrap();
    fs::write(
        r.join("be/src/Service.cs"),
        "namespace Api;\npublic class Service { public int Run() => 1; }\n",
    )
    .unwrap();
    fs::write(r.join("README.md"), "# Demo\n").unwrap();

    Command::new("git")
        .args(["add", "."])
        .current_dir(r)
        .output()
        .unwrap();
    Command::new("git")
        .args(["commit", "-m", "init"])
        .current_dir(r)
        .output()
        .unwrap();

    let mut cfg = GovernanceService::load_config(r).unwrap();
    cfg.workspaces = vec![
        codeguard_domain::config::WorkspaceConfig {
            name: "fe".into(),
            root: "fe".into(),
            stack: "js-ts".into(),
            solution: None,
            golden_examples: BTreeMap::new(),
            reuse_roots: vec![],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec![],
        },
        codeguard_domain::config::WorkspaceConfig {
            name: "be".into(),
            root: "be".into(),
            stack: "dotnet".into(),
            solution: None,
            golden_examples: BTreeMap::new(),
            reuse_roots: vec![],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec![],
        },
    ];

    // 1. Incremental WorkspaceSession cache:
    //    Cold build parses all 3 source files; non-source edit reparses 0; 1-file edit reparses 1!
    let mut sess = WorkspaceSession::new();
    sess.ensure_fresh(r, &cfg);
    assert_eq!(sess.total_files, 3);
    assert_eq!(sess.last_refresh_reparsed_files(), 3);

    // Non-source edit changes git signature but must reparse 0 source files
    fs::write(r.join("README.md"), "# Demo updated\n").unwrap();
    sess.reset_refresh_debounce();
    sess.ensure_fresh(r, &cfg);
    assert_eq!(
        sess.last_refresh_reparsed_files(),
        0,
        "non-source git change must not reparse source files"
    );

    // Modify 1 TS file: adds an unused import, a known-constant literal, and a new exported symbol
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(
        r.join("fe/src/main.ts"),
        "import { UnusedThing } from './constants';\nexport function brandNewHelper(s: string) { return s === 'ORDER_APPROVED_V1'; }\n",
    )
    .unwrap();
    sess.reset_refresh_debounce();
    sess.ensure_fresh(r, &cfg);
    assert_eq!(
        sess.last_refresh_reparsed_files(),
        1,
        "1 modified source file must trigger incremental reparse of exactly 1 file"
    );
    assert!(
        !sess
            .sym_index
            .as_ref()
            .unwrap()
            .search("brandNewHelper", None, None, 5)
            .is_empty(),
        "incremental refresh must expose newly added exported symbol"
    );

    // 2. Phase 1: check_changed_stop skips repo-wide graph/deadcode/duplicate, scopes to `fe` only,
    //    yet still catches ast.known-constant-literal and ast.unused-import on the changed file!
    let stop_rep = AuditService::check_changed_stop(r, &cfg, false)
        .unwrap()
        .expect("expected stop report for dirty fe/src/main.ts");
    assert_eq!(stop_rep.total_files, 1);
    let be_stats = stop_rep.workspaces.iter().find(|w| w.name == "be").unwrap();
    assert_eq!(
        be_stats.files_scanned, 0,
        "untouched backend workspace must not be scanned"
    );
    assert!(
        stop_rep
            .issues
            .iter()
            .any(|i| i.rule_id == "ast.known-constant-literal"),
        "stop hook must keep cross-file ast.known-constant-literal"
    );
    assert!(
        stop_rep
            .issues
            .iter()
            .any(|i| i.rule_id == "ast.unused-import"),
        "stop hook must keep single-file ast.unused-import"
    );
    assert!(
        !stop_rep
            .issues
            .iter()
            .any(|i| i.rule_id == "builtin.unused-export" || i.rule_id == "builtin.duplicate-block"),
        "stop hook must skip expensive repo-wide deadcode/duplicate passes"
    );

    // Delete 1 file and confirm incremental cache removes its symbols cleanly
    fs::remove_file(r.join("be/src/Service.cs")).unwrap();
    sess.reset_refresh_debounce();
    sess.ensure_fresh(r, &cfg);
    assert_eq!(sess.total_files, 2);
    assert!(
        sess.sym_index
            .as_ref()
            .unwrap()
            .search("Service", None, Some("be"), 5)
            .is_empty(),
        "deleted file symbols must be evicted incrementally"
    );
}

#[test]
fn v0142_review_regressions_non_ws_diff_monorepo_siblings_and_stop_stale_baseline() {
    use codeguard_app::governance_service::GovernanceService;
    use std::process::Command;

    let tmp = TempRepo::new("v0142_regressions");
    let r = tmp.path();
    Command::new("git")
        .args(["init"])
        .current_dir(r)
        .output()
        .unwrap();
    Command::new("git")
        .args(["config", "user.email", "ci@test.local"])
        .current_dir(r)
        .output()
        .unwrap();
    Command::new("git")
        .args(["config", "user.name", "CI"])
        .current_dir(r)
        .output()
        .unwrap();

    // Monorepo with 2 same-stack JS/TS workspaces (`shared` + `web`) and 1 separate `be` (.NET)
    fs::create_dir_all(r.join("packages/shared/src")).unwrap();
    fs::create_dir_all(r.join("apps/web/src")).unwrap();
    fs::create_dir_all(r.join("be/src")).unwrap();
    fs::write(
        r.join("packages/shared/src/util.ts"),
        "export function sharedHelper(v: number) { return v + 1; }\nexport function deadExport(v: number) { return v + 2; }\n",
    )
    .unwrap();
    fs::write(
        r.join("apps/web/src/main.ts"),
        "import { sharedHelper } from '../../../packages/shared/src/util';\nconsole.info(sharedHelper(1));\n",
    )
    .unwrap();
    fs::write(
        r.join("be/src/App.cs"),
        "namespace Be;\npublic class App { public int Run() => 1; }\n",
    )
    .unwrap();
    fs::write(r.join("README.md"), "# Mono\n").unwrap();

    Command::new("git")
        .args(["add", "."])
        .current_dir(r)
        .output()
        .unwrap();
    Command::new("git")
        .args(["commit", "-m", "init"])
        .current_dir(r)
        .output()
        .unwrap();

    let mk_ws = |name: &str, root: &str, stack: &str, extra: Vec<String>| {
        codeguard_domain::config::WorkspaceConfig {
            name: name.into(),
            root: root.into(),
            stack: stack.into(),
            solution: None,
            golden_examples: BTreeMap::new(),
            reuse_roots: vec![],
            standards_docs: vec![],
            extra_checks: extra,
            ignore_paths: vec![],
        }
    };
    let mut cfg = GovernanceService::load_config(r).unwrap();
    cfg.workspaces = vec![
        mk_ws("shared", "packages/shared", "js-ts", vec!["exit 1".into()]),
        mk_ws("web", "apps/web", "ts-vue", vec!["exit 1".into()]),
        mk_ws("be", "be", "dotnet", vec!["exit 1".into()]),
    ];
    // Persist .codeguard.yml & snapshot baseline (captures deadExport in shared), then commit so repo is clean
    fs::write(
        r.join(".codeguard.yml"),
        yaml_serde::to_string(&cfg).unwrap(),
    )
    .unwrap();
    GovernanceService::snapshot_baseline(r).unwrap();
    Command::new("git")
        .args(["add", "."])
        .current_dir(r)
        .output()
        .unwrap();
    Command::new("git")
        .args(["commit", "-m", "baseline"])
        .current_dir(r)
        .output()
        .unwrap();

    // Regression #4a: `check_changed_stop(..., deep=true)` on clean repo must NOT report baseline deadcode as stale
    let mut clean_cfg = cfg.clone();
    for w in &mut clean_cfg.workspaces {
        w.extra_checks = vec!["true".into()];
    }
    let clean_stop = AuditService::check_changed_stop(r, &clean_cfg, true)
        .unwrap()
        .expect("deep=true returns report on clean repo");
    assert_eq!(
        clean_stop.stale_baseline_count, 0,
        "skip_repo_graph must never mark skipped deadcode/duplicate baseline entries as stale"
    );

    // Regression #1: editing ONLY README.md (outside all workspaces) must scan 0 workspace files
    // and skip extra_checks even when deep=true (would fail if `exit 1` ran!).
    fs::write(r.join("README.md"), "# Mono updated\n").unwrap();
    let readme_stop = AuditService::check_changed_stop(r, &cfg, true)
        .unwrap()
        .expect("dirty README returns empty scoped report");
    assert_eq!(readme_stop.total_files, 0);
    assert!(
        readme_stop.workspaces.iter().all(|w| w.files_scanned == 0),
        "non-workspace edit must scan 0 files across all workspaces"
    );
    assert!(
        readme_stop.passed,
        "non-workspace edit must not execute workspace extra_checks"
    );

    // Regression #2: editing `packages/shared/src/util.ts` and running full `check_changed`
    // must include sibling same-stack workspace `apps/web` so `sharedHelper` is NOT flagged dead,
    // while still skipping unrelated stack `be`!
    fs::write(
        r.join("packages/shared/src/util.ts"),
        "export function sharedHelper(v: number) { return v + 10; }\nexport function deadExport(v: number) { return v + 2; }\n",
    )
    .unwrap();
    let changed_rep = AuditService::check_changed(r, &cfg, false, false)
        .unwrap()
        .expect("dirty shared/util.ts report");
    assert!(
        !changed_rep
            .issues
            .iter()
            .any(|i| i.rule_id == "builtin.unused-export" && i.message.contains("sharedHelper")),
        "sibling same-stack consumer in apps/web must prevent false unused-export on sharedHelper: {:?}",
        changed_rep.issues
    );

    // Regression #4b: when deadcode.enabled=false, check_changed_stop must NOT emit ast.unused-import
    fs::write(
        r.join("packages/shared/src/util.ts"),
        "import { ghost } from './nope';\nexport function sharedHelper(v: number) { return v + 10; }\n",
    )
    .unwrap();
    let mut no_dead_cfg = cfg;
    no_dead_cfg.deadcode.enabled = false;
    let stop_no_dead = AuditService::check_changed_stop(r, &no_dead_cfg, false)
        .unwrap()
        .unwrap();
    assert!(
        !stop_no_dead
            .issues
            .iter()
            .any(|i| i.rule_id == "ast.unused-import"),
        "check_changed_stop must respect deadcode.enabled=false"
    );
}

#[test]
fn v0145_review_session_cache_tracks_non_utf8_files_incrementally() {
    let repo = TempRepo::new("non_utf8_cache");
    let r = repo.path();
    seed_sample_repo(r);

    // Seed >50 non-UTF-8 source files (e.g. Shift-JIS `.cs`) to exceed MAX_INCREMENTAL_FILES (50)
    fs::create_dir_all(r.join("src/Legacy")).unwrap();
    let shift_jis_bytes: &[u8] = &[0x2f, 0x2f, 0x20, 0x93, 0xfa, 0x96, 0x7b, 0x8c, 0xea, 0x0a];
    for idx in 0..55 {
        fs::write(
            r.join(format!("src/Legacy/LegacyForm{idx:02}.cs")),
            shift_jis_bytes,
        )
        .unwrap();
    }

    GovernanceService::init(r, false, false, &[], false).unwrap();
    let cfg = GovernanceService::load_config(r).unwrap();
    let mut session = WorkspaceSession::new();

    // 1. Cold rebuild must count only the 3 readable UTF-8 `.cs` files
    session.ensure_fresh(r, &cfg);
    assert_eq!(session.total_files, 3);
    assert_eq!(session.last_refresh_reparsed_files(), 3);

    // 2. Non-source edit (`README.md`) changes git signature -> 0 source files reparsed,
    // incremental refresh stays active instead of falling back to full_rebuild
    fs::write(r.join("README.md"), "# touched\n").unwrap();
    session.reset_refresh_debounce();
    session.ensure_fresh(r, &cfg);
    assert_eq!(session.total_files, 3);
    assert_eq!(session.last_refresh_reparsed_files(), 0);

    // 3. Editing 1 readable source file reparses only that 1 file
    fs::write(
        r.join("src/Api/Controllers/AuthController.cs"),
        "using Microsoft.AspNetCore.Mvc;\nnamespace Demo.Api.Controllers;\n[ApiController]\npublic class AuthController {\n    public string Login() => \"ok2\";\n    public string Logout() => \"bye\";\n}\n",
    )
    .unwrap();
    session.reset_refresh_debounce();
    session.ensure_fresh(r, &cfg);
    assert_eq!(session.total_files, 3);
    assert_eq!(session.last_refresh_reparsed_files(), 1);

    // 4. Turning a previously readable UTF-8 file into non-UTF-8 updates total_files cleanly
    fs::write(
        r.join("src/Api/Controllers/AuthController.cs"),
        shift_jis_bytes,
    )
    .unwrap();
    session.reset_refresh_debounce();
    session.ensure_fresh(r, &cfg);
    assert_eq!(session.total_files, 2);
    assert_eq!(session.last_refresh_reparsed_files(), 0);
}
