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
        Command::new("git").args(["init"]).current_dir(&dir).output().unwrap();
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

    fs::write(r.join("Demo.csproj"), "<Project Sdk=\"Microsoft.NET.Sdk.Web\"></Project>\n").unwrap();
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
    assert!(!ctx["matched_templates"][0]["golden_template"]["outline"]
        .as_array()
        .unwrap().is_empty());
    assert!(ctx["related_reusable_symbols"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["name"] == "OrderService"));
    assert!(ctx["indexed_constants_count"].as_u64().unwrap() >= 2);

    // 3. NavigationService (outline, read_symbol, refs, reuse, complexity)
    let out = NavigationService::outline(r, &cfg, "src/Application/Services/OrderService.cs", None).unwrap();
    assert!(out.entries.iter().any(|e| e.name == "IsApproved"));

    let slice = NavigationService::read_symbol(
        r,
        &cfg,
        "src/Application/Services/OrderService.cs",
        "IsApproved",
    )
    .unwrap();
    assert_eq!(slice.slices.len(), 1);

    let refs = NavigationService::find_references(r, &cfg, Some(&mut session), "OrderService", None).unwrap();
    assert!(!refs.is_empty());

    let reuse = NavigationService::search_reuse(r, &cfg, Some(&mut session), "Order", None, None, 10);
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
    assert!(sf.issues.iter().any(|i| i.rule_id == "ast.known-constant-literal"));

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
    fs::write(r.join("fe/.jscpd.json"), r#"{"minLines": 50, "minTokens": 200}"#).unwrap();
    fs::write(
        r.join("fe/src/main.ts"),
        "import { unusedThing } from './helper';\nexport const ok = 1;\n",
    )
    .unwrap();
    fs::write(r.join("fe/src/helper.ts"), "export const unusedThing = 2;\n").unwrap();

    // Workspace 2 (be): disables ast.unused-import via .editorconfig IDE0005=none
    fs::write(r.join("be/Demo.csproj"), "<Project />").unwrap();
    fs::write(
        r.join("be/.editorconfig"),
        "[*.cs]\ndotnet_diagnostic.IDE0005.severity = none\n",
    )
    .unwrap();
    fs::write(r.join("be/Program.cs"), "public class Program { static void Main() {} }\n").unwrap();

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
    fs::write(r.join("package.json"), r#"{"name":"demo","dependencies":{"vue":"^3.4.0"}}"#).unwrap();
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
    assert!(rep_normal.passed, "normal mode warns without failing on stale baseline");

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
    assert!(rep_multi.issues.iter().any(|i| i.category == Category::Deadcode));
    assert!(rep_multi
        .issues
        .iter()
        .all(|i| matches!(i.category, Category::Deadcode | Category::Duplicate)));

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
    assert_eq!(sess.cached_files_len(), 0, "ensure_fresh must not hold raw file buffers in RAM");
    let sym_idx = sess.sym_index.as_ref().expect("sym_index populated");
    assert!(!sym_idx.symbols.is_empty());
    assert!(sym_idx.analyses.is_empty(), "analyses must be dropped in WorkspaceSession");

    // 2. ensure_files_loaded populates files on demand while preserving sym_index
    let loaded = sess.ensure_files_loaded(r, &cfg);
    assert_eq!(loaded.len(), sess.total_files);
    assert_eq!(sess.cached_files_len(), sess.total_files);
    assert!(sess.sym_index.is_some());

    // 3. evict_idle_files_after frees raw files once idle past TTL while keeping sym_index intact
    sess.evict_idle_files_after(Duration::ZERO);
    assert_eq!(sess.cached_files_len(), 0, "evict_idle_files must free raw file cache");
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
        !fast.issues.iter().any(|i| i.rule_id == "ast.known-constant-literal"),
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
        cached.issues.iter().any(|i| i.rule_id == "ast.known-constant-literal"),
        "MCP check_single_file with WorkspaceSession must still detect ast.known-constant-literal"
    );
}
