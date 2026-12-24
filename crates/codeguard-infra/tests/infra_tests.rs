use codeguard_domain::config::{RuleDefinition, WorkspaceConfig};
use codeguard_domain::models::{Category, Issue, Severity};
use codeguard_infra::baseline_repo::{load_baseline, save_baseline};
use codeguard_infra::config_repo::{auto_detect, load_or_detect};
use codeguard_infra::git_client::{compute_workspace_git_signature, git_changed_files};
use codeguard_infra::init_writer::write_init_artifacts;
use codeguard_infra::rule_repo::{load_custom_rules, upsert_promoted_rule};
use codeguard_infra::shell_runner::run_deep_checks;
use codeguard_infra::source_loader::{
    collect_all_files, collect_workspace_files, load_single_scanned, resolve_safe_path,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "codeguard_infra_test_{}_{}_{}",
            prefix,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &PathBuf {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn config_auto_detect_all_stacks_and_smart_golden_examples() {
    let tmp = TempDir::new("autodetect");
    let r = tmp.path();

    // Multi-stack under app/
    fs::create_dir_all(r.join("app/fe/src/views")).unwrap();
    fs::write(
        r.join("app/fe/package.json"),
        r#"{"name":"fe","dependencies":{"vue":"3"},"scripts":{"lint":"eslint ."}}"#,
    )
    .unwrap();
    let vue_lines: String = (0..25).map(|i| format!("const a{i} = {i};\n")).collect();
    fs::write(
        r.join("app/fe/src/views/OrdersView.vue"),
        format!("<template><div/></template>\n<script setup lang=\"ts\">\n{vue_lines}</script>\n"),
    )
    .unwrap();

    fs::create_dir_all(r.join("app/be/src/Controllers")).unwrap();
    fs::write(r.join("app/be/Demo.sln"), "").unwrap();
    let cs_lines: String = (0..25).map(|i| format!("// line {i}\n")).collect();
    fs::write(
        r.join("app/be/src/Controllers/OrdersController.cs"),
        format!("using System;\n{cs_lines}public class OrdersController {{}}\n"),
    )
    .unwrap();

    fs::create_dir_all(r.join("app/py/src")).unwrap();
    fs::write(r.join("app/py/pyproject.toml"), "[project]\nname='p'\n").unwrap();
    fs::write(
        r.join("app/py/src/worker.py"),
        (0..20).map(|i| format!("x{i} = {i}\n")).collect::<String>(),
    )
    .unwrap();

    fs::create_dir_all(r.join("app/goapp/internal")).unwrap();
    fs::write(r.join("app/goapp/go.mod"), "module demo\n").unwrap();
    fs::write(
        r.join("app/goapp/internal/svc.go"),
        format!(
            "package internal\n{}",
            (0..20).map(|i| format!("// {i}\n")).collect::<String>()
        ),
    )
    .unwrap();

    fs::create_dir_all(r.join("app/phpapp/app/Services")).unwrap();
    fs::write(r.join("app/phpapp/composer.json"), "{}").unwrap();
    fs::write(
        r.join("app/phpapp/app/Services/OrderService.php"),
        format!(
            "<?php\n{}",
            (0..20).map(|i| format!("// {i}\n")).collect::<String>()
        ),
    )
    .unwrap();

    fs::create_dir_all(r.join("app/rsapp/src")).unwrap();
    fs::write(r.join("app/rsapp/Cargo.toml"), "[package]\nname='r'\n").unwrap();
    fs::write(
        r.join("app/rsapp/src/engine.rs"),
        (0..20).map(|i| format!("// {i}\n")).collect::<String>(),
    )
    .unwrap();

    let cfg = auto_detect(r);
    assert_eq!(cfg.workspaces.len(), 6);
    assert!(
        cfg.workspaces
            .iter()
            .any(|w| w.stack == "ts-vue" && w.golden_examples.contains_key("view"))
    );
    assert!(
        cfg.workspaces
            .iter()
            .any(|w| w.stack == "dotnet" && w.golden_examples.contains_key("controller"))
    );
    assert!(
        cfg.workspaces
            .iter()
            .any(|w| w.stack == "python" && w.golden_examples.contains_key("module"))
    );
    assert!(
        cfg.workspaces
            .iter()
            .any(|w| w.stack == "go" && w.golden_examples.contains_key("package"))
    );
    assert!(
        cfg.workspaces
            .iter()
            .any(|w| w.stack == "php" && w.golden_examples.contains_key("service"))
    );
    assert!(
        cfg.workspaces
            .iter()
            .any(|w| w.stack == "rust" && w.golden_examples.contains_key("module"))
    );
    assert!(!cfg.naming.symbol_rules.is_empty());

    // Empty dir falls back to generic workspace
    let empty = TempDir::new("empty");
    let gcfg = auto_detect(empty.path());
    assert_eq!(gcfg.workspaces.len(), 1);
    assert_eq!(gcfg.workspaces[0].stack, "generic");
}

#[test]
fn init_writer_portable_and_absolute_and_load_or_detect() {
    let tmp = TempDir::new("init");
    let r = tmp.path();
    fs::write(
        r.join("package.json"),
        r#"{"name":"react-app","dependencies":{"react":"18"}}"#,
    )
    .unwrap();

    let cfg = auto_detect(r);
    let summary = write_init_artifacts(r, &cfg, true, true, &["all".into()], false).unwrap();
    assert!(summary.contains("CodeGuard initialized successfully"));
    assert!(r.join(".codeguard.yml").exists());
    assert!(r.join(".codeguard/rules/universal-js-ts.yml").exists());
    assert!(r.join(".codeguard/rules/project-vi-i18n.yml").exists());
    assert!(r.join(".codeguard/rules/project-rbac-routes.yml").exists());
    assert!(r.join(".agents/plugins/codeguard/mcp_config.json").exists());
    assert!(r.join(".githooks/codeguard-pre-commit.sh").exists());

    // Portable mode must contain zero absolute paths
    let mcp_txt = fs::read_to_string(r.join(".agents/plugins/codeguard/mcp_config.json")).unwrap();
    assert!(mcp_txt.contains(r#""command": "codeguard""#));
    assert!(!mcp_txt.contains("--root"));

    // Load back from disk
    let loaded = load_or_detect(r).unwrap();
    assert_eq!(loaded.workspaces[0].stack, "ts-react");

    // Absolute-paths mode embeds --root
    let tmp2 = TempDir::new("init_abs");
    fs::write(tmp2.path().join("Cargo.toml"), "[package]\nname='x'\n").unwrap();
    let cfg2 = auto_detect(tmp2.path());
    write_init_artifacts(tmp2.path(), &cfg2, true, false, &[], true).unwrap();
    let mcp2 = fs::read_to_string(tmp2.path().join(".codeguard/adapters/mcp.json")).unwrap();
    assert!(mcp2.contains("--root"));
}

#[test]
fn baseline_and_rule_repos_roundtrip() {
    let tmp = TempDir::new("repos");
    let r = tmp.path();

    let bpath = r.join(".codeguard/baseline.json");
    assert!(load_baseline(&bpath).is_none());

    let issue = Issue {
        id: "r:a.ts:1".into(),
        rule_id: "r".into(),
        category: Category::Hardcode,
        severity: Severity::Error,
        workspace: "fe".into(),
        file: "a.ts".into(),
        line: 1,
        message: "bad".into(),
        snippet: None,
        reuse_hint: None,
        fingerprint: "abcdef0123456789".into(),
        in_baseline: false,
    };
    let saved = save_baseline(&bpath, &[issue]).unwrap();
    assert_eq!(saved.total_fingerprints, 1);
    let loaded = load_baseline(&bpath).unwrap();
    assert!(loaded.entries.contains_key("abcdef0123456789"));

    // Custom & promoted rules
    let rule = RuleDefinition {
        id: "custom.no-axios".into(),
        severity: Severity::Error,
        category: Category::Convention,
        languages: vec!["ts".into()],
        include_paths: vec![],
        exclude_paths: vec![],
        pattern: r"axios\.".into(),
        not_pattern: None,
        vue_section: None,
        message: "No raw axios".into(),
        reuse_hint: Some("Use apiClient".into()),
    };
    let p = upsert_promoted_rule(r, ".codeguard/rules", rule.clone()).unwrap();
    assert!(p.exists());
    // Upsert same id replaces cleanly (no duplicates)
    upsert_promoted_rule(r, ".codeguard/rules", rule).unwrap();
    let defs = load_custom_rules(r, ".codeguard/rules").unwrap();
    assert_eq!(defs.len(), 1);
    assert_eq!(defs[0].id, "custom.no-axios");
}

#[test]
fn source_loader_enforces_path_boundary_and_collects_files() {
    let tmp = TempDir::new("loader");
    let r = tmp.path();
    fs::create_dir_all(r.join("src")).unwrap();
    fs::create_dir_all(r.join("node_modules/pkg")).unwrap();
    fs::write(r.join("src/ok.ts"), "export const x = 1;\n").unwrap();
    fs::write(r.join("node_modules/pkg/skip.ts"), "export const y = 2;\n").unwrap();

    let cfg = auto_detect(r);
    assert!(resolve_safe_path(r, "src/ok.ts").is_ok());
    assert!(resolve_safe_path(r, "src/missing.ts").is_err());
    // Path traversal outside repo root MUST be denied
    let outside = TempDir::new("outside");
    let outside_file = outside.path().join("secret.txt");
    fs::write(&outside_file, "secret").unwrap();
    let err = resolve_safe_path(r, outside_file.to_str().unwrap()).unwrap_err();
    assert!(err.to_string().contains("Access denied"));

    let scanned = load_single_scanned(r, &cfg, "src/ok.ts").unwrap();
    assert_eq!(scanned.rel_path, "src/ok.ts");
    assert_eq!(scanned.lang, "ts");

    let all = collect_all_files(r, &cfg);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].rel_path, "src/ok.ts");
    let ws_files = collect_workspace_files(r, &cfg.workspaces[0]);
    assert_eq!(ws_files.len(), 1);
}

#[test]
fn git_client_and_shell_runner_work_end_to_end() {
    let tmp = TempDir::new("git_shell");
    let r = tmp.path();

    // Init tiny git repo
    Command::new("git")
        .args(["init"])
        .current_dir(r)
        .output()
        .unwrap();
    fs::write(r.join("a.ts"), "export const a = 1;\n").unwrap();
    let changed = git_changed_files(r, false);
    assert!(changed.contains("a.ts"));
    let sig = compute_workspace_git_signature(r);
    assert!(sig.contains("a.ts:"));

    // Shell runner: passing and failing extra_checks
    let mut cfg = auto_detect(r);
    cfg.workspaces = vec![WorkspaceConfig {
        name: "demo".into(),
        root: ".".into(),
        stack: "generic".into(),
        solution: None,
        golden_examples: BTreeMap::new(),
        reuse_roots: vec![],
        standards_docs: vec![],
        extra_checks: vec![
            "echo ok".into(),
            "echo 'TS2322: bad type error' && exit 1".into(),
        ],
        ignore_paths: vec![],
    }];

    let (results, issues) = run_deep_checks(r, &cfg, Some("demo"), None);
    assert_eq!(results.len(), 2);
    assert!(results[0].passed);
    assert!(!results[1].passed);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].rule_id, "adapter.deep-check");
    assert!(issues[0].message.contains("TS2322"));

    // Non-matching workspace filter skips cleanly; missing root dir skips cleanly
    let (empty_res, empty_iss) = run_deep_checks(r, &cfg, Some("other_ws"), None);
    assert!(empty_res.is_empty() && empty_iss.is_empty());

    // Failing command with no error keyword falls back to last lines
    cfg.workspaces[0].extra_checks = vec!["echo 'something went sideways' && exit 1".into()];
    let (res2, iss2) = run_deep_checks(r, &cfg, None, None);
    assert!(!res2[0].passed);
    assert!(iss2[0].message.contains("something went sideways"));

    // Unsafe solution name sanitized / missing workspace dir skipped
    cfg.workspaces.push(WorkspaceConfig {
        name: "missing".into(),
        root: "does_not_exist".into(),
        stack: "dotnet".into(),
        solution: Some("bad;rm -rf /".into()),
        golden_examples: BTreeMap::new(),
        reuse_roots: vec![],
        standards_docs: vec![],
        extra_checks: vec![],
        ignore_paths: vec![],
    });
    let (res3, _) = run_deep_checks(r, &cfg, Some("missing"), None);
    assert!(res3.is_empty());
}

#[test]
fn entrypoint_harvester_reads_docker_compose_ci_and_language_manifests() {
    use codeguard_infra::entrypoint_harvester::harvest_external_refs;

    let tmp = TempDir::new("harvester");
    let r = tmp.path();

    fs::create_dir_all(r.join("docker")).unwrap();
    fs::create_dir_all(r.join(".github/workflows")).unwrap();
    fs::create_dir_all(r.join("web/src")).unwrap();

    fs::write(
        r.join("docker/Dockerfile.worker"),
        "FROM node:22\nCMD [\"node\", \"dist/worker.js\"]\nRUN python3 -m app.migrate\n",
    )
    .unwrap();
    fs::write(
        r.join("docker/docker-compose.yml"),
        "services:\n  cron:\n    command: [\"node\", \"scripts/cron.mjs\"]\n",
    )
    .unwrap();
    fs::write(
        r.join(".github/workflows/ci.yml"),
        "jobs:\n  test:\n    steps:\n      - run: go run ./cmd/checker\n",
    )
    .unwrap();
    fs::write(
        r.join("web/package.json"),
        r#"{"name":"web","main":"dist/entry.js","scripts":{"lint":"node scripts/check.mjs"},"dependencies":{"axios":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        r.join("web/tsconfig.json"),
        "{\n  // comment\n  \"compilerOptions\": { \"paths\": { \"@/*\": [\"./src/*\"] } }\n}\n",
    )
    .unwrap();
    fs::write(
        r.join("pyproject.toml"),
        "[project.scripts]\nmytool = \"pkg.cli:main\"\n",
    )
    .unwrap();
    fs::write(
        r.join("Cargo.toml"),
        "[[bin]]\nname = \"tool\"\npath = \"src/custom_bin.rs\"\n",
    )
    .unwrap();
    fs::write(
        r.join("composer.json"),
        r#"{"bin":["bin/console.php"],"autoload":{"files":["app/helpers.php"]}}"#,
    )
    .unwrap();

    let cfg = auto_detect(r);
    let refs = harvest_external_refs(r, &cfg);

    assert!(refs.referenced_paths.contains("src/worker.ts"));
    assert!(refs.referenced_paths.contains("app/migrate.py"));
    assert!(refs.referenced_paths.contains("scripts/cron.mjs"));
    assert!(refs.referenced_paths.contains("cmd/checker/main.go"));
    assert!(refs.referenced_paths.contains("web/scripts/check.mjs"));
    assert!(refs.referenced_paths.contains("pkg/cli.py"));
    assert!(refs.referenced_paths.contains("src/custom_bin.rs"));
    assert!(refs.referenced_paths.contains("app/helpers.php"));
    assert!(
        refs.path_aliases
            .iter()
            .any(|(k, v)| k == "@/" && v == "web/src/")
    );
    assert!(
        refs.package_manifests
            .iter()
            .any(|m| m.dependencies.contains(&"axios".to_string()))
    );
}

#[test]
fn tool_config_loader_inherits_multi_language_configs_and_modes() {
    use codeguard_infra::tool_config_loader::{
        apply_tool_policy, load_all_workspace_tool_policies, sync_tool_configs,
    };

    let tmp = TempDir::new("tool_cfg");
    let r = tmp.path();
    fs::create_dir_all(r.join("web/src")).unwrap();
    fs::create_dir_all(r.join("py")).unwrap();
    fs::create_dir_all(r.join("rs")).unwrap();
    fs::create_dir_all(r.join("goapp")).unwrap();

    fs::write(r.join("web/package.json"), r#"{"name":"web"}"#).unwrap();
    fs::write(r.join("web/src/app.ts"), "export const a = 1;\n").unwrap();
    fs::write(
        r.join("web/eslint.config.mjs"),
        r#"export default [{ ignores: ['generated/**'], rules: { complexity: ['error', 24], 'max-lines': ['warn', 450], 'max-lines-per-function': ['error', { max: 140 }], 'max-depth': ['error', 6], 'max-params': 'off', 'no-console': 'off' } }];"#,
    )
    .unwrap();
    fs::write(
        r.join("web/.jscpd.json"),
        r#"{"minLines": 12, "minTokens": 50, "mode": "strict", "ignore": ["**/gen/**"]}"#,
    )
    .unwrap();
    fs::write(
        r.join("web/knip.json"),
        r#"{"entry": ["scripts/custom.ts"], "ignoreDependencies": ["legacy-pkg"]}"#,
    )
    .unwrap();

    fs::write(
        r.join("py/pyproject.toml"),
        "[tool.ruff.lint.mccabe]\nmax-complexity = 15\n[tool.ruff.lint.pylint]\nmax-args = 8\n",
    )
    .unwrap();
    fs::write(
        r.join("rs/Cargo.toml"),
        "[package]\nname=\"x\"\nversion=\"0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        r.join("rs/clippy.toml"),
        "cognitive-complexity-threshold = 22\ntoo-many-lines-threshold = 130\n",
    )
    .unwrap();
    fs::write(r.join("goapp/go.mod"), "module example.com/goapp\n").unwrap();
    fs::write(
        r.join("goapp/.golangci.yml"),
        "linters-settings:\n  gocyclo:\n    min-complexity: 19\n  funlen:\n    lines: 110\nrun:\n  skip-dirs:\n    - generated\n",
    )
    .unwrap();

    let mut cfg = auto_detect(r);
    cfg.workspaces = vec![
        WorkspaceConfig {
            name: "web".into(),
            root: "web".into(),
            stack: "js-ts".into(),
            solution: None,
            golden_examples: BTreeMap::new(),
            reuse_roots: vec![],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec![],
        },
        WorkspaceConfig {
            name: "py".into(),
            root: "py".into(),
            stack: "python".into(),
            solution: None,
            golden_examples: BTreeMap::new(),
            reuse_roots: vec![],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec![],
        },
        WorkspaceConfig {
            name: "rs".into(),
            root: "rs".into(),
            stack: "rust".into(),
            solution: None,
            golden_examples: BTreeMap::new(),
            reuse_roots: vec![],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec![],
        },
        WorkspaceConfig {
            name: "goapp".into(),
            root: "goapp".into(),
            stack: "go".into(),
            solution: None,
            golden_examples: BTreeMap::new(),
            reuse_roots: vec![],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec![],
        },
    ];

    let policies = load_all_workspace_tool_policies(r, &cfg);
    let web_pol = policies.get("web").expect("web policy");
    let (eff_sync, disabled) = apply_tool_policy(&cfg, web_pol);
    assert_eq!(eff_sync.complexity.max_cc, 24);
    assert_eq!(eff_sync.complexity.max_fn_lines, 140);
    assert_eq!(eff_sync.complexity.max_file_lines, Some(450));
    assert_eq!(eff_sync.complexity.max_nesting, 6);
    assert_eq!(eff_sync.complexity.max_params, usize::MAX); // explicitly "off" in ESLint!
    assert_eq!(eff_sync.duplicate.min_lines, 12);
    assert_eq!(eff_sync.duplicate.min_tokens, 50);
    assert_eq!(eff_sync.duplicate.mode, "strict");
    assert!(
        eff_sync
            .deadcode
            .entrypoints
            .contains(&"scripts/custom.ts".to_string())
    );
    assert!(
        eff_sync
            .deadcode
            .ignore_deps
            .contains(&"legacy-pkg".to_string())
    );
    assert!(disabled.contains(&"js.console-debug-leftover".to_string()));

    // Delegate mode turns off CodeGuard complexity & duplicate when native linter enforces them
    let mut del_cfg = cfg.clone();
    del_cfg.inherit_tool_configs = "delegate".into();
    let (eff_del, _) = apply_tool_policy(&del_cfg, web_pol);
    assert!(!eff_del.complexity.enabled);
    assert!(!eff_del.duplicate.enabled);

    // Python / Rust / Go inheritance verified
    assert_eq!(policies.get("py").unwrap().max_cc, Some(Some(15)));
    assert_eq!(policies.get("rs").unwrap().max_fn_lines, Some(Some(130)));
    assert_eq!(policies.get("goapp").unwrap().max_cc, Some(Some(19)));

    // sync-config runs cleanly even without eslint installed in temp dir
    let sync_msg = sync_tool_configs(r, &cfg).unwrap();
    assert!(sync_msg.contains("web"));
}

#[test]
fn typed_infra_errors_match_cleanly() {
    use codeguard_infra::InfraError;
    use codeguard_infra::config_repo::load_or_detect;
    use codeguard_infra::source_loader::resolve_safe_path;

    let tmp = TempDir::new("typed_err");
    let r = tmp.path();

    assert!(matches!(
        resolve_safe_path(r, "missing.rs"),
        Err(InfraError::FileNotFound(_))
    ));

    let outside = std::env::temp_dir().join("codeguard_outside_typed_err.txt");
    fs::write(&outside, "secret").unwrap();
    let res = resolve_safe_path(r, outside.to_str().unwrap());
    let _ = fs::remove_file(&outside);
    assert!(matches!(res, Err(InfraError::PathOutsideRoot(_))));

    fs::write(r.join(".codeguard.yml"), "version: [invalid: yaml").unwrap();
    assert!(matches!(
        load_or_detect(r),
        Err(InfraError::YamlParse { .. })
    ));
}

#[test]
fn v013_oxlint_inheritance_and_pre_push_hook_generation() {
    use codeguard_infra::config_repo::auto_detect;
    use codeguard_infra::init_writer::write_init_artifacts;
    use codeguard_infra::tool_config_loader::{
        apply_tool_policy, load_all_workspace_tool_policies,
    };

    let tmp = TempDir::new("oxlint_prepush");
    let r = tmp.path();
    fs::create_dir_all(r.join("web/src")).unwrap();
    fs::write(
        r.join("web/.oxlintrc.json"),
        r#"{
  // Oxlint config
  "rules": {
    "complexity": ["error", 16],
    "eslint/max-lines": ["warn", { "max": 420 }],
    "max-nested-callbacks": ["error", 3],
    "import/max-dependencies": ["warn", { "max": 22 }],
    "no-console": "off"
  },
  "ignorePatterns": ["**/dist/**", "**/*.generated.*"]
}"#,
    )
    .unwrap();

    let mut cfg = auto_detect(r);
    cfg.workspaces = vec![WorkspaceConfig {
        name: "web".into(),
        root: "web".into(),
        stack: "ts-react".into(),
        solution: None,
        golden_examples: BTreeMap::new(),
        reuse_roots: vec![],
        standards_docs: vec![],
        extra_checks: vec![],
        ignore_paths: vec![],
    }];

    let policies = load_all_workspace_tool_policies(r, &cfg);
    let pol = policies.get("web").expect("oxlint policy");
    let (eff, disabled) = apply_tool_policy(&cfg, pol);
    assert_eq!(eff.complexity.max_cc, 16);
    assert_eq!(eff.complexity.max_file_lines, Some(420));
    assert_eq!(eff.complexity.max_nested_callbacks, Some(3));
    assert_eq!(eff.complexity.max_imports, Some(22));
    assert!(
        eff.complexity
            .exclude_paths
            .iter()
            .any(|p| p == "**/*.generated.*")
    );
    assert!(disabled.contains(&"js.console-debug-leftover".to_string()));

    let summary = write_init_artifacts(r, &cfg, true, false, &[], false).unwrap();
    assert!(r.join(".githooks/codeguard-pre-commit.sh").is_file());
    assert!(r.join(".githooks/codeguard-pre-push.sh").is_file());
    let pre_push = fs::read_to_string(r.join(".githooks/codeguard-pre-push.sh")).unwrap();
    assert!(pre_push.contains("deadcode,duplicate"));
    assert!(summary.contains("codeguard-pre-push.sh"));
}
