use crate::error::{InfraError, Result};
use codeguard_domain::config::{
    default_baseline_path, default_entrypoints, default_protected_paths, ArchitectureConfig,
    CodeguardConfig, ComplexityConfig, ConstantsConfig, DeadcodeConfig, DuplicateConfig,
    NamingConfig, RulesConfig, SymbolNamingRule, WorkspaceConfig,
};
use codeguard_domain::models::Severity;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub fn load_or_detect(root: &Path) -> Result<CodeguardConfig> {
    let cfg_path = root.join(".codeguard.yml");
    if cfg_path.exists() {
        let content = fs::read_to_string(&cfg_path).map_err(|source| InfraError::ReadFile {
            path: cfg_path.clone(),
            source,
        })?;
        let mut cfg: CodeguardConfig =
            yaml_serde::from_str(&content).map_err(|source| InfraError::YamlParse {
                path: cfg_path.clone(),
                source,
            })?;
        if cfg.protected_paths.is_empty() {
            cfg.protected_paths = default_protected_paths();
        }
        if cfg.deadcode.entrypoints.is_empty() {
            cfg.deadcode.entrypoints = default_entrypoints();
        }
        return Ok(cfg);
    }
    Ok(auto_detect(root))
}

pub fn auto_detect(root: &Path) -> CodeguardConfig {
    let mut workspaces = Vec::new();
    let mut candidates: Vec<PathBuf> = vec![root.to_path_buf()];

    for sub in ["app", "packages", "services", "apps"] {
        let dir = root.join(sub);
        if dir.is_dir() {
            if let Ok(entries) = fs::read_dir(&dir) {
                for e in entries.flatten() {
                    if e.path().is_dir() {
                        candidates.push(e.path());
                    }
                }
            }
        }
    }
    for sub in ["frontend", "backend", "web", "api", "client", "server"] {
        let dir = root.join(sub);
        if dir.is_dir() && !candidates.contains(&dir) {
            candidates.push(dir);
        }
    }

    for cand in candidates {
        let rel = cand
            .strip_prefix(root)
            .map(|p| {
                let s = p.to_string_lossy().replace('\\', "/");
                if s.is_empty() {
                    ".".to_string()
                } else {
                    s
                }
            })
            .unwrap_or_else(|_| ".".to_string());

        if let Some(ws) = detect_workspace(&cand, &rel)
            && (rel != "." || workspaces.is_empty())
        {
            workspaces.push(ws);
        }
    }

    if workspaces.len() > 1 {
        workspaces.retain(|w| w.root != ".");
    }

    if workspaces.is_empty() {
        workspaces.push(WorkspaceConfig {
            name: "default".into(),
            root: ".".into(),
            stack: "generic".into(),
            solution: None,
            golden_examples: BTreeMap::new(),
            reuse_roots: vec!["src".into()],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec![],
        });
    }

    let naming = default_naming_for_workspaces(&workspaces);

    CodeguardConfig {
        version: 1,
        mode: "ratchet".into(),
        inherit_tool_configs: "sync".into(),
        baseline: default_baseline_path(),
        workspaces,
        rules: RulesConfig::default(),
        duplicate: DuplicateConfig::default(),
        deadcode: DeadcodeConfig::default(),
        protected_paths: default_protected_paths(),
        templates: Vec::new(),
        architecture: ArchitectureConfig::default(),
        naming,
        complexity: ComplexityConfig::enabled_default(),
        constants: ConstantsConfig::enabled_default(),
    }
}

fn make_symbol_rule(
    id: &str,
    languages: &[&str],
    kinds: &[&str],
    exclude_paths: &[&str],
    pattern: &str,
    message: &str,
    reuse_hint: &str,
) -> SymbolNamingRule {
    SymbolNamingRule {
        id: id.into(),
        languages: languages.iter().map(|s| (*s).into()).collect(),
        kinds: kinds.iter().map(|s| (*s).into()).collect(),
        include_paths: vec![],
        exclude_paths: exclude_paths.iter().map(|s| (*s).into()).collect(),
        pattern: pattern.into(),
        ignore_names: vec![],
        message: message.into(),
        reuse_hint: Some(reuse_hint.into()),
        severity: Severity::Error,
    }
}

fn default_naming_for_workspaces(workspaces: &[WorkspaceConfig]) -> NamingConfig {
    let mut symbol_rules = Vec::new();
    let has_dotnet = workspaces.iter().any(|w| w.stack == "dotnet");
    let has_js_ts = workspaces
        .iter()
        .any(|w| matches!(w.stack.as_str(), "ts-vue" | "ts-react" | "js-ts"));
    let has_py = workspaces.iter().any(|w| w.stack == "python");
    let has_rust = workspaces.iter().any(|w| w.stack == "rust");

    if has_dotnet {
        let cs_excl = ["**/Migrations/**", "**/Tests/**", "**/tests/**"];
        symbol_rules.push(make_symbol_rule(
            "naming.cs.interface-i-prefix",
            &["cs"],
            &["interface"],
            &cs_excl,
            r"^I[A-Z][a-zA-Z0-9]*$",
            "C# interface must start with `I` followed by PascalCase (e.g. IOrderService).",
            "Rename interface to `I<PascalCaseName>`.",
        ));
        symbol_rules.push(make_symbol_rule(
            "naming.cs.types-pascal",
            &["cs"],
            &["class", "record", "struct", "enum"],
            &cs_excl,
            r"^[A-Z][a-zA-Z0-9_]*$",
            "C# class/record/struct/enum must use PascalCase.",
            "Rename type to PascalCase.",
        ));
    }

    if has_js_ts {
        symbol_rules.push(make_symbol_rule(
            "naming.ts.types-pascal",
            &["ts", "js", "vue"],
            &["class", "interface", "type", "enum"],
            &["**/*.d.ts", "**/*.spec.*", "**/*.test.*", "**/__tests__/**"],
            r"^[A-Z][a-zA-Z0-9_]*$",
            "TypeScript class/interface/type/enum must use PascalCase.",
            "Rename type declaration to PascalCase.",
        ));
    }

    if has_py {
        let py_excl = ["**/tests/**", "**/*_test.py"];
        symbol_rules.push(make_symbol_rule(
            "naming.py.class-pascal",
            &["py"],
            &["class"],
            &py_excl,
            r"^[A-Z][a-zA-Z0-9]*$",
            "Python class must use PascalCase (PEP 8).",
            "Rename class to PascalCase.",
        ));
        symbol_rules.push(make_symbol_rule(
            "naming.py.def-snake",
            &["py"],
            &["def"],
            &py_excl,
            r"^(_?[a-z][a-z0-9_]*|__[a-z][a-z0-9_]*__)$",
            "Python function/method must use snake_case (PEP 8).",
            "Rename function to snake_case.",
        ));
    }

    if has_rust {
        let rs_excl = ["**/tests/**"];
        symbol_rules.push(make_symbol_rule(
            "naming.rs.types-pascal",
            &["rs"],
            &["struct", "enum", "trait"],
            &rs_excl,
            r"^[A-Z][a-zA-Z0-9]*$",
            "Rust struct/enum/trait must use UpperCamelCase.",
            "Rename type to UpperCamelCase.",
        ));
        symbol_rules.push(make_symbol_rule(
            "naming.rs.fn-snake",
            &["rs"],
            &["fn"],
            &rs_excl,
            r"^_?[a-z][a-z0-9_]*$",
            "Rust function must use snake_case.",
            "Rename function to snake_case.",
        ));
    }

    NamingConfig {
        file_rules: Vec::new(),
        symbol_rules,
    }
}

fn detect_js_ts_workspace(dir: &Path, rel: &str, dir_name: &str) -> Option<WorkspaceConfig> {
    let pkg = dir.join("package.json");
    if !pkg.exists() {
        return None;
    }
    let content = fs::read_to_string(&pkg).unwrap_or_default();
    let stack = if content.contains("\"vue\"") || content.contains("\"nuxt\"") {
        "ts-vue"
    } else if content.contains("\"react\"") || content.contains("\"next\"") {
        "ts-react"
    } else {
        "js-ts"
    };

    let reuse_roots: Vec<String> = [
        "src/components",
        "src/composables",
        "src/hooks",
        "src/constants",
        "src/utils",
        "src/services",
        "src/stores",
        "src/router/paths.ts",
    ]
    .into_iter()
    .filter(|r| dir.join(r).exists())
    .map(String::from)
    .collect();

    let mut golden = BTreeMap::new();
    for (k, p) in [
        ("paths", "src/router/paths.ts"),
        ("store", "src/stores/auth.ts"),
        ("service", "src/services/authApi.ts"),
    ] {
        if dir.join(p).exists() {
            golden.insert(k.to_string(), p.to_string());
        }
    }
    for (key, subdirs, exts) in [
        (
            "view",
            &["src/views", "src/pages", "pages"][..],
            &[".vue", ".tsx", ".jsx"][..],
        ),
        (
            "component",
            &["src/components/atoms", "src/components"][..],
            &[".vue", ".tsx", ".jsx"][..],
        ),
        ("composable", &["src/composables", "src/hooks"][..], &[".ts", ".js"][..]),
        ("store", &["src/stores", "src/store"][..], &[".ts", ".js"][..]),
        ("service", &["src/services", "src/api"][..], &[".ts", ".js"][..]),
    ] {
        if !golden.contains_key(key) {
            if let Some(found) = discover_golden_file(dir, subdirs, exts, None) {
                golden.insert(key.to_string(), found);
            }
        }
    }

    let extra_checks = if content.contains("\"lint\"") {
        vec!["npm run lint".to_string()]
    } else {
        vec![]
    };

    Some(WorkspaceConfig {
        name: dir_name.to_string(),
        root: rel.to_string(),
        stack: stack.to_string(),
        solution: None,
        golden_examples: golden,
        reuse_roots,
        standards_docs: vec![],
        extra_checks,
        ignore_paths: vec![
            "dist/**".into(),
            "node_modules/**".into(),
            "storybook-static/**".into(),
            "coverage/**".into(),
            "scripts/**".into(),
        ],
    })
}

fn detect_dotnet_workspace(dir: &Path, rel: &str, dir_name: &str) -> Option<WorkspaceConfig> {
    let entries = fs::read_dir(dir).ok()?;
    let mut sln_name = None;
    let mut has_csproj = false;
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.ends_with(".sln") {
            sln_name = Some(name);
        } else if name.ends_with(".csproj") {
            has_csproj = true;
        }
    }
    if sln_name.is_none() && !has_csproj {
        return None;
    }

    let reuse_roots: Vec<String> = ["src", "Domain", "Common", "Shared"]
        .into_iter()
        .filter(|c| dir.join(c).exists())
        .map(String::from)
        .collect();
    let mut golden = BTreeMap::new();
    for (key, suffix) in [
        ("controller", "Controller.cs"),
        ("service", "Service.cs"),
        ("constants", "Codes.cs"),
    ] {
        if let Some(found) = discover_golden_file(dir, &["src", "."], &[".cs"], Some(suffix)) {
            golden.insert(key.to_string(), found);
        }
    }

    Some(WorkspaceConfig {
        name: dir_name.to_string(),
        root: rel.to_string(),
        stack: "dotnet".to_string(),
        solution: sln_name,
        golden_examples: golden,
        reuse_roots,
        standards_docs: vec![],
        extra_checks: vec![],
        ignore_paths: vec![
            "**/bin/**".into(),
            "**/obj/**".into(),
            "**/Migrations/**".into(),
        ],
    })
}

fn detect_simple_stack_workspace(dir: &Path, rel: &str, dir_name: &str) -> Option<WorkspaceConfig> {
    if dir.join("pyproject.toml").exists() || dir.join("requirements.txt").exists() {
        let mut golden = BTreeMap::new();
        if let Some(svc) = discover_golden_file(dir, &["src", "app"], &[".py"], None) {
            golden.insert("module".to_string(), svc);
        }
        return Some(WorkspaceConfig {
            name: dir_name.to_string(),
            root: rel.to_string(),
            stack: "python".to_string(),
            solution: None,
            golden_examples: golden,
            reuse_roots: vec!["src".into(), "app".into()],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec![".venv/**".into(), "**/__pycache__/**".into()],
        });
    }

    if dir.join("go.mod").exists() {
        let mut golden = BTreeMap::new();
        if let Some(svc) = discover_golden_file(dir, &["internal", "pkg"], &[".go"], None) {
            golden.insert("package".to_string(), svc);
        }
        return Some(WorkspaceConfig {
            name: dir_name.to_string(),
            root: rel.to_string(),
            stack: "go".to_string(),
            solution: None,
            golden_examples: golden,
            reuse_roots: vec!["pkg".into(), "internal".into()],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec!["vendor/**".into()],
        });
    }

    if dir.join("composer.json").exists() {
        let mut golden = BTreeMap::new();
        if let Some(ctrl) = discover_golden_file(
            dir,
            &["app/Http/Controllers"],
            &[".php"],
            Some("Controller.php"),
        ) {
            golden.insert("controller".to_string(), ctrl);
        }
        if let Some(svc) =
            discover_golden_file(dir, &["app/Services"], &[".php"], Some("Service.php"))
        {
            golden.insert("service".to_string(), svc);
        }
        return Some(WorkspaceConfig {
            name: dir_name.to_string(),
            root: rel.to_string(),
            stack: "php".to_string(),
            solution: None,
            golden_examples: golden,
            reuse_roots: vec![
                "app/Services".into(),
                "app/Enums".into(),
                "app/Repositories".into(),
            ],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec!["vendor/**".into(), "storage/**".into()],
        });
    }

    if dir.join("Cargo.toml").exists() {
        let mut golden = BTreeMap::new();
        if let Some(m) = discover_golden_file(dir, &["src", "crates"], &[".rs"], None) {
            golden.insert("module".to_string(), m);
        }
        return Some(WorkspaceConfig {
            name: dir_name.to_string(),
            root: rel.to_string(),
            stack: "rust".to_string(),
            solution: None,
            golden_examples: golden,
            reuse_roots: vec!["src".into(), "crates".into()],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec!["target/**".into()],
        });
    }

    None
}

fn detect_workspace(dir: &Path, rel: &str) -> Option<WorkspaceConfig> {
    let dir_name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("workspace");

    detect_js_ts_workspace(dir, rel, dir_name)
        .or_else(|| detect_dotnet_workspace(dir, rel, dir_name))
        .or_else(|| detect_simple_stack_workspace(dir, rel, dir_name))
}

fn is_ignored_golden_dir(name: &str) -> bool {
    matches!(
        name.to_lowercase().as_str(),
        "node_modules"
            | "bin"
            | "obj"
            | "dist"
            | "target"
            | ".git"
            | "migrations"
            | "tests"
            | "__tests__"
            | "vendor"
    )
}

fn is_ignored_golden_file(name: &str) -> bool {
    let low = name.to_lowercase();
    low.starts_with("index.")
        || low == "main.rs"
        || low == "lib.rs"
        || low == "__init__.py"
        || low.contains(".spec.")
        || low.contains(".test.")
        || low.contains(".stories.")
        || low.ends_with("tests.cs")
        || low.ends_with("_test.go")
        || low.ends_with("_test.py")
}

fn evaluate_golden_candidate(
    ws_dir: &Path,
    path: &Path,
    name: &str,
    exts: &[&str],
    required_suffix: Option<&str>,
) -> Option<(usize, String)> {
    if !exts.iter().any(|e| name.ends_with(e)) {
        return None;
    }
    if let Some(suf) = required_suffix {
        if !name.ends_with(suf) {
            return None;
        }
    }
    if is_ignored_golden_file(name) {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    let lines = text.lines().count();
    if !(12..=350).contains(&lines) {
        return None;
    }
    let rel = path
        .strip_prefix(ws_dir)
        .ok()?
        .to_string_lossy()
        .replace('\\', "/");
    Some((lines.abs_diff(80), rel))
}

fn discover_golden_file(
    ws_dir: &Path,
    subdirs: &[&str],
    exts: &[&str],
    required_suffix: Option<&str>,
) -> Option<String> {
    let mut best: Option<(usize, String)> = None;

    for sub in subdirs {
        let base = if *sub == "." {
            ws_dir.to_path_buf()
        } else {
            ws_dir.join(sub)
        };
        if !base.is_dir() {
            continue;
        }
        let mut stack = vec![(base, 0usize)];
        while let Some((curr, depth)) = stack.pop() {
            if depth > 4 {
                continue;
            }
            let Ok(entries) = fs::read_dir(&curr) else {
                continue;
            };
            let mut sorted: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            sorted.sort();
            for path in sorted {
                let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if path.is_dir() {
                    if !is_ignored_golden_dir(name) {
                        stack.push((path, depth + 1));
                    }
                    continue;
                }
                if let Some((dist, rel)) =
                    evaluate_golden_candidate(ws_dir, &path, name, exts, required_suffix)
                {
                    if best.as_ref().map(|(d, _)| dist < *d).unwrap_or(true) {
                        best = Some((dist, rel));
                    }
                }
            }
        }
        if best.is_some() {
            break;
        }
    }

    best.map(|(_, rel)| rel)
}
