use codeguard_domain::config::*;
use codeguard_domain::models::*;
use codeguard_domain::util::*;
use std::path::Path;

#[test]
fn lang_and_source_and_test_path_classification() {
    assert_eq!(lang_from_path(Path::new("a/b.ts")), "ts");
    assert_eq!(lang_from_path(Path::new("a/b.tsx")), "ts");
    assert_eq!(lang_from_path(Path::new("a/b.mts")), "ts");
    assert_eq!(lang_from_path(Path::new("a/b.js")), "js");
    assert_eq!(lang_from_path(Path::new("a/b.jsx")), "js");
    assert_eq!(lang_from_path(Path::new("a/App.vue")), "vue");
    assert_eq!(lang_from_path(Path::new("a/Order.cs")), "cs");
    assert_eq!(lang_from_path(Path::new("a/main.py")), "py");
    assert_eq!(lang_from_path(Path::new("a/main.go")), "go");
    assert_eq!(lang_from_path(Path::new("a/User.php")), "php");
    assert_eq!(lang_from_path(Path::new("a/lib.rs")), "rs");
    assert_eq!(lang_from_path(Path::new("a/App.java")), "java");
    assert_eq!(lang_from_path(Path::new("a/App.kt")), "kt");
    assert_eq!(lang_from_path(Path::new("README.md")), "other");

    assert!(is_source_file(Path::new("src/app.ts")));
    assert!(!is_source_file(Path::new("README.md")));

    assert!(is_test_path("src/Order.spec.ts"));
    assert!(is_test_path("src/Order.test.js"));
    assert!(is_test_path("src/__tests__/a.ts"));
    assert!(is_test_path("backend/tests/OrderTests.cs"));
    assert!(is_test_path("backend/OrderTest.cs"));
    assert!(is_test_path("py/order_test.py"));
    assert!(is_test_path("go/order_test.go"));
    assert!(is_test_path("rs/order_test.rs"));
    assert!(!is_test_path("src/OrderService.cs"));
}

#[test]
fn display_enums_and_config_defaults() {
    assert_eq!(Severity::Error.to_string(), "error");
    assert_eq!(Severity::Warning.to_string(), "warning");
    assert_eq!(Severity::Info.to_string(), "info");

    assert_eq!(Category::Hardcode.to_string(), "hardcode");
    assert_eq!(Category::Deadcode.to_string(), "deadcode");
    assert_eq!(Category::Duplicate.to_string(), "duplicate");
    assert_eq!(Category::Convention.to_string(), "convention");
    assert_eq!(Category::Security.to_string(), "security");
    assert_eq!(Category::Bypass.to_string(), "bypass");
    assert_eq!(Category::Build.to_string(), "build");

    // Legacy YAML without complexity/constants defaults to disabled for backward compatibility
    assert!(!ComplexityConfig::default().enabled);
    assert!(ComplexityConfig::enabled_default().enabled);
    assert!(!ConstantsConfig::default().enabled);
    assert!(ConstantsConfig::enabled_default().enabled);
    assert!(ArchitectureConfig::default().is_empty());
    assert!(NamingConfig::default().is_empty());
    assert!(RulesConfig::default().enable_anti_test_gaming);
    assert!(DuplicateConfig::default().enabled);
    assert!(DeadcodeConfig::default().enabled);
    assert!(!default_entrypoints().is_empty());
    assert!(!default_protected_paths().is_empty());
}

#[test]
fn util_helpers_glob_fingerprint_truncate_paths_case() {
    assert!(build_globset(&[]).is_none());
    let gs = build_globset(&["**/Controllers/*.cs".into(), "[invalid".into()]).unwrap();
    assert!(gs.is_match("src/Controllers/AuthController.cs"));
    assert!(!gs.is_match("src/Services/AuthService.cs"));

    let fp1 = fingerprint("r1", "a.ts", "  foo  ");
    let fp2 = fingerprint("r1", "a.ts", "foo");
    let fp3 = fingerprint("r2", "a.ts", "foo");
    assert_eq!(fp1, fp2);
    assert_ne!(fp1, fp3);
    assert_eq!(fp1.len(), 16);

    assert_eq!(truncate_str("hello", 10), "hello");
    assert_eq!(truncate_str("hello world", 5), "hello...");

    let root = Path::new("/repo");
    assert_eq!(normalize_rel_path(root, "/repo/src/a.ts"), "src/a.ts");
    assert_eq!(normalize_rel_path(root, "./src/a.ts"), "src/a.ts");
    assert_eq!(normalize_rel_path(root, "src\\a.ts"), "src/a.ts");

    assert_eq!(to_kebab_case("OrderListView"), "order-list-view");
    assert_eq!(kebab_to_pascal("order-list-view"), "OrderListView");
}
