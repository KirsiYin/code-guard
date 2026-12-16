use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "codeguard_e2e_{}_{}_{}",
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
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_codeguard")
}

fn run_cli(root: &PathBuf, args: &[&str]) -> std::process::Output {
    Command::new(bin())
        .arg("--root")
        .arg(root)
        .args(args)
        .output()
        .expect("failed to run codeguard binary")
}

fn run_with_stdin(root: &PathBuf, args: &[&str], stdin_payload: &str) -> std::process::Output {
    let mut child = Command::new(bin())
        .arg("--root")
        .arg(root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn codeguard");
    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(stdin_payload.as_bytes()).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn seed_ts_project(r: &Path) {
    fs::create_dir_all(r.join("src/constants")).unwrap();
    fs::create_dir_all(r.join("src/services")).unwrap();
    fs::create_dir_all(r.join("src/views")).unwrap();

    fs::write(
        r.join("package.json"),
        r#"{"name":"e2e-app","dependencies":{"vue":"^3.4.0"}}"#,
    )
    .unwrap();
    fs::write(
        r.join("src/constants/status.ts"),
        "export const OrderStatus = {\n  APPROVED: 'APPROVED',\n  DRAFT: 'DRAFT',\n} as const;\n",
    )
    .unwrap();
    fs::write(
        r.join("src/services/orderService.ts"),
        r#"import { OrderStatus } from '../constants/status';
export function checkOrder(status: string, a: number, b: number, c: number) {
  if (status === 'APPROVED') {
    if (a > 0 && b > 0) {
      return OrderStatus.APPROVED;
    }
  }
  return OrderStatus.DRAFT;
}
"#,
    )
    .unwrap();
    fs::write(
        r.join("src/views/OrdersView.vue"),
        "<template><div>{{ res }}</div></template>\n<script setup lang=\"ts\">\nimport { checkOrder } from '../services/orderService';\nconst res = checkOrder('APPROVED', 1, 2, 3);\n</script>\n",
    )
    .unwrap();
}

#[test]
fn e2e_cli_commands_cover_full_workflow() {
    let tmp = TempDir::new("cli");
    let r = tmp.path();
    seed_ts_project(r);

    // init
    let out = run_cli(r, &["init", "--antigravity", "--with-git-hook"]);
    assert!(out.status.success(), "init failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(r.join(".codeguard.yml").exists());
    assert!(r.join(".agents/plugins/codeguard/plugin.json").exists());

    // audit md & json
    let audit_md = run_cli(r, &["audit", "--format", "md"]);
    assert!(String::from_utf8_lossy(&audit_md.stdout).contains("# CodeGuard Audit Report"));
    let audit_json = run_cli(r, &["audit", "--format", "json"]);
    let v: Value = serde_json::from_slice(&audit_json.stdout).unwrap();
    assert!(v.get("total_issues").is_some());

    // baseline -> check must pass
    let base = run_cli(r, &["baseline"]);
    assert!(base.status.success());
    let check_md = run_cli(r, &["check", "--format", "md"]);
    assert!(check_md.status.success());
    let check_single = run_cli(r, &["check", "--file", "src/services/orderService.ts", "--format", "json"]);
    assert!(check_single.status.success());

    // reuse, outline, read, refs, complexity, constants
    let reuse = run_cli(r, &["reuse", "checkOrder"]);
    assert!(reuse.status.success());
    assert!(String::from_utf8_lossy(&reuse.stdout).contains("checkOrder"));

    let outline = run_cli(r, &["outline", "src/services/orderService.ts"]);
    assert!(outline.status.success());
    assert!(String::from_utf8_lossy(&outline.stdout).contains("checkOrder"));

    let read_sym = run_cli(r, &["read", "src/services/orderService.ts", "checkOrder"]);
    assert!(read_sym.status.success());
    assert!(String::from_utf8_lossy(&read_sym.stdout).contains("export function checkOrder"));

    let refs = run_cli(r, &["refs", "checkOrder"]);
    assert!(refs.status.success());
    assert!(String::from_utf8_lossy(&refs.stdout).contains("OrdersView.vue"));

    let cc_md = run_cli(r, &["complexity", "--min-cc", "1", "--format", "md"]);
    assert!(cc_md.status.success());
    let cc_json = run_cli(r, &["complexity", "--min-cc", "1", "--format", "json"]);
    assert!(cc_json.status.success());

    let const_md = run_cli(r, &["constants", "--format", "md"]);
    assert!(const_md.status.success());
    let const_json = run_cli(r, &["constants", "--format", "json"]);
    assert!(const_json.status.success());
    assert!(String::from_utf8_lossy(&const_json.stdout).contains("OrderStatus.APPROVED"));
}

#[test]
fn e2e_mcp_server_exercises_all_10_tools_resources_and_errors() {
    let tmp = TempDir::new("mcp");
    let r = tmp.path();
    seed_ts_project(r);
    run_cli(r, &["init", "--antigravity"]);

    let requests = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"resources/list"}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"codeguard://config"}}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"codeguard://summary"}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"codeguard_outline","arguments":{"file_path":"src/services/orderService.ts"}}}"#,
        r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"codeguard_read_symbol","arguments":{"file_path":"src/services/orderService.ts","symbol_name":"checkOrder"}}}"#,
        r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"codeguard_references","arguments":{"symbol_name":"checkOrder"}}}"#,
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"codeguard_context","arguments":{"target_path":"src/views/OrdersView.vue"}}}"#,
        r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"codeguard_find_reuse","arguments":{"query":"Order"}}}"#,
        r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"codeguard_check_file","arguments":{"file_path":"src/services/orderService.ts"}}}"#,
        r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"codeguard_final_verify","arguments":{"scope":"all","deep":false}}}"#,
        r#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"codeguard_audit_debt","arguments":{"format":"json"}}}"#,
        r#"{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"codeguard_complexity","arguments":{"min_cc":1}}}"#,
        r#"{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"codeguard_promote_rule","arguments":{"id":"custom.no-draft","pattern":"DRAFT","message":"No raw DRAFT","languages":["ts"],"severity":"warning"}}}"#,
        r#"{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"codeguard_outline","arguments":{"file_path":"/etc/hosts"}}}"#,
        r#"{"jsonrpc":"2.0","id":18,"method":"unknown/method"}"#,
        "not valid json",
    ]
    .join("\n")
        + "\n";

    let out = run_with_stdin(r, &["serve"], &requests);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 19);

    // tools/list returns 10 tools
    assert_eq!(lines[2]["result"]["tools"].as_array().unwrap().len(), 10);
    // resources/read returns yaml & markdown
    assert!(lines[4]["result"]["contents"][0]["text"].as_str().unwrap().contains("workspaces:"));
    assert!(lines[5]["result"]["contents"][0]["text"].as_str().unwrap().contains("CodeGuard Audit Report"));
    // promote_rule succeeded
    assert_eq!(lines[15]["result"]["isError"], false);
    assert!(r.join(".codeguard/rules/promoted.yml").exists());
    // path traversal denied
    assert_eq!(lines[16]["result"]["isError"], true);
    assert!(lines[16]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Access denied"));
    // unknown method -> RPC error -32603, invalid json -> -32700
    assert_eq!(lines[17]["error"]["code"], -32603);
    assert_eq!(lines[18]["error"]["code"], -32700);
}

#[test]
fn e2e_hooks_antigravity_and_generic_clients() {
    let tmp = TempDir::new("hooks");
    let r = tmp.path();
    seed_ts_project(r);
    run_cli(r, &["init", "--antigravity"]);

    // 1. Antigravity PreToolUse blocks protected path
    let agy_pre = format!(
        r#"{{"hookEventName":"PreToolUse","cwd":"{}","toolCall":{{"args":{{"Path":".codeguard.yml"}}}}}}"#,
        r.display()
    );
    let out = run_with_stdin(r, &["hook", "pre-edit"], &agy_pre);
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["decision"], "deny");

    // 2. Antigravity PostToolUse runs fast single-file checks (no full-workspace ConstantIndex scan):
    //    catches single-file `ast.magic-domain-literal`, while cross-file `ast.known-constant-literal`
    //    is deferred to `stop` / `pre-commit` / MCP `codeguard_check_file`.
    fs::write(
        r.join("src/services/orderService.ts"),
        r#"import { OrderStatus } from '../constants/status';
export function checkOrder(status: string, a: number, b: number, c: number) {
  if (status === 'APPROVED') {
    if (a > 0 && b > 0) {
      return OrderStatus.APPROVED;
    }
  }
  switch (status) {
    case 'MANUAL_HOLD':
      return OrderStatus.DRAFT;
    default:
      return OrderStatus.DRAFT;
  }
}
"#,
    )
    .unwrap();
    let agy_post = format!(
        r#"{{"hookEventName":"PostToolUse","cwd":"{}","toolCall":{{"args":{{"Path":"src/services/orderService.ts"}}}}}}"#,
        r.display()
    );
    let out2 = run_with_stdin(r, &["hook", "post-edit"], &agy_post);
    assert!(out2.status.success());
    let v2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    let post_msg = v2["overwriteResult"].as_str().unwrap();
    assert!(post_msg.contains("ast.magic-domain-literal"));
    assert!(
        !post_msg.contains("ast.known-constant-literal"),
        "post-edit fast path must skip full-workspace ConstantIndex scan"
    );

    // 3. Antigravity Stop hook requests continuation when blocking issues exist (including cross-file constants),
    //    and yields `{}` when continuationActive=true
    Command::new("git").args(["add", "src"]).current_dir(r).output().unwrap();
    let agy_stop = format!(
        r#"{{"hookEventName":"Stop","cwd":"{}","terminationReason":"NO_TOOL_CALL","continuationActive":false}}"#,
        r.display()
    );
    let out3 = run_with_stdin(r, &["hook", "stop"], &agy_stop);
    let v3: Value = serde_json::from_slice(&out3.stdout).unwrap();
    assert_eq!(v3["decision"], "continue");
    assert!(
        v3["reason"]
            .as_str()
            .unwrap()
            .contains("ast.known-constant-literal"),
        "stop hook must still enforce cross-file ast.known-constant-literal"
    );

    let agy_stop_cont = format!(
        r#"{{"hookEventName":"Stop","cwd":"{}","terminationReason":"NO_TOOL_CALL","continuationActive":true}}"#,
        r.display()
    );
    let out4 = run_with_stdin(r, &["hook", "stop"], &agy_stop_cont);
    assert_eq!(String::from_utf8_lossy(&out4.stdout).trim(), "{}");

    // 4. Generic client exits code 2 on blocking post-edit, pre-edit, and pre-commit
    let gen_post = run_cli(r, &["hook", "post-edit", "--file", "src/services/orderService.ts"]);
    assert_eq!(gen_post.status.code(), Some(2));

    let gen_pre_block = run_cli(r, &["hook", "pre-edit", "--file", ".codeguard.yml"]);
    assert_eq!(gen_pre_block.status.code(), Some(2));

    let gen_pre_ok = run_cli(r, &["hook", "pre-edit", "--file", "README.md"]);
    assert!(gen_pre_ok.status.success());

    let gen_precommit_fail = run_cli(r, &["hook", "pre-commit"]);
    assert_eq!(gen_precommit_fail.status.code(), Some(2));

    // After baseline, Antigravity post-edit & stop + Generic pre-commit all pass cleanly
    run_cli(r, &["baseline"]);
    let agy_post_clean = run_with_stdin(r, &["hook", "post-edit"], &agy_post);
    assert_eq!(String::from_utf8_lossy(&agy_post_clean.stdout).trim(), "{}");
    let agy_stop_clean = run_with_stdin(r, &["hook", "stop"], &agy_stop);
    assert_eq!(String::from_utf8_lossy(&agy_stop_clean.stdout).trim(), "{}");
    let gen_precommit_ok = run_cli(r, &["hook", "pre-commit"]);
    assert!(gen_precommit_ok.status.success());

    // Non-source file in Antigravity post-edit returns `{}`
    let agy_post_md = format!(
        r#"{{"hookEventName":"PostToolUse","cwd":"{}","toolCall":{{"args":{{"Path":"README.md"}}}}}}"#,
        r.display()
    );
    let out_md = run_with_stdin(r, &["hook", "post-edit"], &agy_post_md);
    assert_eq!(String::from_utf8_lossy(&out_md.stdout).trim(), "{}");

    // 5. Unknown hook event exits code 2
    let unknown = run_cli(r, &["hook", "weird-event"]);
    assert_eq!(unknown.status.code(), Some(2));
}
