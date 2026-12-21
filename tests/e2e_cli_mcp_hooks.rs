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
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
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
    let check_single = run_cli(
        r,
        &[
            "check",
            "--file",
            "src/services/orderService.ts",
            "--format",
            "json",
        ],
    );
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
fn e2e_mcp_server_exercises_all_11_tools_resources_and_errors() {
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

    // initialize returns server-level workflow instructions
    let init_instructions = lines[0]["result"]["instructions"].as_str().unwrap();
    assert!(init_instructions.contains("codeguard_batch"));
    assert!(init_instructions.contains("include_enclosing_symbol=true"));

    // tools/list returns 11 tools (10 original + codeguard_batch) with MCP annotations & enums
    let tools = lines[2]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 11);
    for t in tools {
        let name = t["name"].as_str().unwrap();
        let expected_ro = name != "codeguard_promote_rule";
        assert_eq!(
            t["annotations"]["readOnlyHint"].as_bool(),
            Some(expected_ro),
            "unexpected readOnlyHint for {name}"
        );
    }
    let batch_tool = tools
        .iter()
        .find(|t| t["name"] == "codeguard_batch")
        .unwrap();
    assert_eq!(
        batch_tool["inputSchema"]["properties"]["requests"]["maxItems"].as_u64(),
        Some(100)
    );
    assert!(
        batch_tool["inputSchema"]["properties"]["requests"]["items"]["properties"]["op"]["enum"]
            .as_array()
            .unwrap()
            .len()
            >= 10
    );
    // resources/read returns yaml & markdown
    assert!(
        lines[4]["result"]["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("workspaces:")
    );
    assert!(
        lines[5]["result"]["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("CodeGuard Audit Report")
    );
    // promote_rule succeeded
    assert_eq!(lines[15]["result"]["isError"], false);
    assert!(r.join(".codeguard/rules/promoted.yml").exists());
    // path traversal denied
    assert_eq!(lines[16]["result"]["isError"], true);
    assert!(
        lines[16]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Access denied")
    );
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
    Command::new("git")
        .args(["add", "src"])
        .current_dir(r)
        .output()
        .unwrap();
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
    let gen_post = run_cli(
        r,
        &[
            "hook",
            "post-edit",
            "--file",
            "src/services/orderService.ts",
        ],
    );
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

#[test]
fn e2e_p0_cli_json_formats_context_and_batch_modes() {
    let tmp = TempDir::new("p0_batch");
    let r = tmp.path();
    seed_ts_project(r);
    let init = run_cli(r, &["init"]);
    assert!(init.status.success());

    // 1. CLI --format json across outline, read, refs, reuse, context (json + md)
    let outline_json = run_cli(
        r,
        &[
            "outline",
            "src/services/orderService.ts",
            "--format",
            "json",
        ],
    );
    assert!(outline_json.status.success());
    let v_out: Value = serde_json::from_slice(&outline_json.stdout).unwrap();
    assert_eq!(v_out["file"], "src/services/orderService.ts");
    assert!(v_out["total_symbols"].as_u64().unwrap() >= 1);
    assert!(
        v_out["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == "checkOrder")
    );

    let read_json = run_cli(
        r,
        &[
            "read",
            "src/services/orderService.ts",
            "checkOrder",
            "--format",
            "json",
        ],
    );
    assert!(read_json.status.success());
    let v_read: Value = serde_json::from_slice(&read_json.stdout).unwrap();
    assert_eq!(v_read["found"], true);
    assert!(
        v_read["slices"][0]["code"]
            .as_str()
            .unwrap()
            .contains("export function checkOrder")
    );

    let refs_json = run_cli(r, &["refs", "checkOrder", "--format", "json"]);
    assert!(refs_json.status.success());
    let v_refs: Value = serde_json::from_slice(&refs_json.stdout).unwrap();
    assert_eq!(v_refs["symbol"], "checkOrder");
    assert!(v_refs["total_hits"].as_u64().unwrap() >= 1);
    assert!(
        v_refs["hits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["file"].as_str().unwrap().contains("OrdersView.vue"))
    );

    let reuse_json = run_cli(r, &["reuse", "checkOrder", "--format", "json"]);
    assert!(reuse_json.status.success());
    let v_reuse: Value = serde_json::from_slice(&reuse_json.stdout).unwrap();
    assert_eq!(v_reuse["query"], "checkOrder");
    assert!(
        v_reuse["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["name"] == "checkOrder")
    );

    let ctx_json = run_cli(r, &["context", "src/views/OrdersView.vue"]);
    assert!(ctx_json.status.success());
    let v_ctx: Value = serde_json::from_slice(&ctx_json.stdout).unwrap();
    assert_eq!(v_ctx["target"], "src/views/OrdersView.vue");
    assert!(v_ctx.get("active_rules").is_some());

    let ctx_md = run_cli(
        r,
        &["context", "src/views/OrdersView.vue", "--format", "md"],
    );
    assert!(ctx_md.status.success());
    assert!(
        String::from_utf8_lossy(&ctx_md.stdout)
            .contains("# CodeGuard Context: `src/views/OrdersView.vue`")
    );

    // 2. `codeguard batch --stdin` JSONL streaming with malformed line + path traversal isolation
    let jsonl_payload = [
        r#"{"id":1,"op":"outline","args":{"file_path":"src/services/orderService.ts"}}"#,
        r#"{"id":2,"op":"read_symbol","args":{"file_path":"src/services/orderService.ts","symbol_name":"checkOrder"}}"#,
        "not valid json",
        r#"{"id":4,"op":"outline","args":{"file_path":"/etc/hosts"}}"#,
        r#"{"id":5,"op":"references","args":{"symbol_name":"checkOrder"}}"#,
        r#"{"id":6,"op":"context","args":{"target_path":"src/views/OrdersView.vue"}}"#,
    ]
    .join("\n")
        + "\n";

    let batch_out = run_with_stdin(r, &["batch", "--stdin"], &jsonl_payload);
    assert!(batch_out.status.success());
    let lines: Vec<Value> = String::from_utf8_lossy(&batch_out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 6);
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[0]["ok"], true);
    assert_eq!(lines[1]["id"], 2);
    assert_eq!(lines[1]["ok"], true);
    assert_eq!(lines[2]["ok"], false);
    assert!(
        lines[2]["error"]
            .as_str()
            .unwrap()
            .contains("Invalid JSON request")
    );
    assert_eq!(lines[3]["id"], 4);
    assert_eq!(lines[3]["ok"], false);
    assert!(
        lines[3]["error"]
            .as_str()
            .unwrap()
            .contains("Access denied")
    );
    assert_eq!(lines[4]["id"], 5);
    assert_eq!(lines[4]["ok"], true);
    assert!(lines[4]["result"]["total_hits"].as_u64().unwrap() >= 1);
    assert_eq!(lines[5]["id"], 6);
    assert_eq!(lines[5]["ok"], true);

    // 3. `codeguard batch --file <array.json>` JSON array auto-detection + `--jsonl` override
    let arr_path = r.join("queries.json");
    fs::write(
        &arr_path,
        r#"[
            {"id":"a","op":"reuse","args":{"query":"Order"}},
            {"id":"b","op":"check_file","args":{"file_path":"src/services/orderService.ts"}}
        ]"#,
    )
    .unwrap();
    let arr_out = run_cli(r, &["batch", "--file", arr_path.to_str().unwrap()]);
    assert!(arr_out.status.success());
    let arr_val: Value = serde_json::from_slice(&arr_out.stdout).unwrap();
    let arr_items = arr_val.as_array().unwrap();
    assert_eq!(arr_items.len(), 2);
    assert_eq!(arr_items[0]["id"], "a");
    assert_eq!(arr_items[0]["ok"], true);
    assert_eq!(arr_items[1]["id"], "b");
    assert_eq!(arr_items[1]["ok"], true);

    let arr_jsonl_out = run_cli(
        r,
        &["batch", "--file", arr_path.to_str().unwrap(), "--jsonl"],
    );
    assert!(arr_jsonl_out.status.success());
    let arr_jsonl_lines: Vec<Value> = String::from_utf8_lossy(&arr_jsonl_out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(arr_jsonl_lines.len(), 2);

    // 4. `--fail-fast` stops on first failure and exits with code 1
    let ff_payload = [
        r#"{"id":1,"op":"outline","args":{"file_path":"src/services/orderService.ts"}}"#,
        r#"{"id":2,"op":"unknown_op","args":{}}"#,
        r#"{"id":3,"op":"refs","args":{"symbol_name":"checkOrder"}}"#,
    ]
    .join("\n")
        + "\n";
    let ff_out = run_with_stdin(r, &["batch", "--fail-fast"], &ff_payload);
    assert_eq!(ff_out.status.code(), Some(1));
    let ff_lines: Vec<Value> = String::from_utf8_lossy(&ff_out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(ff_lines.len(), 2);
    assert_eq!(ff_lines[0]["ok"], true);
    assert_eq!(ff_lines[1]["ok"], false);
}

#[test]
fn e2e_p1_mcp_batch_enclosing_refs_and_context_dedup() {
    let tmp = TempDir::new("p1_mcp");
    let r = tmp.path();
    seed_ts_project(r);
    run_cli(r, &["init", "--antigravity"]);

    // 1. CLI refs --enclosing --format json & context --sections
    let refs_encl = run_cli(
        r,
        &["refs", "OrderStatus", "--enclosing", "--format", "json"],
    );
    assert!(refs_encl.status.success());
    let v_refs: Value = serde_json::from_slice(&refs_encl.stdout).unwrap();
    assert!(
        v_refs["hits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["enclosing_symbol"].as_str() == Some("checkOrder"))
    );

    let ctx_sec = run_cli(
        r,
        &[
            "context",
            "src/views/OrdersView.vue",
            "--sections",
            "reuse,boundaries",
        ],
    );
    assert!(ctx_sec.status.success());
    let v_sec: Value = serde_json::from_slice(&ctx_sec.stdout).unwrap();
    assert!(v_sec.get("related_reusable_symbols").is_some());
    assert!(v_sec.get("architecture_boundaries").is_some());
    assert!(v_sec.get("active_rules").is_none());

    // Snapshot baseline so we can verify codeguard_audit_debt default JSON vs include_baseline vs md
    let base_out = run_cli(r, &["baseline"]);
    assert!(base_out.status.success());

    // 2. MCP session: codeguard_references(include_enclosing_symbol=true),
    //    codeguard_context deduplication across 2 calls, codeguard_batch, and codeguard_audit_debt defaults
    let requests = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"codeguard_references","arguments":{"symbol_name":"OrderStatus","include_enclosing_symbol":true}}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"codeguard_context","arguments":{"target_path":"src/services/orderService.ts"}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"codeguard_context","arguments":{"target_path":"src/constants/status.ts"}}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"codeguard_batch","arguments":{"requests":[{"id":10,"op":"outline","args":{"file_path":"src/services/orderService.ts"}},{"id":11,"op":"references","args":{"symbol_name":"OrderStatus","include_enclosing_symbol":true}},{"id":12,"args":{}},{"id":13,"op":"outline","args":{"file_path":"/etc/hosts"}}]}}}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"codeguard_audit_debt","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"codeguard_audit_debt","arguments":{"include_baseline":true}}}"#,
        r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"codeguard_audit_debt","arguments":{"format":"md"}}}"#,
    ]
    .join("\n")
        + "\n";

    let out = run_with_stdin(r, &["serve"], &requests);
    assert!(out.status.success());
    let lines: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 8);

    // Enclosing symbol included in markdown
    let refs_md = lines[1]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(refs_md.contains("(in `checkOrder`)"), "got: {refs_md}");

    // 1st context call sends full active_rules; 2nd call deduplicates unchanged workspace sections (minified JSON)
    let ctx1_text = lines[2]["result"]["content"][0]["text"].as_str().unwrap();
    let ctx2_text = lines[3]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!ctx1_text.contains('\n'), "context JSON should be minified");
    assert!(!ctx2_text.contains('\n'), "context JSON should be minified");
    let ctx1: Value = serde_json::from_str(ctx1_text).unwrap();
    let ctx2: Value = serde_json::from_str(ctx2_text).unwrap();
    assert!(ctx1["active_rules"].is_array());
    assert_eq!(ctx2["active_rules"]["unchanged_in_session"], true);

    // codeguard_batch returns minified JSON with 2 succeeded + 2 isolated failures
    let batch_text = lines[4]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!batch_text.contains('\n'), "batch JSON should be minified");
    let batch_res: Value = serde_json::from_str(batch_text).unwrap();
    assert_eq!(batch_res["total"], 4);
    assert_eq!(batch_res["succeeded"], 2);
    assert_eq!(batch_res["failed"], 2);
    assert_eq!(batch_res["results"][0]["ok"], true);
    assert!(
        batch_res["results"][1]["result"]["hits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["enclosing_symbol"].as_str() == Some("checkOrder"))
    );
    assert_eq!(batch_res["results"][2]["ok"], false);
    assert!(
        batch_res["results"][2]["error"]
            .as_str()
            .unwrap()
            .contains("Invalid batch request item")
    );
    assert_eq!(batch_res["results"][3]["ok"], false);

    // codeguard_audit_debt({}) defaults to compact minified JSON (NEW only -> 0 actionable when baselined)
    let audit_default_text = lines[5]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !audit_default_text.contains('\n'),
        "audit_debt default JSON should be minified"
    );
    let audit_default: Value = serde_json::from_str(audit_default_text).unwrap();
    assert_eq!(audit_default["new_issues"], 0);
    assert!(
        audit_default["actionable_issues"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // codeguard_audit_debt({include_baseline: true}) includes baselined debt in minified JSON
    let audit_base_text = lines[6]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!audit_base_text.contains('\n'));
    let audit_base: Value = serde_json::from_str(audit_base_text).unwrap();
    assert!(
        audit_base["baseline_issues"].as_u64().unwrap_or(0) > 0,
        "expected baselined issues in fixture"
    );
    let items = audit_base["actionable_issues"].as_array().unwrap();
    assert!(!items.is_empty());
    assert_eq!(items[0]["in_baseline"], true);

    // CLI parity: `codeguard audit --format json --include-baseline` returns minified JSON with baselined items
    let cli_audit = run_cli(r, &["audit", "--format", "json", "--include-baseline"]);
    assert!(cli_audit.status.success());
    let cli_audit_txt = String::from_utf8_lossy(&cli_audit.stdout);
    let cli_audit_trimmed = cli_audit_txt.trim();
    assert!(!cli_audit_trimmed.contains('\n'));
    let cli_audit_val: Value = serde_json::from_str(cli_audit_trimmed).unwrap();
    assert_eq!(cli_audit_val["actionable_issues"][0]["in_baseline"], true);

    // codeguard_audit_debt({format: "md"}) returns human Markdown report
    let audit_md = lines[7]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(audit_md.contains("# CodeGuard Audit Report"));
}

#[test]
fn e2e_p2_post_command_hook_catches_script_refactor_and_skips_readonly() {
    let tmp = TempDir::new("p2_post_cmd");
    let r = tmp.path();
    seed_ts_project(r);
    run_cli(r, &["init", "--antigravity"]);

    // Verify generated adapters wire post-command for Antigravity, Claude Code & Cursor
    let agy_hooks = fs::read_to_string(r.join(".agents/plugins/codeguard/hooks.json")).unwrap();
    assert!(agy_hooks.contains("run_command"));
    assert!(agy_hooks.contains("hook post-command"));
    let claude_hooks = fs::read_to_string(r.join(".codeguard/adapters/claude-hooks.json")).unwrap();
    assert!(claude_hooks.contains("\"Bash\""));
    assert!(claude_hooks.contains("hook post-command"));
    let cursor_hooks = fs::read_to_string(r.join(".codeguard/adapters/cursor-hooks.json")).unwrap();
    assert!(cursor_hooks.contains("afterShellExecution"));
    assert!(cursor_hooks.contains("hook post-command"));

    // Simulate a bulk refactor script writing a blocking violation into orderService.ts
    fs::write(
        r.join("src/services/orderService.ts"),
        "export function checkOrder(status: string) {\n  // eslint-disable-next-line\n  return status;\n}\n",
    )
    .unwrap();

    // 1. Read-only command in Antigravity -> instant no-op `{}`
    let agy_ro = format!(
        r#"{{"hookEventName":"PostToolUse","cwd":"{}","toolCall":{{"name":"run_command","args":{{"CommandLine":"git status"}}}}}}"#,
        r.display()
    );
    let out_ro = run_with_stdin(r, &["hook", "post-command"], &agy_ro);
    assert!(out_ro.status.success());
    assert_eq!(String::from_utf8_lossy(&out_ro.stdout).trim(), "{}");

    // 2. Failed command in Antigravity -> preserves original command error (`{}`)
    let agy_err = format!(
        r#"{{"hookEventName":"PostToolUse","cwd":"{}","error":"exit status 1","toolCall":{{"name":"run_command","args":{{"CommandLine":"python3 refactor.py"}}}}}}"#,
        r.display()
    );
    let out_err = run_with_stdin(r, &["hook", "post-command"], &agy_err);
    assert!(out_err.status.success());
    assert_eq!(String::from_utf8_lossy(&out_err.stdout).trim(), "{}");

    // 3. Mutating script command -> catches violation and reports via overwriteResult
    let agy_mut = format!(
        r#"{{"hookEventName":"PostToolUse","cwd":"{}","toolCall":{{"name":"run_command","args":{{"CommandLine":"python3 refactor.py"}}}}}}"#,
        r.display()
    );
    let out_mut = run_with_stdin(r, &["hook", "post-command"], &agy_mut);
    assert!(out_mut.status.success());
    let v_mut: Value = serde_json::from_slice(&out_mut.stdout).unwrap();
    let notice = v_mut["overwriteResult"].as_str().unwrap();
    assert!(notice.contains("orderService.ts"));
    assert!(notice.contains("builtin.anti-lint-bypass"));

    // 4. Bypass vectors (`ls && ...`, `ls & ...`, multiline `\n`, `echo | python3 -`,
    //    `cat a.ts | sort -o a.ts`, `find -exec`, `env`, `npm run codegen`)
    //    must ALL be treated as potentially mutating and trigger post-command check!
    for bypass_cmd in [
        "ls && python3 refactor.py",
        "ls & python3 refactor.py",
        "ls\\npython3 refactor.py",
        "echo hi | python3 -",
        "cat a.ts | sort -o a.ts",
        "find src -exec python3 fix.py {} +",
        "env FOO=1 python3 refactor.py",
        "npm run codegen",
    ] {
        let payload = format!(
            r#"{{"hookEventName":"PostToolUse","cwd":"{}","toolCall":{{"name":"run_command","args":{{"CommandLine":"{}"}}}}}}"#,
            r.display(),
            bypass_cmd
        );
        let out_b = run_with_stdin(r, &["hook", "post-command"], &payload);
        let v_b: Value = serde_json::from_slice(&out_b.stdout).unwrap();
        assert!(
            v_b["overwriteResult"]
                .as_str()
                .unwrap_or("")
                .contains("orderService.ts"),
            "bypass command `{bypass_cmd}` must not skip post-command check"
        );
    }

    // Safe read-only / build commands stay fast no-ops (never clobber compiler/tool stdout)
    for safe_cmd in [
        "git status | head -n 5",
        "cargo build",
        "git add src/services/orderService.ts",
        "docker ps",
    ] {
        let payload = format!(
            r#"{{"hookEventName":"PostToolUse","cwd":"{}","toolCall":{{"name":"run_command","args":{{"CommandLine":"{}"}}}}}}"#,
            r.display(),
            safe_cmd
        );
        let out_safe = run_with_stdin(r, &["hook", "post-command"], &payload);
        assert_eq!(
            String::from_utf8_lossy(&out_safe.stdout).trim(),
            "{}",
            "safe command `{safe_cmd}` must not clobber stdout"
        );
    }

    // 5. Generic client exits code 2 on blocking post-command, then 0 after baseline
    let gen_fail = run_cli(r, &["hook", "post-command"]);
    assert_eq!(gen_fail.status.code(), Some(2));

    run_cli(r, &["baseline"]);
    let gen_pass = run_cli(r, &["hook", "post-command"]);
    assert!(gen_pass.status.success());
    let agy_pass = run_with_stdin(r, &["hook", "post-command"], &agy_mut);
    assert_eq!(String::from_utf8_lossy(&agy_pass.stdout).trim(), "{}");
}
