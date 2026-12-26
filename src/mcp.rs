//! Zero-dependency JSON-RPC 2.0 MCP stdio server (`driftwatch mcp`).
//!
//! Exposes `driftwatch_doctor`, `driftwatch_scan`, `driftwatch_fix`, and
//! `driftwatch_matrix` so AI coding agents can invoke Driftwatch directly over
//! Model Context Protocol (MCP) stdio transport.

use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use anyhow::Result;
use serde_json::{json, Value};

use crate::checks::{self, DoctorOptions};
use crate::db::overlay::ExternalDb;
use crate::fixer;
use crate::reporter;
use crate::scanner::{self, ScanOptions};

/// Run the MCP stdio server until EOF on stdin.
pub fn run_stdio_server() -> Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = handle_request(trimmed) {
            writeln!(stdout, "{resp}")?;
            stdout.flush()?;
        }
    }

    Ok(())
}

/// Handle a single JSON-RPC 2.0 request line, returning `None` for notifications.
pub fn handle_request(line: &str) -> Option<String> {
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(error_response(
                Value::Null,
                -32700,
                &format!("Parse error: {e}"),
            ));
        }
    };

    let id = req.get("id").cloned();
    let Some(method) = req.get("method").and_then(|m| m.as_str()) else {
        return id.map(|req_id| error_response(req_id, -32600, "Invalid Request: missing method"));
    };

    // Notifications (no `id`) do not receive a response.
    let req_id = id?;

    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    let response = match method {
        "initialize" => ok_response(
            req_id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "driftwatch",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
        "ping" => ok_response(req_id, json!({})),
        "tools/list" => ok_response(req_id, json!({ "tools": tool_definitions() })),
        "tools/call" => handle_tool_call(req_id, &params),
        _ => error_response(req_id, -32601, &format!("Method not found: {method}")),
    };

    Some(response)
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "driftwatch_doctor",
            "description": "Run full Stellar-native diagnostics on a workspace: SDK drift, CVEs, Cargo.lock duplicate-SDK culprits, OpenZeppelin skew, stellar-cli/CI/rust-toolchain alignment, release profile hygiene, and JS/TS frontend SDKs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Workspace root path (defaults to '.')" },
                    "no_cli_check": { "type": "boolean", "description": "Skip local stellar-cli version check" },
                    "db_path": { "type": "string", "description": "Optional external JSON database overlay path" }
                }
            }
        },
        {
            "name": "driftwatch_scan",
            "description": "Scan Cargo.toml and Cargo.lock files for outdated, EOL, or CVE-affected Stellar/Soroban SDK crates.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Workspace root path (defaults to '.')" },
                    "db_path": { "type": "string", "description": "Optional external JSON database overlay path" }
                }
            }
        },
        {
            "name": "driftwatch_fix",
            "description": "Apply safe patch-level SDK upgrades and/or Soroban [profile.release] security hygiene fixes in place.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Workspace root path (defaults to '.')" },
                    "hygiene": { "type": "boolean", "description": "Apply [profile.release] hygiene fixes" },
                    "all": { "type": "boolean", "description": "Apply both SDK patch upgrades and hygiene fixes" },
                    "dry_run": { "type": "boolean", "description": "Preview changes without writing files" }
                }
            }
        },
        {
            "name": "driftwatch_matrix",
            "description": "Return the built-in Stellar/Soroban SDK version matrix, protocol codenames, and tracked CVEs.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }
    ])
}

fn handle_tool_call(req_id: Value, params: &Value) -> String {
    let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
        return error_response(req_id, -32602, "Invalid params: missing tool name");
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let result = match name {
        "driftwatch_doctor" => call_doctor(&args),
        "driftwatch_scan" => call_scan(&args),
        "driftwatch_fix" => call_fix(&args),
        "driftwatch_matrix" => call_matrix(),
        _ => return error_response(req_id, -32602, &format!("Unknown tool: {name}")),
    };

    match result {
        Ok(text) => ok_response(
            req_id,
            json!({
                "content": [{ "type": "text", "text": text }],
                "isError": false
            }),
        ),
        Err(e) => ok_response(
            req_id,
            json!({
                "content": [{ "type": "text", "text": e.to_string() }],
                "isError": true
            }),
        ),
    }
}

fn call_doctor(args: &Value) -> Result<String> {
    let path = PathBuf::from(args.get("path").and_then(|v| v.as_str()).unwrap_or("."));
    let no_cli_check = args
        .get("no_cli_check")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let db_path = args
        .get("db_path")
        .and_then(|v| v.as_str())
        .map(PathBuf::from);

    let report = checks::run_doctor(
        &path,
        &DoctorOptions {
            check_local_cli: !no_cli_check,
            db_path,
            ..Default::default()
        },
    )?;
    Ok(reporter::doctor_to_json_string(&report))
}

fn call_scan(args: &Value) -> Result<String> {
    let path = PathBuf::from(args.get("path").and_then(|v| v.as_str()).unwrap_or("."));
    let db_path = args
        .get("db_path")
        .and_then(|v| v.as_str())
        .map(PathBuf::from);

    let findings = scanner::scan_with_options(
        &path,
        &ScanOptions {
            db_path,
            ..Default::default()
        },
    )?;
    Ok(reporter::to_json_string(&findings))
}

fn call_fix(args: &Value) -> Result<String> {
    let path = PathBuf::from(args.get("path").and_then(|v| v.as_str()).unwrap_or("."));
    let hygiene = args
        .get("hygiene")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let all = args.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
    let dry_run = args
        .get("dry_run")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let apply_sdk = !hygiene || all;
    let apply_hygiene = hygiene || all;

    let sdk_summary = if apply_sdk {
        let findings = scanner::scan(&path)?;
        Some(fixer::apply_fixes_quiet(&findings, dry_run)?)
    } else {
        None
    };

    let hygiene_summary = if apply_hygiene {
        let diags = checks::profile::check_workspace_profiles(&path, &[])?;
        Some(fixer::apply_profile_hygiene_fixes_quiet(&diags, dry_run)?)
    } else {
        None
    };

    Ok(serde_json::to_string_pretty(&json!({
        "dry_run": dry_run,
        "sdk_fix": sdk_summary,
        "hygiene_fix": hygiene_summary,
    }))?)
}

fn call_matrix() -> Result<String> {
    Ok(serde_json::to_string_pretty(&ExternalDb::builtin())?)
}

fn ok_response(id: Value, result: Value) -> String {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    }))
    .expect("JSON-RPC serialization cannot fail")
}

fn error_response(id: Value, code: i32, message: &str) -> String {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    }))
    .expect("JSON-RPC serialization cannot fail")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_initialize_and_notifications() {
        let init = handle_request(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
            .unwrap();
        let val: Value = serde_json::from_str(&init).unwrap();
        assert_eq!(val["id"], 1);
        assert_eq!(val["result"]["serverInfo"]["name"], "driftwatch");

        assert!(
            handle_request(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).is_none()
        );
    }

    #[test]
    fn test_tools_list_and_matrix_call() {
        let list = handle_request(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#).unwrap();
        let val: Value = serde_json::from_str(&list).unwrap();
        let tools = val["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 4);

        let call = handle_request(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"driftwatch_matrix","arguments":{}}}"#,
        )
        .unwrap();
        let call_val: Value = serde_json::from_str(&call).unwrap();
        assert_eq!(call_val["result"]["isError"], false);
        let text = call_val["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("soroban-sdk"));
    }

    #[test]
    fn test_doctor_tool_call_and_unknown_method() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname=\"c\"\nversion=\"0.1.0\"\nedition=\"2021\"\n\n[lib]\ncrate-type=[\"cdylib\"]\n\n[dependencies]\nsoroban-sdk=\"30.0.0\"\n",
        )
        .unwrap();

        let req = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "driftwatch_doctor",
                "arguments": { "path": dir.path(), "no_cli_check": true }
            }
        }))
        .unwrap();
        let resp: Value = serde_json::from_str(&handle_request(&req).unwrap()).unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("SOROBAN-001"));

        let err: Value = serde_json::from_str(
            &handle_request(r#"{"jsonrpc":"2.0","id":5,"method":"nope"}"#).unwrap(),
        )
        .unwrap();
        assert_eq!(err["error"]["code"], -32601);
    }
}
