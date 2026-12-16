//! Minimal, spec-compliant MCP server over stdio (newline-delimited JSON-RPC 2.0).
//!
//! We implement the transport by hand (no SDK dependency) because the surface we
//! need is small: `initialize`, `tools/list`, `tools/call`, `ping`, and the
//! `notifications/initialized` notification. Logs go to stderr only; stdout
//! carries nothing but JSON-RPC responses.

mod tools;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const SERVER_NAME: &str = "loop-cybersec";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_PROTOCOL: &str = "2025-06-18";

pub async fn run_stdio() -> anyhow::Result<()> {
    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    let mut stdout = tokio::io::stdout();

    while let Some(line) = lines.next_line().await? {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("loop-cybersec mcp: parse error: {e}");
                continue;
            }
        };

        if let Some(response) = handle(&msg).await {
            let s = serde_json::to_string(&response)?;
            stdout.write_all(s.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

/// Handle one message. Returns None for notifications (no response expected).
async fn handle(msg: &Value) -> Option<Value> {
    let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let id = msg.get("id").cloned();
    let params = msg.get("params").cloned().unwrap_or(Value::Null);

    // Notifications carry no id and get no response.
    if id.is_none() {
        // e.g. notifications/initialized — nothing to do.
        return None;
    }
    let id = id.unwrap();

    match method {
        "initialize" => {
            let protocol = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or(DEFAULT_PROTOCOL)
                .to_string();
            Some(ok(
                id,
                json!({
                    "protocolVersion": protocol,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION },
                    "instructions": "Authorized security-testing tools. Code analysis (sast_scan, \
                        sca_scan, secret_scan) is static and local. Active/network tools are gated by \
                        the engagement scope guard. Record confirmed issues with record_finding and \
                        produce a report with write_report."
                }),
            ))
        }
        "ping" => Some(ok(id, json!({}))),
        "tools/list" => Some(ok(id, json!({ "tools": tools::list() }))),
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            let result = tools::call(name, &args).await;
            Some(ok(
                id,
                json!({
                    "content": [ { "type": "text", "text": result.text } ],
                    "isError": result.is_error,
                }),
            ))
        }
        other => Some(err(
            id,
            -32601,
            &format!("method not found: {other}"),
        )),
    }
}

fn ok(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn err(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}
