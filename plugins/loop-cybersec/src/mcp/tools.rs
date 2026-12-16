//! Tool registry + dispatch for the MCP server.
//!
//! v1 tools are code-security first (static, local, no live target):
//!   scope_status, sast_scan, sca_scan, secret_scan,
//!   record_finding, list_findings, suggest_mitigation, write_report
//!
//! Read-only tools carry `annotations.readOnlyHint: true` so Loop runs them even
//! in `read-only` permission mode. Live/active tools are intentionally NOT shipped
//! in v1 — they belong behind the scope guard and an RoE opt-in (see STATUS.md).

use serde_json::{json, Value};

use crate::{findings, mitigation, scope};

pub struct ToolResult {
    pub text: String,
    pub is_error: bool,
}

impl ToolResult {
    fn ok(text: impl Into<String>) -> Self {
        Self { text: text.into(), is_error: false }
    }
    fn err(text: impl Into<String>) -> Self {
        Self { text: text.into(), is_error: true }
    }
}

/// The tool definitions advertised to the agent.
pub fn list() -> Value {
    json!([
        {
            "name": "scope_status",
            "description": "Show the current authorized engagement: who authorized it, the window, \
                in-scope and out-of-scope hosts, in-scope code paths, and whether active scanning is \
                permitted. Call this first to confirm what you are allowed to test.",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": { "title": "Engagement scope status", "readOnlyHint": true }
        },
        {
            "name": "sast_scan",
            "description": "Static application security testing of LOCAL source code via semgrep. \
                Runs offline on code you already have; contacts no live target. Returns a summary of \
                matches (each a lead to verify, not a confirmed finding).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Directory or file to scan." },
                    "config": { "type": "string", "description": "semgrep --config value (default: auto)." }
                },
                "required": ["path"]
            },
            "annotations": { "title": "SAST (semgrep)", "readOnlyHint": true }
        },
        {
            "name": "sca_scan",
            "description": "Software composition analysis of LOCAL dependency manifests/lockfiles via \
                osv-scanner (falling back to trivy). Reports known-vulnerable dependencies. Static and local.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Project directory to scan." }
                },
                "required": ["path"]
            },
            "annotations": { "title": "SCA (osv-scanner/trivy)", "readOnlyHint": true }
        },
        {
            "name": "secret_scan",
            "description": "Scan LOCAL source for committed secrets/credentials via gitleaks. Static and local. \
                Redact secret values when recording any finding.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Directory to scan." }
                },
                "required": ["path"]
            },
            "annotations": { "title": "Secret scan (gitleaks)", "readOnlyHint": true }
        },
        {
            "name": "record_finding",
            "description": "Record a CONFIRMED, evidence-backed finding into the engagement findings store. \
                Only record issues you have verified by reading the code or reproducing them.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": { "type": "string" },
                    "severity": { "type": "string", "description": "critical | high | medium | low | info" },
                    "description": { "type": "string" },
                    "location": { "type": "string", "description": "file:line or URL/endpoint" },
                    "evidence": { "type": "string", "description": "the proof; redact secrets" },
                    "recommendation": { "type": "string" }
                },
                "required": ["title", "severity"]
            },
            "annotations": { "title": "Record finding" }
        },
        {
            "name": "list_findings",
            "description": "List all findings recorded for the current engagement.",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": { "title": "List findings", "readOnlyHint": true }
        },
        {
            "name": "suggest_mitigation",
            "description": "Get concrete remediation guidance for a vulnerability class. Pass a recorded \
                finding_id, or a free-text vuln_class/description (e.g. 'SQL injection', 'SSRF').",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "finding_id": { "type": "string" },
                    "vuln_class": { "type": "string" }
                }
            },
            "annotations": { "title": "Suggest mitigation", "readOnlyHint": true }
        },
        {
            "name": "write_report",
            "description": "Generate a markdown security assessment report from the recorded findings and \
                write it to the engagement work directory. Returns the report path and content.",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": { "title": "Write report", "readOnlyHint": true }
        }
    ])
}

pub async fn call(name: &str, args: &Value) -> ToolResult {
    match name {
        "scope_status" => scope_status(),
        "sast_scan" => sast_scan(args).await,
        "sca_scan" => sca_scan(args).await,
        "secret_scan" => secret_scan(args).await,
        "record_finding" => record_finding(args),
        "list_findings" => list_findings(),
        "suggest_mitigation" => suggest_mitigation(args),
        "write_report" => write_report(),
        other => ToolResult::err(format!("unknown tool: {other}")),
    }
}

fn scope_status() -> ToolResult {
    match scope::load() {
        Ok(Some(e)) => ToolResult::ok(e.summary()),
        Ok(None) => ToolResult::ok(
            "No engagement.yaml found. Active/network actions will be BLOCKED by the scope guard \
             until one exists. Code-only scans (sast/sca/secret) still work on local paths.\n\
             Run `loop-cybersec install` to drop an example engagement.yaml, then edit it.",
        ),
        Err(e) => ToolResult::err(format!("failed to read engagement.yaml: {e}")),
    }
}

/// Resolve the path arg and, when the engagement declares in-scope paths, refuse
/// scanning outside them (defense in depth; code scans are local but still bounded).
fn resolve_scan_path(args: &Value) -> Result<String, ToolResult> {
    let path = args.get("path").and_then(|v| v.as_str()).unwrap_or("").trim();
    if path.is_empty() {
        return Err(ToolResult::err("missing required argument: path"));
    }
    if !std::path::Path::new(path).exists() {
        return Err(ToolResult::err(format!("path does not exist: {path}")));
    }
    if let Ok(Some(eng)) = scope::load() {
        if let Some(false) = eng.path_in_scope(std::path::Path::new(path)) {
            return Err(ToolResult::err(format!(
                "path `{path}` is outside the engagement's in_scope_paths. Add it to \
                 scope.in_scope_paths in engagement.yaml to scan it."
            )));
        }
    }
    Ok(path.to_string())
}

async fn sast_scan(args: &Value) -> ToolResult {
    let path = match resolve_scan_path(args) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let config = args.get("config").and_then(|v| v.as_str());
    ToolResult::ok(crate::scanners::sast(&path, config).await)
}

async fn sca_scan(args: &Value) -> ToolResult {
    let path = match resolve_scan_path(args) {
        Ok(p) => p,
        Err(e) => return e,
    };
    ToolResult::ok(crate::scanners::sca(&path).await)
}

async fn secret_scan(args: &Value) -> ToolResult {
    let path = match resolve_scan_path(args) {
        Ok(p) => p,
        Err(e) => return e,
    };
    ToolResult::ok(crate::scanners::secrets(&path).await)
}

fn record_finding(args: &Value) -> ToolResult {
    let get = |k: &str| args.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let title = get("title");
    let severity = get("severity");
    if title.is_empty() || severity.is_empty() {
        return ToolResult::err("record_finding requires at least `title` and `severity`");
    }
    let f = findings::Finding {
        id: String::new(),
        title,
        severity,
        description: get("description"),
        location: get("location"),
        evidence: get("evidence"),
        recommendation: get("recommendation"),
        status: "open".to_string(),
        created: String::new(),
    };
    match findings::record(f) {
        Ok(saved) => ToolResult::ok(format!("Recorded {} [{}]: {}", saved.id, saved.severity, saved.title)),
        Err(e) => ToolResult::err(format!("failed to record finding: {e}")),
    }
}

fn list_findings() -> ToolResult {
    match findings::load_all() {
        Ok(list) if list.is_empty() => ToolResult::ok("No findings recorded yet."),
        Ok(list) => {
            let mut s = format!("{} finding(s):\n", list.len());
            for f in list {
                s.push_str(&format!(
                    "- {} [{}] {}{}\n",
                    f.id,
                    f.severity,
                    f.title,
                    if f.location.is_empty() { String::new() } else { format!(" ({})", f.location) }
                ));
            }
            ToolResult::ok(s)
        }
        Err(e) => ToolResult::err(format!("failed to load findings: {e}")),
    }
}

fn suggest_mitigation(args: &Value) -> ToolResult {
    if let Some(id) = args.get("finding_id").and_then(|v| v.as_str()) {
        if !id.is_empty() {
            match findings::load_all() {
                Ok(list) => {
                    if let Some(f) = list.iter().find(|f| f.id.eq_ignore_ascii_case(id)) {
                        let basis = format!("{} {}", f.title, f.description);
                        return ToolResult::ok(format!(
                            "Mitigation for {} ({}):\n\n{}",
                            f.id,
                            f.title,
                            mitigation::suggest(&basis)
                        ));
                    }
                    return ToolResult::err(format!("no finding with id {id}"));
                }
                Err(e) => return ToolResult::err(format!("failed to load findings: {e}")),
            }
        }
    }
    let class = args.get("vuln_class").and_then(|v| v.as_str()).unwrap_or("");
    if class.is_empty() {
        return ToolResult::err("provide either finding_id or vuln_class");
    }
    ToolResult::ok(mitigation::suggest(class))
}

fn write_report() -> ToolResult {
    match findings::write_report_file() {
        Ok((path, md)) => ToolResult::ok(format!(
            "Report written to {}\n\n---\n{}",
            path.display(),
            md
        )),
        Err(e) => ToolResult::err(format!("failed to write report: {e}")),
    }
}
