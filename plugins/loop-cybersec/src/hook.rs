//! `loop-cybersec scope-check` — the Loop `tool_call` command-hook.
//!
//! Loop invokes this before a tool runs, passing the event as JSON on stdin:
//!   {"event":"tool_call","tool":"bash","kind":"execute","args":{"command":"..."},...}
//!
//! Contract (see loop docs/hooks.md):
//!   * exit 0 with empty stdout  -> no decision (Loop's normal permission flow applies)
//!   * exit 2                     -> BLOCK, stderr (first 4 KB) is the reason
//!
//! Policy: we only ever BLOCK; we never auto-allow (so a human still approves
//! in-scope actions under `ask` mode). An active/network action is blocked when
//! its target is out of scope, unlisted, or when no authorized engagement exists
//! (fail-closed). Non-network actions and the plugin's read-only code tools get
//! no opinion.

use std::io::Read;
use std::process::ExitCode;

use crate::scope::{self, Engagement, HostDecision};

/// Offensive CLI tools that, when seen in a bash command, make it an active action.
const OFFENSIVE_TOOLS: &[&str] = &[
    "nmap", "masscan", "nuclei", "sqlmap", "nikto", "hydra", "medusa", "gobuster",
    "ffuf", "wfuzz", "dirb", "wpscan", "zap", "zap-cli", "amass", "metasploit",
    "msfconsole", "msfvenom", "crackmapexec", "nxc", "responder", "enum4linux",
    "bbot", "httpx", "subfinder", "naabu", "dnsx",
];

/// Plugin MCP tools that are active/network-facing (future live-test tools).
/// Names are matched as a suffix of the full `mcp__<server>__<tool>` name.
const ACTIVE_PLUGIN_TOOLS: &[&str] = &["http_probe", "active_scan", "nuclei_scan", "port_scan", "dast_scan"];

pub async fn run_scope_check() -> ExitCode {
    let mut input = String::new();
    if std::io::stdin().read_to_string(&mut input).is_err() {
        // Can't read the event. tool_call hooks default to block-on-error, so be explicit.
        eprintln!("loop-cybersec scope-check: could not read hook event from stdin");
        return ExitCode::from(2);
    }
    let event: serde_json::Value = match serde_json::from_str(&input) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("loop-cybersec scope-check: invalid event JSON: {e}");
            return ExitCode::from(2);
        }
    };

    let tool = event.get("tool").and_then(|v| v.as_str()).unwrap_or("");
    let args = event.get("args").cloned().unwrap_or(serde_json::Value::Null);

    let decision = evaluate(tool, &args);
    audit(tool, &decision);

    match decision {
        Decision::NoOpinion => ExitCode::SUCCESS,
        Decision::Block(reason) => {
            eprintln!("{reason}");
            ExitCode::from(2)
        }
    }
}

enum Decision {
    NoOpinion,
    Block(String),
}

fn evaluate(tool: &str, args: &serde_json::Value) -> Decision {
    let (is_active, is_scanner, targets) = classify_call(tool, args);
    if !is_active || targets.is_empty() {
        // Not a targeted active action — the scope guard has no opinion.
        return Decision::NoOpinion;
    }

    let eng = match scope::load() {
        Ok(Some(e)) => e,
        Ok(None) => {
            return Decision::Block(format!(
                "BLOCKED by loop-cybersec scope guard: active action on {} but no authorized \
                 engagement.yaml was found. Create one (loop-cybersec install writes an example) \
                 that lists the target in scope before running active tools.",
                targets.join(", ")
            ));
        }
        Err(e) => {
            return Decision::Block(format!(
                "BLOCKED by loop-cybersec scope guard: engagement.yaml could not be read ({e}). \
                 Refusing active action on {} (fail-closed).",
                targets.join(", ")
            ));
        }
    };

    for host in &targets {
        match eng.classify_host(host) {
            HostDecision::OutOfScope => {
                return Decision::Block(block_reason(&eng, host, "explicitly OUT OF SCOPE"));
            }
            HostDecision::NotListed => {
                return Decision::Block(block_reason(&eng, host, "NOT in the authorized scope"));
            }
            HostDecision::InScope => {}
        }
    }

    // All targets in scope. For active scanners, also require the RoE opt-in.
    if is_scanner && !eng.rules_of_engagement.allow_active_scanning {
        return Decision::Block(format!(
            "BLOCKED by loop-cybersec scope guard: {} is in scope, but active scanning is disabled \
             for this engagement. Set rules_of_engagement.allow_active_scanning: true in \
             engagement.yaml to permit active scanners.",
            targets.join(", ")
        ));
    }

    // In scope and permitted — defer to Loop's normal permission flow (no auto-allow).
    Decision::NoOpinion
}

fn block_reason(eng: &Engagement, host: &str, why: &str) -> String {
    format!(
        "BLOCKED by loop-cybersec scope guard: target `{host}` is {why} for engagement \"{}\".\n\
         In-scope hosts: {}.\n\
         If this target is authorized, add it to engagement.yaml scope.in_scope_hosts.",
        if eng.engagement.is_empty() { "(unnamed)" } else { &eng.engagement },
        if eng.scope.in_scope_hosts.is_empty() {
            "(none)".to_string()
        } else {
            eng.scope.in_scope_hosts.join(", ")
        }
    )
}

/// Returns (is_active, is_scanner, targets).
///   is_active  : the call reaches a remote target
///   is_scanner : the call is an active *scanner* (needs the RoE opt-in)
fn classify_call(tool: &str, args: &serde_json::Value) -> (bool, bool, Vec<String>) {
    // Plugin's own active MCP tools.
    if ACTIVE_PLUGIN_TOOLS.iter().any(|t| tool.ends_with(t)) {
        let mut targets = Vec::new();
        for key in ["target", "host", "url", "hosts", "targets"] {
            collect_hosts_from_value(args.get(key), &mut targets);
        }
        return (true, true, dedup(targets));
    }

    // Native web fetch — remote, but not a scanner.
    if tool == "web_fetch" || tool.ends_with("web_fetch") {
        let mut targets = Vec::new();
        collect_hosts_from_value(args.get("url"), &mut targets);
        return (!targets.is_empty(), false, dedup(targets));
    }

    // Bash: active only if it references an offensive tool or contains a URL.
    if tool == "bash" || tool.ends_with("__bash") {
        let cmd = args
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let lower = cmd.to_ascii_lowercase();
        let mentions_tool = OFFENSIVE_TOOLS
            .iter()
            .any(|t| contains_word(&lower, t));
        let urls = extract_hosts_from_text(&cmd);
        if mentions_tool {
            // A scanner invocation; targets may be hosts or URLs on the line.
            return (true, true, dedup(urls));
        }
        if !urls.is_empty() {
            // Remote access (curl/wget to a host) but not a scanner.
            return (true, false, dedup(urls));
        }
        return (false, false, vec![]);
    }

    (false, false, vec![])
}

fn collect_hosts_from_value(v: Option<&serde_json::Value>, out: &mut Vec<String>) {
    match v {
        Some(serde_json::Value::String(s)) => {
            let h = scope::normalize_host(s);
            if !h.is_empty() {
                out.push(h);
            }
        }
        Some(serde_json::Value::Array(arr)) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    let h = scope::normalize_host(s);
                    if !h.is_empty() {
                        out.push(h);
                    }
                }
            }
        }
        _ => {}
    }
}

/// Extract host-like tokens from free text (URLs and bare domains/IPs).
fn extract_hosts_from_text(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.split(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '=' || c == ',') {
        let tok = raw.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '/' && c != ':' && c != '.' && c != '-');
        if tok.is_empty() {
            continue;
        }
        if tok.contains("://") {
            let h = scope::normalize_host(tok);
            if is_hostish(&h) {
                out.push(h);
            }
        } else if looks_like_host(tok) {
            out.push(scope::normalize_host(tok));
        }
    }
    out
}

fn looks_like_host(tok: &str) -> bool {
    // bare domain (has a dot, a letter, no slash) or dotted-quad IP
    if tok.contains('/') {
        return false;
    }
    let is_ipv4 = tok.split('.').count() == 4
        && tok.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
    if is_ipv4 {
        return true;
    }
    tok.contains('.')
        && tok.chars().any(|c| c.is_ascii_alphabetic())
        && tok.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && !tok.ends_with('.')
}

fn is_hostish(h: &str) -> bool {
    !h.is_empty() && h.contains('.') || h.chars().filter(|c| *c == ':').count() > 1
}

fn contains_word(haystack: &str, word: &str) -> bool {
    // match the tool name as a whole token (bounded by non-alphanumerics or ends)
    haystack.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .any(|tok| tok == word)
}

fn dedup(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v.dedup();
    v
}

fn audit(tool: &str, decision: &Decision) {
    let action = match decision {
        Decision::NoOpinion => "pass",
        Decision::Block(_) => "block",
    };
    let reason = match decision {
        Decision::NoOpinion => String::new(),
        Decision::Block(r) => r.replace('\n', " "),
    };
    let entry = serde_json::json!({
        "ts": now_secs(),
        "tool": tool,
        "action": action,
        "reason": reason,
    });
    let dir = scope::work_dir();
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("audit.jsonl"))
    {
        use std::io::Write;
        let _ = writeln!(f, "{entry}");
    }
}

fn now_secs() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn bash_without_target_has_no_opinion() {
        let (active, _, t) = classify_call("bash", &json!({"command": "cargo test"}));
        assert!(!active);
        assert!(t.is_empty());
    }

    #[test]
    fn bash_with_scanner_is_active_scanner() {
        let (active, scanner, t) = classify_call("bash", &json!({"command": "nmap -sV scanme.example.com"}));
        assert!(active);
        assert!(scanner);
        assert!(t.contains(&"scanme.example.com".to_string()));
    }

    #[test]
    fn curl_to_host_is_active_not_scanner() {
        let (active, scanner, t) = classify_call("bash", &json!({"command": "curl https://api.example.com/health"}));
        assert!(active);
        assert!(!scanner);
        assert!(t.contains(&"api.example.com".to_string()));
    }

    #[test]
    fn plugin_active_tool_reads_target() {
        let (active, scanner, t) =
            classify_call("mcp__cybersec__http_probe", &json!({"target": "https://example.com"}));
        assert!(active);
        assert!(scanner);
        assert_eq!(t, vec!["example.com".to_string()]);
    }

    #[test]
    fn code_tools_have_no_opinion() {
        let (active, _, _) = classify_call("mcp__cybersec__sast_scan", &json!({"path": "/src"}));
        assert!(!active);
    }
}
