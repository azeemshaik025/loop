//! Thin wrappers around established open-source scanners.
//!
//! The plugin does NOT implement scanners; it orchestrates ones the operator has
//! installed and turns their output into a concise summary for the agent. Every
//! wrapper degrades gracefully: if the underlying binary is absent, it returns an
//! actionable install hint instead of failing.
//!
//! All scanners here are static / read-only: they read source code on disk and
//! never touch a live target.

use std::path::Path;
use std::process::Stdio;
use tokio::process::Command;

pub struct Run {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

fn which(bin: &str) -> bool {
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            if Path::new(dir).join(bin).is_file() {
                return true;
            }
        }
    }
    false
}

async fn run(bin: &str, args: &[&str]) -> anyhow::Result<Run> {
    let out = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await?;
    Ok(Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    })
}

fn missing(tool: &str, install: &str) -> String {
    format!(
        "`{tool}` is not installed or not on PATH, so this scan was skipped.\n\
         Install it to enable this tool: {install}\n\
         (No live target was contacted; this is a local, static scan only.)"
    )
}

/// SAST via semgrep.
pub async fn sast(path: &str, config: Option<&str>) -> String {
    if !which("semgrep") {
        return missing("semgrep", "https://semgrep.dev/docs/getting-started/ (pip install semgrep)");
    }
    let cfg = config.unwrap_or("auto");
    let r = match run("semgrep", &["--config", cfg, "--json", "--quiet", "--timeout", "120", path]).await {
        Ok(r) => r,
        Err(e) => return format!("semgrep failed to launch: {e}"),
    };
    match serde_json::from_str::<serde_json::Value>(&r.stdout) {
        Ok(v) => summarize_semgrep(&v),
        Err(_) => format!(
            "semgrep ran but output could not be parsed as JSON.\nexit={:?}\nstderr (truncated):\n{}",
            r.code,
            truncate(&r.stderr, 2000)
        ),
    }
}

fn summarize_semgrep(v: &serde_json::Value) -> String {
    let empty = vec![];
    let results = v.get("results").and_then(|r| r.as_array()).unwrap_or(&empty);
    if results.is_empty() {
        return "semgrep: no findings.".to_string();
    }
    let mut lines = vec![format!("semgrep: {} result(s). Top matches:", results.len())];
    for r in results.iter().take(40) {
        let check = r.get("check_id").and_then(|x| x.as_str()).unwrap_or("?");
        let path = r.get("path").and_then(|x| x.as_str()).unwrap_or("?");
        let line = r
            .get("start")
            .and_then(|s| s.get("line"))
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let sev = r
            .get("extra")
            .and_then(|e| e.get("severity"))
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let msg = r
            .get("extra")
            .and_then(|e| e.get("message"))
            .and_then(|x| x.as_str())
            .unwrap_or("");
        lines.push(format!(
            "- [{sev}] {path}:{line} {check}\n    {}",
            truncate(msg, 200)
        ));
    }
    if results.len() > 40 {
        lines.push(format!("… and {} more.", results.len() - 40));
    }
    lines.push(
        "\nEach match is a LEAD, not a confirmed finding. Verify by reading the source before recording.".to_string(),
    );
    lines.join("\n")
}

/// SCA (dependency CVEs) via osv-scanner, falling back to trivy.
pub async fn sca(path: &str) -> String {
    if which("osv-scanner") {
        let r = match run("osv-scanner", &["--format", "json", "-r", path]).await {
            Ok(r) => r,
            Err(e) => return format!("osv-scanner failed to launch: {e}"),
        };
        return match serde_json::from_str::<serde_json::Value>(&r.stdout) {
            Ok(v) => summarize_osv(&v),
            Err(_) => format!(
                "osv-scanner ran (exit={:?}); stdout head:\n{}",
                r.code,
                truncate(&r.stdout, 2000)
            ),
        };
    }
    if which("trivy") {
        let r = match run("trivy", &["fs", "--quiet", "--format", "json", path]).await {
            Ok(r) => r,
            Err(e) => return format!("trivy failed to launch: {e}"),
        };
        return format!(
            "trivy fs completed (exit={:?}). Raw JSON head:\n{}",
            r.code,
            truncate(&r.stdout, 4000)
        );
    }
    missing(
        "osv-scanner/trivy",
        "https://google.github.io/osv-scanner/ or https://trivy.dev/",
    )
}

fn summarize_osv(v: &serde_json::Value) -> String {
    let empty = vec![];
    let results = v.get("results").and_then(|r| r.as_array()).unwrap_or(&empty);
    let mut vulns = 0usize;
    let mut lines: Vec<String> = Vec::new();
    for res in results {
        let src = res
            .get("source")
            .and_then(|s| s.get("path"))
            .and_then(|x| x.as_str())
            .unwrap_or("?");
        if let Some(pkgs) = res.get("packages").and_then(|p| p.as_array()) {
            for p in pkgs {
                let name = p
                    .get("package")
                    .and_then(|x| x.get("name"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("?");
                let ver = p
                    .get("package")
                    .and_then(|x| x.get("version"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("?");
                if let Some(vs) = p.get("vulnerabilities").and_then(|x| x.as_array()) {
                    for vuln in vs {
                        vulns += 1;
                        let id = vuln.get("id").and_then(|x| x.as_str()).unwrap_or("?");
                        if lines.len() < 60 {
                            lines.push(format!("- {id}: {name}@{ver} ({src})"));
                        }
                    }
                }
            }
        }
    }
    if vulns == 0 {
        return "osv-scanner: no known-vulnerable dependencies found.".to_string();
    }
    let mut out = vec![format!("osv-scanner: {vulns} vulnerable dependency record(s):")];
    out.extend(lines);
    out.join("\n")
}

/// Secret scanning via gitleaks.
pub async fn secrets(path: &str) -> String {
    if !which("gitleaks") {
        return missing("gitleaks", "https://github.com/gitleaks/gitleaks (brew install gitleaks)");
    }
    // gitleaks writes its JSON report to a file; use a temp path under the OS tmp dir.
    let report = std::env::temp_dir().join(format!("loop-cybersec-gitleaks-{}.json", std::process::id()));
    let report_str = report.to_string_lossy().to_string();
    // `detect --no-git` scans a directory tree regardless of git state.
    let r = run(
        "gitleaks",
        &[
            "detect",
            "--source",
            path,
            "--no-git",
            "--no-banner",
            "--report-format",
            "json",
            "--report-path",
            &report_str,
        ],
    )
    .await;
    if let Err(e) = r {
        return format!("gitleaks failed to launch: {e}");
    }
    let summary = match std::fs::read_to_string(&report) {
        Ok(txt) => match serde_json::from_str::<serde_json::Value>(&txt) {
            Ok(serde_json::Value::Array(arr)) => {
                if arr.is_empty() {
                    "gitleaks: no secrets detected.".to_string()
                } else {
                    let mut lines = vec![format!("gitleaks: {} potential secret(s):", arr.len())];
                    for item in arr.iter().take(40) {
                        let desc = item.get("Description").and_then(|x| x.as_str()).unwrap_or("?");
                        let file = item.get("File").and_then(|x| x.as_str()).unwrap_or("?");
                        let line = item.get("StartLine").and_then(|x| x.as_u64()).unwrap_or(0);
                        lines.push(format!("- {file}:{line} {desc}"));
                    }
                    lines.push("\nConfirm each before recording; redact secret values in findings.".to_string());
                    lines.join("\n")
                }
            }
            _ => "gitleaks: completed (report was empty or not an array).".to_string(),
        },
        Err(_) => "gitleaks: completed but no report file was produced.".to_string(),
    };
    let _ = std::fs::remove_file(&report);
    summary
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}… [truncated]", &s[..end])
}
