//! Engagement findings store + markdown report.
//!
//! Findings are appended as JSON lines to `<work_dir>/findings/findings.jsonl`.
//! A finding is evidence-bound and triaged; the report is generated from the store.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use crate::scope;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    /// One of: critical, high, medium, low, info (free-form accepted).
    pub severity: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub location: String,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub recommendation: String,
    #[serde(default = "default_status")]
    pub status: String,
    #[serde(default)]
    pub created: String,
}

fn default_status() -> String {
    "open".to_string()
}

fn findings_dir() -> PathBuf {
    scope::work_dir().join("findings")
}

fn findings_file() -> PathBuf {
    findings_dir().join("findings.jsonl")
}

pub fn load_all() -> anyhow::Result<Vec<Finding>> {
    let path = findings_file();
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&path)?;
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(f) = serde_json::from_str::<Finding>(line) {
            out.push(f);
        }
    }
    Ok(out)
}

pub fn next_id() -> anyhow::Result<String> {
    let n = load_all()?.len() + 1;
    Ok(format!("FIND-{n:04}"))
}

pub fn record(mut f: Finding) -> anyhow::Result<Finding> {
    fs::create_dir_all(findings_dir())?;
    if f.id.is_empty() {
        f.id = next_id()?;
    }
    if f.status.is_empty() {
        f.status = default_status();
    }
    if f.created.is_empty() {
        f.created = now_rfc3339();
    }
    let line = serde_json::to_string(&f)?;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(findings_file())?;
    writeln!(file, "{line}")?;
    Ok(f)
}

pub fn report_markdown() -> anyhow::Result<String> {
    let findings = load_all()?;
    let eng = scope::load()?;
    let mut s = String::new();
    s.push_str("# Security assessment report\n\n");
    if let Some(e) = &eng {
        s.push_str(&format!(
            "**Engagement:** {}\n\n",
            if e.engagement.is_empty() {
                "(unnamed)"
            } else {
                &e.engagement
            }
        ));
        if !e.authorization.authorized_by.is_empty() {
            s.push_str(&format!(
                "**Authorized by:** {} (ref: {})\n\n",
                e.authorization.authorized_by, e.authorization.reference
            ));
        }
    }
    s.push_str(&format!("**Generated:** {}\n\n", now_rfc3339()));

    // Severity summary
    let order = ["critical", "high", "medium", "low", "info"];
    s.push_str("## Summary\n\n| Severity | Count |\n|---|---|\n");
    for sev in order {
        let n = findings
            .iter()
            .filter(|f| f.severity.eq_ignore_ascii_case(sev))
            .count();
        s.push_str(&format!("| {sev} | {n} |\n"));
    }
    let other = findings
        .iter()
        .filter(|f| !order.iter().any(|o| f.severity.eq_ignore_ascii_case(o)))
        .count();
    if other > 0 {
        s.push_str(&format!("| (other) | {other} |\n"));
    }
    s.push_str(&format!("| **total** | **{}** |\n\n", findings.len()));

    if findings.is_empty() {
        s.push_str("_No findings recorded yet._\n");
        return Ok(s);
    }

    s.push_str("## Findings\n\n");
    // Ordered by severity rank, then id.
    let mut sorted = findings.clone();
    sorted.sort_by_key(|f| (severity_rank(&f.severity), f.id.clone()));
    for f in &sorted {
        s.push_str(&format!("### {} — {} [{}]\n\n", f.id, f.title, f.severity));
        if !f.status.is_empty() {
            s.push_str(&format!("- **Status:** {}\n", f.status));
        }
        if !f.location.is_empty() {
            s.push_str(&format!("- **Location:** {}\n", f.location));
        }
        if !f.description.is_empty() {
            s.push_str(&format!("\n{}\n", f.description));
        }
        if !f.evidence.is_empty() {
            s.push_str(&format!("\n**Evidence**\n\n```\n{}\n```\n", f.evidence));
        }
        if !f.recommendation.is_empty() {
            s.push_str(&format!("\n**Recommendation:** {}\n", f.recommendation));
        }
        s.push('\n');
    }
    Ok(s)
}

pub fn write_report_file() -> anyhow::Result<(PathBuf, String)> {
    let md = report_markdown()?;
    let dir = scope::work_dir();
    fs::create_dir_all(&dir)?;
    let path = dir.join("report.md");
    fs::write(&path, &md)?;
    Ok((path, md))
}

fn severity_rank(sev: &str) -> u8 {
    match sev.to_ascii_lowercase().as_str() {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        "info" => 4,
        _ => 5,
    }
}

/// Minimal RFC3339-ish timestamp from the system clock without extra deps.
fn now_rfc3339() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Convert epoch seconds to a civil UTC datetime (proleptic Gregorian).
    let (y, mo, d, h, mi, s) = civil_from_epoch(secs);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

fn civil_from_epoch(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86400) as i64;
    let rem = (secs % 86400) as u32;
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as i64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d, h, mi, s)
}
