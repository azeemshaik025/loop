//! Engagement scope model + host/path matching.
//!
//! An engagement file (`engagement.yaml`) declares who authorized the test, the
//! window, and what is in and out of scope. Every active/network decision is made
//! against this file. Deny always beats allow; an unlisted host is treated as
//! out of scope (fail-closed).

use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Engagement {
    #[serde(default)]
    pub engagement: String,
    #[serde(default)]
    pub authorization: Authorization,
    #[serde(default)]
    pub scope: Scope,
    #[serde(default)]
    pub rules_of_engagement: Roe,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Authorization {
    #[serde(default)]
    pub authorized_by: String,
    #[serde(default)]
    pub reference: String,
    #[serde(default)]
    pub start: String,
    #[serde(default)]
    pub end: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Scope {
    #[serde(default)]
    pub in_scope_hosts: Vec<String>,
    #[serde(default)]
    pub out_of_scope_hosts: Vec<String>,
    #[serde(default)]
    pub in_scope_paths: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Roe {
    /// Active scanners (nuclei, nmap, etc. and the plugin's active tools) are
    /// blocked unless this is true, even for in-scope hosts.
    #[serde(default)]
    pub allow_active_scanning: bool,
    #[serde(default)]
    pub max_rps: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostDecision {
    InScope,
    OutOfScope,
    NotListed,
}

impl Engagement {
    /// Classify a host against the scope. Deny beats allow; unlisted == not in scope.
    pub fn classify_host(&self, host: &str) -> HostDecision {
        let host = normalize_host(host);
        if host.is_empty() {
            return HostDecision::NotListed;
        }
        if self
            .scope
            .out_of_scope_hosts
            .iter()
            .any(|p| host_matches(p, &host))
        {
            return HostDecision::OutOfScope;
        }
        if self
            .scope
            .in_scope_hosts
            .iter()
            .any(|p| host_matches(p, &host))
        {
            return HostDecision::InScope;
        }
        HostDecision::NotListed
    }

    /// True when `path` is inside one of the declared in-scope code paths.
    /// With no in_scope_paths declared, returns None (caller decides policy).
    pub fn path_in_scope(&self, path: &Path) -> Option<bool> {
        if self.scope.in_scope_paths.is_empty() {
            return None;
        }
        let target = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let ok = self.scope.in_scope_paths.iter().any(|root| {
            let root = std::fs::canonicalize(root).unwrap_or_else(|_| PathBuf::from(root));
            target.starts_with(&root)
        });
        Some(ok)
    }

    pub fn summary(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "Engagement: {}\n",
            if self.engagement.is_empty() {
                "(unnamed)"
            } else {
                &self.engagement
            }
        ));
        if !self.authorization.authorized_by.is_empty() {
            s.push_str(&format!(
                "Authorized by: {} (ref: {})\n",
                self.authorization.authorized_by, self.authorization.reference
            ));
        }
        if !self.authorization.start.is_empty() || !self.authorization.end.is_empty() {
            s.push_str(&format!(
                "Window: {} .. {}\n",
                self.authorization.start, self.authorization.end
            ));
        }
        s.push_str(&format!(
            "In-scope hosts ({}): {}\n",
            self.scope.in_scope_hosts.len(),
            join_or_none(&self.scope.in_scope_hosts)
        ));
        s.push_str(&format!(
            "Out-of-scope hosts ({}): {}\n",
            self.scope.out_of_scope_hosts.len(),
            join_or_none(&self.scope.out_of_scope_hosts)
        ));
        s.push_str(&format!(
            "In-scope code paths ({}): {}\n",
            self.scope.in_scope_paths.len(),
            join_or_none(&self.scope.in_scope_paths)
        ));
        s.push_str(&format!(
            "Active scanning allowed: {}\n",
            self.rules_of_engagement.allow_active_scanning
        ));
        if let Some(rps) = self.rules_of_engagement.max_rps {
            s.push_str(&format!("Advisory rate cap: {rps} req/s\n"));
        }
        s
    }
}

fn join_or_none(v: &[String]) -> String {
    if v.is_empty() {
        "(none)".to_string()
    } else {
        v.join(", ")
    }
}

/// Lowercase, strip scheme/path if a URL slipped in, strip a trailing `:port`.
pub fn normalize_host(input: &str) -> String {
    let mut h = input.trim().to_ascii_lowercase();
    if let Some(idx) = h.find("://") {
        h = h[idx + 3..].to_string();
    }
    // drop path / query
    if let Some(idx) = h.find('/') {
        h = h[..idx].to_string();
    }
    // drop userinfo
    if let Some(idx) = h.find('@') {
        h = h[idx + 1..].to_string();
    }
    // drop port (but keep IPv6 brackets intact-ish; this is a heuristic gate)
    if !h.contains(']') {
        if let Some(idx) = h.rfind(':') {
            // only strip if what follows looks like a port
            if h[idx + 1..].chars().all(|c| c.is_ascii_digit()) && idx + 1 < h.len() {
                h = h[..idx].to_string();
            }
        }
    }
    h.trim_matches('.').to_string()
}

/// Match a scope pattern against a host.
/// Supports exact match and a leading `*.` wildcard (`*.example.com` matches any
/// subdomain of example.com, but not the apex).
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim().to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        // *.example.com -> host ends with ".example.com"
        return host.ends_with(&format!(".{suffix}"));
    }
    pattern == host
}

/// Resolve the active engagement file, in order:
///   1. $LOOP_CYBERSEC_ENGAGEMENT
///   2. $LOOP_PROJECT_DIR/.loop/cybersec/engagement.yaml
///   3. ./.loop/cybersec/engagement.yaml
///   4. ~/.loop/agent/cybersec/engagement.yaml
pub fn engagement_path() -> Option<PathBuf> {
    if let Ok(p) = env::var_override("LOOP_CYBERSEC_ENGAGEMENT") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(dir) = std::env::var("LOOP_PROJECT_DIR") {
        candidates.push(PathBuf::from(dir).join(".loop/cybersec/engagement.yaml"));
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join(".loop/cybersec/engagement.yaml"));
    }
    if let Some(home) = home_dir() {
        candidates.push(home.join(".loop/agent/cybersec/engagement.yaml"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// Working directory for findings/audit: the engagement file's parent, else
/// ~/.loop/agent/cybersec.
pub fn work_dir() -> PathBuf {
    if let Some(p) = engagement_path() {
        if let Some(parent) = p.parent() {
            return parent.to_path_buf();
        }
    }
    if let Ok(p) = std::env::var("LOOP_CYBERSEC_WORKDIR") {
        return PathBuf::from(p);
    }
    home_dir()
        .map(|h| h.join(".loop/agent/cybersec"))
        .unwrap_or_else(|| PathBuf::from(".loop-cybersec"))
}

pub fn load() -> anyhow::Result<Option<Engagement>> {
    let Some(path) = engagement_path() else {
        return Ok(None);
    };
    let text = std::fs::read_to_string(&path)?;
    let eng: Engagement = serde_yaml::from_str(&text)?;
    Ok(Some(eng))
}

pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

// Small indirection so tests can override env lookups without a dependency.
mod env {
    pub fn var_override(key: &str) -> Result<String, std::env::VarError> {
        std::env::var(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eng() -> Engagement {
        Engagement {
            scope: Scope {
                in_scope_hosts: vec!["example.com".into(), "*.example.com".into(), "203.0.113.10".into()],
                out_of_scope_hosts: vec!["admin.example.com".into()],
                in_scope_paths: vec![],
            },
            ..Default::default()
        }
    }

    #[test]
    fn exact_and_wildcard() {
        let e = eng();
        assert_eq!(e.classify_host("example.com"), HostDecision::InScope);
        assert_eq!(e.classify_host("app.example.com"), HostDecision::InScope);
        assert_eq!(e.classify_host("203.0.113.10"), HostDecision::InScope);
    }

    #[test]
    fn deny_beats_allow() {
        let e = eng();
        // admin.example.com matches *.example.com (allow) but is explicitly denied.
        assert_eq!(e.classify_host("admin.example.com"), HostDecision::OutOfScope);
    }

    #[test]
    fn unlisted_is_not_in_scope() {
        let e = eng();
        assert_eq!(e.classify_host("evil.test"), HostDecision::NotListed);
    }

    #[test]
    fn normalize_strips_scheme_port_path() {
        assert_eq!(normalize_host("https://App.Example.com:8443/login?x=1"), "app.example.com");
        assert_eq!(normalize_host("user@host.example.com"), "host.example.com");
    }

    #[test]
    fn apex_not_matched_by_wildcard() {
        assert!(!host_matches("*.example.com", "example.com"));
        assert!(host_matches("*.example.com", "a.example.com"));
    }
}
