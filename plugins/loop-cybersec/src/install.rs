//! `loop-cybersec install` — wire the plugin into ~/.loop/agent.
//!
//! Installs (idempotently):
//!   * skills   -> ~/.loop/agent/skills/{codeaudit,vuln-triage,security-report}/SKILL.md
//!   * hook     -> ~/.loop/agent/hooks/cybersec-scope-guard.json  (calls this binary)
//!   * engagement example -> ~/.loop/agent/cybersec/engagement.example.yaml
//!   * mcpServers.cybersec entry merged into ~/.loop/agent/settings.json
//!
//! Assets are embedded at compile time, so the binary is self-contained.

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;

const CODEAUDIT_SKILL: &str = include_str!("../plugin-assets/skills/codeaudit/SKILL.md");
const VULN_TRIAGE_SKILL: &str = include_str!("../plugin-assets/skills/vuln-triage/SKILL.md");
const SECURITY_REPORT_SKILL: &str = include_str!("../plugin-assets/skills/security-report/SKILL.md");
const ENGAGEMENT_EXAMPLE: &str = include_str!("../plugin-assets/engagement.example.yaml");

pub fn run(dry_run: bool) -> Result<()> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("HOME is not set"))?;
    let agent = home.join(".loop/agent");
    let exe = std::env::current_exe().context("resolving current executable path")?;
    let exe_str = exe.to_string_lossy().to_string();

    let plan = Plan { agent: agent.clone(), exe: exe_str.clone() };

    if dry_run {
        println!("DRY RUN — no files will be written.\n");
        plan.describe();
        return Ok(());
    }

    // 1. Skills
    for (name, body) in [
        ("codeaudit", CODEAUDIT_SKILL),
        ("vuln-triage", VULN_TRIAGE_SKILL),
        ("security-report", SECURITY_REPORT_SKILL),
    ] {
        let dir = agent.join("skills").join(name);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("SKILL.md"), body)?;
        println!("installed skill: {}", dir.join("SKILL.md").display());
    }

    // 2. Hook (command hook that calls this binary's scope-check)
    let hooks_dir = agent.join("hooks");
    fs::create_dir_all(&hooks_dir)?;
    let hook = json!({
        "name": "cybersec-scope-guard",
        "on": "tool_call",
        "action": {
            "command": [exe_str, "scope-check"],
            "timeoutMs": 10000
        }
    });
    let hook_path = hooks_dir.join("cybersec-scope-guard.json");
    fs::write(&hook_path, serde_json::to_string_pretty(&hook)?)?;
    println!("installed hook:  {}", hook_path.display());

    // 3. Engagement example
    let cyber_dir = agent.join("cybersec");
    fs::create_dir_all(&cyber_dir)?;
    let eng_example = cyber_dir.join("engagement.example.yaml");
    fs::write(&eng_example, ENGAGEMENT_EXAMPLE)?;
    println!("installed example engagement: {}", eng_example.display());
    let eng_real = cyber_dir.join("engagement.yaml");
    if !eng_real.exists() {
        println!(
            "note: no active engagement.yaml yet — copy the example and edit it:\n      cp {} {}",
            eng_example.display(),
            eng_real.display()
        );
    }

    // 4. Merge mcpServers entry into settings.json
    merge_mcp_server(&agent, &exe_str)?;

    println!("\nDone. Restart loop (or start a new session) to pick up the skills, hook and MCP server.");
    println!("The scope guard blocks active/network actions until engagement.yaml lists the target in scope.");
    Ok(())
}

fn merge_mcp_server(agent: &std::path::Path, exe: &str) -> Result<()> {
    let settings_path = agent.join("settings.json");
    let mut root: Value = if settings_path.exists() {
        let text = fs::read_to_string(&settings_path)?;
        serde_json::from_str(&text).map_err(|e| {
            anyhow!(
                "settings.json exists but is not valid JSON ({e}). \
                 Refusing to overwrite it. Add this manually under \"mcpServers\":\n\
                 \"cybersec\": {{ \"command\": \"{exe}\", \"args\": [\"mcp\"] }}"
            )
        })?
    } else {
        fs::create_dir_all(agent)?;
        json!({})
    };

    if !root.is_object() {
        return Err(anyhow!("settings.json root is not a JSON object; not modifying it"));
    }
    let obj = root.as_object_mut().unwrap();
    let servers = obj
        .entry("mcpServers")
        .or_insert_with(|| json!({}));
    if !servers.is_object() {
        return Err(anyhow!("settings.json mcpServers is not an object; not modifying it"));
    }
    servers.as_object_mut().unwrap().insert(
        "cybersec".to_string(),
        json!({ "command": exe, "args": ["mcp"] }),
    );

    fs::write(&settings_path, serde_json::to_string_pretty(&root)?)?;
    println!("updated settings: {} (mcpServers.cybersec)", settings_path.display());
    Ok(())
}

struct Plan {
    agent: PathBuf,
    exe: String,
}

impl Plan {
    fn describe(&self) {
        println!("Would install into: {}", self.agent.display());
        println!("  skills/codeaudit/SKILL.md");
        println!("  skills/vuln-triage/SKILL.md");
        println!("  skills/security-report/SKILL.md");
        println!("  hooks/cybersec-scope-guard.json  -> command: [{:?}, \"scope-check\"]", self.exe);
        println!("  cybersec/engagement.example.yaml");
        println!("  settings.json: mcpServers.cybersec = {{ command: {:?}, args: [\"mcp\"] }}", self.exe);
    }
}
