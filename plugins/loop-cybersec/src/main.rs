//! loop-cybersec — authorized security-testing plugin for the Loop agent harness.
//!
//! One binary, three subcommands:
//!   * `loop-cybersec mcp`          run as an MCP (stdio JSON-RPC) tool server
//!   * `loop-cybersec scope-check`  the `tool_call` command-hook: enforce engagement scope
//!   * `loop-cybersec install`      wire skills + hook + mcpServers entry into ~/.loop/agent
//!
//! Design principle: this plugin adds a *security capability layer* on top of Loop.
//! Loop remains the agent loop, session store, sandbox and permission engine. The
//! scope-guard hook is the safety spine: no active/network action is permitted
//! outside an explicitly authorized engagement scope.

use std::env;
use std::process::ExitCode;

mod findings;
mod hook;
mod install;
mod mcp;
mod mitigation;
mod scanners;
mod scope;

const USAGE: &str = "\
loop-cybersec — authorized security-testing plugin for Loop

USAGE:
    loop-cybersec <SUBCOMMAND>

SUBCOMMANDS:
    mcp           Run the MCP (stdio JSON-RPC) tool server. Loop launches this
                  via an `mcpServers` entry in ~/.loop/agent/settings.json.
    scope-check   Run the tool_call scope-guard hook. Reads a Loop hook event
                  as JSON on stdin; exits 0 (no decision) or 2 (block).
    install       Install skills, the scope-guard hook and the mcpServers entry
                  into ~/.loop/agent (use --dry-run to preview).
    version       Print the version.

SAFETY:
    Active and network-facing actions are gated by an engagement scope file
    (engagement.yaml). With no authorized scope defined, active actions are
    blocked (fail-closed). Code-only analysis (SAST/SCA/secrets) runs on local
    source you already have and does not touch any live target.
";

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str).unwrap_or("") {
        "mcp" => match mcp::run_stdio().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("loop-cybersec mcp: {e:#}");
                ExitCode::from(1)
            }
        },
        "scope-check" => hook::run_scope_check().await,
        "install" => {
            let dry_run = args.iter().any(|a| a == "--dry-run");
            match install::run(dry_run) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("loop-cybersec install: {e:#}");
                    ExitCode::from(1)
                }
            }
        }
        "version" | "--version" | "-V" => {
            println!("loop-cybersec {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "help" | "--help" | "-h" | "" => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown subcommand: {other}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
