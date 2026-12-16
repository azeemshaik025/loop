# loop-cybersec

An **authorized** security-testing plugin for the [Loop](https://github.com/soketlabs/loop) agent harness.

It adds a *security capability layer* on top of Loop without modifying any Loop crate. Loop remains the agent loop, session store, sandbox and permission engine; this plugin contributes scope-gated security tools, methodology skills, and a safety hook.

## What it is

A single standalone Rust binary (`loop-cybersec`) with three subcommands:

| Subcommand | Role |
|---|---|
| `loop-cybersec mcp` | An MCP (stdio JSON-RPC) tool server. Loop launches it via an `mcpServers` entry. |
| `loop-cybersec scope-check` | A Loop `tool_call` command-hook. Reads the hook event on stdin; blocks active/network actions that fall outside the authorized engagement scope. **The safety spine.** |
| `loop-cybersec install` | Installs the skills, the hook, and the `mcpServers` entry into `~/.loop/agent`. |

## Design (how it maps to Loop)

Loop already provides everything the reference frameworks ([ARTEX](https://github.com/baarai/artex), [Decepticon](https://github.com/BitterSecurity/Decepticon)) build from scratch — the agent loop, model layer, sessions, sandbox, hooks and orchestration. This plugin only supplies the security layer, using Loop's native extension points:

- **MCP server** → the tools (`sast_scan`, `sca_scan`, `secret_scan`, `record_finding`, `list_findings`, `suggest_mitigation`, `write_report`, `scope_status`).
- **Skills** (`SKILL.md`) → the methodology (`codeaudit`, `vuln-triage`, `security-report`).
- **`tool_call` hook** → the scope guard (ports ARTEX's pre-tool target-gate concept into Loop's hook model).

## v1 scope (this build)

Code-security first — all **static and local**, no live target touched:

- **SAST** via semgrep, **SCA** via osv-scanner/trivy, **secret scanning** via gitleaks (each degrades gracefully if the tool isn't installed).
- **Findings store** (evidence-bound, severity-rated) + **markdown report**.
- **Mitigation guidance** mapped from vulnerability class.
- **Scope guard** that fails closed: with no `engagement.yaml`, every active/network action is blocked.

Live-target tools (recon/DAST) are **intentionally not shipped in v1** — see `STATUS.md`. They belong behind the scope guard plus an explicit rules-of-engagement opt-in, and need your sign-off first.

## Build

```bash
cd plugins/loop-cybersec
cargo build --release
# binary at target/release/loop-cybersec
```

This crate is detached from the Loop workspace (empty `[workspace]` table in its `Cargo.toml`), so it never affects the main Loop build or `Cargo.lock`.

## Install

```bash
./target/release/loop-cybersec install          # or: install --dry-run to preview
cp ~/.loop/agent/cybersec/engagement.example.yaml ~/.loop/agent/cybersec/engagement.yaml
# edit engagement.yaml: authorized hosts, code paths, rules of engagement
```

Restart Loop (or start a new session) to pick up the skills, hook and MCP server.

## Safety model

- **Authorization is explicit.** `engagement.yaml` declares who authorized the test, the window, in-scope and out-of-scope hosts, in-scope code paths, and whether active scanning is permitted.
- **Fail closed.** No engagement file ⇒ active actions blocked. Deny list beats allow list. Unlisted host ⇒ treated as out of scope.
- **Defense in depth.** The scope guard runs as a `tool_call` hook, independent of the MCP tools, so it also gates `bash` invocations of offensive tools and `web_fetch` to out-of-scope hosts. Every decision is written to `audit.jsonl`.
- **No auto-allow.** The guard only ever *blocks*; in-scope actions still flow through Loop's normal permission prompts.

## License

Apache-2.0 (matching Loop).
