# loop-cybersec — build status & handoff

_Last updated: 2026-12-16 (built and tested in a cloud container with Rust 1.97)._

## TL;DR

A working v1 of the plugin is here on branch **`feature/loop-cybersec`**, under `plugins/loop-cybersec/`.
It **compiles**, **unit tests pass (10/10)**, and the **MCP server + scope hook + installer are verified end-to-end**.
Nothing was committed (per your call on the delete-permission prompt) — the files are left in your working tree for you to review and commit. Nothing outside this new folder was touched.

## What's done (v1 — code-security first, all static/local)

- [x] Standalone Rust crate, detached from the Loop workspace (won't affect your build or `Cargo.lock`).
- [x] `loop-cybersec mcp` — hand-rolled MCP stdio server (initialize / tools/list / tools/call / ping). No SDK dependency.
- [x] Tools: `scope_status`, `sast_scan` (semgrep), `sca_scan` (osv-scanner/trivy), `secret_scan` (gitleaks), `record_finding`, `list_findings`, `suggest_mitigation`, `write_report`. Read-only tools carry `readOnlyHint`. Scanners degrade gracefully when the binary is absent.
- [x] `loop-cybersec scope-check` — the `tool_call` scope-guard hook. Fail-closed; deny beats allow; blocks out-of-scope/unlisted targets; gates bash-invoked offensive tools and web_fetch too; writes `audit.jsonl`.
- [x] `loop-cybersec install` — installs skills + hook + merges `mcpServers.cybersec` into `settings.json` (preserves existing entries; refuses to clobber invalid JSON). `--dry-run` supported.
- [x] Skills: `codeaudit`, `vuln-triage`, `security-report` (Loop `SKILL.md` format).
- [x] `engagement.yaml` scope model + example.

## Verified

```
cargo test            -> 10 passed
MCP handshake         -> initialize/tools.list/tools.call all correct
scope hook            -> benign=allow, out-of-scope=block, denied=block,
                         in-scope+scanning-off=block, in-scope curl=allow
install (+merge)      -> settings.json merged without clobbering 'existing'
findings -> report    -> record_finding/list_findings/write_report OK
```

## How to build / install (on your Mac)

```bash
cd plugins/loop-cybersec
cargo build --release
./target/release/loop-cybersec install        # --dry-run to preview first
cp ~/.loop/agent/cybersec/engagement.example.yaml ~/.loop/agent/cybersec/engagement.yaml
# edit engagement.yaml, then restart loop
```

Then in a loop session: `scope_status`, point `sast_scan`/`sca_scan`/`secret_scan` at an in-scope
path, triage with the `codeaudit` / `vuln-triage` skills, and `write_report`.

## I need your input on (the one place I stopped)

**Live-target tools (recon / DAST) are deliberately not implemented yet.** The code-only v1 is safe to
run unattended; anything that touches a live host should not ship until you confirm the model. Decisions:

1. **Rules-of-engagement model.** v1 gates active tools behind `engagement.yaml`
   (`allow_active_scanning` + in-scope hosts, deny-beats-allow, fail-closed). Is that the gate you
   want, or do you want human-approval-per-target on top (Loop already prompts in `ask` mode)?
2. **Which live tools first?** Likely order: `http_probe` (headers/banner on an in-scope host) →
   `nuclei_scan` (template detection, gated) → heavier DAST. Confirm the first one.
3. **Scanner wrappers.** v1 shells out to semgrep/osv-scanner/gitleaks with sensible default flags,
   but I couldn't test against real installs (none in the build env). Tell me which scanners your team
   standardizes on and I'll pin flags/versions to match.
4. **Packaging.** Keep it as a standalone crate under `plugins/`, or promote it to a first-class
   workspace member at `crates/extend/loop-cybersec`? (I kept it standalone to avoid touching your
   workspace while you were away.)

## Notes / limitations

- The bash-command host extraction in the scope hook is heuristic (it scans for URLs/hosts and known
  offensive-tool names). It's a safety net, not a parser — the MCP tools are the primary, structured path.
- `scope-check` resolves `engagement.yaml` from `$LOOP_CYBERSEC_ENGAGEMENT`, then
  `$LOOP_PROJECT_DIR/.loop/cybersec/`, then `./.loop/cybersec/`, then `~/.loop/agent/cybersec/`.
- No live/offensive code is present. v1 is static code analysis + a scope-enforcement safety layer.
