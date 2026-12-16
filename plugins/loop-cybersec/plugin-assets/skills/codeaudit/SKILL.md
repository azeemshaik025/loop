---
name: codeaudit
description: "Invoke for a white-box security audit of first-party source code under an authorized engagement. Enumerate every user-controllable input, trace each forward to dangerous sinks, keep only findings that pass the reachability/control/impact gates, and record each with evidence and a mitigation. Uses the cybersec MCP tools (sast_scan, sca_scan, secret_scan, record_finding, suggest_mitigation, write_report)."
---

# Code audit (white-box source review)

Audit first-party production source the way an attacker reads it, under an **authorized** engagement. Confirm scope first with `scope_status`. This is static, local analysis — it touches no live target.

## Workflow

1. **Confirm scope.** Call `scope_status`. Audit only code paths that are in scope.
2. **Cast a wide net, cheaply.** Run `sast_scan` (semgrep), `sca_scan` (dependency CVEs) and `secret_scan` (committed secrets) over the in-scope path. Treat every match as a *lead*, never a confirmed finding.
3. **Inventory inputs.** Enumerate every user-controllable entry point: HTTP routes and their parameters, headers, cookies, bodies, RPC methods, queue/event consumers, CLI args, config/env read at request time, file uploads, webhooks. Record each handler at `file:line`.
4. **Trace forward, one vuln class at a time.** For each input, follow it function by function to a sink (injection, XSS, SSRF, path traversal, deserialization, auth/access-control, crypto, file ops). Do not stop at abstraction boundaries — a router/middleware/callback forks into multiple traces; follow each to its conclusion. Read the sink source before concluding anything.

## Gates (a lead becomes a finding only if all three hold)

1. **Reachable** in production (route registration is not reachability).
2. **Attacker-controlled** data reaches the sink.
3. **New capability** for the attacker (data, code execution, or a state change beyond their rights).

A lead that fails any gate is a hardening note, not a finding. Comments and naming ("sanitized", "internal only") satisfy no gate — only the code does.

## Record and remediate

- For each confirmed issue, call `record_finding` with `title`, `severity`, `location` (file:line), `evidence` (the concrete trace: entry value → propagation steps → sink), and a `recommendation`. **Redact any secret values.**
- Call `suggest_mitigation` (by `finding_id`) for concrete remediation guidance to include.
- When done, call `write_report` to produce the markdown report.

## Scope discipline

Never trace through or report issues in test code, build scripts, vendored/third-party code, or generated code. Security-relevant infrastructure config checked into the repo (reverse-proxy directives, CORS, TLS termination, header forwarding) IS in scope when it changes the app's security assumptions.
