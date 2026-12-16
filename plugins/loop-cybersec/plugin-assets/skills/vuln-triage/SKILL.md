---
name: vuln-triage
description: "Invoke to turn raw scanner output or a suspected issue into a confirmed, severity-rated, evidence-backed finding with a mitigation. Use after sast_scan/sca_scan/secret_scan produce leads, or whenever an issue needs verification before it is recorded."
---

# Vulnerability triage

Scanner output is a pile of leads. This skill turns a lead into a finding worth acting on — or discards it with a reason.

## Steps

1. **Reproduce / verify.** Read the actual source at the reported location (or reproduce against a local instance). A match you cannot justify by reading the code is not a finding.
2. **Rate severity** on impact × likelihood: `critical` (unauthenticated RCE, mass data exposure), `high` (authenticated RCE, auth bypass, significant data exposure), `medium` (needs preconditions or limited blast radius), `low` (hard to exploit / minor), `info` (hardening note).
3. **De-duplicate but don't over-merge.** Different entry points, parameters, or privilege levels are separate findings even in one chain.
4. **Write evidence.** The concrete proof: for code, the entry value → each propagation step (file:line) → the dangerous value at the sink; for a reproduced issue, the exact request and response. Redact secrets.
5. **Attach a mitigation.** Call `suggest_mitigation` with the vuln class or the `finding_id`.
6. **Record** with `record_finding`.

## Discipline

- No evidence, no finding. "Looks suspicious" is a lead to investigate, not a finding to record.
- Prefer executed proof over static where feasible, but never test a live target unless it is in the authorized engagement scope (the scope guard enforces this).
- Keep the leads you discarded and why, so the audit is auditable.
