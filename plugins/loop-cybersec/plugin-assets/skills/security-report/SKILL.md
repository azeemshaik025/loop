---
name: security-report
description: "Invoke to compile recorded findings into a clear security assessment report for the engagement. Use at the end of an audit or test, or whenever the operator asks for a write-up of what was found."
---

# Security assessment report

Produce a report the operator can hand to developers or stakeholders.

## Steps

1. Call `list_findings` to review what has been recorded.
2. If anything confirmed is still unrecorded, record it first (see the `vuln-triage` skill).
3. Call `write_report` to generate the markdown report (severity summary + per-finding detail with evidence and recommendations).
4. Read it back and add, in your reply: an executive summary (2–4 sentences), the overall risk posture, and the top remediation priorities in order.

## Good report hygiene

- Lead with impact, not tool output. State what an attacker could do and under what preconditions.
- Every finding carries: location, evidence, severity with justification, and a concrete, verifiable mitigation.
- Redact secret values; reference them by location and type.
- Separate confirmed findings from hardening recommendations.
- Note what was in and out of scope, and what was not tested, so the reader knows the report's bounds.
