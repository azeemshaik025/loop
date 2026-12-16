//! Remediation guidance: map a vulnerability class to concrete, defensive
//! mitigation advice. This is the "fix" half of find/fix/test — advisory only.

/// Infer a vuln class from free text (title + description) and return guidance.
pub fn suggest(text: &str) -> String {
    let t = text.to_ascii_lowercase();
    let class = classify(&t);
    guidance(class)
}

#[derive(Clone, Copy)]
pub enum Class {
    SqlInjection,
    CommandInjection,
    Xss,
    Ssrf,
    PathTraversal,
    Deserialization,
    HardcodedSecret,
    WeakCrypto,
    AuthBypass,
    Idor,
    OpenRedirect,
    Xxe,
    Csrf,
    DependencyVuln,
    Unknown,
}

fn classify(t: &str) -> Class {
    let has = |kws: &[&str]| kws.iter().any(|k| t.contains(k));
    if has(&["sql injection", "sqli", "sql-injection"]) {
        Class::SqlInjection
    } else if has(&["command injection", "os command", "rce", "code execution", "shell"]) {
        Class::CommandInjection
    } else if has(&["xss", "cross-site scripting", "cross site scripting"]) {
        Class::Xss
    } else if has(&["ssrf", "server-side request", "server side request"]) {
        Class::Ssrf
    } else if has(&["path traversal", "directory traversal", "lfi", "file inclusion"]) {
        Class::PathTraversal
    } else if has(&["deserial", "pickle", "unmarshal", "objectinputstream"]) {
        Class::Deserialization
    } else if has(&["secret", "api key", "hardcoded", "credential", "password in", "token"]) {
        Class::HardcodedSecret
    } else if has(&["weak crypto", "md5", "sha1", "ecb", "insecure random", "hardcoded iv"]) {
        Class::WeakCrypto
    } else if has(&["auth bypass", "authentication bypass", "authorization", "access control", "privilege"]) {
        Class::AuthBypass
    } else if has(&["idor", "insecure direct object"]) {
        Class::Idor
    } else if has(&["open redirect"]) {
        Class::OpenRedirect
    } else if has(&["xxe", "xml external entity"]) {
        Class::Xxe
    } else if has(&["csrf", "cross-site request forgery"]) {
        Class::Csrf
    } else if has(&["cve-", "dependency", "vulnerable version", "outdated"]) {
        Class::DependencyVuln
    } else {
        Class::Unknown
    }
}

fn guidance(class: Class) -> String {
    match class {
        Class::SqlInjection => "SQL injection — mitigation:\n\
            - Use parameterized queries / prepared statements; never concatenate user input into SQL.\n\
            - Prefer a well-audited ORM or query builder with bound parameters.\n\
            - Apply least-privilege DB accounts; no DDL rights for app users.\n\
            - Allow-list identifiers (table/column names) that cannot be parameterized.\n\
            - Verify the fix with a parameterized-query review and a regression test using the original payload.",
        Class::CommandInjection => "OS command / code injection — mitigation:\n\
            - Avoid shelling out; use native library APIs instead.\n\
            - If a subprocess is unavoidable, pass an argv array (never a shell string) and never interpolate user input.\n\
            - Allow-list the exact commands/args permitted; reject everything else.\n\
            - Drop privileges and sandbox the execution context.\n\
            - Retest with the original payload to confirm no command executes.",
        Class::Xss => "Cross-site scripting (XSS) — mitigation:\n\
            - Context-aware output encoding (HTML, attribute, JS, URL) at the point of output.\n\
            - Prefer framework auto-escaping; avoid innerHTML / dangerouslySetInnerHTML with untrusted data.\n\
            - Set a strict Content-Security-Policy as defense in depth.\n\
            - Sanitize rich HTML with a vetted library (e.g. DOMPurify) when markup must be allowed.\n\
            - Retest the exact injection point in the rendered response.",
        Class::Ssrf => "Server-side request forgery (SSRF) — mitigation:\n\
            - Allow-list permitted destination hosts/schemes; deny by default.\n\
            - Resolve and validate the target IP; block private/link-local/metadata ranges (169.254.169.254, 10/8, 172.16/12, 192.168/16, ::1).\n\
            - Disable unneeded URL schemes (file:, gopher:, ftp:) and redirects.\n\
            - Isolate egress via a proxy with its own allow-list.\n\
            - Retest against the metadata endpoint and an internal host to confirm the block.",
        Class::PathTraversal => "Path traversal / file inclusion — mitigation:\n\
            - Resolve the canonical path and assert it stays within an allowed base directory.\n\
            - Reject `..`, absolute paths and null bytes; prefer an opaque id → path map.\n\
            - Run with least-privilege filesystem access.\n\
            - Retest with `../` and encoded traversal payloads.",
        Class::Deserialization => "Insecure deserialization — mitigation:\n\
            - Never deserialize untrusted data with formats that can instantiate arbitrary types (pickle, Java native, etc.).\n\
            - Use data-only formats (JSON) with a strict schema; avoid polymorphic type handling.\n\
            - If unavoidable, enforce an allow-list of permitted classes and integrity-check the payload.\n\
            - Retest with a known gadget-style payload to confirm it is rejected.",
        Class::HardcodedSecret => "Hardcoded secret / credential — mitigation:\n\
            - Remove the secret from source and ROTATE it immediately (assume it is compromised).\n\
            - Load secrets from a secrets manager or environment at runtime.\n\
            - Add secret scanning to CI (gitleaks) to prevent recurrence.\n\
            - Purge the secret from git history (filter-repo/BFG) if it was committed.\n\
            - In the finding, redact the secret value itself.",
        Class::WeakCrypto => "Weak cryptography — mitigation:\n\
            - Replace MD5/SHA-1 with SHA-256+; for passwords use argon2id/bcrypt/scrypt.\n\
            - Use authenticated encryption (AES-GCM / ChaCha20-Poly1305); never ECB; use a random unique IV/nonce.\n\
            - Use a CSPRNG for anything security-sensitive.\n\
            - Retest to confirm the weak primitive is gone from the code path.",
        Class::AuthBypass => "Broken authentication / access control — mitigation:\n\
            - Enforce authorization server-side on every request, checking the authenticated principal against the resource owner.\n\
            - Deny by default; centralize access-control checks rather than scattering them.\n\
            - Never trust client-supplied role/tenant/account identifiers without re-validation.\n\
            - Add tests for horizontal and vertical privilege escalation.",
        Class::Idor => "Insecure direct object reference (IDOR) — mitigation:\n\
            - Scope every object lookup to the authenticated principal (WHERE owner = current_user).\n\
            - Use unguessable identifiers only as defense in depth, not as the control.\n\
            - Add an ownership test per endpoint.",
        Class::OpenRedirect => "Open redirect — mitigation:\n\
            - Redirect only to an allow-list of paths/hosts; reject absolute external URLs from user input.\n\
            - Prefer relative redirects or an id→URL map.\n\
            - Retest with external and protocol-relative targets.",
        Class::Xxe => "XML external entity (XXE) — mitigation:\n\
            - Disable DOCTYPE/external entity processing in the XML parser (FEATURE_SECURE_PROCESSING, disallow-doctype-decl).\n\
            - Prefer a non-XML format where possible.\n\
            - Retest with an external-entity payload to confirm it is not resolved.",
        Class::Csrf => "Cross-site request forgery (CSRF) — mitigation:\n\
            - Use anti-CSRF tokens (synchronizer or double-submit) on state-changing requests.\n\
            - Set SameSite=Lax/Strict on session cookies.\n\
            - Verify Origin/Referer for sensitive actions.",
        Class::DependencyVuln => "Vulnerable dependency — mitigation:\n\
            - Upgrade to a fixed version per the advisory; if none exists, apply the documented workaround or remove the dependency.\n\
            - Pin and lock versions; enable automated dependency updates and SCA in CI.\n\
            - Confirm the vulnerable code path is actually reachable before prioritizing.",
        Class::Unknown => "No specific class matched. General mitigation guidance:\n\
            - Validate and canonicalize all untrusted input at the trust boundary.\n\
            - Encode/escape output for its sink context.\n\
            - Apply least privilege and deny-by-default.\n\
            - Add a regression test that reproduces the issue, then confirm the fix closes it.\n\
            - Tip: include the vuln class (e.g. \"SQL injection\", \"SSRF\") in the finding title for targeted guidance.",
    }
    .to_string()
}
