# Security Methodology & OWASP Controls

## Threat Model & Controls

| Control | Implementation |
| --- | --- |
| **SSRF Prevention** | Rejects non-HTTP(S) schemes; blocks `localhost`, `.local`, `.internal`, RFC 1918, loopback, link-local, and cloud metadata IPs (`169.254.169.254`). Resolves DNS and verifies all returned IPs are public before RDAP or TLS handshakes. |
| **XSS Prevention** | React escapes rendered text; submitted URLs are displayed as non-clickable `<code>` blocks; PDF generation escapes XML entities; strict `Content-Security-Policy` header is set. |
| **SQL Injection Prevention** | All SQLite queries use parameterized `?` placeholders. |
| **Sensitive Data Redaction** | Query parameters matching tokens, keys, passwords, sessions, and emails are redacted before storage, PDF export, and external Threat Intel submission. |
| **Consent Gate** | URLs containing sensitive parameters are not sent to external Threat Intelligence APIs unless `consent_external_ti` is explicitly enabled. |
| **Rate Limiting & Timeouts** | Sliding-window per-IP rate limiter (30 scans/min, 120 reads/min) and strict network timeouts (3–6 seconds). |
| **CORS & Security Headers** | Restricted `ALLOWED_ORIGINS`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`. |
