# PhishLens Learning & Interview Preparation Guide

Welcome! This guide explains how **PhishLens** works under the hood in plain, beginner-friendly language and prepares you to discuss every architectural and security decision in cybersecurity job interviews.

---

## 1. How the Application Works Internally

PhishLens follows a **3-tier passive analysis architecture**:
1. **React + Tailwind Frontend (`frontend/`):** Collects the suspicious URL, sends it to the FastAPI backend over JSON, renders the risk gauge, charts, and non-clickable URLs, and lets you export PDF/CSV/JSON reports.
2. **FastAPI Backend (`backend/app/`):** Validates the URL, enforces SSRF protections, runs 4 independent analyzers (Lexical, Domain Intel, SSL/TLS, Threat Intel) + optional ML prediction, computes a deterministic 0–100 score, and saves everything to SQLite.
3. **SQLite Database (`phishlens.db`):** Stores scan history, normalized indicator events for fast analytics, and custom scoring weights.

## 2. How the Frontend Communicates with the Backend

- During local development, Vite proxies `/api/*` requests from `http://localhost:5173` to `http://127.0.0.1:8000` (`frontend/vite.config.js`).
- `frontend/src/api/client.js` wraps `fetch()` calls with structured error handling.
- API keys **never** cross into the frontend; `/api/threat-intel/status` only returns `configured: true/false`.

## 3. How Phishing Indicators Are Detected

- **Lexical (`backend/app/analyzers/lexical.py`):** Inspects the URL string itself without any network traffic—checking length, subdomain depth, raw IPv4/IPv6 hostnames, `@` userinfo tricks, `xn--` Punycode homographs, URL shorteners, suspicious TLDs, keywords, percent-encoding, and brand impersonation (via Levenshtein edit distance and homoglyph normalization like `0 -> o`, `1 -> l`).
- **Domain Intel (`domain_intel.py`):** Uses `dnspython` for NS/MX records and `rdap.org` for registration age and registrar. Newly registered domains (< 30 days) are a strong phishing signal.
- **SSL/TLS (`ssl_tls.py`):** Opens a raw TLS socket on port 443 (without sending an HTTP request) to inspect certificate validity, issuer, and expiration.

## 4. How Risk Scores Are Calculated

`backend/app/scoring/engine.py` adds up the configured weights of every triggered indicator and caps the total at `100`:
- **0–24:** Low Risk
- **25–49:** Moderate Risk
- **50–74:** High Risk
- **75–100:** Critical Risk

**Key design principle:** Weak signals (e.g., a long URL = 5 pts, suspicious TLD = 8 pts) cannot push a URL into High/Critical risk on their own. Missing data (like an unavailable RDAP server) adds **0 risk points** and instead lowers **Analysis Confidence**.

## 5. How DNS and RDAP Work

- **DNS (Domain Name System):** Translates human-readable hostnames (`example.com`) into IP addresses (`93.184.216.34`). PhishLens checks `A`/`AAAA` resolution, `NS` (nameservers), and `MX` (mail exchangers).
- **RDAP (Registration Data Access Protocol):** The modern, structured JSON replacement for WHOIS. PhishLens queries `https://rdap.org/domain/<registered_domain>` to find registration creation/expiration dates and registrar names.

## 6. How Threat Intelligence APIs Work

- **VirusTotal:** Looks up a URL by its base64url-encoded ID and counts how many security vendors flagged it as `malicious` or `suspicious`.
- **Google Safe Browsing:** Sends the URL to Google's `threatMatches:find` API to check against Social Engineering and Malware lists.
- **URLhaus (abuse.ch) & PhishTank:** Community-driven feeds tracking malware distribution and verified phishing URLs.

## 7. How the Machine Learning Model Works

- `ml/features.py` converts any URL into **18 numeric features** (length, digit ratio, hostname entropy, Punycode flag, keyword count, etc.).
- `ml/train.py` uses **`GroupShuffleSplit` grouped by `registered_domain`** so URLs from the same domain never appear in both training and testing sets (preventing **data leakage**).
- It trains both **Logistic Regression** and **Random Forest**, evaluates real Precision, Recall, F1, Confusion Matrix, and False Positive Rate, and saves the best model with `joblib`.

## 8. How PhishLens Prevents SSRF and Other Vulnerabilities

- **SSRF (Server-Side Request Forgery):** `security.py` rejects non-HTTP(S) schemes, blocks `localhost`, `.local`, `.internal`, and cloud metadata IPs (`169.254.169.254`), resolves DNS first, and verifies **every** returned IP is globally routable (`ip_obj.is_global`) before allowing RDAP or TLS connections.
- **XSS:** Submitted URLs are rendered as non-clickable `<code>` text, React escapes all strings, and FastAPI sets a strict `Content-Security-Policy` header.
- **SQL Injection:** Every SQLite query uses parameterized `?` placeholders.
- **PII/Token Protection:** Sensitive query parameters (`token`, `password`, `email`, `jwt`, etc.) are replaced with `[REDACTED]` before storage, PDF generation, or external API submission.

## 9. Important Functions and Their Purpose

- `validate_and_normalize_url()` (`security.py`): Validates scheme/length, extracts domain parts via `tldextract`, and redacts sensitive query params.
- `resolve_public_ips()` (`security.py`): DNS-resolves a hostname and blocks any private/loopback/metadata IP.
- `analyze_lexical()` (`analyzers/lexical.py`): Runs 12+ offline URL structure and brand impersonation checks.
- `compute_risk_assessment()` (`scoring/engine.py`): Deterministically computes risk score, classification, confidence, indicators, and recommendations.
- `generate_scan_pdf()` (`reports/pdf_generator.py`): Builds a multi-section ReportLab PDF assessment report.

---

## 10. 25 Technical Interview Questions & Answers

1. **Why doesn't PhishLens fetch the webpage HTML of a submitted URL?**
   Fetching untrusted URLs exposes the backend to SSRF, malicious redirects, exploit kits, and tracking pixels (alerting attackers). Passive lexical, DNS/RDAP, TLS, and Threat Intel checks are safer and faster.
2. **How did you prevent SSRF in PhishLens?**
   By allowing only `http`/`https`, blocking local/metadata hostnames, resolving DNS first, and verifying every resolved IP is public (`is_global`, not private, loopback, link-local, multicast, or reserved) before any RDAP or TLS socket connection.
3. **Why does HTTPS not guarantee a website is safe?**
   HTTPS only encrypts traffic in transit. Attackers routinely obtain free, valid TLS certificates (e.g., Let's Encrypt) for phishing domains.
4. **What is the difference between your Risk Score and Analysis Confidence?**
   Risk Score (0–100) measures detected suspicious/malicious signals. Confidence (0–100%) measures how many intelligence sources (DNS, RDAP, TLS, Threat Intel) returned usable data.
5. **Why is your Risk Score not a calibrated probability?**
   It is a deterministic weighted sum of heuristic rules and threat intel matches, not a statistically calibrated probability distribution trained on population base rates.
6. **How do you prevent a single weak indicator (like a long URL) from causing a false positive?**
   Weak indicators have small weights (5–8 points), keeping a URL with only one or two weak signals in the Low Risk (0–24) tier.
7. **What is Punycode and why is it a phishing risk?**
   Punycode (`xn--...`) encodes Unicode characters into ASCII for IDNs. Attackers use lookalike Unicode characters (homograph attacks, e.g., Cyrillic `а` for Latin `a`) to impersonate trusted brands.
8. **Why is the `@` symbol in a URL dangerous?**
   In `http://trusted.com@evil.com`, browsers interpret `trusted.com` as userinfo and navigate to `evil.com`.
9. **How does `tldextract` help compared to splitting on `.`?**
   `tldextract` uses the Public Suffix List to accurately separate subdomains, registered domains, and multi-part TLDs like `.co.uk` or `.com.au`.
10. **What is RDAP and why use it instead of WHOIS?**
    RDAP returns standardized, machine-readable JSON over HTTPS, whereas WHOIS returns unstructured text that varies by registrar.
11. **How do you handle missing RDAP or Threat Intel data?**
    Missing data adds 0 risk points and lowers the Analysis Confidence score rather than assuming the site is safe or malicious.
12. **Why did you use `GroupShuffleSplit` by registered domain in `ml/train.py`?**
    To prevent data leakage. If `login.evil.com` is in the training set and `verify.evil.com` is in the test set, the model memorizes the domain rather than learning generalizable URL patterns.
13. **Why keep ML predictions separate from the rule-based risk score?**
    Rule-based scores are 100% explainable and auditable for SOC analysts, whereas ML models only see lexical patterns and can overfit to dataset artifacts.
14. **What is False Positive Rate and why does it matter in phishing detection?**
    $\text{FPR} = \frac{\text{FP}}{\text{FP} + \text{TN}}$. High FPR causes alert fatigue and blocks legitimate business links.
15. **How do you prevent SQL Injection in SQLite?**
    All queries use parameterized `?` placeholders rather than string interpolation.
16. **How do you prevent XSS when displaying submitted URLs?**
    URLs are rendered as non-clickable `<code>` text inside React (which auto-escapes JSX), and the API sends a strict `Content-Security-Policy` header.
17. **Why redact sensitive query parameters before storing or calling external APIs?**
    Phishing or legitimate URLs often contain session tokens, password reset codes, or emails. Redacting them prevents credential leakage into logs, databases, and third-party Threat Intel providers.
18. **How do you protect Threat Intel API keys?**
    Keys are loaded from backend `.env` variables via Pydantic `BaseSettings` and are never returned to the frontend.
19. **Why implement rate limiting on `/api/scan`?**
    To prevent abuse, denial-of-service, and exhaustion of external Threat Intelligence API quotas.
20. **How does your TLS analyzer work without making an HTTP request?**
    It opens a TCP + TLS socket (`ssl.create_default_context().wrap_socket()`) on port 443 to read `getpeercert()` metadata, then immediately closes the connection.
21. **What is Shannon entropy in URL feature extraction?**
    A measure of character randomness in a hostname; algorithmically generated or obfuscated phishing domains often have higher entropy than normal words.
22. **Why use `StandardScaler` in the Logistic Regression pipeline but not Random Forest?**
    Logistic Regression is sensitive to feature scale (e.g., URL length 0–200 vs. binary flags 0–1), whereas tree-based Random Forests are scale-invariant.
23. **How do you handle DNS rebinding or private IP resolution?**
    `resolve_public_ips()` resolves the hostname and checks every returned IP against `is_public_ip()` right before the lookup, blocking RFC 1918, loopback, link-local, and metadata IPs.
24. **Why store both `scans` and `indicator_events` tables in SQLite?**
    `scans` stores the full scan snapshot for fast retrieval, while `indicator_events` normalizes indicators for fast `GROUP BY` analytics queries.
25. **What would you add to scale PhishLens to an enterprise SOC?**
    Replace SQLite with PostgreSQL, move scans to an async task queue (Celery/Redis), add user authentication/RBAC, and cache RDAP/TI responses with TTLs.
