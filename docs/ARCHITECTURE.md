# PhishLens Architecture

## System Architecture

```mermaid
flowchart LR
    User["Analyst Browser (React + Vite + Tailwind)"] -->|HTTPS / REST JSON| API["FastAPI Backend + Security Middleware"]
    API --> Validator["URL Validator & SSRF Guard"]
    Validator --> Lexical["Lexical URL Analyzer"]
    Validator --> Domain["SSRF-Safe DNS & RDAP"]
    Validator --> TLS["Passive TLS Inspector (No HTTP)"]
    Validator --> TI["Optional Threat Intel (VT, GSB, URLhaus, PhishTank)"]
    Lexical --> Engine["Deterministic Risk Scoring Engine"]
    Domain --> Engine
    TLS --> Engine
    TI --> Engine
    Validator --> ML["Optional Scikit-Learn Predictor"]
    Engine --> DB[("SQLite Database")]
    Engine --> PDF["ReportLab PDF Generator"]
    DB --> User
    PDF --> User
```

## Key Design Boundaries

1. **Zero Active Content Fetching:** PhishLens never issues HTTP GET/POST requests to the submitted URL.
2. **SSRF Enforcement:** DNS resolution is verified to return only globally routable public IPs before RDAP or TLS socket connections are permitted.
3. **Backend-Only Secrets:** Threat intelligence API keys live exclusively in backend environment variables.
