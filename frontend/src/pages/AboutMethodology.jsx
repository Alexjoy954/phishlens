import React from "react";

export default function AboutMethodology() {
  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-100">
          About &amp; Security Methodology
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          How PhishLens evaluates URLs safely, transparently, and deterministically.
        </p>
      </div>

      <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-6 space-y-4 text-sm text-slate-300 leading-relaxed">
        <h2 className="text-base font-semibold text-cyan-300">1. Passive &amp; SSRF-Safe Inspection</h2>
        <p>
          PhishLens never visits, renders, downloads, or executes content from user-submitted URLs.
          Before any DNS, RDAP, or TLS metadata lookup occurs, the target hostname is resolved and
          validated to ensure every IP address is globally routable. Requests to localhost, private
          RFC 1918 ranges, link-local addresses, and cloud metadata endpoints (such as 169.254.169.254)
          are strictly blocked.
        </p>

        <h2 className="text-base font-semibold text-cyan-300 pt-2">2. Deterministic Risk Scoring (0–100)</h2>
        <p>
          The risk score is a transparent sum of weighted indicator contributions capped at 100:
        </p>
        <ul className="list-disc pl-5 space-y-1 text-slate-400">
          <li><strong className="text-emerald-400">0–24 (Low Risk):</strong> Few or no suspicious signals detected.</li>
          <li><strong className="text-yellow-400">25–49 (Moderate Risk):</strong> Multiple contextual or structural anomalies warranting verification.</li>
          <li><strong className="text-orange-400">50–74 (High Risk):</strong> Strong phishing indicators such as brand impersonation, newly registered domain, or invalid TLS.</li>
          <li><strong className="text-red-400">75–100 (Critical Risk):</strong> Confirmed threat intelligence match or severe combination of high-risk indicators.</li>
        </ul>
        <p className="text-xs text-slate-400 border-l-2 border-cyan-500 pl-3">
          Important: The risk score is a deterministic heuristic and intelligence composite, NOT a
          calibrated statistical probability of phishing. Individual weak signals (such as URL length
          or an uncommon TLD) are never treated as definitive proof of phishing.
        </p>

        <h2 className="text-base font-semibold text-cyan-300 pt-2">3. Analysis Confidence vs. Missing Data</h2>
        <p>
          Unavailable data (such as RDAP rate limits or unconfigured Threat Intelligence keys) never
          adds risk points and never marks a URL as safe. Instead, data availability is reflected in
          the separate <strong>Analysis Confidence</strong> score (0–100%).
        </p>

        <h2 className="text-base font-semibold text-cyan-300 pt-2">4. Encryption Is Not Trustworthiness</h2>
        <p>
          HTTPS only guarantees encryption in transit between the client and the server. Phishing
          operators routinely obtain valid, free TLS certificates. PhishLens reports TLS validity
          separately from domain reputation and brand impersonation checks.
        </p>
      </div>
    </div>
  );
}
