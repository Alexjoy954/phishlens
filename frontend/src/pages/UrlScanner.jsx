import React, { useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  Download,
  Globe,
  Info,
  Lock,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Cpu,
} from "lucide-react";
import { api } from "../api/client";
import IndicatorCard from "../components/IndicatorCard";
import LoadingScanner from "../components/LoadingScanner";
import RiskBadge from "../components/RiskBadge";
import RiskGauge from "../components/RiskGauge";

export default function UrlScanner({ activeScan, setActiveScan }) {
  const [urlInput, setUrlInput] = useState("");
  const [consentExternalTi, setConsentExternalTi] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function handleAnalyze(e) {
    e.preventDefault();
    setError("");
    const trimmed = urlInput.trim();
    if (!trimmed) {
      setError("Please enter an HTTP or HTTPS URL to analyze.");
      return;
    }

    setLoading(true);
    try {
      const result = await api.scanUrl(trimmed, consentExternalTi);
      setActiveScan(result);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  const contributionData =
    activeScan?.indicators?.map((ind) => ({
      name: ind.name.length > 26 ? ind.name.slice(0, 24) + "…" : ind.name,
      contribution: ind.contribution,
    })) || [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-100">URL Scanner</h1>
        <p className="mt-1 text-sm text-slate-400">
          Submit a suspicious HTTP/HTTPS URL for passive lexical, DNS/RDAP, TLS, and threat intelligence analysis.
        </p>
      </div>

      {/* Scanner Input Form */}
      <form
        onSubmit={handleAnalyze}
        className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-5 space-y-4"
      >
        <div className="flex flex-col gap-3 sm:flex-row">
          <input
            type="text"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="https://example-login-verification.com/auth"
            className="flex-1 rounded-lg border border-slate-700 bg-[#070b14] px-4 py-2.5 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center justify-center gap-2 rounded-lg bg-cyan-600 px-5 py-2.5 text-sm font-medium text-white hover:bg-cyan-500 disabled:opacity-50 transition-colors"
          >
            <Radar className="h-4 w-4" />
            <span>{loading ? "Analyzing..." : "Analyze URL"}</span>
          </button>
        </div>

        <label className="flex items-start gap-2.5 text-xs text-slate-400 cursor-pointer">
          <input
            type="checkbox"
            checked={consentExternalTi}
            onChange={(e) => setConsentExternalTi(e.target.checked)}
            className="mt-0.5 rounded border-slate-700 bg-[#070b14] text-cyan-500 focus:ring-0"
          />
          <span>
            Allow submitting redacted URLs to configured external Threat Intelligence APIs even if sensitive query parameters (e.g., tokens, emails) are detected.
          </span>
        </label>

        {error && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-sm text-red-300">
            {error}
          </div>
        )}
      </form>

      {loading && <LoadingScanner />}

      {/* Scan Results Dashboard */}
      {!loading && activeScan && (
        <div className="space-y-6">
          {/* Top Overview Card */}
          <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-6">
            <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
              <div className="flex flex-col items-center sm:flex-row sm:items-center gap-6">
                <RiskGauge
                  score={activeScan.risk_score}
                  classification={activeScan.risk_classification}
                />
                <div className="space-y-2 text-center sm:text-left">
                  <div className="flex flex-wrap items-center justify-center sm:justify-start gap-2.5">
                    <RiskBadge classification={activeScan.risk_classification} />
                    <span className="rounded-full border border-slate-700 bg-slate-800/70 px-2.5 py-0.5 text-xs text-slate-300">
                      Confidence: {activeScan.confidence_score}% ({activeScan.confidence_level})
                    </span>
                  </div>
                  <div>
                    <div className="text-xs uppercase tracking-wider text-slate-400">
                      Submitted URL (Non-Clickable for Safety)
                    </div>
                    <code className="mt-1 block break-all rounded-md bg-[#070b14] border border-slate-800 px-3 py-1.5 text-xs text-cyan-300 select-all">
                      {activeScan.submitted_url_redacted}
                    </code>
                  </div>
                  <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-slate-400">
                    <span>
                      Domain: <strong className="text-slate-200">{activeScan.normalized_domain}</strong>
                    </span>
                    <span>
                      Scanned: <strong className="text-slate-200">{new Date(activeScan.scan_timestamp).toLocaleString()}</strong>
                    </span>
                  </div>
                </div>
              </div>

              <div className="flex flex-shrink-0 justify-center lg:justify-end">
                <a
                  href={api.getPdfUrl(activeScan.scan_id)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-4 py-2 text-sm font-medium text-cyan-300 hover:bg-cyan-500/20 transition-colors"
                >
                  <Download className="h-4 w-4" />
                  <span>Download PDF Report</span>
                </a>
              </div>
            </div>

            <div className="mt-5 flex items-start gap-2 rounded-lg border border-slate-800 bg-[#070b14] p-3 text-xs text-slate-400">
              <Info className="h-4 w-4 text-cyan-400 flex-shrink-0 mt-0.5" />
              <span>{activeScan.score_disclaimer}</span>
            </div>
          </div>

          {/* Contribution Chart & Recommendations */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-5">
              <h3 className="text-sm font-semibold text-slate-200">
                Risk Score Contribution Breakdown
              </h3>
              {contributionData.length > 0 ? (
                <div className="mt-4 h-64">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={contributionData} layout="vertical" margin={{ left: 10, right: 20 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                      <XAxis type="number" stroke="#94a3b8" fontSize={12} />
                      <YAxis type="category" dataKey="name" stroke="#94a3b8" fontSize={11} width={160} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#0f172a",
                          border: "1px solid #334155",
                          borderRadius: "8px",
                          color: "#f1f5f9",
                        }}
                      />
                      <Bar dataKey="contribution" fill="#38bdf8" radius={[0, 4, 4, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <p className="mt-4 text-sm text-slate-400">
                  No risk-contributing indicators were detected.
                </p>
              )}
            </div>

            <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-5">
              <h3 className="text-sm font-semibold text-slate-200">Security Recommendations</h3>
              <ul className="mt-4 space-y-2.5">
                {activeScan.recommendations.map((rec, idx) => (
                  <li key={idx} className="flex items-start gap-2.5 text-sm text-slate-300">
                    <ShieldCheck className="h-4 w-4 text-cyan-400 mt-0.5 flex-shrink-0" />
                    <span>{rec}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          {/* Detected Indicators */}
          <div className="space-y-3">
            <h3 className="text-base font-semibold text-slate-100">
              Detected Security Indicators ({activeScan.indicators.length})
            </h3>
            {activeScan.indicators.length === 0 ? (
              <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-4 text-sm text-emerald-300">
                No suspicious indicators were triggered during this scan.
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                {activeScan.indicators.map((ind) => (
                  <IndicatorCard key={ind.id} indicator={ind} />
                ))}
              </div>
            )}
          </div>

          {/* Domain Intel, SSL/TLS, Threat Intel, ML */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            {/* Domain Intelligence */}
            <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-5 space-y-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
                <Globe className="h-4 w-4 text-cyan-400" />
                <span>Domain Intelligence (RDAP &amp; DNS)</span>
              </div>
              <dl className="grid grid-cols-2 gap-3 text-xs">
                <div>
                  <dt className="text-slate-400">RDAP Status</dt>
                  <dd className="mt-0.5 font-medium text-slate-200 uppercase">{activeScan.domain_intel.status}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Domain Age</dt>
                  <dd className="mt-0.5 font-medium text-slate-200">
                    {activeScan.domain_intel.domain_age_days !== null
                      ? `${activeScan.domain_intel.domain_age_days} days`
                      : "Unavailable"}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">Registrar</dt>
                  <dd className="mt-0.5 font-medium text-slate-200">{activeScan.domain_intel.registrar || "Unavailable"}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">DNS Resolved</dt>
                  <dd className="mt-0.5 font-medium text-slate-200">
                    {activeScan.domain_intel.dns_resolved ? "Yes" : "No"}
                  </dd>
                </div>
                <div className="col-span-2">
                  <dt className="text-slate-400">Resolved Public IPs</dt>
                  <dd className="mt-0.5 font-mono text-slate-300">
                    {activeScan.domain_intel.resolved_ips?.join(", ") || "None"}
                  </dd>
                </div>
                <div className="col-span-2">
                  <dt className="text-slate-400">Nameservers</dt>
                  <dd className="mt-0.5 font-mono text-slate-300">
                    {activeScan.domain_intel.nameservers?.join(", ") || "Unavailable"}
                  </dd>
                </div>
              </dl>
              {activeScan.domain_intel.notes && (
                <p className="text-xs text-slate-400 border-t border-slate-800 pt-2">
                  {activeScan.domain_intel.notes}
                </p>
              )}
            </div>

            {/* SSL/TLS Information */}
            <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-5 space-y-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
                <Lock className="h-4 w-4 text-cyan-400" />
                <span>SSL/TLS Certificate Indicators</span>
              </div>
              <dl className="grid grid-cols-2 gap-3 text-xs">
                <div>
                  <dt className="text-slate-400">Protocol</dt>
                  <dd className="mt-0.5 font-medium text-slate-200">
                    {activeScan.ssl_tls.uses_https ? "HTTPS" : "HTTP (Unencrypted)"}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">Certificate Status</dt>
                  <dd className="mt-0.5 font-medium text-slate-200 uppercase">
                    {activeScan.ssl_tls.status}
                  </dd>
                </div>
                <div className="col-span-2">
                  <dt className="text-slate-400">Issuer</dt>
                  <dd className="mt-0.5 text-slate-200">{activeScan.ssl_tls.issuer || "N/A"}</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Valid Until</dt>
                  <dd className="mt-0.5 text-slate-200">
                    {activeScan.ssl_tls.valid_until
                      ? new Date(activeScan.ssl_tls.valid_until).toLocaleDateString()
                      : "N/A"}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">Days Until Expiry</dt>
                  <dd className="mt-0.5 text-slate-200">
                    {activeScan.ssl_tls.days_until_expiry !== null
                      ? `${activeScan.ssl_tls.days_until_expiry} days`
                      : "N/A"}
                  </dd>
                </div>
              </dl>
              <p className="text-xs text-slate-400 border-t border-slate-800 pt-2">
                {activeScan.ssl_tls.encryption_note}
              </p>
            </div>

            {/* Threat Intelligence */}
            <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-5 space-y-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
                <ShieldAlert className="h-4 w-4 text-cyan-400" />
                <span>Threat Intelligence Feeds</span>
              </div>
              <div className="space-y-2.5">
                {activeScan.threat_intel.providers.map((p) => (
                  <div
                    key={p.provider}
                    className="rounded-lg border border-slate-800 bg-[#070b14] p-3 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-200">{p.provider}</span>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                          p.status === "malicious"
                            ? "bg-red-500/15 text-red-400"
                            : p.status === "suspicious"
                            ? "bg-orange-500/15 text-orange-400"
                            : p.status === "clean"
                            ? "bg-emerald-500/15 text-emerald-400"
                            : "bg-slate-700/60 text-slate-300"
                        }`}
                      >
                        {p.status}
                      </span>
                    </div>
                    <p className="mt-1 text-slate-400">{p.details}</p>
                  </div>
                ))}
              </div>
            </div>

            {/* Machine Learning Prediction */}
            <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-5 space-y-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
                <Cpu className="h-4 w-4 text-cyan-400" />
                <span>Machine Learning Classification (Separate Module)</span>
              </div>
              {activeScan.ml_prediction.available ? (
                <div className="space-y-3 text-xs">
                  <div className="flex items-center justify-between rounded-lg bg-[#070b14] border border-slate-800 p-3">
                    <div>
                      <div className="text-slate-400">Model: {activeScan.ml_prediction.model_name}</div>
                      <div className="mt-1 text-sm font-bold uppercase text-slate-100">
                        {activeScan.ml_prediction.prediction}
                      </div>
                    </div>
                    {activeScan.ml_prediction.phishing_probability !== null && (
                      <div className="text-right">
                        <div className="text-slate-400">Phishing Score</div>
                        <div className="text-lg font-bold text-cyan-400">
                          {(activeScan.ml_prediction.phishing_probability * 100).toFixed(1)}%
                        </div>
                      </div>
                    )}
                  </div>
                  <p className="text-slate-400">{activeScan.ml_prediction.limitation_note}</p>
                </div>
              ) : (
                <div className="rounded-lg border border-slate-800 bg-[#070b14] p-4 text-xs text-slate-400">
                  {activeScan.ml_prediction.limitation_note}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
