import React, { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  AreaChart,
  Area,
} from "recharts";
import { AlertOctagon, ArrowRight, ShieldCheck, ShieldAlert, Activity } from "lucide-react";
import { api } from "../api/client";
import RiskBadge from "../components/RiskBadge";

const RISK_COLORS = {
  "Low Risk": "#10b981",
  "Moderate Risk": "#eab308",
  "High Risk": "#f97316",
  "Critical Risk": "#ef4444",
};

export default function Dashboard({ onOpenScan, onNavigateScanner }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let mounted = true;
    api
      .getDashboard()
      .then((res) => {
        if (mounted) setData(res);
      })
      .catch((err) => {
        if (mounted) setError(err.message);
      })
      .finally(() => {
        if (mounted) setLoading(false);
      });
    return () => {
      mounted = false;
    };
  }, []);

  if (loading) {
    return <div className="text-sm text-slate-400">Loading dashboard metrics...</div>;
  }

  if (error) {
    return (
      <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-300">
        Failed to load dashboard statistics: {error}
      </div>
    );
  }

  const counts = data?.risk_counts || {};
  const riskChartData = Object.entries(counts).map(([name, value]) => ({
    name,
    value,
    color: RISK_COLORS[name] || "#38bdf8",
  }));

  const stats = [
    { label: "Total URLs Analyzed", value: data.total_scans, accent: "text-cyan-400" },
    { label: "Low Risk", value: counts["Low Risk"] || 0, accent: "text-emerald-400" },
    { label: "Moderate Risk", value: counts["Moderate Risk"] || 0, accent: "text-yellow-400" },
    { label: "High Risk", value: counts["High Risk"] || 0, accent: "text-orange-400" },
    { label: "Critical Risk", value: counts["Critical Risk"] || 0, accent: "text-red-400" },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-100">
            Security Operations Overview
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Real-time statistics derived from completed SQLite scan records.
          </p>
        </div>
        <button
          onClick={onNavigateScanner}
          className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-sm font-medium text-white hover:bg-cyan-500 transition-colors"
        >
          <span>Scan New URL</span>
          <ArrowRight className="h-4 w-4" />
        </button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-5">
        {stats.map((s) => (
          <div
            key={s.label}
            className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-4"
          >
            <div className="text-xs font-medium text-slate-400">{s.label}</div>
            <div className={`mt-2 text-2xl font-bold ${s.accent}`}>{s.value}</div>
          </div>
        ))}
      </div>

      {/* Threat Intel Summary Row */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-4 flex items-center gap-3">
          <ShieldAlert className="h-8 w-8 text-red-400 flex-shrink-0" />
          <div>
            <div className="text-xs text-slate-400">Confirmed Threat Intel Matches</div>
            <div className="text-xl font-bold text-slate-100">{data.threat_intel_matches}</div>
          </div>
        </div>
        <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-4 flex items-center gap-3">
          <Activity className="h-8 w-8 text-cyan-400 flex-shrink-0" />
          <div>
            <div className="text-xs text-slate-400">Average Risk Score</div>
            <div className="text-xl font-bold text-slate-100">{data.average_risk_score} / 100</div>
          </div>
        </div>
        <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-4 flex items-center gap-3">
          <ShieldCheck className="h-8 w-8 text-emerald-400 flex-shrink-0" />
          <div>
            <div className="text-xs text-slate-400">SSRF &amp; Passive Protection</div>
            <div className="text-sm font-semibold text-slate-200">Active (Zero Content Fetch)</div>
          </div>
        </div>
      </div>

      {/* Charts */}
      {data.total_scans === 0 ? (
        <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-8 text-center">
          <AlertOctagon className="mx-auto h-10 w-10 text-slate-500" />
          <h3 className="mt-3 text-base font-semibold text-slate-200">No Scans Recorded Yet</h3>
          <p className="mt-1 text-sm text-slate-400">
            Submit a URL in the URL Scanner to populate real-time risk distribution and indicator analytics.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-5">
            <h3 className="text-sm font-semibold text-slate-200">Risk Classification Distribution</h3>
            <div className="mt-4 h-64">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={riskChartData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={55}
                    outerRadius={85}
                    paddingAngle={3}
                  >
                    {riskChartData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      border: "1px solid #334155",
                      borderRadius: "8px",
                      color: "#f1f5f9",
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-5">
            <h3 className="text-sm font-semibold text-slate-200">Most Frequently Detected Indicators</h3>
            <div className="mt-4 h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.top_indicators} layout="vertical" margin={{ left: 10, right: 20 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis type="number" stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                  <YAxis
                    type="category"
                    dataKey="name"
                    stroke="#94a3b8"
                    fontSize={11}
                    width={155}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      border: "1px solid #334155",
                      borderRadius: "8px",
                      color: "#f1f5f9",
                    }}
                  />
                  <Bar dataKey="count" fill="#38bdf8" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-5 lg:col-span-2">
            <h3 className="text-sm font-semibold text-slate-200">Scan Activity Over Time</h3>
            <div className="mt-4 h-60">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data.scan_timeline}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="date" stroke="#94a3b8" fontSize={12} />
                  <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      border: "1px solid #334155",
                      borderRadius: "8px",
                      color: "#f1f5f9",
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="total"
                    name="Total Scans"
                    stroke="#38bdf8"
                    fill="#38bdf8"
                    fillOpacity={0.18}
                  />
                  <Area
                    type="monotone"
                    dataKey="high_or_critical"
                    name="High/Critical"
                    stroke="#f97316"
                    fill="#f97316"
                    fillOpacity={0.2}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}

      {/* Recent Scans */}
      {data.recent_scans?.length > 0 && (
        <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-5">
          <h3 className="text-sm font-semibold text-slate-200">Recent Scans</h3>
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
                <tr>
                  <th className="pb-3 pr-4">Analyzed URL (Non-Clickable)</th>
                  <th className="pb-3 pr-4">Domain</th>
                  <th className="pb-3 pr-4">Score</th>
                  <th className="pb-3 pr-4">Classification</th>
                  <th className="pb-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {data.recent_scans.map((s) => (
                  <tr key={s.scan_id} className="hover:bg-slate-800/30">
                    <td className="py-3 pr-4 font-mono text-xs text-slate-300 max-w-xs truncate">
                      {s.submitted_url_redacted}
                    </td>
                    <td className="py-3 pr-4 text-slate-300">{s.normalized_domain}</td>
                    <td className="py-3 pr-4 font-semibold text-slate-100">{s.risk_score}</td>
                    <td className="py-3 pr-4">
                      <RiskBadge classification={s.risk_classification} />
                    </td>
                    <td className="py-3 text-right">
                      <button
                        onClick={() => onOpenScan(s.scan_id)}
                        className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
                      >
                        View Report
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
