import React, { useEffect, useState } from "react";
import { Download, Search, Trash2, Eye } from "lucide-react";
import { api } from "../api/client";
import RiskBadge from "../components/RiskBadge";

export default function ScanHistory({ onOpenScan }) {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [domain, setDomain] = useState("");
  const [riskLevel, setRiskLevel] = useState("All");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [loading, setLoading] = useState(true);
  const [confirmClear, setConfirmClear] = useState(false);

  async function loadHistory() {
    setLoading(true);
    try {
      const res = await api.getHistory({
        domain,
        risk_level: riskLevel,
        date_from: dateFrom,
        date_to: dateTo,
      });
      setItems(res.items || []);
      setTotal(res.total || 0);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadHistory();
  }, [riskLevel, dateFrom, dateTo]);

  async function handleDelete(scanId) {
    await api.deleteScan(scanId);
    loadHistory();
  }

  async function handleClearAll() {
    await api.clearHistory();
    setConfirmClear(false);
    loadHistory();
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-100">Scan History</h1>
          <p className="mt-1 text-sm text-slate-400">
            Stored SQLite scan records ({total} total). Sensitive query parameters are automatically redacted.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <a
            href={api.getExportUrl("csv", { domain, risk_level: riskLevel, date_from: dateFrom, date_to: dateTo })}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#0b1120] px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/50"
          >
            <Download className="h-3.5 w-3.5 text-cyan-400" />
            <span>Export CSV</span>
          </a>
          <a
            href={api.getExportUrl("json", { domain, risk_level: riskLevel, date_from: dateFrom, date_to: dateTo })}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#0b1120] px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/50"
          >
            <Download className="h-3.5 w-3.5 text-cyan-400" />
            <span>Export JSON</span>
          </a>
          <button
            onClick={() => setConfirmClear(true)}
            disabled={total === 0}
            className="inline-flex items-center gap-1.5 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs font-medium text-red-300 hover:bg-red-500/20 disabled:opacity-40"
          >
            <Trash2 className="h-3.5 w-3.5" />
            <span>Clear History</span>
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="grid grid-cols-1 gap-3 rounded-xl border border-slate-800/80 bg-[#0b1120] p-4 sm:grid-cols-2 lg:grid-cols-5">
        <div className="lg:col-span-2 flex gap-2">
          <div className="relative flex-1">
            <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
            <input
              type="text"
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && loadHistory()}
              placeholder="Search by domain..."
              className="w-full rounded-lg border border-slate-700 bg-[#070b14] pl-9 pr-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <button
            onClick={loadHistory}
            className="rounded-lg bg-cyan-600 px-3 py-2 text-xs font-medium text-white hover:bg-cyan-500"
          >
            Search
          </button>
        </div>

        <select
          value={riskLevel}
          onChange={(e) => setRiskLevel(e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#070b14] px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          <option value="All">All Risk Levels</option>
          <option value="Low Risk">Low Risk</option>
          <option value="Moderate Risk">Moderate Risk</option>
          <option value="High Risk">High Risk</option>
          <option value="Critical Risk">Critical Risk</option>
        </select>

        <input
          type="date"
          value={dateFrom}
          onChange={(e) => setDateFrom(e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#070b14] px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          aria-label="Date from"
        />
        <input
          type="date"
          value={dateTo}
          onChange={(e) => setDateTo(e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#070b14] px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          aria-label="Date to"
        />
      </div>

      {/* Confirmation Modal */}
      {confirmClear && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="max-w-md rounded-xl border border-slate-700 bg-[#0b1120] p-6 space-y-4">
            <h3 className="text-base font-semibold text-slate-100">Confirm Clear Scan History</h3>
            <p className="text-sm text-slate-400">
              This will permanently delete all {total} scan record(s) from the SQLite database. This action cannot be undone.
            </p>
            <div className="flex justify-end gap-3">
              <button
                onClick={() => setConfirmClear(false)}
                className="rounded-lg border border-slate-700 px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                onClick={handleClearAll}
                className="rounded-lg bg-red-600 px-4 py-2 text-xs font-medium text-white hover:bg-red-500"
              >
                Delete All Scans
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Table */}
      <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-5 overflow-x-auto">
        {loading ? (
          <div className="text-sm text-slate-400">Loading scan history...</div>
        ) : items.length === 0 ? (
          <div className="text-sm text-slate-400 py-6 text-center">
            No matching scan records found.
          </div>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
              <tr>
                <th className="pb-3 pr-4">Analyzed URL (Non-Clickable)</th>
                <th className="pb-3 pr-4">Domain</th>
                <th className="pb-3 pr-4">Score</th>
                <th className="pb-3 pr-4">Risk Level</th>
                <th className="pb-3 pr-4">Date (UTC)</th>
                <th className="pb-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {items.map((item) => (
                <tr key={item.scan_id} className="hover:bg-slate-800/30">
                  <td className="py-3 pr-4 font-mono text-xs text-slate-300 max-w-xs truncate">
                    {item.submitted_url_redacted}
                  </td>
                  <td className="py-3 pr-4 text-slate-200">{item.normalized_domain}</td>
                  <td className="py-3 pr-4 font-semibold text-slate-100">{item.risk_score}</td>
                  <td className="py-3 pr-4">
                    <RiskBadge classification={item.risk_classification} />
                  </td>
                  <td className="py-3 pr-4 text-xs text-slate-400">
                    {new Date(item.scan_timestamp).toLocaleString()}
                  </td>
                  <td className="py-3 text-right space-x-3">
                    <button
                      onClick={() => onOpenScan(item.scan_id)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300"
                    >
                      <Eye className="h-3.5 w-3.5" />
                      <span>View</span>
                    </button>
                    <button
                      onClick={() => handleDelete(item.scan_id)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-red-400 hover:text-red-300"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      <span>Delete</span>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
