import React, { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Cpu, AlertCircle } from "lucide-react";
import { api } from "../api/client";

export default function Analytics() {
  const [mlMetrics, setMlMetrics] = useState(null);
  const [dashboard, setDashboard] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([api.getMlMetrics(), api.getDashboard()])
      .then(([ml, dash]) => {
        setMlMetrics(ml);
        setDashboard(dash);
      })
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return <div className="text-sm text-slate-400">Loading analytics &amp; ML metrics...</div>;
  }

  const selectedKey =
    mlMetrics?.selected_model === "Logistic Regression"
      ? "logistic_regression"
      : "random_forest";
  const selectedMetrics = mlMetrics?.models?.[selectedKey];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-100">
          Analytics &amp; Machine Learning Evaluation
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Genuine model evaluation metrics (with domain-aware splits) and indicator telemetry.
        </p>
      </div>

      {/* ML Model Evaluation Section */}
      <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-6 space-y-4">
        <div className="flex items-center gap-2 text-base font-semibold text-slate-100">
          <Cpu className="h-5 w-5 text-cyan-400" />
          <span>Machine Learning Model Performance</span>
        </div>

        {!mlMetrics?.available ? (
          <div className="flex items-start gap-3 rounded-lg border border-slate-700 bg-[#070b14] p-4 text-sm text-slate-300">
            <AlertCircle className="h-5 w-5 text-cyan-400 flex-shrink-0 mt-0.5" />
            <div>
              <div className="font-medium text-slate-200">ML Model Not Trained</div>
              <p className="mt-1 text-xs text-slate-400">{mlMetrics?.message}</p>
            </div>
          </div>
        ) : (
          <div className="space-y-6">
            <div className="flex flex-wrap gap-4 text-xs text-slate-400">
              <span>Selected Model: <strong className="text-cyan-300">{mlMetrics.selected_model}</strong></span>
              <span>Dataset: <strong className="text-slate-200">{mlMetrics.dataset_file}</strong></span>
              <span>Train / Test: <strong className="text-slate-200">{mlMetrics.train_samples} / {mlMetrics.test_samples}</strong></span>
              <span>Split: <strong className="text-slate-200">{mlMetrics.split_strategy}</strong></span>
            </div>

            {selectedMetrics && (
              <div className="grid grid-cols-2 gap-4 sm:grid-cols-5">
                <div className="rounded-lg border border-slate-800 bg-[#070b14] p-3">
                  <div className="text-xs text-slate-400">Accuracy</div>
                  <div className="mt-1 text-xl font-bold text-cyan-400">
                    {(selectedMetrics.accuracy * 100).toFixed(1)}%
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#070b14] p-3">
                  <div className="text-xs text-slate-400">Precision</div>
                  <div className="mt-1 text-xl font-bold text-emerald-400">
                    {(selectedMetrics.precision * 100).toFixed(1)}%
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#070b14] p-3">
                  <div className="text-xs text-slate-400">Recall</div>
                  <div className="mt-1 text-xl font-bold text-emerald-400">
                    {(selectedMetrics.recall * 100).toFixed(1)}%
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#070b14] p-3">
                  <div className="text-xs text-slate-400">F1-Score</div>
                  <div className="mt-1 text-xl font-bold text-cyan-400">
                    {(selectedMetrics.f1_score * 100).toFixed(1)}%
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#070b14] p-3">
                  <div className="text-xs text-slate-400">False Positive Rate</div>
                  <div className="mt-1 text-xl font-bold text-orange-400">
                    {(selectedMetrics.false_positive_rate * 100).toFixed(2)}%
                  </div>
                </div>
              </div>
            )}

            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              {selectedMetrics?.confusion_matrix && (
                <div className="rounded-lg border border-slate-800 bg-[#070b14] p-4">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                    Confusion Matrix (Held-Out Domain Test Set)
                  </h4>
                  <div className="mt-3 grid grid-cols-2 gap-3 text-center text-xs">
                    <div className="rounded-md bg-emerald-500/10 border border-emerald-500/20 p-3">
                      <div className="text-slate-400">True Negatives (TN)</div>
                      <div className="mt-1 text-lg font-bold text-emerald-400">
                        {selectedMetrics.confusion_matrix.tn}
                      </div>
                    </div>
                    <div className="rounded-md bg-orange-500/10 border border-orange-500/20 p-3">
                      <div className="text-slate-400">False Positives (FP)</div>
                      <div className="mt-1 text-lg font-bold text-orange-400">
                        {selectedMetrics.confusion_matrix.fp}
                      </div>
                    </div>
                    <div className="rounded-md bg-yellow-500/10 border border-yellow-500/20 p-3">
                      <div className="text-slate-400">False Negatives (FN)</div>
                      <div className="mt-1 text-lg font-bold text-yellow-400">
                        {selectedMetrics.confusion_matrix.fn}
                      </div>
                    </div>
                    <div className="rounded-md bg-cyan-500/10 border border-cyan-500/20 p-3">
                      <div className="text-slate-400">True Positives (TP)</div>
                      <div className="mt-1 text-lg font-bold text-cyan-400">
                        {selectedMetrics.confusion_matrix.tp}
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {mlMetrics.top_features?.length > 0 && (
                <div className="rounded-lg border border-slate-800 bg-[#070b14] p-4">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                    Most Influential URL Features
                  </h4>
                  <div className="mt-3 h-52">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart
                        data={mlMetrics.top_features.slice(0, 7)}
                        layout="vertical"
                        margin={{ left: 10, right: 20 }}
                      >
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                        <XAxis type="number" stroke="#94a3b8" fontSize={11} />
                        <YAxis type="category" dataKey="feature" stroke="#94a3b8" fontSize={11} width={140} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: "#0f172a",
                            border: "1px solid #334155",
                            borderRadius: "8px",
                            color: "#f1f5f9",
                          }}
                        />
                        <Bar dataKey="importance" fill="#38bdf8" radius={[0, 4, 4, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Indicator Telemetry */}
      {dashboard?.top_indicators?.length > 0 && (
        <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-6">
          <h3 className="text-base font-semibold text-slate-100">
            Top Triggered Security Indicators Across All Scans
          </h3>
          <div className="mt-4 h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={dashboard.top_indicators}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f172a",
                    border: "1px solid #334155",
                    borderRadius: "8px",
                    color: "#f1f5f9",
                  }}
                />
                <Bar dataKey="count" fill="#38bdf8" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}
    </div>
  );
}
