import React, { useEffect, useState } from "react";
import { RotateCcw, Save } from "lucide-react";
import { api } from "../api/client";

export default function Settings() {
  const [weights, setWeights] = useState({});
  const [defaults, setDefaults] = useState({});
  const [descriptions, setDescriptions] = useState({});
  const [loading, setLoading] = useState(true);
  const [savedMsg, setSavedMsg] = useState("");

  useEffect(() => {
    api
      .getWeights()
      .then((res) => {
        setWeights(res.weights || {});
        setDefaults(res.defaults || {});
        setDescriptions(res.descriptions || {});
      })
      .finally(() => setLoading(false));
  }, []);

  async function handleSave() {
    setSavedMsg("");
    const res = await api.updateWeights(weights);
    setWeights(res.weights);
    setSavedMsg("Risk weights saved to SQLite.");
  }

  async function handleReset() {
    setSavedMsg("");
    const res = await api.updateWeights(defaults);
    setWeights(res.weights);
    setSavedMsg("Reset to default indicator weights.");
  }

  if (loading) {
    return <div className="text-sm text-slate-400">Loading scoring settings...</div>;
  }

  return (
    <div className="space-y-6 max-w-4xl">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-100">
            Risk Scoring Settings
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Customize indicator weights (0–100) used by the deterministic risk scoring engine.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleReset}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#0b1120] px-3 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Reset Defaults</span>
          </button>
          <button
            onClick={handleSave}
            className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-medium text-white hover:bg-cyan-500"
          >
            <Save className="h-3.5 w-3.5" />
            <span>Save Weights</span>
          </button>
        </div>
      </div>

      {savedMsg && (
        <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300">
          {savedMsg}
        </div>
      )}

      <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] divide-y divide-slate-800/70">
        {Object.entries(weights).map(([key, val]) => (
          <div key={key} className="flex flex-col gap-2 p-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <div className="text-sm font-medium text-slate-200 font-mono">{key}</div>
              <div className="text-xs text-slate-400">{descriptions[key] || ""}</div>
            </div>
            <div className="flex items-center gap-3">
              <input
                type="number"
                min={0}
                max={100}
                value={val}
                onChange={(e) =>
                  setWeights((prev) => ({
                    ...prev,
                    [key]: Math.max(0, Math.min(100, Number(e.target.value) || 0)),
                  }))
                }
                className="w-20 rounded-lg border border-slate-700 bg-[#070b14] px-3 py-1.5 text-sm text-slate-100 text-center focus:border-cyan-500 focus:outline-none"
              />
              <span className="text-xs text-slate-500 w-16">
                def: {defaults[key]}
              </span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
